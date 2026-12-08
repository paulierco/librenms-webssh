import crypto from 'node:crypto';
import http from 'node:http';
import { WebSocketServer } from 'ws';
import { AuditLogger } from './audit.js';
import { HostKeyStore } from './hostkeys.js';
import { attachSshBridge, execSshCommand } from './ssh-bridge.js';
import { ReplayGuard, verifyTicket } from './ticket.js';

function validInternalSecret(req, secret) {
  if (!secret || secret.length < 32) return false;
  const provided = String(req.headers['x-webssh-secret'] || '');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(secret, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function createProxyServer(options = {}) {
  const secret = options.secret ?? process.env.WEBSSH_SECRET ?? '';
  const wsPath = options.wsPath ?? process.env.WEBSSH_WS_PATH ?? '/plugin/webssh/ws';
  const allowedOrigin = (options.allowedOrigin ?? process.env.WEBSSH_ALLOWED_ORIGIN ?? '').replace(/\/$/, '');
  const idleTimeoutSeconds = Number(options.idleTimeoutSeconds ?? process.env.WEBSSH_IDLE_TIMEOUT ?? 3600);
  const maxSessionSeconds = Number(options.maxSessionSeconds ?? process.env.WEBSSH_MAX_SESSION_SECONDS ?? 0);
  const allowLegacyCrypto = options.allowLegacyCrypto ?? (process.env.WEBSSH_ALLOW_LEGACY_CRYPTO !== 'false');
  const strictHostKey = options.strictHostKey ?? (process.env.WEBSSH_STRICT_HOSTKEY === 'true');
  const auditDir = options.auditDir ?? process.env.WEBSSH_AUDIT_DIR ?? '/var/log/librenms-webssh';
  const audit = options.audit ?? new AuditLogger({
    auditDir,
    recordTranscripts: options.recordTranscripts ?? (process.env.WEBSSH_RECORD_TRANSCRIPTS !== 'false'),
  });
  const hostKeys = options.hostKeys ?? new HostKeyStore({ auditDir });
  const replayGuard = new ReplayGuard();
  const activeSessions = new Map();

  const httpServer = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    if (reqUrl.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, active_sessions: activeSessions.size }));
      return;
    }

    if (reqUrl.pathname === '/internal/sessions' && req.method === 'GET') {
      if (!validInternalSecret(req, secret)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const list = Array.from(activeSessions.values()).map((entry) => entry.snapshot());
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ sessions: list }));
      return;
    }

    const killMatch = reqUrl.pathname.match(/^\/internal\/sessions\/([a-f0-9-]{16,64})\/kill$/i);
    if (killMatch && req.method === 'POST') {
      if (!validInternalSecret(req, secret)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const target = activeSessions.get(killMatch[1]);
      if (!target) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Session not found' }));
        return;
      }
      target.kill('Disconnected by administrator.');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }

    if (reqUrl.pathname === '/internal/exec' && req.method === 'POST') {
      if (!validInternalSecret(req, secret)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const chunks = [];
      let total = 0;
      req.on('data', (c) => {
        total += c.length;
        if (total <= 256 * 1024) chunks.push(c);
      });
      req.on('end', async () => {
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
          return;
        }
        try {
          const result = await execSshCommand(body, { secret, allowLegacyCrypto, hostKeys, strictHostKey });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(result));
        } catch (err) {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : 'Internal exec error' }));
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });

  httpServer.on('upgrade', (req, socket, head) => {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }
    if (url.pathname !== wsPath) {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }
    if (allowedOrigin) {
      const origin = String(req.headers.origin || '').replace(/\/$/, '');
      if (origin !== allowedOrigin) {
        socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        socket.destroy();
        return;
      }
    }

    const token = url.searchParams.get('ticket') || '';
    let ticket;
    try {
      ticket = verifyTicket(token, secret, replayGuard);
    } catch (err) {
      socket.write(`HTTP/1.1 401 Unauthorized\r\nX-WebSSH-Error: ${err.message}\r\n\r\n`);
      socket.destroy();
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      if (ticket.mode === 'collab') {
        const target = activeSessions.get(ticket.collab_session_id);
        if (!target) {
          ws.send(JSON.stringify({ type: 'error', message: 'Shared session is no longer active.' }));
          ws.close();
          return;
        }
        target.requestCollab(ws, ticket.user, ticket.access);
        return;
      }
      if (ticket.mode === 'watch') {
        const target = activeSessions.get(ticket.watch_session_id);
        if (!target) {
          ws.send(JSON.stringify({ type: 'error', message: 'Target session is no longer active.' }));
          ws.close();
          return;
        }
        target.addWatcher(ws, ticket.user);
        return;
      }
      attachSshBridge(ws, ticket, {
        secret,
        idleTimeoutSeconds,
        maxSessionSeconds,
        allowLegacyCrypto,
        strictHostKey,
        hostKeys,
        activeSessions,
        audit,
      });
    });
  });

  return { httpServer, wss, replayGuard, audit, hostKeys, activeSessions };
}

// Start standalone daemon when executed directly.
if (import.meta.url === `file://${process.argv[1]}`) {
  const bind = process.env.WEBSSH_BIND || '127.0.0.1';
  const port = Number(process.env.WEBSSH_PORT || 8765);
  const secret = process.env.WEBSSH_SECRET || '';
  if (secret.length < 32) {
    console.error('[webssh-proxy] Refusing to start: WEBSSH_SECRET must be at least 32 characters.');
    process.exit(1);
  }
  if (!process.env.WEBSSH_ALLOWED_ORIGIN) {
    console.warn('[webssh-proxy] WARNING: WEBSSH_ALLOWED_ORIGIN is not set; WebSocket Origin checks are disabled.');
  }
  const { httpServer } = createProxyServer();
  httpServer.listen(port, bind, () => {
    console.log(`[webssh-proxy] Listening on http://${bind}:${port} (WS path ${process.env.WEBSSH_WS_PATH || '/plugin/webssh/ws'})`);
  });
}
