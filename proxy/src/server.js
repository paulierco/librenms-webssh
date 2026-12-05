import http from 'node:http';
import { WebSocketServer } from 'ws';
import { AuditLogger } from './audit.js';
import { attachSshBridge } from './ssh-bridge.js';
import { ReplayGuard, verifyTicket } from './ticket.js';

export function createProxyServer(options = {}) {
  const secret = options.secret ?? process.env.WEBSSH_SECRET ?? '';
  const wsPath = options.wsPath ?? process.env.WEBSSH_WS_PATH ?? '/plugin/webssh/ws';
  const allowedOrigin = (options.allowedOrigin ?? process.env.WEBSSH_ALLOWED_ORIGIN ?? '').replace(/\/$/, '');
  const idleTimeoutSeconds = Number(options.idleTimeoutSeconds ?? process.env.WEBSSH_IDLE_TIMEOUT ?? 900);
  const allowLegacyCrypto = options.allowLegacyCrypto ?? (process.env.WEBSSH_ALLOW_LEGACY_CRYPTO !== 'false');
  const audit = options.audit ?? new AuditLogger({
    auditDir: options.auditDir ?? process.env.WEBSSH_AUDIT_DIR ?? '/var/log/librenms-webssh',
    recordTranscripts: options.recordTranscripts ?? (process.env.WEBSSH_RECORD_TRANSCRIPTS !== 'false'),
  });
  const replayGuard = new ReplayGuard();

  const httpServer = http.createServer((req, res) => {
    if (req.url === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });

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
      attachSshBridge(ws, ticket, {
        secret,
        idleTimeoutSeconds,
        allowLegacyCrypto,
        audit,
      });
    });
  });

  return { httpServer, wss, replayGuard, audit };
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
  const { httpServer } = createProxyServer();
  httpServer.listen(port, bind, () => {
    console.log(`[webssh-proxy] Listening on http://${bind}:${port} (WS path ${process.env.WEBSSH_WS_PATH || '/plugin/webssh/ws'})`);
  });
}
