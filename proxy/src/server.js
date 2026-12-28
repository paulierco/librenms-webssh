import crypto from 'node:crypto';
import http from 'node:http';
import { WebSocketServer } from 'ws';
import { AuditLogger } from './audit.js';
import { createBulkJobManager } from './bulk-jobs.js';
import { HostKeyStore } from './hostkeys.js';
import { createMetrics } from './metrics.js';
import { attachSshBridge, execSshCommand, scanHostKeys } from './ssh-bridge.js';
import { ReplayGuard, verifyTicket } from './ticket.js';

function validInternalSecret(req, token) {
  if (!token || token.length < 32) return false;
  const provided = String(req.headers['x-webssh-internal-token'] || req.headers['x-webssh-secret'] || '');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(token, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function createProxyServer(options = {}) {
  const secret = options.secret ?? process.env.WEBSSH_SECRET ?? '';
  const secretPrevious = options.secretPrevious ?? process.env.WEBSSH_SECRET_PREVIOUS ?? '';
  const internalToken = (options.internalToken ?? process.env.WEBSSH_INTERNAL_TOKEN ?? '') || secret;
  const replayMinIatSec = options.replayMinIatSec !== undefined
    ? Number(options.replayMinIatSec)
    : Math.floor(Date.now() / 1000);
  const wsPath = options.wsPath ?? process.env.WEBSSH_WS_PATH ?? '/plugin/webssh/ws';
  const allowedOrigin = (options.allowedOrigin ?? process.env.WEBSSH_ALLOWED_ORIGIN ?? '').replace(/\/$/, '');
  const idleTimeoutSeconds = Number(options.idleTimeoutSeconds ?? process.env.WEBSSH_IDLE_TIMEOUT ?? 3600);
  const maxSessionSeconds = Number(options.maxSessionSeconds ?? process.env.WEBSSH_MAX_SESSION_SECONDS ?? 0);
  const maxSessionsPerUser = Math.max(1, Number(options.maxSessionsPerUser ?? process.env.WEBSSH_MAX_SESSIONS_PER_USER ?? 8));
  const maxTotalSessions = Math.max(1, Number(options.maxTotalSessions ?? process.env.WEBSSH_MAX_TOTAL_SESSIONS ?? 100));
  const maxCollabsPerSession = Math.max(1, Number(options.maxCollabsPerSession ?? process.env.WEBSSH_MAX_COLLABS_PER_SESSION ?? 4));
  const maxPendingCollabs = Math.max(1, Number(options.maxPendingCollabs ?? process.env.WEBSSH_MAX_PENDING_COLLABS ?? 5));
  const maxConcurrentBulk = Math.max(1, Number(options.maxConcurrentBulk ?? process.env.WEBSSH_MAX_CONCURRENT_BULK ?? 20));
  let activeBulkCount = 0;
  // Safe default (Issue #16): honor server-signed ticket.legacy unless explicitly hard-disabled with WEBSSH_ALLOW_LEGACY_CRYPTO=false.
  const allowLegacyCrypto = options.allowLegacyCrypto !== undefined
    ? Boolean(options.allowLegacyCrypto)
    : (process.env.WEBSSH_ALLOW_LEGACY_CRYPTO !== 'false');
  const allowShareRw = options.allowShareRw !== undefined
    ? Boolean(options.allowShareRw)
    : (process.env.WEBSSH_ALLOW_SHARE_RW !== 'false');
  const strictHostKey = options.strictHostKey ?? (process.env.WEBSSH_STRICT_HOSTKEY === 'true');
  const auditDir = options.auditDir ?? process.env.WEBSSH_AUDIT_DIR ?? '/var/log/librenms-webssh';
  const audit = options.audit ?? new AuditLogger({
    auditDir,
    recordTranscripts: options.recordTranscripts ?? (process.env.WEBSSH_RECORD_TRANSCRIPTS !== 'false'),
    redactSecrets: options.redactSecrets ?? (process.env.WEBSSH_REDACT_SECRETS !== 'false'),
  });
  const hostKeys = options.hostKeys ?? new HostKeyStore({ auditDir });
  const metrics = options.metrics ?? createMetrics();
  const bulkJobs = options.bulkJobs ?? createBulkJobManager({
    execFn: (params) => execSshCommand(params, { secret, secretPrevious, allowLegacyCrypto, hostKeys, strictHostKey, metrics, signal: params.signal }),
    audit,
    metrics,
    maxConcurrent: maxConcurrentBulk,
  });
  const replayGuard = new ReplayGuard();
  const activeSessions = new Map();
  const activeExecs = new Map();
  let serverClosing = false;

  const httpServer = http.createServer((req, res) => {
    let reqUrl;
    try {
      reqUrl = new URL(req.url || '/', 'http://localhost');
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Bad Request' }));
      return;
    }
    if (reqUrl.pathname === '/healthz') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, active_sessions: activeSessions.size }));
      return;
    }

    if (reqUrl.pathname === '/metrics' && req.method === 'GET') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
      res.end(metrics.renderPrometheus({ activeSessions: activeSessions.size, bulkActive: activeBulkCount }));
      return;
    }

    if (reqUrl.pathname === '/internal/sessions' && req.method === 'GET') {
      if (!validInternalSecret(req, internalToken)) {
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
      if (!validInternalSecret(req, internalToken)) {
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
      if (!validInternalSecret(req, internalToken)) {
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
        if (serverClosing) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: 'Proxy is shutting down.' }));
          return;
        }
        if (activeBulkCount >= maxConcurrentBulk) {
          res.writeHead(429, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, error: `Proxy bulk concurrency limit reached (${maxConcurrentBulk}). Try again shortly.` }));
          return;
        }
        activeBulkCount += 1;
        metrics.incBulk();
        const execId = crypto.randomUUID();
        const execAc = new AbortController();
        const jumpHostLabel = body.jump && body.jump.host ? `${body.jump.host}:${Number(body.jump.port || 22)}` : null;
        const reasonLabel = body.reason ? String(body.reason).slice(0, 120) : null;
        const breakGlass = Boolean(body.break_glass);
        const execEntry = {
          ac: execAc,
          audited: false,
          shutdown: (recordAudit = true) => {
            if (execEntry.audited) return;
            execEntry.audited = true;
            try { execAc.abort(); } catch {}
            if (recordAudit) {
              const emptyHash = crypto.createHash('sha256').update('', 'utf8').digest('hex');
              audit.record({
                event: 'bulk_exec',
                uid: Number(body.uid || 0),
                user: String(body.actor || 'internal'),
                ssh_user: String(body.username || ''),
                device_id: Number(body.device_id || 0),
                hostname: String(body.hostname || body.host || ''),
                host: String(body.host || ''),
                port: Number(body.port || 22),
                jump_host: jumpHostLabel,
                reason: reasonLabel,
                break_glass: breakGlass,
                command: String(body.command || ''),
                exec_mode: String(body.mode || 'exec'),
                ok: false,
                status: 'proxy_shutdown',
                exit_code: null,
                truncated: false,
                duration_ms: 0,
                stdout_bytes: 0,
                stdout_sha256: emptyHash,
                stderr_sha256: emptyHash,
                at: new Date().toISOString(),
              });
            }
          },
        };
        activeExecs.set(execId, execEntry);
        audit.record({
          event: 'bulk_start',
          uid: Number(body.uid || 0),
          user: String(body.actor || 'internal'),
          ssh_user: String(body.username || ''),
          device_id: Number(body.device_id || 0),
          hostname: String(body.hostname || body.host || ''),
          host: String(body.host || ''),
          port: Number(body.port || 22),
          jump_host: jumpHostLabel,
          reason: reasonLabel,
          break_glass: breakGlass,
          command: String(body.command || ''),
          exec_mode: String(body.mode || 'exec'),
          at: new Date().toISOString(),
        });
        try {
          const result = await execSshCommand(body, { secret, secretPrevious, allowLegacyCrypto, hostKeys, strictHostKey, metrics, signal: execAc.signal });
          if (!execEntry.audited) {
            execEntry.audited = true;
            audit.record({
              event: 'bulk_exec',
              uid: Number(body.uid || 0),
              user: String(body.actor || 'internal'),
              ssh_user: String(body.username || ''),
              device_id: Number(body.device_id || 0),
              hostname: String(body.hostname || body.host || ''),
              host: String(body.host || ''),
              port: Number(body.port || 22),
              jump_host: jumpHostLabel,
              reason: reasonLabel,
              break_glass: breakGlass,
              command: String(body.command || ''),
              exec_mode: result.exec_mode || String(body.mode || 'exec'),
              ok: Boolean(result.ok),
              status: result.status || (result.ok ? 'ok' : 'error'),
              exit_code: result.exit_code ?? null,
              truncated: Boolean(result.truncated),
              duration_ms: Number(result.duration_ms || 0),
              stdout_bytes: Buffer.byteLength(String(result.stdout || ''), 'utf8'),
              stdout_sha256: crypto.createHash('sha256').update(String(result.stdout || ''), 'utf8').digest('hex'),
              stderr_sha256: crypto.createHash('sha256').update(String(result.stderr || ''), 'utf8').digest('hex'),
              at: new Date().toISOString(),
            });
          }
          if (!res.writableEnded) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(result));
          }
        } catch (err) {
          if (!execEntry.audited) {
            execEntry.audited = true;
            audit.record({
              event: 'bulk_exec',
              uid: Number(body.uid || 0),
              user: String(body.actor || 'internal'),
              ssh_user: String(body.username || ''),
              device_id: Number(body.device_id || 0),
              hostname: String(body.hostname || body.host || ''),
              host: String(body.host || ''),
              port: Number(body.port || 22),
              jump_host: jumpHostLabel,
              reason: reasonLabel,
              break_glass: breakGlass,
              command: String(body.command || ''),
              ok: false,
              status: 'error',
              error: err instanceof Error ? err.message : 'Internal exec error',
              at: new Date().toISOString(),
            });
          }
          if (!res.writableEnded) {
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : 'Internal exec error' }));
          }
        } finally {
          activeExecs.delete(execId);
          activeBulkCount = Math.max(0, activeBulkCount - 1);
        }
      });
      return;
    }

    if (reqUrl.pathname === '/internal/bulk/jobs' && req.method === 'POST') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const chunks = [];
      let total = 0;
      req.on('data', (c) => {
        total += c.length;
        if (total <= 512 * 1024) chunks.push(c);
      });
      req.on('end', () => {
        let body;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
          return;
        }
        if (serverClosing) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Proxy is shutting down.' }));
          return;
        }
        const job = bulkJobs.start(body);
        res.writeHead(202, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(job));
      });
      return;
    }

    const bulkJobCancelMatch = reqUrl.pathname.match(/^\/internal\/bulk\/jobs\/([a-f0-9]{16,40})\/cancel$/i);
    if (bulkJobCancelMatch && req.method === 'POST') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const job = bulkJobs.cancel(bulkJobCancelMatch[1]);
      res.writeHead(job ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(job || { error: 'Job not found' }));
      return;
    }

    const bulkJobGetMatch = reqUrl.pathname.match(/^\/internal\/bulk\/jobs\/([a-f0-9]{16,40})$/i);
    if (bulkJobGetMatch && req.method === 'GET') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const job = bulkJobs.get(bulkJobGetMatch[1]);
      res.writeHead(job ? 200 : 404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(job || { error: 'Job not found' }));
      return;
    }

    if (reqUrl.pathname === '/internal/hostkeys' && req.method === 'GET') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ keys: hostKeys.listAll() }));
      return;
    }

    if (reqUrl.pathname === '/internal/hostkeys/scan' && req.method === 'POST') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const chunks = [];
      let total = 0;
      req.on('data', (c) => { total += c.length; if (total <= 64 * 1024) chunks.push(c); });
      req.on('end', async () => {
        let body;
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
          return;
        }
        const host = String(body.host || '').trim();
        const port = Math.max(1, Math.min(65535, Number(body.port || 22)));
        const scope = String(body.scope || '').trim();
        if (!host) {
          res.writeHead(422, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Host is required' }));
          return;
        }
        try {
          const fps = await scanHostKeys({
            host,
            port,
            jump: body.jump || null,
            jumpAuth: body.jumpAuth || null,
            legacy: Boolean(body.legacy),
          }, { hostKeys, allowLegacyCrypto, strictHostKey });
          if (!fps.length) {
            res.writeHead(422, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: `No SSH host keys retrieved from ${host}:${port}.` }));
            return;
          }
          const entry = hostKeys.seedFingerprints(host, port, fps, scope, String(body.approved_by || 'admin'));
          if (entry && entry.rejectedConflict) {
            res.writeHead(409, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              error: `Scan refused: host ${host}:${port} presented previously rejected host key fingerprint(s): ${entry.rejected_fingerprints.join(', ')}. Use "Approve rejected" with the exact fingerprint to explicitly trust it.`,
              conflict: true,
              rejected_fingerprints: entry.rejected_fingerprints,
            }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, fingerprint: fps[0], fingerprints: fps, entry }));
        } catch (err) {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : 'Host key scan failed' }));
        }
      });
      return;
    }

    if ((reqUrl.pathname === '/internal/hostkeys/approve' || reqUrl.pathname === '/internal/hostkeys/reject' || reqUrl.pathname === '/internal/hostkeys/seed') && req.method === 'POST') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      const chunks = [];
      let total = 0;
      req.on('data', (c) => { total += c.length; if (total <= 64 * 1024) chunks.push(c); });
      req.on('end', () => {
        let body;
        try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid JSON' }));
          return;
        }
        let entry = null;
        if (reqUrl.pathname.endsWith('/approve')) {
          const expectedFp = String(body.fingerprint || '').trim();
          if (!expectedFp) {
            res.writeHead(422, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Expected pending fingerprint is required to approve.' }));
            return;
          }
          const approved = hostKeys.approvePending(String(body.key || ''), String(body.approved_by || 'admin'), expectedFp);
          if (approved && approved.conflict) {
            res.writeHead(409, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              error: `Pending host key changed since you loaded the page (expected ${approved.expected}, current ${approved.actual}). Refresh and review again.`,
              conflict: true,
              actual_fingerprint: approved.actual,
            }));
            return;
          }
          entry = approved;
          if (entry) audit.record({ event: 'hostkey_replaced', host: entry.host, port: entry.port, new_fingerprint: entry.fingerprint, user: entry.approved_by, at: new Date().toISOString() });
        } else if (reqUrl.pathname.endsWith('/reject')) {
          entry = hostKeys.rejectPending(String(body.key || ''), String(body.rejected_by || 'admin'));
        } else if (reqUrl.pathname.endsWith('/seed') && body.host && (body.fingerprint || Array.isArray(body.fingerprints))) {
          const fps = Array.isArray(body.fingerprints) && body.fingerprints.length ? body.fingerprints : [body.fingerprint];
          const seeded = hostKeys.seedFingerprints(String(body.host), Number(body.port || 22), fps, String(body.scope || ''), String(body.approved_by || 'admin'));
          if (seeded && seeded.rejectedConflict) {
            res.writeHead(409, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              error: `Seed refused: host ${String(body.host)}:${Number(body.port || 22)} presented previously rejected host key fingerprint(s): ${seeded.rejected_fingerprints.join(', ')}. Use "Approve rejected" with the exact fingerprint to explicitly trust it.`,
              conflict: true,
              rejected_fingerprints: seeded.rejected_fingerprints,
            }));
            return;
          }
          entry = seeded;
        }
        res.writeHead(entry ? 200 : 404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(entry ? { ok: true, entry } : { error: 'Host key entry not found' }));
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not found' }));
  });

  const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 * 1024 });
  const teardownServer = (useShutdownStatus = false) => {
    const flushPromises = [];
    try { bulkJobs.shutdown?.(useShutdownStatus); } catch {}
    for (const execEntry of Array.from(activeExecs.values())) {
      try { execEntry.shutdown(useShutdownStatus); } catch {}
    }
    activeExecs.clear();
    for (const sess of Array.from(activeSessions.values())) {
      try {
        const p = (useShutdownStatus && typeof sess.shutdown === 'function')
          ? sess.shutdown('Proxy shutting down.')
          : sess.kill('Proxy shutting down.');
        if (p && typeof p.then === 'function') flushPromises.push(p);
      } catch {}
    }
    for (const client of wss.clients) {
      try { client.terminate(); } catch {}
    }
    try { wss.close(); } catch {}
    if (audit?.pruneTimer) {
      clearInterval(audit.pruneTimer);
      audit.pruneTimer = null;
    }
    return Promise.allSettled(flushPromises);
  };
  const origClose = httpServer.close.bind(httpServer);
  httpServer.close = (cb) => {
    if (!serverClosing) {
      serverClosing = true;
      teardownServer(false);
      try { httpServer.closeAllConnections?.(); } catch {}
    }
    return origClose(cb);
  };
  httpServer.on('close', () => { teardownServer(false); });

  const shutdown = async () => {
    const flushPromise = teardownServer(true);
    try { httpServer.closeAllConnections?.(); } catch {}
    await new Promise((resolve) => {
      if (serverClosing) {
        resolve();
        return;
      }
      serverClosing = true;
      try { origClose(() => resolve()); } catch { resolve(); }
    });
    await flushPromise;
  };

  const rejectUpgrade = (socket, statusLine, extraHeader = '') => {
    try {
      const hdr = extraHeader ? `${extraHeader}\r\n` : '';
      socket.end(`${statusLine}\r\n${hdr}Connection: close\r\nContent-Length: 0\r\n\r\n`);
    } catch {}
    try { socket.destroy(); } catch {}
  };

  httpServer.on('upgrade', (req, socket, head) => {
    let url;
    try {
      url = new URL(req.url || '/', 'http://localhost');
    } catch {
      rejectUpgrade(socket, 'HTTP/1.1 400 Bad Request');
      return;
    }
    if (url.pathname !== wsPath) {
      rejectUpgrade(socket, 'HTTP/1.1 404 Not Found');
      return;
    }
    if (allowedOrigin) {
      const origin = String(req.headers.origin || '').replace(/\/$/, '');
      if (origin !== allowedOrigin) {
        rejectUpgrade(socket, 'HTTP/1.1 403 Forbidden');
        return;
      }
    }

    const token = url.searchParams.get('ticket') || '';
    let ticket;
    try {
      ticket = verifyTicket(token, secret, replayGuard, Math.floor(Date.now() / 1000), {
        previousSecret: secretPrevious,
        minIatSec: replayMinIatSec,
      });
    } catch (err) {
      rejectUpgrade(socket, 'HTTP/1.1 401 Unauthorized', `X-WebSSH-Error: ${err.message}`);
      return;
    }

    wss.handleUpgrade(req, socket, head, (ws) => {
      // Attach an immediate error listener so malformed frames on rejected sockets never crash the proxy.
      ws.on('error', () => {});
      if (ticket.mode === 'collab') {
        const target = activeSessions.get(ticket.collab_session_id);
        if (!target) {
          ws.send(JSON.stringify({ type: 'error', message: 'Shared session is no longer active.' }));
          ws.close();
          return;
        }
        target.requestCollab(ws, ticket.user, ticket.access, ticket.uid, ticket.invite_iat);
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
      if (activeSessions.size >= maxTotalSessions) {
        ws.send(JSON.stringify({ type: 'error', message: `Proxy session limit reached (${maxTotalSessions}).` }));
        ws.close(1013, 'server_busy');
        return;
      }
      let userSessCount = 0;
      for (const entry of activeSessions.values()) {
        if (entry.snapshot().uid === ticket.uid) userSessCount += 1;
      }
      if (userSessCount >= maxSessionsPerUser) {
        ws.send(JSON.stringify({ type: 'error', message: `Maximum concurrent SSH sessions per user reached (${maxSessionsPerUser}).` }));
        ws.close(1008, 'user_limit');
        return;
      }
      attachSshBridge(ws, ticket, {
        secret,
        secretPrevious,
        idleTimeoutSeconds,
        maxSessionSeconds,
        maxCollabsPerSession,
        maxPendingCollabs,
        allowLegacyCrypto,
        allowShareRw,
        strictHostKey,
        hostKeys,
        metrics,
        activeSessions,
        audit,
      });
    });
  });

  return { httpServer, wss, replayGuard, audit, hostKeys, metrics, activeSessions, shutdown };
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
  if (!process.env.WEBSSH_ALLOWED_ORIGIN && process.env.WEBSSH_ALLOW_UNRESTRICTED_ORIGIN !== 'true') {
    console.error('[webssh-proxy] Refusing to start: set WEBSSH_ALLOWED_ORIGIN (e.g. https://librenms.example.com), or WEBSSH_ALLOW_UNRESTRICTED_ORIGIN=true for dev.');
    process.exit(1);
  }
  const { httpServer, shutdown } = createProxyServer();
  let shuttingDown = false;
  const handleSignal = (sig) => {
    if (shuttingDown) {
      process.exit(1);
    }
    shuttingDown = true;
    console.log(`[webssh-proxy] Received ${sig}; draining sessions and flushing audit transcripts...`);
    const forceTimer = setTimeout(() => {
      console.error('[webssh-proxy] Graceful shutdown timed out after 5s; forcing exit.');
      process.exit(1);
    }, 5000);
    forceTimer.unref?.();
    shutdown().then(() => {
      clearTimeout(forceTimer);
      process.exit(0);
    }).catch(() => {
      clearTimeout(forceTimer);
      process.exit(1);
    });
  };
  process.on('SIGTERM', () => handleSignal('SIGTERM'));
  process.on('SIGINT', () => handleSignal('SIGINT'));

  httpServer.listen(port, bind, () => {
    console.log(`[webssh-proxy] Listening on http://${bind}:${port} (WS path ${process.env.WEBSSH_WS_PATH || '/plugin/webssh/ws'})`);
  });
}
