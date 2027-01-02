import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { pathToFileURL } from 'node:url';
import { WebSocketServer } from 'ws';
import { AuditLogger } from './audit.js';
import { createAuthCooldown } from './auth-cooldown.js';
import { createBulkJobManager } from './bulk-jobs.js';
import { HostKeyStore } from './hostkeys.js';
import { createMetrics } from './metrics.js';
import { attachSshBridge, execSshCommand, scanHostKeys } from './ssh-bridge.js';
import { ReplayGuard, verifyTicket } from './ticket.js';

const PROXY_VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

function validInternalSecret(req, token) {
  if (!token || token.length < 32) return false;
  const provided = String(req.headers['x-webssh-internal-token'] || req.headers['x-webssh-secret'] || '');
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(token, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function readJsonBody(req, res, maxBytes, onBody, allowEmpty = false) {
  const chunks = [];
  let total = 0;
  let tooLarge = false;
  req.on('data', (c) => {
    if (tooLarge) return;
    total += c.length;
    if (total > maxBytes) {
      tooLarge = true;
      chunks.length = 0;
      if (!res.headersSent) {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Request too large' }));
      }
      req.destroy();
      return;
    }
    chunks.push(c);
  });
  req.on('end', () => {
    if (tooLarge) return;
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    if (raw === '' && allowEmpty) {
      onBody({});
      return;
    }
    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Invalid JSON' }));
      return;
    }
    onBody(body);
  });
}

const ALLOWED_INTERNAL_AUDIT_EVENTS = new Set([
  'approval_requested',
  'approval_approved',
  'approval_denied',
  'approval_used',
  'setting_changed',
]);

const SENSITIVE_AUDIT_KEYS = new Set([
  'password', 'passphrase', 'private_key', 'privateKey', 'sealedKey', 'sealedPassword',
  'otp', 'code', 'secret', 'token', 'input', 'data', 'responses', 'authorization',
]);

function stripSensitiveAuditFields(obj) {
  const out = {};
  for (const [k, v] of Object.entries(obj || {})) {
    if (SENSITIVE_AUDIT_KEYS.has(k) || SENSITIVE_AUDIT_KEYS.has(k.toLowerCase())) continue;
    out[k] = v;
  }
  return out;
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
  const wsPingIntervalMs = Math.max(20, Number(options.wsPingIntervalMs ?? 30000));
  const connectTimeoutMs = options.connectTimeoutMs;
  const kiPromptTimeoutMs = options.kiPromptTimeoutMs;
  const maxLoginMs = options.maxLoginMs;
  // Safe default (Issue #16): honor server-signed ticket.legacy unless explicitly hard-disabled with WEBSSH_ALLOW_LEGACY_CRYPTO=false.
  const allowLegacyCrypto = options.allowLegacyCrypto !== undefined
    ? Boolean(options.allowLegacyCrypto)
    : (process.env.WEBSSH_ALLOW_LEGACY_CRYPTO !== 'false');
  const allowShareRw = options.allowShareRw !== undefined
    ? Boolean(options.allowShareRw)
    : (process.env.WEBSSH_ALLOW_SHARE_RW !== 'false');
  const strictHostKey = options.strictHostKey ?? (process.env.WEBSSH_STRICT_HOSTKEY === 'true');
  const recordCommands = options.recordCommands !== undefined
    ? Boolean(options.recordCommands)
    : (process.env.WEBSSH_RECORD_COMMANDS === 'true');
  const auditDir = options.auditDir ?? process.env.WEBSSH_AUDIT_DIR ?? '/var/log/librenms-webssh';
  const audit = options.audit ?? new AuditLogger({
    auditDir,
    recordTranscripts: options.recordTranscripts ?? (process.env.WEBSSH_RECORD_TRANSCRIPTS !== 'false'),
    redactSecrets: options.redactSecrets ?? (process.env.WEBSSH_REDACT_SECRETS !== 'false'),
  });
  const hostKeys = options.hostKeys ?? new HostKeyStore({ auditDir });
  const metrics = options.metrics ?? createMetrics();
  const authCooldown = options.authCooldown ?? createAuthCooldown({
    maxFailures: options.authCooldownMaxFailures ?? process.env.WEBSSH_AUTH_COOLDOWN_MAX_FAILURES ?? 3,
    windowSeconds: options.authCooldownWindowSeconds ?? process.env.WEBSSH_AUTH_COOLDOWN_WINDOW_SECONDS ?? 600,
    cooldownSeconds: options.authCooldownSeconds ?? process.env.WEBSSH_AUTH_COOLDOWN_SECONDS ?? 300,
  });
  const bulkJobs = options.bulkJobs ?? createBulkJobManager({
    execFn: (params) => execSshCommand(params, {
      secret,
      secretPrevious,
      allowLegacyCrypto,
      hostKeys,
      strictHostKey,
      metrics,
      audit,
      authCooldown,
      signal: params.signal,
    }),
    audit,
    metrics,
    maxConcurrent: maxConcurrentBulk,
  });
  const replayGuard = new ReplayGuard();
  const activeSessions = new Map();
  let serverClosing = false;

  // Adding a host key by scan or seed must never undo an administrator's rejection.
  const refuseRejectedKeys = (res, host, port, fingerprints, scope) => {
    const rejected = hostKeys.rejectedAmong(host, port, fingerprints, scope);
    if (!rejected.length) return false;
    res.writeHead(409, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      error: `${host}:${port} presented a host key that an administrator rejected (${rejected.join(', ')}). Nothing was changed. If you now trust this key, use "Approve rejected" on the Host Keys page.`,
      rejected_fingerprints: rejected,
    }));
    return true;
  };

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
      res.end(JSON.stringify({ ok: true, version: PROXY_VERSION, active_sessions: activeSessions.size }));
      return;
    }

    if (reqUrl.pathname === '/internal/status' && req.method === 'GET') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        strict_hostkey: Boolean(strictHostKey),
        record_transcripts: Boolean(audit.recordTranscripts),
        allow_legacy_crypto: Boolean(allowLegacyCrypto),
        allow_share_rw: Boolean(allowShareRw),
        record_commands: Boolean(recordCommands),
      }));
      return;
    }

    if (reqUrl.pathname === '/metrics' && req.method === 'GET') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
      res.end(metrics.renderPrometheus({ activeSessions: activeSessions.size, bulkActive: bulkJobs.activeCount?.() ?? 0 }));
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
      readJsonBody(req, res, 16 * 1024, (body) => {
        const target = activeSessions.get(killMatch[1]);
        if (!target) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Session not found' }));
          return;
        }
        const killedBy = typeof body?.killed_by === 'string' ? body.killed_by.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 128) : '';
        const killedByUid = Number(body?.killed_by_uid || 0);
        target.kill('Disconnected by administrator.', { killedBy, killedByUid });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      }, true);
      return;
    }

    if (reqUrl.pathname === '/internal/audit' && req.method === 'POST') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      readJsonBody(req, res, 32 * 1024, (body) => {
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Invalid audit payload' }));
          return;
        }
        const evt = String(body.event || '').trim();
        if (!ALLOWED_INTERNAL_AUDIT_EVENTS.has(evt)) {
          res.writeHead(422, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'Unsupported audit event type' }));
          return;
        }
        const clean = stripSensitiveAuditFields(body);
        clean.event = evt;
        if (!clean.event_id) clean.event_id = crypto.randomUUID();
        if (!clean.at) clean.at = new Date().toISOString();
        audit.record(clean);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, event_id: clean.event_id }));
      });
      return;
    }

    if (reqUrl.pathname === '/internal/bulk/jobs' && req.method === 'POST') {
      if (!validInternalSecret(req, internalToken)) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Forbidden' }));
        return;
      }
      readJsonBody(req, res, 512 * 1024, (body) => {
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
      readJsonBody(req, res, 16 * 1024, (body) => {
        const actor = {
          user: typeof body?.cancelled_by === 'string' ? body.cancelled_by : '',
          uid: body?.cancelled_by_uid !== undefined ? Number(body.cancelled_by_uid) : undefined,
        };
        const job = bulkJobs.cancel(bulkJobCancelMatch[1], actor);
        res.writeHead(job ? 200 : 404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(job || { error: 'Job not found' }));
      }, true);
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
      readJsonBody(req, res, 64 * 1024, async (body) => {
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
          if (refuseRejectedKeys(res, host, port, fps, scope)) return;
          const entry = hostKeys.seedFingerprints(host, port, fps, scope, String(body.approved_by || 'admin'));
          audit.record({
            event: 'hostkey_scanned',
            host,
            port,
            scope: scope || 'target',
            fingerprint: fps[0] || '',
            fingerprints: fps,
            user: String(body.approved_by || 'admin'),
            at: new Date().toISOString(),
          });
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
      readJsonBody(req, res, 64 * 1024, (body) => {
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
          if (entry) {
            audit.record({
              event: 'hostkey_rejected',
              host: entry.host,
              port: entry.port,
              scope: entry.scope || 'target',
              fingerprint: entry.pending_fingerprint || entry.last_rejected_fingerprint || entry.fingerprint || '',
              user: String(body.rejected_by || 'admin'),
              at: new Date().toISOString(),
            });
          }
        } else if (reqUrl.pathname.endsWith('/seed') && body.host && (body.fingerprint || Array.isArray(body.fingerprints))) {
          const fps = Array.isArray(body.fingerprints) && body.fingerprints.length ? body.fingerprints : [body.fingerprint];
          if (refuseRejectedKeys(res, String(body.host), Number(body.port || 22), fps, String(body.scope || ''))) return;
          entry = hostKeys.seedFingerprints(String(body.host), Number(body.port || 22), fps, String(body.scope || ''), String(body.approved_by || 'admin'));
          if (entry) {
            audit.record({
              event: 'hostkey_seeded',
              host: entry.host,
              port: entry.port,
              scope: entry.scope || 'target',
              fingerprint: entry.fingerprint || fps[0] || '',
              fingerprints: fps,
              user: String(body.approved_by || 'admin'),
              at: new Date().toISOString(),
            });
          }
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
  const wsPingInterval = setInterval(() => {
    for (const client of wss.clients) {
      const curBytesRead = client._socket?.bytesRead ?? 0;
      const curBuffered = client.bufferedAmount;
      const alive = Boolean(client._wsshGotPong)
        || curBytesRead > (client._wsshLastBytesRead ?? 0)
        || curBuffered < (client._wsshLastBuffered ?? 0);
      client._wsshGotPong = false;
      client._wsshLastBytesRead = curBytesRead;
      client._wsshLastBuffered = curBuffered;
      if (alive) {
        client._wsshMissedPings = 0;
      } else {
        client._wsshMissedPings = (client._wsshMissedPings || 0) + 1;
        if (client._wsshMissedPings >= 3) {
          try { client.terminate(); } catch {}
          continue;
        }
      }
      try { client.ping(); } catch {}
    }
  }, wsPingIntervalMs);
  if (typeof wsPingInterval.unref === 'function') wsPingInterval.unref();
  const teardownServer = (useShutdownStatus = false) => {
    const flushPromises = [];
    clearInterval(wsPingInterval);
    try { bulkJobs.shutdown?.(useShutdownStatus); } catch {}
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
      ws._wsshGotPong = false;
      ws._wsshMissedPings = 0;
      ws._wsshLastBytesRead = ws._socket?.bytesRead ?? 0;
      ws._wsshLastBuffered = ws.bufferedAmount;
      ws.on('pong', () => { ws._wsshGotPong = true; });
      if (ticket.mode === 'collab') {
        const target = activeSessions.get(ticket.collab_session_id);
        if (!target) {
          ws.send(JSON.stringify({ type: 'error', message: 'Shared session is no longer active.' }));
          ws.close();
          return;
        }
        target.requestCollab(ws, ticket.user, ticket.access, ticket.uid, ticket.invite_iat, ticket.cmd_policy);
        return;
      }
      if (ticket.mode === 'watch') {
        const target = activeSessions.get(ticket.watch_session_id);
        if (!target) {
          ws.send(JSON.stringify({ type: 'error', message: 'Target session is no longer active.' }));
          ws.close();
          return;
        }
        target.addWatcher(ws, ticket.user, ticket.uid);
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
        connectTimeoutMs,
        kiPromptTimeoutMs,
        maxLoginMs,
        maxCollabsPerSession,
        maxPendingCollabs,
        allowLegacyCrypto,
        allowShareRw,
        strictHostKey,
        recordCommands,
        hostKeys,
        metrics,
        authCooldown,
        activeSessions,
        audit,
      });
    });
  });

  return { httpServer, wss, replayGuard, audit, hostKeys, metrics, authCooldown, activeSessions, shutdown };
}

// Start standalone daemon when executed directly (including through a symlink).
function isDirectEntry() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}
if (isDirectEntry()) {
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
