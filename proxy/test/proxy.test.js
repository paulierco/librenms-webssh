import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import ssh2 from 'ssh2';
import WebSocket from 'ws';
import { AuditLogger, redactSecrets, renderTerminalText, stripAnsi } from '../src/audit.js';
import { createBulkJobManager } from '../src/bulk-jobs.js';
import { HostKeyStore } from '../src/hostkeys.js';
import { createProxyServer } from '../src/server.js';
import { classifySshError, compileCommandPolicy, evaluateCommandPolicy, execSshCommand, filterPolicyInput, isReadOnlyCommand, isSecretPrompt, isSimplePasswordPrompt, scanHostKeys } from '../src/ssh-bridge.js';
import { ReplayGuard, signTicket, unsealKey, verifyTicket } from '../src/ticket.js';

/** Poll a predicate up to timeoutMs (default 5s) instead of relying on fixed sleeps. */
async function waitForCondition(predicate, timeoutMs = 5000, intervalMs = 15, desc = 'condition') {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await predicate();
      if (val) return val;
      lastErr = null;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw lastErr || new Error(`Timed out after ${timeoutMs}ms waiting for ${desc}`);
}

const { Server: RawSshServer } = ssh2;

/** Wrap ssh2.Server so close() destroys accepted sockets and never leaks open handles. */
function SshServer(options, onClient) {
  const srv = new RawSshServer(options, onClient);
  const sockets = new Set();
  srv._srv?.on('connection', (sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
  });
  const origClose = srv.close.bind(srv);
  srv.close = (cb) => {
    for (const sock of sockets) {
      try { sock.destroy(); } catch {}
    }
    sockets.clear();
    return origClose(cb);
  };
  return srv;
}

const SECRET = 'a'.repeat(40);

test('ticket signing, verification, expiry, and single-use replay guard', () => {
  const guard = new ReplayGuard();
  const now = 1_700_000_000;
  const payload = {
    typ: 'ssh',
    jti: 'nonce-12345678',
    uid: 7,
    user: 'netops',
    device_id: 42,
    hostname: 'sw01.lab',
    host: '192.0.2.10',
    port: 22,
    legacy: true,
    iat: now,
    exp: now + 30,
  };
  const token = signTicket(payload, SECRET);
  const verified = verifyTicket(token, SECRET, guard, now + 5);
  assert.equal(verified.host, '192.0.2.10');
  assert.equal(verified.port, 22);
  assert.equal(verified.legacy, true);

  // Replay must fail.
  assert.throws(() => verifyTicket(token, SECRET, guard, now + 6), /already used/);
  // Expired must fail.
  const expired = signTicket({ ...payload, jti: 'nonce-expired1', exp: now - 1 }, SECRET);
  assert.throws(() => verifyTicket(expired, SECRET, guard, now), /expired/);
  // Tampered payload must fail.
  const [, sig] = token.split('.');
  const tampered = Buffer.from(JSON.stringify({ ...payload, host: '10.0.0.1' })).toString('base64url') + '.' + sig;
  assert.throws(() => verifyTicket(tampered, SECRET, guard, now), /Invalid ticket signature/);
});

test('stripAnsi removes terminal escape codes cleanly', () => {
  assert.equal(stripAnsi('\x1b[32mRouter>\x1b[0m show version\r\n'), 'Router> show version\n');
});

test('end-to-end WebSocket-to-SSH session, origin check, and audit/transcript logging', async (t) => {
  // Generate an ephemeral RSA host key for our local mock SSH server.
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === 'admin' && ctx.password === 's3cr3t') {
        return ctx.accept();
      }
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty());
        session.on('shell', (acceptShell) => {
          const stream = acceptShell();
          stream.write('\x1b[32mcore-sw1#\x1b[0m ');
          stream.on('data', (d) => {
            const txt = d.toString('utf8');
            if (txt.includes('show version')) {
              stream.write('OmniSwitch OS 8.9\r\ncore-sw1# ');
            } else if (txt.includes('exit')) {
              stream.write('bye\r\n');
              stream.exit(0);
              stream.end();
            }
          });
        });
      });
    });
  });

  await new Promise((resolve) => sshServer.listen(0, '127.0.0.1', resolve));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-audit-'));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true });
  const { httpServer } = createProxyServer({
    secret: SECRET,
    allowedOrigin: 'https://nms.example.test',
    audit,
    auditDir: tmpDir,
  });
  await new Promise((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
  const proxyPort = httpServer.address().port;

  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const makeTicket = (jti) => signTicket({
    typ: 'ssh',
    jti,
    uid: 1,
    user: 'paul',
    device_id: 99,
    hostname: 'core-sw1',
    host: '127.0.0.1',
    port: sshPort,
    legacy: true,
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);

  // Wrong Origin must be rejected with 403.
  await assert.rejects(
    () => new Promise((resolve, reject) => {
      const badWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(makeTicket('jti-origin-01'))}`, {
        headers: { Origin: 'https://evil.example.test' },
      });
      badWs.on('open', () => resolve());
      badWs.on('error', reject);
    }),
    /403/
  );

  // Valid Origin + valid ticket connects to mock SSH server and executes command.
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(makeTicket('jti-valid-001'))}`, {
    headers: { Origin: 'https://nms.example.test' },
  });

  const outputs = [];
  let sessionId = '';
  let sentShow = false;
  let sentExit = false;
  await new Promise((resolve, reject) => {
    ws.on('error', reject);
    ws.on('message', (raw) => {
      const msg = JSON.parse(raw.toString('utf8'));
      if (msg.type === 'ready') {
        sessionId = msg.session_id;
        ws.send(JSON.stringify({ type: 'auth', username: 'admin', password: 's3cr3t', cols: 100, rows: 30 }));
      } else if (msg.type === 'output') {
        outputs.push(msg.data);
        const joined = outputs.join('');
        if (!sentShow && joined.includes('core-sw1#') && !joined.includes('OmniSwitch')) {
          sentShow = true;
          ws.send(JSON.stringify({ type: 'resize', cols: 120, rows: 40 }));
          ws.send(JSON.stringify({ type: 'input', data: 'show version\n' }));
        } else if (!sentExit && joined.includes('OmniSwitch OS 8.9')) {
          sentExit = true;
          ws.send(JSON.stringify({ type: 'input', data: 'exit\n' }));
        }
      } else if (msg.type === 'closed') {
        resolve();
      }
    });
    ws.on('close', resolve);
  });
  ws.terminate();

  assert.match(outputs.join(''), /OmniSwitch OS 8\.9/);

  // Verify audit.jsonl & sanitized transcript written cleanly.
  await new Promise((r) => setTimeout(r, 80));
  const auditLines = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  assert.equal(auditLines.length, 2);
  const startRec = auditLines.find((r) => r.event === 'session_start');
  const endRec = auditLines.find((r) => r.event === 'session_end');
  assert.ok(startRec, 'expected session_start record');
  assert.ok(endRec, 'expected session_end record');
  assert.equal(endRec.user, 'paul');
  assert.equal(endRec.hostname, 'core-sw1');
  assert.equal(endRec.has_transcript, true);

  const transcriptText = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sessionId}.log`), 'utf8');
  assert.match(transcriptText, /OmniSwitch OS 8\.9/);
  assert.ok(!transcriptText.includes('\x1b['), 'ANSI escape sequences stripped from transcript');
});

test('unsealKey decrypts AES-256-GCM sealed key bound to jti and rejects wrong jti', () => {
  const jti = 'jti-seal-12345678';
  const sampleKey = '-----BEGIN OPENSSH PRIVATE KEY-----\ntest-key\n-----END OPENSSH PRIVATE KEY-----';
  const derived = crypto.createHmac('sha256', SECRET).update('webssh-sealed-key-v1').digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', derived, iv);
  cipher.setAAD(Buffer.from(jti, 'utf8'));
  const ct = Buffer.concat([cipher.update(sampleKey, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const blob = `${iv.toString('base64url')}.${tag.toString('base64url')}.${ct.toString('base64url')}`;

  assert.equal(unsealKey(blob, SECRET, jti), sampleKey);
  assert.throws(() => unsealKey(blob, SECRET, 'wrong-jti'));
});

test('2-hop ProxyJump SSH tunnel forwards through jump server to target switch', async (t) => {
  const net = await import('node:net');
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  });

  // Target switch SSH server.
  const targetSsh = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === 'swadmin' && ctx.password === 'swpass') return ctx.accept();
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('switch-behind-jump> ');
          sh.on('data', (d) => {
            if (d.toString('utf8').includes('exit')) { sh.exit(0); sh.end(); }
          });
        });
      });
    });
  });
  await new Promise((r) => targetSsh.listen(0, '127.0.0.1', r));
  const targetPort = targetSsh.address().port;

  // Jump / bastion SSH server supporting tcpip (direct-tcpip / forwardOut).
  const jumpUpstreams = new Set();
  const jumpSsh = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.username === 'bastion' && ctx.password === 'bpass') return ctx.accept();
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('tcpip', (accept, _reject, info) => {
        const upstream = net.connect(info.destPort, info.destIP, () => {
          const ch = accept();
          ch.pipe(upstream).pipe(ch);
          ch.on('close', () => { try { upstream.destroy(); } catch {} });
        });
        jumpUpstreams.add(upstream);
        upstream.on('close', () => jumpUpstreams.delete(upstream));
        upstream.on('error', () => {});
      });
    });
  });
  await new Promise((r) => jumpSsh.listen(0, '127.0.0.1', r));
  const jumpPort = jumpSsh.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-jump-'));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: false });
  const { httpServer } = createProxyServer({ secret: SECRET, audit, auditDir: tmpDir });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;

  t.after(() => {
    for (const u of jumpUpstreams) { try { u.destroy(); } catch {} }
    httpServer.closeAllConnections?.(); httpServer.close();
    jumpSsh.close();
    targetSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const token = signTicket({
    typ: 'ssh',
    jti: 'jti-jump-test-01',
    uid: 1,
    user: 'paul',
    device_id: 77,
    hostname: 'switch-behind-jump',
    host: '127.0.0.1',
    port: targetPort,
    legacy: false,
    jump: { host: '127.0.0.1', port: jumpPort },
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);

  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(token)}`);
  const out = [];
  await new Promise((resolve, reject) => {
    ws.on('error', reject);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') {
        ws.send(JSON.stringify({
          type: 'auth',
          username: 'swadmin',
          password: 'swpass',
          jumpAuth: { sameAsTarget: false, username: 'bastion', password: 'bpass' },
          cols: 80,
          rows: 24,
        }));
      } else if (m.type === 'output') {
        out.push(m.data);
        if (out.join('').includes('switch-behind-jump>')) {
          ws.send(JSON.stringify({ type: 'input', data: 'exit\n' }));
        }
      } else if (m.type === 'closed') {
        resolve();
      }
    });
    ws.on('close', resolve);
  });

  assert.match(out.join(''), /switch-behind-jump>/);
  await new Promise((r) => setTimeout(r, 60));
  const rows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  assert.equal(rows[0].jump_host, `127.0.0.1:${jumpPort}`);
});

test('HostKeyStore TOFU trusts first key, verifies match, detects change, and supports trust-new', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-hk-'));
  try {
    const store = new HostKeyStore({ auditDir: tmpDir });
    const r1 = store.verify('10.0.0.5', 22, Buffer.from('host-key-v1'));
    assert.equal(r1.status, 'tofu');
    assert.match(r1.fingerprint, /^SHA256:/);

    const r2 = store.verify('10.0.0.5', 22, Buffer.from('host-key-v1'));
    assert.equal(r2.status, 'verified');
    assert.equal(r2.fingerprint, r1.fingerprint);

    const r3 = store.verify('10.0.0.5', 22, Buffer.from('host-key-v2-changed'));
    assert.equal(r3.status, 'changed');
    assert.equal(r3.previousFingerprint, r1.fingerprint);

    const r4 = store.verify('10.0.0.5', 22, Buffer.from('host-key-v2-changed'), true);
    assert.equal(r4.status, 'tofu');
    const r5 = store.verify('10.0.0.5', 22, Buffer.from('host-key-v2-changed'));
    assert.equal(r5.status, 'verified');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('internal active sessions API enforces secret and lists/kills live sessions', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-act-'));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: false });
  const { httpServer } = createProxyServer({ secret: SECRET, audit, auditDir: tmpDir });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.closeAllConnections?.(); httpServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Unauthenticated request rejected.
  const denied = await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions`);
  assert.equal(denied.status, 403);

  // Open a WS session and verify it appears in /internal/sessions, then kill it.
  const token = signTicket({
    typ: 'ssh',
    jti: 'jti-active-test-01',
    uid: 1,
    user: 'paul',
    device_id: 5,
    hostname: 'sw-live',
    host: '127.0.0.1',
    port: 22,
    legacy: false,
    reason: 'CHG-999',
    iat: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);

  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(token)}`);
  let readyMsg;
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      readyMsg = JSON.parse(raw.toString('utf8'));
      if (readyMsg.type === 'ready') resolve();
    });
  });

  const listResp = await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions`, {
    headers: { 'X-WebSSH-Secret': SECRET },
  });
  assert.equal(listResp.status, 200);
  const listed = await listResp.json();
  assert.equal(listed.sessions.length, 1);
  assert.equal(listed.sessions[0].reason, 'CHG-999');

  const killResp = await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions/${listed.sessions[0].session_id}/kill`, {
    method: 'POST',
    headers: { 'X-WebSSH-Secret': SECRET },
  });
  assert.equal(killResp.status, 200);
  await new Promise((r) => setTimeout(r, 50));

  const afterResp = await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions`, {
    headers: { 'X-WebSSH-Secret': SECRET },
  });
  const after = await afterResp.json();
  assert.equal(after.sessions.length, 0);
});

test('AuditLogger.pruneOldTranscripts deletes expired logs and keeps recent ones', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-ret-'));
  try {
    const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true });
    const txDir = path.join(tmpDir, 'transcripts');
    const oldFile = path.join(txDir, 'old-session.log');
    const newFile = path.join(txDir, 'new-session.log');
    fs.writeFileSync(oldFile, 'old');
    fs.writeFileSync(newFile, 'new');
    const past = new Date(Date.now() - 40 * 86400 * 1000);
    fs.utimesSync(oldFile, past, past);

    const removed = audit.pruneOldTranscripts(30);
    assert.equal(removed, 1);
    assert.equal(fs.existsSync(oldFile), false);
    assert.equal(fs.existsSync(newFile), true);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('execSshCommand runs non-interactive SSH command and returns stdout; /internal/exec is removed (404)', async (t) => {
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec, _reject, info) => {
          const ch = acceptExec();
          ch.write(`ran: ${info.command}\n`);
          ch.exit(0);
          ch.end();
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-exec-'));
  const { httpServer, hostKeys } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const removed = await fetch(`http://127.0.0.1:${proxyPort}/internal/exec`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Secret': SECRET },
    body: JSON.stringify({ host: '127.0.0.1', port: sshPort }),
  });
  assert.equal(removed.status, 404, '/internal/exec endpoint must be removed');

  const data = await execSshCommand({
    host: '127.0.0.1',
    port: sshPort,
    username: 'netops',
    password: 'secret',
    command: 'show version',
    allowTofu: true,
  }, { hostKeys });
  assert.equal(data.ok, true);
  assert.equal(data.exit_code, 0);
  assert.match(data.stdout, /ran: show version/);
});

test('watch ticket verifies cleanly and attaches read-only watcher to live session', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-watch-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.closeAllConnections?.(); httpServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const sessToken = signTicket({
    typ: 'ssh',
    jti: 'jti-watched-01', uid: 2, user: 'netops', device_id: 9,
    hostname: 'sw9', host: '127.0.0.1', port: 22, legacy: false,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const clientWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(sessToken)}`);
  const ready = await new Promise((resolve) => {
    clientWs.on('message', (raw) => resolve(JSON.parse(raw.toString('utf8'))));
  });

  const watchToken = signTicket({
    typ: 'watch',
    mode: 'watch', jti: 'jti-watcher-01', uid: 1, user: 'admin',
    watch_session_id: ready.session_id,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const watchWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(watchToken)}`);
  const [watchReady, ownerNotice] = await Promise.all([
    new Promise((resolve) => {
      watchWs.on('message', (raw) => resolve(JSON.parse(raw.toString('utf8'))));
    }),
    new Promise((resolve) => {
      clientWs.on('message', (raw) => {
        const m = JSON.parse(raw.toString('utf8'));
        if (m.type === 'watchers') resolve(m);
      });
    }),
  ]);
  assert.equal(watchReady.type, 'watching');
  assert.equal(watchReady.session_id, ready.session_id);
  assert.equal(ownerNotice.count, 1);
  assert.deepEqual(ownerNotice.users, ['admin']);
  watchWs.terminate();
  clientWs.terminate();
});

test('HostKeyStore detects corrupted known_hosts.json and scopes overlapping IPs by jump host', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-hk2-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'known_hosts.json'), '{not-valid-json');
    const badStore = new HostKeyStore({ auditDir: tmpDir });
    assert.equal(badStore.corrupted, true);
    const badRes = badStore.verify('10.0.0.1', 22, Buffer.from('key1'));
    assert.equal(badRes.status, 'error');
    assert.match(badRes.error, /Host key database is corrupted/i);
    assert.match(badRes.error, /known_hosts\.json/i);

    fs.unlinkSync(path.join(tmpDir, 'known_hosts.json'));
    const store = new HostKeyStore({ auditDir: tmpDir });
    const a = store.verify('10.0.0.1', 22, Buffer.from('key-site-a'), false, 'jump-a:22');
    const b = store.verify('10.0.0.1', 22, Buffer.from('key-site-b'), false, 'jump-b:22');
    assert.equal(a.status, 'tofu');
    assert.equal(b.status, 'tofu');
    assert.equal(store.verify('10.0.0.1', 22, Buffer.from('key-site-a'), false, 'jump-a:22').status, 'verified');
    assert.equal(store.verify('10.0.0.1', 22, Buffer.from('key-site-b'), false, 'jump-b:22').status, 'verified');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('corrupted known_hosts.json surfaces an actionable host-key error over WebSocket', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-hkerr-'));
  fs.writeFileSync(path.join(tmpDir, 'known_hosts.json'), '{not-valid-json');
  const { privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const sshServer = new SshServer({ hostKeys: [privateKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  const now = Math.floor(Date.now() / 1000);
  const tkt = signTicket({
    typ: 'ssh', jti: 'jti-hkerr-1', uid: 2, user: 'alice', device_id: 1,
    hostname: 'sw1', host: '127.0.0.1', port: sshPort, legacy: false,
    allow_trust_new_hostkey: false, iat: now, exp: now + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tkt)}`);
  const msgs = [];
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      msgs.push(m);
      if (m.type === 'ready') {
        ws.send(JSON.stringify({ type: 'auth', username: 'netops', password: 'pw' }));
      } else if (m.type === 'error' || m.type === 'connected') {
        resolve();
      }
    });
  });
  ws.close();
  const err = msgs.find((m) => m.type === 'error');
  assert.ok(err, 'expected host-key error event');
  assert.match(err.message, /Host key database is corrupted/i);
  assert.match(err.hint, /known_hosts\.json/i);
  assert.ok(msgs.some((m) => m.type === 'hostkey' && m.status === 'error'));
});

test('/internal/exec reports ok=false when remote command exits non-zero', async (t) => {
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec) => {
          const ch = acceptExec();
          ch.stderr.write('command failed\n');
          ch.exit(2);
          ch.end();
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-exec2-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const data = await execSshCommand({
    host: '127.0.0.1', port: sshPort, username: 'netops', password: 'pw', command: 'false', allowTofu: true,
  }, { hostKeys: new HostKeyStore({ auditDir: tmpDir }) });
  assert.equal(data.ok, false);
  assert.equal(data.exit_code, 2);
  assert.match(data.stderr, /command failed/);
});

test('classifySshError produces actionable hints and shell mode advances --More-- pager', async (t) => {
  assert.match(classifySshError('Handshake failed: no matching host key format'), /Legacy SSH/i);
  assert.match(classifySshError('connect ECONNREFUSED 10.0.0.1:22'), /TCP connection refused/i);

  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let sawInit = false;
  let sawSpace = false;
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty());
        session.on('shell', (acceptShell) => {
          const ch = acceptShell();
          ch.write('Switch# ');
          ch.on('data', (chunk) => {
            const s = chunk.toString('utf8');
            if (s.includes('terminal length 0')) {
              sawInit = true;
              ch.write('Switch# ');
            } else if (s.includes('show run')) {
              ch.write('page-1-output\n --More-- ');
            } else if (s.includes(' ')) {
              sawSpace = true;
              ch.write('\npage-2-output\nSwitch# ');
            } else if (s.includes('exit')) {
              ch.end();
            }
          });
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-shell-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const data = await execSshCommand({
    host: '127.0.0.1',
    port: sshPort,
    username: 'netops',
    password: 'pw',
    mode: 'shell',
    initCommand: 'terminal length 0',
    command: 'show run',
    allowTofu: true,
  }, { hostKeys: new HostKeyStore({ auditDir: tmpDir }) });
  assert.equal(data.ok, true);
  assert.equal(sawInit, true);
  assert.equal(sawSpace, true);
  assert.match(data.stdout, /page-1-output/);
  assert.match(data.stdout, /page-2-output/);
  assert.doesNotMatch(data.stdout, /--More--/);
});

test('collaborative session sharing requires explicit owner approval and supports instant revoke', async (t) => {
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty());
        session.on('shell', (acceptShell) => {
          const ch = acceptShell();
          ch.write('core01# ');
          ch.on('data', (chunk) => ch.write(chunk));
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-collab-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const ownerToken = signTicket({
    typ: 'ssh',
    jti: 'jti-owner-collab-1', uid: 1, user: 'paul', device_id: 5,
    hostname: 'core01', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ownerWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(ownerToken)}`);
  let sessionId = '';
  const ownerMsgs = [];
  await new Promise((resolve) => {
    ownerWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      ownerMsgs.push(m);
      if (m.type === 'ready') {
        sessionId = m.session_id;
        ownerWs.send(JSON.stringify({ type: 'auth', username: 'netops', password: 'pw', cols: 80, rows: 24 }));
      } else if (m.type === 'connected') {
        resolve();
      }
    });
  });

  const collabToken = signTicket({
    typ: 'collab',
    mode: 'collab', jti: 'jti-collab-peer-1', uid: 2, user: 'alice',
    collab_session_id: sessionId, access: 'ro',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const collabWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(collabToken)}`);
  const collabMsgs = [];
  const joinedPromise = new Promise((resolve) => {
    collabWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      collabMsgs.push(m);
      if (m.type === 'collab_joined') resolve(m);
    });
  });

  const reqMsg = await new Promise((resolve) => {
    const check = (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'collab_request') {
        ownerWs.off('message', check);
        resolve(m);
      }
    };
    ownerWs.on('message', check);
  });
  assert.equal(reqMsg.user, 'alice');
  assert.equal(reqMsg.access, 'ro');
  ownerWs.send(JSON.stringify({ type: 'collab_decision', req_id: reqMsg.req_id, approve: true }));

  const joined = await joinedPromise;
  assert.equal(joined.access, 'ro');

  const revokedPromise = new Promise((resolve) => {
    collabWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'closed') resolve(m);
    });
  });
  ownerWs.send(JSON.stringify({ type: 'collab_revoke_all' }));
  const revoked = await revokedPromise;
  assert.match(revoked.message, /revoked/i);

  // Invitations created before revoke_all must be rejected.
  const staleCollabToken = signTicket({
    typ: 'collab',
    mode: 'collab', jti: 'jti-collab-stale-2', uid: 3, user: 'bob',
    collab_session_id: sessionId, access: 'rw',
    invite_iat: Math.floor(Date.now() / 1000) - 10,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const staleWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(staleCollabToken)}`);
  const staleErr = await new Promise((resolve) => {
    staleWs.on('message', (raw) => resolve(JSON.parse(raw.toString('utf8'))));
  });
  assert.equal(staleErr.type, 'error');
  assert.match(staleErr.message, /revoked/i);

  // Verify read-only command guard for Bulk auto fallback.
  assert.equal(isReadOnlyCommand('show interfaces status'), true);
  assert.equal(isReadOnlyCommand('/system resource print'), true);
  assert.equal(isReadOnlyCommand('reload'), false);
  assert.equal(isReadOnlyCommand('show version; reboot'), false);

  staleWs.terminate();
  collabWs.terminate();
  ownerWs.terminate();
});

test('WS protocol contract (bidirectional via protocol.js): proxy and Blade views match', async () => {
  const { SERVER_TO_CLIENT } = await import('../src/protocol.js');
  const repoRoot = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
  const proxyBridge = fs.readFileSync(path.join(repoRoot, 'proxy/src/ssh-bridge.js'), 'utf8');
  const proxyServer = fs.readFileSync(path.join(repoRoot, 'proxy/src/server.js'), 'utf8');
  const deviceBlade = fs.readFileSync(path.join(repoRoot, 'resources/views/device/tabs/webssh.blade.php'), 'utf8');
  const workspaceBlade = fs.readFileSync(path.join(repoRoot, 'resources/views/workspace/index.blade.php'), 'utf8');
  const shareBlade = fs.readFileSync(path.join(repoRoot, 'resources/views/share/join.blade.php'), 'utf8');
  const auditBlade = fs.readFileSync(path.join(repoRoot, 'resources/views/audit/index.blade.php'), 'utf8');

  const specEvents = new Set(Object.keys(SERVER_TO_CLIENT));
  const emittedEvents = new Set();
  for (const src of [proxyBridge, proxyServer]) {
    for (const m of src.matchAll(/(?:sendJson|ws\.send)\([^;]*?type:\s*'([a-z0-9_]+)'/g)) {
      emittedEvents.add(m[1]);
    }
  }
  for (const evt of emittedEvents) {
    assert.ok(specEvents.has(evt), `proxy emits unregistered WS event '${evt}' not in protocol.js`);
  }
  for (const evt of specEvents) {
    assert.ok(emittedEvents.has(evt), `protocol.js declares event '${evt}' that proxy never emits`);
  }
  for (const [name, content] of [['device', deviceBlade], ['workspace', workspaceBlade], ['share/join', shareBlade], ['audit', auditBlade]]) {
    for (const m of content.matchAll(/msg\.type === '([a-z0-9_]+)'/g)) {
      assert.ok(specEvents.has(m[1]), `${name} handles unregistered WS event '${m[1]}' not in protocol.js`);
    }
  }
  for (const [evt, def] of Object.entries(SERVER_TO_CLIENT)) {
    if (def.shared) {
      const handlerRe = new RegExp(`(?:msg\\.type === '${evt}'|\\b${evt}:\\s*\\()`);
      assert.match(deviceBlade, handlerRe, `device tab missing handler for ${evt}`);
      assert.match(workspaceBlade, handlerRe, `workspace missing handler for ${evt}`);
    }
  }
  assert.doesNotMatch(workspaceBlade, /msg\.type === 'sftp_download'/);
  assert.doesNotMatch(workspaceBlade, /msg\.type === 'sftp_upload_ok'/);
});

test('S3: non-admin cannot overwrite a changed pinned host key even in non-strict mode; bulk writes audit.jsonl', async (t) => {
  const { privateKey: key1 } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const { privateKey: key2 } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-s3-'));
  const sshServer = new SshServer({ hostKeys: [key2] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec) => {
          const ch = acceptExec();
          ch.write('ok\n');
          ch.exit(0);
          ch.end();
        });
      });
    });
  });
  const sshServer2 = new SshServer({ hostKeys: [key2] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('exec', (acceptExec) => {
          const ch = acceptExec();
          ch.write('ok\n');
          ch.exit(0);
          ch.end();
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => sshServer2.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const sshPort2 = sshServer2.address().port;

  // Pre-seed known_hosts.json with key1 (different from server's key2).
  const pub1 = crypto.createPublicKey(key1).export({ type: 'pkcs1', format: 'der' });
  const { HostKeyStore } = await import('../src/hostkeys.js');
  const seed = new HostKeyStore({ auditDir: tmpDir });
  seed.verify('127.0.0.1', sshPort, pub1);

  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false, strictHostKey: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.closeAllConnections?.(); httpServer.close();
    sshServer.close();
    sshServer2.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Non-admin ticket (allow_trust_new_hostkey=false) sending trustNewHostKey=true MUST be rejected.
  const tkt = signTicket({
    typ: 'ssh',
    jti: 'jti-s3-nonadmin-1', uid: 2, user: 'alice', device_id: 1,
    hostname: 'sw1', host: '127.0.0.1', port: sshPort, legacy: false,
    allow_trust_new_hostkey: false,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tkt)}`);
  const msgs = [];
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      msgs.push(m);
      if (m.type === 'ready') {
        ws.send(JSON.stringify({ type: 'auth', username: 'netops', password: 'pw', trustNewHostKey: true }));
      } else if (m.type === 'error' || m.type === 'connected') {
        resolve();
      }
    });
  });
  ws.close();
  assert.ok(msgs.some((m) => m.type === 'hostkey' && m.status === 'changed'));
  assert.ok(msgs.some((m) => m.type === 'error'));
  assert.ok(msgs.some((m) => m.type === 'error' && /Host key changed/i.test(m.message || '')));

  // Pinned key MUST remain unchanged.
  const seed2 = new HostKeyStore({ auditDir: tmpDir });
  assert.equal(seed2.verify('127.0.0.1', sshPort, pub1).status, 'verified', 'pinned key must remain unchanged');

  // Verify keyboard-interactive helper rejects OTP/MFA prompts.
  assert.equal(isSimplePasswordPrompt([{ prompt: 'Password: ' }]), true);
  assert.equal(isSimplePasswordPrompt([{ prompt: 'Verification code (OTP): ' }]), false);
  assert.equal(isSimplePasswordPrompt([{ prompt: 'Password: ' }, { prompt: 'Token: ' }]), false);

  // Bulk job on a fresh port verifies audit.jsonl records command + stdout_sha256.
  const execResp = await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Secret': SECRET },
    body: JSON.stringify({
      username: 'netops', password: 'pw', command: 'show version', actor: 'admin', uid: 1, allowTofu: true,
      targets: [{ device_id: 1, hostname: 'sw1', host: '127.0.0.1', port: sshPort2 }],
    }),
  });
  assert.equal(execResp.status, 202);
  const startedBulk = await execResp.json();
  await waitForCondition(async () => {
    const j = await (await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs/${startedBulk.job_id}`, {
      headers: { 'X-WebSSH-Secret': SECRET },
    })).json();
    return j.status !== 'running';
  }, 5000, 20, 'bulk job completion');
  const auditLines = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const bulkRec = auditLines.find((r) => r.event === 'bulk_exec');
  assert.ok(bulkRec, 'expected bulk_exec record in audit.jsonl');
  assert.equal(bulkRec.command, 'show version');
  assert.equal(bulkRec.user, 'admin');
  assert.equal(typeof bulkRec.stdout_sha256, 'string');
});

test('v0.16.0 S4/S5: ticket typ enforcement, session_start/session_end audit records, and webssh-common.js helpers', async (t) => {
  const now = Math.floor(Date.now() / 1000);
  // share_invite tokens must be rejected by WS proxy verifyTicket.
  const invite = signTicket({ typ: 'share_invite', mode: 'share_invite', jti: 'jti-inv-1234', user: 'alice', session_id: '11111111-1111-1111-1111-111111111111', iat: now, exp: now + 30 }, SECRET);
  assert.throws(() => verifyTicket(invite, SECRET, null, now), /share invite/i);

  // typ mismatch must be rejected.
  const mismatch = signTicket({ typ: 'watch', mode: 'collab', jti: 'jti-mis-1234', user: 'alice', collab_session_id: '11111111-1111-1111-1111-111111111111', iat: now, exp: now + 30 }, SECRET);
  assert.throws(() => verifyTicket(mismatch, SECRET, null, now), /mismatch/i);

  // Unknown typ must be rejected.
  const unknownTyp = signTicket({ typ: 'admin_override', jti: 'jti-unk-1234', user: 'alice', host: '10.0.0.1', port: 22, iat: now, exp: now + 30 }, SECRET);
  assert.throws(() => verifyTicket(unknownTyp, SECRET, null, now), /type/i);

  // Valid ssh typ returns typ='ssh'.
  const validSsh = signTicket({ typ: 'ssh', jti: 'jti-ssh-typ-1', user: 'alice', host: '10.0.0.1', port: 22, iat: now, exp: now + 30 }, SECRET);
  assert.equal(verifyTicket(validSsh, SECRET, null, now).typ, 'ssh');

  // Verify session_start and session_end are both logged on a live SSH session.
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-s4-'));
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('sw> ');
          sh.on('data', () => { sh.exit(0); sh.end(); });
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false, strictHostKey: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const tkt = signTicket({
    typ: 'ssh', jti: 'jti-s4-audit-1', uid: 1, user: 'admin', device_id: 7,
    hostname: 'sw7', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tkt)}`);
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') {
        ws.send(JSON.stringify({ type: 'auth', username: 'netops', password: 'pw' }));
      } else if (m.type === 'connected') {
        ws.send(JSON.stringify({ type: 'input', data: 'exit\n' }));
        setTimeout(() => { ws.close(); }, 100);
      } else if (m.type === 'closed') {
        resolve();
      }
    });
    ws.on('close', () => setTimeout(resolve, 120));
  });
  const lines = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(lines.some((r) => r.event === 'session_start' && r.hostname === 'sw7'), 'expected session_start audit record');
  assert.ok(lines.some((r) => r.event === 'session_end' && r.hostname === 'sw7'), 'expected session_end audit record');

  // Verify shared webssh-common.js executes cleanly in VM and exports expected helpers.
  const vm = await import('node:vm');
  const commonSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-common.js'), 'utf8');
  const ctx = {
    window: {
      location: { protocol: 'http:', host: 'librenms.local' },
      CSS: { escape: (v) => String(v).replace(/["\\]/g, '\\$&') },
      navigator: {},
    },
    URL,
    document: { createElement: () => ({ style: {}, setAttribute() {}, select() {}, remove() {} }), body: { appendChild() {} }, execCommand: () => true, getElementById: () => null },
    setTimeout,
  };
  ctx.window.document = ctx.document;
  vm.runInNewContext(commonSrc, ctx);
  const W = ctx.window.WebSshCommon;
  assert.ok(W, 'WebSshCommon global should be defined');
  assert.equal(Object.keys(W.THEME_PALETTES).length, 5);
  assert.equal(W.escHtml('<a>"x"</a>'), '&lt;a&gt;&quot;x&quot;&lt;/a&gt;');
  assert.equal(W.fmtDuration(3661), '1h 1m');
  assert.equal(W.buildWsUrl('/plugin/webssh/ws', 't1'), 'ws://librenms.local/plugin/webssh/ws?ticket=t1');
  assert.equal(W.buildWsUrl('wss://gw.example/ws', 't2'), 'wss://gw.example/ws?ticket=t2');
  assert.equal(W.DANGER_RE.test('reload in 5'), true);
  assert.equal(W.DANGER_RE.test('show version'), false);
  assert.equal(W.execCopy('abc'), true);
});

test('v0.17.0 #2/#4/#14/#16: internal token, secret rotation, mandatory typ, minIatSec, /metrics, and share RW gate', async (t) => {
  const now = Math.floor(Date.now() / 1000);
  const oldSecret = 'o'.repeat(40);
  const newSecret = 'n'.repeat(40);
  const internalTok = 'i'.repeat(40);

  // #2: missing typ MUST be rejected; WEBSSH_SECRET_PREVIOUS works during rotation grace period.
  const noTyp = signTicket({ jti: 'jti-notyp-1234', user: 'alice', host: '10.0.0.1', port: 22, iat: now, exp: now + 30 }, newSecret);
  assert.throws(() => verifyTicket(noTyp, newSecret, null, now), /type/i);
  const rotated = signTicket({ typ: 'ssh', jti: 'jti-rot-12345', user: 'alice', host: '10.0.0.1', port: 22, iat: now, exp: now + 30 }, oldSecret);
  assert.throws(() => verifyTicket(rotated, newSecret, null, now), /signature/i);
  assert.equal(verifyTicket(rotated, newSecret, null, now, { previousSecret: oldSecret }).typ, 'ssh');

  // #4: tickets issued before proxy startup (minIatSec) MUST be rejected.
  const staleIat = signTicket({ typ: 'ssh', jti: 'jti-stale-123', user: 'alice', host: '10.0.0.1', port: 22, iat: now - 10, exp: now + 20 }, newSecret);
  assert.throws(() => verifyTicket(staleIat, newSecret, null, now, { minIatSec: now }), /startup/i);

  // #2/#14: separate internal token protects /internal/sessions and /metrics.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v17-'));
  const { httpServer } = createProxyServer({
    secret: newSecret,
    secretPrevious: oldSecret,
    internalToken: internalTok,
    auditDir: tmpDir,
    recordTranscripts: false,
    allowShareRw: false,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.closeAllConnections?.(); httpServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Wrong token (even WEBSSH_SECRET) MUST get 403 when WEBSSH_INTERNAL_TOKEN is set.
  const badSessions = await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions`, { headers: { 'X-WebSSH-Secret': newSecret } });
  assert.equal(badSessions.status, 403);
  const badMetrics = await fetch(`http://127.0.0.1:${proxyPort}/metrics`);
  assert.equal(badMetrics.status, 403);

  const okSessions = await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions`, { headers: { 'X-WebSSH-Internal-Token': internalTok } });
  assert.equal(okSessions.status, 200);
  const okMetrics = await fetch(`http://127.0.0.1:${proxyPort}/metrics`, { headers: { 'X-WebSSH-Internal-Token': internalTok } });
  assert.equal(okMetrics.status, 200);
  const metricsText = await okMetrics.text();
  for (const name of [
    'webssh_active_sessions',
    'webssh_bulk_active',
    'webssh_sessions_total',
    'webssh_auth_failures_total',
    'webssh_bulk_total',
    'webssh_hostkey_changes_total',
    'webssh_collab_joins_total',
    'webssh_connect_latency_ms_bucket',
  ]) {
    assert.ok(metricsText.includes(name), `missing Prometheus metric ${name}`);
  }
});

test('v0.18.0 #7/#12/#13: command policy, SFTP ability enforcement, and asciicast v2 recording/pruning', async (t) => {
  // #12: command policy compiler & evaluator
  const pol = compileCommandPolicy({ role: 'readonly', allow: '^(show|ping)\\b', deny: '\\breload\\b' });
  assert.equal(evaluateCommandPolicy('show version', pol).allowed, true);
  assert.equal(evaluateCommandPolicy('conf t', pol).allowed, false);
  assert.equal(evaluateCommandPolicy('reload', pol).allowed, false);
  assert.equal(compileCommandPolicy({ allow: '[invalid' }).invalid, true);

  // #13: asciicast v2 recording created alongside .log and pruned by retentionDays
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-cast-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const logger = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true });
  const sid = '44444444-4444-4444-4444-444444444444';
  const tw = logger.createTranscript(sid, { user: 'alice', hostname: 'sw1', host: '10.0.0.1', port: 22, started_at: new Date().toISOString(), cols: 100, rows: 30 });
  assert.equal(tw.hasCast, true);
  tw.write('\x1b[32mhello\x1b[0m\r\n');
  tw.close();
  await new Promise((r) => setTimeout(r, 40));
  const castLines = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8').trim().split('\n');
  const hdr = JSON.parse(castLines[0]);
  assert.equal(hdr.version, 2);
  assert.equal(hdr.width, 100);
  const evt = JSON.parse(castLines[1]);
  assert.equal(evt[1], 'o');
  assert.match(evt[2], /hello/);

  // Pruning removes old .log AND .cast files.
  const oldTime = new Date(Date.now() - 40 * 86400 * 1000);
  fs.utimesSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), oldTime, oldTime);
  assert.equal(logger.pruneOldTranscripts(30), 1);
  assert.equal(fs.existsSync(path.join(tmpDir, 'transcripts', `${sid}.cast`)), false);

  // #7: ticket abilities & cmd_policy round-trip through verifyTicket
  const now = Math.floor(Date.now() / 1000);
  const tktStr = signTicket({
    typ: 'ssh', jti: 'jti-pol-12345', uid: 2, user: 'ro-user', host: '10.0.0.1', port: 22,
    abilities: { sftp: false, share_ro: true, share_rw: false, trust_hostkey: false },
    cmd_policy: { role: 'readonly', allow: '^(show|ping)\\b' },
    iat: now, exp: now + 30,
  }, SECRET);
  const parsed = verifyTicket(tktStr, SECRET, null, now);
  assert.equal(parsed.abilities.sftp, false);
  assert.equal(parsed.cmd_policy.role, 'readonly');

  // Live proxy enforces sftp=false and logs command_blocked on denied command.
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('sw> ');
          sh.on('data', () => {});
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const { httpServer, metrics } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: true });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => { httpServer.closeAllConnections?.(); httpServer.close(); sshServer.close(); });

  const liveTok = signTicket({
    typ: 'ssh', jti: 'jti-live-pol-1', uid: 2, user: 'ro-user', device_id: 1, hostname: 'sw1', host: '127.0.0.1', port: sshPort,
    abilities: { sftp: false, share_ro: true, share_rw: false, trust_hostkey: false },
    cmd_policy: { role: 'readonly', allow: '^(show|ping)\\b' },
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(liveTok)}`);
  const msgs = [];
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      msgs.push(m);
      if (m.type === 'ready') {
        ws.send(JSON.stringify({ type: 'auth', username: 'netops', password: 'pw' }));
      } else if (m.type === 'connected') {
        ws.send(JSON.stringify({ type: 'sftp_list', path: '.' }));
        ws.send(JSON.stringify({ type: 'input', data: 'conf t\r' }));
        setTimeout(() => { ws.close(); resolve(); }, 180);
      }
    });
  });
  await new Promise((r) => setTimeout(r, 100));
  assert.ok(msgs.some((m) => m.type === 'sftp_error' && /SFTP is disabled/i.test(m.message)), 'expected SFTP denial');
  assert.ok(msgs.some((m) => m.type === 'output' && /Command blocked/i.test(m.data)), 'expected blocked command warning');
  assert.equal(metrics.snapshot().blockedCommandsTotal, 1);
  const auditRows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(auditRows.some((r) => r.event === 'command_blocked' && r.command === 'conf t'), 'expected command_blocked audit row');
});

test('v0.19.0 #3/#5: proxy async bulk jobs (start/poll/cancel) and webssh-core.js helpers', async (t) => {
  const { createBulkJobManager } = await import('../src/bulk-jobs.js');
  const mgr = createBulkJobManager({
    execFn: async (p) => {
      await new Promise((r) => setTimeout(r, 40));
      return { ok: true, exit_code: 0, stdout: `out:${p.hostname}`, stderr: '', truncated: false, duration_ms: 40 };
    },
    maxConcurrent: 2,
  });
  const started = mgr.start({
    uid: 1, actor: 'admin', username: 'netops', command: 'show version',
    targets: [
      { device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 },
      { device_id: 2, hostname: 'sw2', host: '10.0.0.2', port: 22 },
      { device_id: 3, hostname: 'sw3', host: '10.0.0.3', port: 22 },
    ],
  });
  assert.equal(started.status, 'running');
  assert.equal(started.total, 3);
  await new Promise((r) => setTimeout(r, 200));
  const done = mgr.get(started.job_id);
  assert.equal(done.status, 'done');
  assert.equal(done.completed, 3);
  assert.equal(done.results.length, 3);

  // Cancel test.
  const started2 = mgr.start({
    uid: 1, actor: 'admin', username: 'netops', command: 'show run',
    targets: [
      { device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 },
      { device_id: 2, hostname: 'sw2', host: '10.0.0.2', port: 22 },
      { device_id: 3, hostname: 'sw3', host: '10.0.0.3', port: 22 },
      { device_id: 4, hostname: 'sw4', host: '10.0.0.4', port: 22 },
    ],
    concurrency: 1,
  });
  const cancelled = mgr.cancel(started2.job_id);
  assert.equal(cancelled.status, 'cancelled');

  // Verify HTTP endpoints enforce internal token.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-bj-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false, bulkJobs: mgr });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const port = httpServer.address().port;
  t.after(() => { httpServer.closeAllConnections?.(); httpServer.close(); fs.rmSync(tmpDir, { recursive: true, force: true }); });
  assert.equal((await fetch(`http://127.0.0.1:${port}/internal/bulk/jobs/${started.job_id}`)).status, 403);
  const okResp = await fetch(`http://127.0.0.1:${port}/internal/bulk/jobs/${started.job_id}`, { headers: { 'X-WebSSH-Internal-Token': SECRET } });
  assert.equal(okResp.status, 200);
  assert.equal((await okResp.json()).completed, 3);

  // Verify webssh-core.js loads cleanly in VM and exports helpers.
  const vm = await import('node:vm');
  const coreSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-core.js'), 'utf8');
  const ctx = { window: {}, Blob, Uint8Array, atob, URL, Promise, setTimeout, document: { createElement: () => ({ click() {}, remove() {} }), body: { appendChild() {} } } };
  vm.runInNewContext(coreSrc, ctx);
  assert.equal(ctx.window.WebSshCore.joinRemotePath('/etc', 'hosts'), '/etc/hosts');
  assert.equal(ctx.window.WebSshCore.joinRemotePath('.', 'cfg.txt'), 'cfg.txt');
  let got = null;
  assert.equal(ctx.window.WebSshCore.dispatchWsMessage({ type: 'ok', v: 7 }, { ok: (m) => { got = m.v; } }), true);
  assert.equal(got, 7);
});

test('v0.20.0 #9: HostKeyStore pending change tracking, approve, reject, seed, and /internal/hostkeys API', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-hk-ui-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  assert.equal(hk.verify('10.0.0.9', 22, Buffer.from('key-v1')).status, 'tofu');
  assert.equal(hk.verify('10.0.0.9', 22, Buffer.from('key-v2'), false).status, 'changed');
  const pendingList = hk.listAll();
  assert.equal(pendingList.length, 1);
  assert.equal(pendingList[0].status, 'pending');
  assert.ok(pendingList[0].pending_fingerprint);

  // Reject preserves old key.
  hk.rejectPending('10.0.0.9:22', 'secadmin');
  assert.equal(hk.listAll()[0].status, 'verified');
  assert.equal(hk.listAll()[0].pending_fingerprint, null);

  // Re-trigger pending with a fresh un-rejected key ('key-v3') then approve via internal HTTP API.
  hk.verify('10.0.0.9', 22, Buffer.from('key-v3'), false);
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false, hostKeys: hk });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const port = httpServer.address().port;
  t.after(() => { httpServer.closeAllConnections?.(); httpServer.close(); fs.rmSync(tmpDir, { recursive: true, force: true }); });

  assert.equal((await fetch(`http://127.0.0.1:${port}/internal/hostkeys`)).status, 403);
  const listResp = await fetch(`http://127.0.0.1:${port}/internal/hostkeys`, { headers: { 'X-WebSSH-Internal-Token': SECRET } });
  assert.equal(listResp.status, 200);
  assert.equal((await listResp.json()).keys[0].status, 'pending');

  const appResp = await fetch(`http://127.0.0.1:${port}/internal/hostkeys/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ key: '10.0.0.9:22', fingerprint: HostKeyStore.fingerprint(Buffer.from('key-v3')), approved_by: 'paul' }),
  });
  assert.equal(appResp.status, 200);
  const approved = (await appResp.json()).entry;
  assert.equal(approved.status, 'verified');
  assert.equal(approved.approved_by, 'paul');
  assert.equal(approved.fingerprint, HostKeyStore.fingerprint(Buffer.from('key-v3')));
});

test('v0.21.0 #10/#11: ticket cred_ref/break_glass claims and sealedPassword auth flow', async (t) => {
  const now = Math.floor(Date.now() / 1000);
  const tok = signTicket({
    typ: 'ssh', jti: 'jti-broker-01', uid: 2, user: 'alice', host: '10.0.0.1', port: 22,
    cred_ref: 'vault:secret/sw1', break_glass: true, iat: now, exp: now + 30,
  }, SECRET);
  const verified = verifyTicket(tok, SECRET, null, now);
  assert.equal(verified.cred_ref, 'vault:secret/sw1');
  assert.equal(verified.break_glass, true);

  // Seal a password bound to jti and authenticate live without browser ever knowing plaintext.
  const jti = 'jti-broker-live-1';
  const derived = crypto.createHmac('sha256', SECRET).update('webssh-sealed-key-v1').digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', derived, iv);
  cipher.setAAD(Buffer.from(jti, 'utf8'));
  const ct = Buffer.concat([cipher.update('super-broker-pw', 'utf8'), cipher.final()]);
  const sealedPassword = `${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${ct.toString('base64url')}`;

  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let receivedPw = '';
  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') {
        receivedPw = ctx.password;
        if (ctx.password === 'super-broker-pw') return ctx.accept();
      }
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => { const sh = acceptShell(); sh.write('broker-ok> '); sh.on('data', () => {}); });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-br-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => { httpServer.closeAllConnections?.(); httpServer.close(); sshServer.close(); fs.rmSync(tmpDir, { recursive: true, force: true }); });

  const liveTok = signTicket({
    typ: 'ssh', jti, uid: 2, user: 'alice', device_id: 9, hostname: 'core01', host: '127.0.0.1', port: sshPort,
    cred_ref: 'vault:secret/core01', break_glass: true,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(liveTok)}`);
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'netops', sealedPassword }));
      else if (m.type === 'connected') { setTimeout(() => { ws.close(); resolve(); }, 60); }
    });
  });
  assert.equal(receivedPw, 'super-broker-pw');
  await new Promise((r) => setTimeout(r, 80));
  const auditLines = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  const startRec = auditLines.find((r) => r.event === 'session_start');
  assert.equal(startRec.cred_ref, 'vault:secret/core01');
  assert.equal(startRec.break_glass, true);
  assert.equal(startRec.auth_method, 'broker');
  assert.ok(!JSON.stringify(auditLines).includes('super-broker-pw'), 'broker password must NEVER appear in audit log');
});

test('v0.22.0 #17: brokered credentials never leak to jump hosts and forbid user jump scope', async (t) => {
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let jumpSawPassword = '';
  let jumpSawUser = '';
  const jumpServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') {
        jumpSawUser = ctx.username;
        jumpSawPassword = ctx.password;
      }
      ctx.reject(['password']);
    });
  });
  await new Promise((r) => jumpServer.listen(0, '127.0.0.1', r));
  const jumpPort = jumpServer.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-jleak-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => { httpServer.closeAllConnections?.(); httpServer.close(); jumpServer.close(); fs.rmSync(tmpDir, { recursive: true, force: true }); });

  const seal = (pw, jti) => {
    const derived = crypto.createHmac('sha256', SECRET).update('webssh-sealed-key-v1').digest();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', derived, iv);
    cipher.setAAD(Buffer.from(jti, 'utf8'));
    const ct = Buffer.concat([cipher.update(pw, 'utf8'), cipher.final()]);
    return `${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${ct.toString('base64url')}`;
  };

  // Case A: user-scoped jump host rejected outright.
  const tokA = signTicket({
    typ: 'ssh', jti: 'jti-leak-a-00001', uid: 2, user: 'alice', host: '127.0.0.1', port: 22,
    jump: { host: '127.0.0.1', port: jumpPort, scope: 'user' },
    brokered: true, broker_username: 'svc-net', cred_ref: 'vault:a',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const errA = await new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokA)}`);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'attacker', sealedPassword: seal('secret-broker-pw', 'jti-leak-a-00001') }));
      else if (m.type === 'error') { ws.close(); resolve(m.message); }
    });
  });
  assert.match(errA, /Personal jump hosts cannot be used with brokered/i);
  assert.equal(jumpSawPassword, '');

  // Case B: global jump host with sameAsTarget=true MUST NOT receive brokered password.
  const tokB = signTicket({
    typ: 'ssh', jti: 'jti-leak-b-00002', uid: 2, user: 'alice', host: '127.0.0.1', port: 22,
    jump: { host: '127.0.0.1', port: jumpPort, scope: 'global' },
    brokered: true, broker_username: 'svc-net', cred_ref: 'vault:b',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const errB = await new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokB)}`);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'attacker', sealedPassword: seal('secret-broker-pw', 'jti-leak-b-00002'), jumpAuth: { sameAsTarget: true } }));
      else if (m.type === 'error') { ws.close(); resolve(m.message); }
    });
  });
  assert.match(errB, /Separate jump host credentials/i);
  assert.equal(jumpSawPassword, '');
  assert.equal(jumpSawUser, '');
});

test('v0.22.0 #20: filterPolicyInput blocks line-editing escapes, control chars, and forces sftp=false', () => {
  const compiled = compileCommandPolicy({ role: 'readonly', allow: '^(show|display)\\b' });
  const state = { buf: '', inEsc: false, escKind: '', prevCr: false, warnedLineEdit: false };
  // Attempt Ctrl-A (\x01) + CSI Delete (\x1b[3~) + Tab (\t) bypass.
  const bypass = filterPolicyInput('showreload\x01\x1b[3~\t\r', state, compiled);
  assert.equal(bypass.droppedControl, true);
  assert.equal(bypass.actions.some((a) => a.type === 'blocked' && a.command === 'showreload'), true);

  // Split escape sequence across two chunks must still be dropped.
  const part1 = filterPolicyInput('show\x1b', state, compiled);
  assert.equal(part1.droppedControl, true);
  const part2 = filterPolicyInput('[Areload\r\n', state, compiled);
  assert.equal(part2.droppedControl, true);
  assert.equal(part2.actions.some((a) => a.type === 'blocked' && a.command === 'showreload'), true);

  // Valid command allowed and CRLF emits single submit.
  const okRes = filterPolicyInput('show version\r\n', state, compiled);
  assert.equal(okRes.actions.filter((a) => a.type === 'submit').length, 1);

  // Ticket forces sftp=false when cmd_policy is present.
  const now = Math.floor(Date.now() / 1000);
  const tok = signTicket({
    typ: 'ssh', jti: 'jti-pol-sftp-01', uid: 2, user: 'ro', host: '10.0.0.1', port: 22,
    abilities: { sftp: true, share_ro: true, share_rw: false, trust_hostkey: false },
    cmd_policy: { role: 'ro', allow: '^show\\b' }, iat: now, exp: now + 30,
  }, SECRET);
  const verified = verifyTicket(tok, SECRET, null, now);
  assert.equal(verified.abilities.sftp, false);
});

test('v0.22.0 #21: HostKeyStore supports multiple pinned keys and /internal/hostkeys/scan captures live key', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-hkmulti-'));
  const store = new HostKeyStore({ auditDir: tmpDir });
  const fp1 = HostKeyStore.fingerprint(Buffer.from('ed25519-key'));
  const fp2 = HostKeyStore.fingerprint(Buffer.from('rsa-key'));
  store.seedFingerprints('10.1.2.3', 22, [fp1, fp2], '', 'admin');
  assert.equal(store.verify('10.1.2.3', 22, Buffer.from('ed25519-key')).status, 'verified');
  assert.equal(store.verify('10.1.2.3', 22, Buffer.from('rsa-key')).status, 'verified');
  assert.equal(store.verify('10.1.2.3', 22, Buffer.from('rogue-key')).status, 'changed');

  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const sshServer = new SshServer({ hostKeys: [rsaKey] }, (c) => { c.on('error', () => {}); });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => { httpServer.closeAllConnections?.(); httpServer.close(); sshServer.close(); fs.rmSync(tmpDir, { recursive: true, force: true }); });

  const scanned = await scanHostKeys({ host: '127.0.0.1', port: sshPort, timeoutMs: 3000 }, {});
  assert.ok(scanned.length >= 1 && scanned[0].startsWith('SHA256:'));
  const resp = await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ host: '127.0.0.1', port: sshPort, scope: '', approved_by: 'admin' }),
  });
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.ok, true);
  assert.ok(Array.isArray(body.fingerprints) && body.fingerprints.length >= 1);
});

test('v0.24.0: strictHostKey rejects unknown keys, TOCTOU approve 409, GET // 400, policy fail-closed & ?, global bulk cap, secret redaction', async (t) => {
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let passwordSeenOnStrict = false;
  const sshServer = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') passwordSeenOnStrict = true;
      ctx.accept();
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('Router# ');
          sh.on('data', (d) => {
            const cmd = d.toString('utf8');
            if (cmd.includes('badcmd')) {
              sh.write('% Invalid input detected at ^ marker.\r\nRouter# ');
            } else if (cmd.includes('dropme')) {
              sh.write('partial');
              sh.end();
              client.end();
            }
          });
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v24-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false, hostKeys: hk, strictHostKey: true });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.closeAllConnections?.();
    httpServer.close();
    sshServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1. WEBSSH_STRICT_HOSTKEY=true rejects unknown host key BEFORE sending password.
  const tokStrict = signTicket({
    typ: 'ssh', jti: 'jti-strict-00001', uid: 1, user: 'admin', host: '127.0.0.1', port: sshPort,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const strictEvents = await new Promise((resolve) => {
    const evs = [];
    const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokStrict)}`);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      evs.push(m);
      if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'admin', password: 'never-sent-pw' }));
      if (m.type === 'error') { ws.close(); resolve(evs); }
    });
  });
  assert.equal(passwordSeenOnStrict, false, 'strictHostKey must abort before sending password');
  assert.ok(strictEvents.some((e) => e.type === 'hostkey' && e.status === 'unknown'));

  // 2. Host-key approval TOCTOU race returns 409 on mismatched fingerprint, 200 on exact match.
  const listRes = await (await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys`, { headers: { 'X-WebSSH-Internal-Token': SECRET } })).json();
  const pendingEntry = listRes.keys.find((k) => k.key === `127.0.0.1:${sshPort}`);
  assert.ok(pendingEntry && pendingEntry.pending_fingerprint);
  const conflictRes = await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ key: pendingEntry.key, fingerprint: 'SHA256:WrongFingerprint00000000000000000000000000', approved_by: 'admin' }),
  });
  assert.equal(conflictRes.status, 409);
  const okApprove = await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/approve`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ key: pendingEntry.key, fingerprint: pendingEntry.pending_fingerprint, approved_by: 'admin' }),
  });
  assert.equal(okApprove.status, 200);

  // 3. Malformed HTTP request (GET //) returns 400 and does NOT crash proxy.
  const raw400 = await new Promise((resolve) => {
    const netMod = import('node:net');
    netMod.then(({ default: net }) => {
      const sock = net.connect(proxyPort, '127.0.0.1', () => {
        sock.write('GET // HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n');
      });
      let out = '';
      sock.on('data', (c) => { out += c.toString('utf8'); });
      sock.on('end', () => resolve(out));
    });
  });
  assert.match(raw400, /^HTTP\/1\.1 400 /);
  assert.equal((await fetch(`http://127.0.0.1:${proxyPort}/healthz`)).status, 200);

  // 4. Command guardrail fails CLOSED on invalid regex, drops ?, and blocks >1024-char lines.
  const badPol = compileCommandPolicy({ role: 'ro', allow: '(?i)^show' });
  assert.equal(badPol.invalid, true);
  assert.equal(evaluateCommandPolicy('show version', badPol).allowed, false);
  const goodPol = compileCommandPolicy({ role: 'ro', allow: '^show\\b' });
  const st = { buf: '', inEsc: false, escKind: '', prevCr: false, overflow: false, warnedLineEdit: false };
  const qBypass = filterPolicyInput('relo?ad\r', st, goodPol);
  assert.equal(qBypass.droppedControl, true);
  assert.equal(qBypass.actions.some((a) => a.type === 'blocked' && a.command === 'reload'), true);
  const longLine = filterPolicyInput('show ' + 'a'.repeat(1100) + '\r', st, goodPol);
  assert.equal(longLine.actions.some((a) => a.type === 'blocked' && /1024/.test(a.reason)), true);

  // 5. Global bulk concurrency semaphore caps parallel execs across multiple concurrent jobs.
  let activeExecs = 0;
  let peakExecs = 0;
  const mgr = createBulkJobManager({
    maxConcurrent: 3,
    execFn: async () => {
      activeExecs += 1;
      peakExecs = Math.max(peakExecs, activeExecs);
      await new Promise((r) => setTimeout(r, 25));
      activeExecs -= 1;
      return { ok: true, exit_code: 0, stdout: 'ok', stderr: '', duration_ms: 25 };
    },
  });
  const targets5 = Array.from({ length: 5 }, (_, i) => ({ device_id: i + 1, hostname: `sw${i}`, host: '10.0.0.1', port: 22 }));
  const jobs = [1, 2, 3, 4].map(() => mgr.start({ targets: targets5, command: 'show ver', concurrency: 3 }));
  await new Promise((resolve) => {
    const iv = setInterval(() => {
      if (jobs.every((j) => mgr.get(j.job_id).status === 'done')) { clearInterval(iv); resolve(); }
    }, 20);
  });
  assert.ok(peakExecs <= 3, `expected peak global bulk concurrency <= 3, got ${peakExecs}`);

  // 6. Bulk shell mode reports CLI errors (% Invalid input) as ok=false and mid-command disconnect as ok=false.
  const badShellRes = await execSshCommand({
    host: '127.0.0.1', port: sshPort, username: 'admin', password: 'ok', command: 'badcmd', mode: 'shell', timeoutMs: 5000,
  }, { hostKeys: new HostKeyStore({ auditDir: tmpDir }) });
  assert.equal(badShellRes.ok, false);
  assert.equal(badShellRes.status, 'error');

  const dropRes = await execSshCommand({
    host: '127.0.0.1', port: sshPort, username: 'admin', password: 'ok', command: 'dropme', mode: 'shell', timeoutMs: 5000,
  }, { hostKeys: new HostKeyStore({ auditDir: tmpDir }) });
  assert.equal(dropRes.ok, false);
  assert.equal(dropRes.status, 'disconnected');

  // 7. Secret redaction scrubs SNMP communities & secrets in transcripts.
  const red = redactSecrets('snmp-server community MyPrivComm RW\nenable secret 5 $1$xyz\nAuthorization: Bearer tok12345');
  assert.ok(!red.includes('MyPrivComm') && !red.includes('$1$xyz') && !red.includes('tok12345') && red.includes('[REDACTED]'));
});

test('v0.25.0: shared webssh-terminal.js handles Ctrl-C on cancel, compact host-key badge, and safe paste guard', async () => {
  const vm = await import('node:vm');
  const termSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-terminal.js'), 'utf8');
  let confirmResult = false;
  const confirmCalls = [];
  const ctx = {
    window: {},
    document: { addEventListener() {} },
    confirm: (msg) => {
      confirmCalls.push(msg);
      return confirmResult;
    },
  };
  ctx.window.confirm = ctx.confirm;
  vm.runInNewContext(termSrc, ctx);
  const T = ctx.window.WebSshTerminal;
  assert.ok(T && typeof T.handleTerminalData === 'function');

  // Cancelling a destructive command sends Ctrl-C (\x03) to clear the remote line.
  const sent = [];
  const session = { cmdBuf: '' };
  for (const ch of 'reload') {
    T.handleTerminalData(ch, { session, dangerGuard: true, targetLabel: 'core01', sendData: (d) => sent.push(d) });
  }
  confirmResult = false;
  const resCancel = T.handleTerminalData('\r', { session, dangerGuard: true, targetLabel: 'core01', sendData: (d) => sent.push(d) });
  assert.equal(resCancel, false);
  assert.equal(sent[sent.length - 1], '\x03');
  assert.equal(session.cmdBuf, '');

  // Approving a destructive command forwards Enter (\r) and invokes onCommand.
  const recorded = [];
  for (const ch of 'reload') {
    T.handleTerminalData(ch, { session, dangerGuard: true, targetLabel: 'core01', sendData: () => {} });
  }
  confirmResult = true;
  let sentAfterOk = '';
  const resOk = T.handleTerminalData('\r', {
    session,
    dangerGuard: true,
    targetLabel: 'core01',
    sendData: (d) => { sentAfterOk = d; },
    onCommand: (c) => recorded.push(c),
  });
  assert.equal(resOk, true);
  assert.equal(sentAfterOk, '\r');
  assert.deepEqual(recorded, ['reload']);

  // Compact host-key badges omit inline hash noise and expose full SHA256 fingerprint in title.
  const verifiedBadge = T.formatHostKeyBadge('verified', 'SHA256:abcdef1234567890');
  assert.equal(verifiedBadge.text, '✓ Verified');
  assert.ok(verifiedBadge.title.includes('SHA256:abcdef1234567890'));
  assert.equal(verifiedBadge.cls, 'label label-success');
  const unknownBadge = T.formatHostKeyBadge('unknown', 'SHA256:newfp');
  assert.equal(unknownBadge.text, '⚠ Unverified key');
  assert.ok(unknownBadge.title.includes('SHA256:newfp'));
  const changedBadge = T.formatHostKeyBadge('changed', 'SHA256:changedfp');
  assert.equal(changedBadge.text, '⚠ Key changed');

  // Safe paste guard prompts on destructive or multi-line (>5 lines) pastes.
  confirmCalls.length = 0;
  confirmResult = false;
  assert.equal(T.confirmSafePaste('show version', true), true);
  assert.equal(confirmCalls.length, 0);
  assert.equal(T.confirmSafePaste('write erase\n', true), false);
  assert.equal(confirmCalls.length, 1);
  assert.equal(T.confirmSafePaste('l1\nl2\nl3\nl4\nl5\nl6', false), false);
  assert.equal(confirmCalls.length, 2);
});

test('v0.26.0: rejected WS malformed frame survival, command chaining, bulk strict hostkey/policy/slow shell/canary, and collab no-password logging', async (t) => {
  // 1. Command chaining & substitution blocked under allow policy.
  const allowPol = compileCommandPolicy({ role: 'readonly', allow: '^(show|ping)\\b' });
  assert.equal(evaluateCommandPolicy('show version', allowPol).allowed, true);
  assert.equal(evaluateCommandPolicy('show clock ; reload', allowPol).allowed, false);
  assert.equal(evaluateCommandPolicy('show version && reboot', allowPol).allowed, false);
  assert.equal(evaluateCommandPolicy('show version || reload', allowPol).allowed, false);
  assert.equal(evaluateCommandPolicy('show $(reload)', allowPol).allowed, false);
  assert.equal(evaluateCommandPolicy('show `reload`', allowPol).allowed, false);

  // 2. Bulk first-device canary aborts remaining devices on auth failure (prevents TACACS+ lockout).
  let canaryCalls = 0;
  const canaryMgr = createBulkJobManager({
    maxConcurrent: 4,
    execFn: async () => {
      canaryCalls += 1;
      return { ok: false, authenticated: false, auth_failed: true, exit_code: null, stdout: '', stderr: 'All configured authentication methods failed', duration_ms: 15 };
    },
  });
  const canaryJob = canaryMgr.start({
    uid: 1, actor: 'admin', username: 'netops', command: 'show version', reason: 'CHG-500',
    targets: [
      { device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 },
      { device_id: 2, hostname: 'sw2', host: '10.0.0.2', port: 22 },
      { device_id: 3, hostname: 'sw3', host: '10.0.0.3', port: 22 },
    ],
  });
  await new Promise((resolve) => {
    const iv = setInterval(() => {
      const st = canaryMgr.get(canaryJob.job_id);
      if (st && st.status !== 'running') { clearInterval(iv); resolve(); }
    }, 20);
  });
  const canaryDone = canaryMgr.get(canaryJob.job_id);
  assert.equal(canaryCalls, 1, 'canary must stop after first device auth failure');
  assert.equal(canaryDone.status, 'aborted');
  assert.match(canaryDone.aborted_reason || '', /authentication failure on canary device/i);
  assert.equal(canaryDone.results.length, 3);
  assert.equal(canaryDone.results[1].status, 'aborted');
  assert.equal(canaryDone.results[1].skipped, true);

  // 3. Setup mock SSH server (tracks auth attempts, supports slow 1.5s shell output, and non-echoed enable password).
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let authAttempts = 0;
  const sshServer = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      authAttempts += 1;
      ctx.accept();
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          let awaitingEnablePw = false;
          let lineBuf = '';
          sh.write('CoreSW# ');
          sh.on('data', (d) => {
            const chunk = d.toString('utf8');
            if (chunk.includes('slowping')) {
              sh.write('Sending 2 ICMP Echos...\r\n');
              setTimeout(() => {
                sh.write('Success rate is 100 percent (2/2)\r\nCoreSW# ');
              }, 1500);
              return;
            }
            for (const ch of chunk) {
              if (ch === '\r' || ch === '\n') {
                const cmd = lineBuf.trim();
                lineBuf = '';
                if (awaitingEnablePw) {
                  awaitingEnablePw = false;
                  sh.write('\r\nCoreSW# ');
                } else if (cmd === 'enable') {
                  awaitingEnablePw = true;
                  sh.write('\r\nPassword: ');
                } else {
                  sh.write('\r\nCoreSW# ');
                }
              } else {
                lineBuf += ch;
                if (!awaitingEnablePw) sh.write(ch);
              }
            }
          });
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v26-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  const { httpServer } = createProxyServer({
    secret: SECRET, auditDir: tmpDir, recordTranscripts: true, hostKeys: hk, strictHostKey: false, allowShareRw: true,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(async () => {
    await new Promise((resolve) => httpServer.close(resolve));
    await new Promise((resolve) => sshServer.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 4. Malformed WS frame on rejected watch socket must NOT crash proxy.
  const net = await import('node:net');
  const now = Math.floor(Date.now() / 1000);
  const badWatchTok = signTicket({
    typ: 'watch', mode: 'watch', jti: 'jti-badwatch-v26-1', uid: 1, user: 'admin',
    watch_session_id: '00000000-0000-4000-8000-000000000000',
    iat: now, exp: now + 30,
  }, SECRET);
  await new Promise((resolve) => {
    const sock = net.connect(proxyPort, '127.0.0.1', () => {
      const wsKey = crypto.randomBytes(16).toString('base64');
      sock.write(
        `GET /plugin/webssh/ws?ticket=${encodeURIComponent(badWatchTok)} HTTP/1.1\r\n` +
        'Host: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${wsKey}\r\nSec-WebSocket-Version: 13\r\n\r\n`
      );
      sock.write(Buffer.from([0xff, 0x80, 0x00, 0x00, 0x00, 0x00]));
      setTimeout(() => { sock.destroy(); resolve(); }, 100);
    });
    sock.on('error', () => resolve());
  });
  assert.equal((await fetch(`http://127.0.0.1:${proxyPort}/healthz`)).status, 200, 'proxy must survive malformed WS frame on rejected socket');

  // 5. Bulk execSshCommand refuses unknown host key BEFORE sending credentials when allowTofu is not true.
  const beforeAuth = authAttempts;
  const untrustedBulk = await execSshCommand({
    host: '127.0.0.1', port: sshPort, username: 'admin', password: 'secret', command: 'show version',
  }, { hostKeys: new HostKeyStore({ auditDir: tmpDir }) });
  assert.equal(untrustedBulk.ok, false);
  assert.match(untrustedBulk.stderr || '', /Host key/i);
  assert.equal(authAttempts, beforeAuth, 'Bulk must abort unknown host key before sending credentials');

  // 6. Bulk execSshCommand enforces cmd_policy before connecting.
  const policyBlockedBulk = await execSshCommand({
    host: '127.0.0.1', port: sshPort, username: 'admin', password: 'secret', allowTofu: true,
    command: 'show clock ; reload', cmd_policy: { role: 'readonly', allow: '^show\\b' },
  }, { hostKeys: new HostKeyStore({ auditDir: tmpDir }) });
  assert.equal(policyBlockedBulk.ok, false);
  assert.match(policyBlockedBulk.stderr || '', /policy/i);

  // 7. Bulk shell mode survives 1.5s mid-output pause (slow ping/show tech) and records reason in audit.jsonl.
  const slowJob = await (await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Secret': SECRET },
    body: JSON.stringify({
      username: 'admin', password: 'secret', allowTofu: true,
      mode: 'shell', command: 'slowping', timeoutMs: 8000, actor: 'admin', uid: 1, reason: 'CHG-2601',
      targets: [{ device_id: 1, hostname: 'coresw', host: '127.0.0.1', port: sshPort }],
    }),
  })).json();
  let slowShellRes = null;
  await waitForCondition(async () => {
    const j = await (await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs/${slowJob.job_id}`, {
      headers: { 'X-WebSSH-Secret': SECRET },
    })).json();
    if (j.status !== 'running' && j.results?.length) { slowShellRes = j.results[0]; return true; }
    return false;
  }, 8000, 25, 'slow shell bulk job');
  assert.equal(slowShellRes.ok, true);
  assert.match(slowShellRes.stdout, /Success rate is 100 percent/, 'slow shell command must not truncate at 1.2s');
  const bulkAudit = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(bulkAudit.some((r) => r.event === 'bulk_exec' && r.reason === 'CHG-2601'), 'bulk_exec audit must include reason');

  // 8. RW collaborator non-echoed enable password must NEVER appear in .log or .cast transcripts.
  const ownerTok = signTicket({
    typ: 'ssh', jti: 'jti-owner-v26-1', uid: 1, user: 'paul', device_id: 5,
    hostname: 'coresw', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ownerWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(ownerTok)}`);
  let ownerSid = '';
  await new Promise((resolve) => {
    ownerWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') {
        ownerSid = m.session_id;
        ownerWs.send(JSON.stringify({ type: 'auth', username: 'admin', password: 'secret', cols: 80, rows: 24 }));
      } else if (m.type === 'connected') {
        resolve();
      }
    });
  });

  const collabTok = signTicket({
    typ: 'collab', mode: 'collab', jti: 'jti-collab-v26-1', uid: 2, user: 'alice',
    collab_session_id: ownerSid, access: 'rw',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const collabWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(collabTok)}`);
  const collabJoined = new Promise((resolve) => {
    collabWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'collab_joined') resolve();
    });
  });
  ownerWs.on('message', (raw) => {
    const m = JSON.parse(raw.toString('utf8'));
    if (m.type === 'collab_request') {
      ownerWs.send(JSON.stringify({ type: 'collab_decision', req_id: m.req_id, approve: true }));
    }
  });
  await collabJoined;
  collabWs.send(JSON.stringify({ type: 'input', data: 'enable\r' }));
  await new Promise((r) => setTimeout(r, 80));
  collabWs.send(JSON.stringify({ type: 'input', data: 'SuperSecretEnablePass99!\r' }));
  await new Promise((r) => setTimeout(r, 120));
  collabWs.close();
  ownerWs.close();
  await new Promise((r) => setTimeout(r, 120));

  const txLog = fs.readFileSync(path.join(tmpDir, 'transcripts', `${ownerSid}.log`), 'utf8');
  const txCast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${ownerSid}.cast`), 'utf8');
  assert.ok(!txLog.includes('SuperSecretEnablePass99!'), 'non-echoed RW collaborator password must never appear in .log');
  assert.ok(!txCast.includes('SuperSecretEnablePass99!'), 'non-echoed RW collaborator password must never appear in .cast');
});

test('v0.28.0 Item 1: proxy evaluateCommandPolicy blocks control chars, ?, separators, and evaluates per line', () => {
  const allowPol = compileCommandPolicy({ role: 'ro', allow: '^show\\b' });
  const denyPol = compileCommandPolicy({ role: 'op', deny: '\\breload\\b' });
  for (const bad of [
    'show x\rreload',
    'show x\x15reload',
    'show x; reload',
    'show x & reload',
    'show x || reload',
    'show ?????\x7f\x7f\x7f\x7f\x7freload',
    'show `id`',
    'show $(id)',
    'show version\r\nreload',
  ]) {
    assert.equal(evaluateCommandPolicy(bad, allowPol).allowed, false, `expected blocked: ${JSON.stringify(bad)}`);
  }
  assert.equal(evaluateCommandPolicy('relo?ad', denyPol).allowed, false);
  assert.equal(evaluateCommandPolicy('show version', allowPol).allowed, true);
  assert.equal(evaluateCommandPolicy('show run | include x', allowPol).allowed, true);
  assert.equal(evaluateCommandPolicy('show version\r\nshow clock', allowPol).allowed, true);
});

test('v0.28.0 Item 5: scanHostKeys enforces strictHostKey and never sends jump password to unknown jump host', async (t) => {
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const jumpPasswordsSeen = [];
  const fakeJump = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') {
        jumpPasswordsSeen.push(ctx.password);
        return ctx.accept();
      }
      ctx.reject(['password']);
    });
  });
  await new Promise((r) => fakeJump.listen(0, '127.0.0.1', r));
  const jumpPort = fakeJump.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i5-'));
  const hkStore = new HostKeyStore({ auditDir: tmpDir });
  const { httpServer } = createProxyServer({
    secret: SECRET, auditDir: tmpDir, recordTranscripts: false, hostKeys: hkStore, strictHostKey: true,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    fakeJump.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const scanResp = await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({
      host: '127.0.0.1', port: 22,
      jump: { host: '127.0.0.1', port: jumpPort },
      jumpAuth: { username: 'bastion', password: 'NEVER_LEAK_JUMP_PW' },
    }),
  });
  assert.equal(scanResp.ok, false, 'scan through unknown jump host must fail in strict mode');
  assert.deepEqual(jumpPasswordsSeen, [], 'unknown jump host must receive NO password in strict mode');
});

test('v0.28.0 Item 6: execSshCommand distinguishes disconnected, signal, and normal close without exit status', async (t) => {
  const { execSshCommand } = await import('../src/ssh-bridge.js');
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const fakeSsh = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const sess = accept();
        sess.on('exec', (acceptExec, _rej, info) => {
          const ch = acceptExec();
          if (info.command === 'drop-mid') {
            ch.write('partial');
            setTimeout(() => { client.end(); }, 30);
          } else if (info.command === 'sig-kill') {
            ch.write('dying');
            ch.exit('KILL');
            ch.end();
          } else if (info.command === 'no-exit-code') {
            ch.write('normal-output');
            ch.eof();
            ch.close();
          }
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i6-'));
  const hkStore = new HostKeyStore({ auditDir: tmpDir });
  const fps = await scanHostKeys({ host: '127.0.0.1', port: sshPort, timeoutMs: 3000 }, {});
  hkStore.seedFingerprints('127.0.0.1', sshPort, fps, '', 'admin');
  t.after(() => {
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const dropRes = await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'ops', password: 'pw', command: 'drop-mid', mode: 'exec' }, { secret: SECRET, hostKeys: hkStore, strictHostKey: true });
  assert.equal(dropRes.ok, false);
  assert.equal(dropRes.status, 'disconnected');
  assert.equal(dropRes.exit_code, null);

  const sigRes = await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'ops', password: 'pw', command: 'sig-kill', mode: 'exec' }, { secret: SECRET, hostKeys: hkStore, strictHostKey: true });
  assert.equal(sigRes.ok, false);
  assert.equal(sigRes.status, 'signal');
  assert.equal(sigRes.exit_code, null);

  const noExitRes = await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'ops', password: 'pw', command: 'no-exit-code', mode: 'exec' }, { secret: SECRET, hostKeys: hkStore, strictHostKey: true });
  assert.equal(noExitRes.ok, true);
  assert.equal(noExitRes.status, 'unknown');
  assert.equal(noExitRes.exit_code, null);
});

test('v0.28.0 Item 7: bulk-jobs.js records reason and break_glass in audit log', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i7-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const bgAudit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: false });
  const bgMgr = createBulkJobManager({
    execFn: async () => ({ ok: true, status: 'ok', exit_code: 0, stdout: 'ok', stderr: '', duration_ms: 5 }),
    audit: bgAudit,
  });
  const bgJob = bgMgr.start({
    uid: 1, actor: 'admin', username: 'ops', command: 'show ver', reason: '[BULK BREAK-GLASS] INC-10', break_glass: true,
    targets: [{ device_id: 20, hostname: 'core01', host: '10.0.0.1', port: 22 }],
  });
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(bgMgr.get(bgJob.job_id).status, 'done');
  const auditRows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(auditRows.some((r) => r.event === 'bulk_exec' && r.reason === '[BULK BREAK-GLASS] INC-10' && r.break_glass === true));
});

test('v0.28.0 Item 9: line-buffered secret redaction scrubs chunk-split secrets and matches shared fixture', async (t) => {
  const fixture = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '../../tests/fixtures/secret-redaction.json'), 'utf8'));
  for (const tc of fixture) {
    assert.equal(redactSecrets(tc.input), tc.expected, `Node redact mismatch [${tc.name}]`);
  }
  const redDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i9-'));
  t.after(() => fs.rmSync(redDir, { recursive: true, force: true }));
  const redAudit = new AuditLogger({ auditDir: redDir, recordTranscripts: true, redactSecrets: true });
  const sid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
  const tx = redAudit.createTranscript(sid, {
    user: 'ops', hostname: 'rtr1', host: '10.0.0.1', port: 22, started_at: new Date().toISOString(),
  });
  tx.write('\x1b[32msnmp-server community s3c');
  tx.write('ret RO\x1b[0m\n');
  tx.write('/ppp secret add name=bob password=unflushed_pw');
  tx.close();
  await new Promise((r) => setTimeout(r, 80));
  const redLog = fs.readFileSync(path.join(redDir, 'transcripts', `${sid}.log`), 'utf8');
  const redCast = fs.readFileSync(path.join(redDir, 'transcripts', `${sid}.cast`), 'utf8');
  assert.ok(!redLog.includes('s3c') && !redLog.includes('ret RO') && redLog.includes('snmp-server community [REDACTED] RO'));
  assert.ok(!redLog.includes('unflushed_pw') && redLog.includes('password=[REDACTED]'));
  assert.ok(!redCast.includes('s3c') && !redCast.includes('unflushed_pw') && redCast.includes('[REDACTED]'));
});

test('v0.28.0 Item 10: unsealKey falls back to WEBSSH_SECRET_PREVIOUS', () => {
  const prevSec = 'prev-secret-0123456789abcdef01234567';
  const curSec = 'curr-secret-fedcba987654321098765432';
  const jti = 'jti-unseal-prev-1';
  const derivedPrev = crypto.createHmac('sha256', prevSec).update('webssh-sealed-key-v1').digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', derivedPrev, iv);
  cipher.setAAD(Buffer.from(jti, 'utf8'));
  const ct = Buffer.concat([cipher.update('rotated-private-key', 'utf8'), cipher.final()]);
  const sealedPrev = `${iv.toString('base64url')}.${cipher.getAuthTag().toString('base64url')}.${ct.toString('base64url')}`;
  assert.equal(unsealKey(sealedPrev, curSec, jti, prevSec), 'rotated-private-key');
});

test('v0.28.0 Item 14: detectShellCliError catches RouterOS errors and avoids show log false positives', async () => {
  const { detectShellCliError } = await import('../src/ssh-bridge.js');
  assert.equal(detectShellCliError('bad command name x (line 1 column 1)', 'x'), true);
  assert.equal(detectShellCliError('[admin@MT] > x\nbad command name x (line 1 column 1)', 'x'), true);
  assert.equal(detectShellCliError('show foo\nexpected end of command (line 1 column 6)', 'show foo'), true);
  assert.equal(detectShellCliError('bad\nsyntax error (line 1 column 1)', 'bad'), true);
  assert.equal(detectShellCliError('show log\nDec 28 10:00:01 sw1 sshd: Permission denied for user bob\nDec 28 10:00:02 sw1 link up', 'show log'), false);
  const manyLogLines = ['show log', 'line1', 'line2', 'line3', 'line4', 'line5', 'line6', 'Permission denied'].join('\n');
  assert.equal(detectShellCliError(manyLogLines, 'show log'), false);
});

test('v0.28.0 Item 15: webssh-terminal.js buffers pasted text without newline and avoids double prompts in Workspace', async () => {
  const vm = await import('node:vm');
  const termSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-terminal.js'), 'utf8');
  let promptCount = 0;
  let confirmAns = false;
  const ctx = {
    window: {},
    document: { addEventListener() {} },
    confirm: () => { promptCount += 1; return confirmAns; },
  };
  ctx.window.confirm = ctx.confirm;
  vm.runInNewContext(termSrc, ctx);
  const T = ctx.window.WebSshTerminal;

  // Paste "reload" without newline then Enter prompts once and sends Ctrl-C on cancel.
  const sent = [];
  const s1 = { cmdBuf: '' };
  T.handleTerminalData('reload', { session: s1, dangerGuard: true, targetLabel: 'sw1', sendData: (d) => sent.push(d) });
  T.handleTerminalData('\r', { session: s1, dangerGuard: true, targetLabel: 'sw1', sendData: (d) => sent.push(d) });
  assert.equal(promptCount, 1);
  assert.equal(sent[sent.length - 1], '\x03');

  // Bracketed paste without newline + arrow escape ignored.
  promptCount = 0;
  const s2 = { cmdBuf: '' };
  T.handleTerminalData('\x1b[200~relo\x1b[Aad\x1b[201~', { session: s2, dangerGuard: true, targetLabel: 'sw1', sendData: () => {} });
  T.handleTerminalData('\r', { session: s2, dangerGuard: true, targetLabel: 'sw1', sendData: () => {} });
  assert.equal(promptCount, 1);

  // Workspace paste dedup across CRLF/LF/CR normalization: confirming once never prompts twice.
  promptCount = 0;
  confirmAns = true;
  const s3 = { cmdBuf: '' };
  assert.equal(T.confirmSafePaste('reload\r\n', true, s3), true);
  T.handleTerminalData('\x1b[200~reload\r\x1b[201~', { session: s3, dangerGuard: true, targetLabel: 'sw1', sendData: () => {} });
  assert.equal(promptCount, 1);
});

test('v0.28.0 Item 16: HostKeyStore.rejectPending marks rejected unknown key as rejected and strict mode still refuses it', (t) => {
  const hkDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i16-'));
  t.after(() => fs.rmSync(hkDir, { recursive: true, force: true }));
  const hk = new HostKeyStore({ auditDir: hkDir });
  assert.equal(hk.verify('10.9.9.9', 22, Buffer.from('unknown-key'), false, '', true).status, 'unknown');
  const rej = hk.rejectPending('10.9.9.9:22', 'secadmin');
  assert.equal(rej.status, 'rejected');
  assert.equal(rej.fingerprint, '');
  const listed = hk.listAll().find((k) => k.key === '10.9.9.9:22');
  assert.equal(listed.status, 'rejected');
  assert.equal(hk.verify('10.9.9.9', 22, Buffer.from('unknown-key'), false, '', true).status, 'rejected');
});

test('v0.28.0 Item 17: proxy server close() tears down live WebSockets and sessions without lingering handles', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i17-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const { httpServer, activeSessions } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;

  // Open a live WS session (which arms the 30s authTimer) and do NOT close the client WS manually.
  const tok = signTicket({
    typ: 'ssh', jti: 'jti-item17-clean-1', uid: 1, user: 'admin', device_id: 1,
    hostname: 'sw1', host: '127.0.0.1', port: 22,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
  ws.on('error', () => {});
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      if (JSON.parse(raw.toString('utf8')).type === 'ready') resolve();
    });
  });
  assert.equal(activeSessions.size, 1);

  // Closing httpServer must synchronously terminate sessions/WS clients and invoke the close callback promptly.
  const closedPromptly = await Promise.race([
    new Promise((resolve) => { httpServer.close(() => resolve(true)); }),
    new Promise((resolve) => { setTimeout(() => resolve(false), 1500).unref(); }),
  ]);
  ws.terminate();
  assert.equal(closedPromptly, true, 'httpServer.close() must complete promptly even with open WS sessions');
  assert.equal(activeSessions.size, 0, 'all active sessions and their timers must be cleared on server close');
});

test('v0.28.1 Item 1: isSecretPrompt & handleTerminalData skip onCommand/danger-guard at secret prompts and never persist history to localStorage', async () => {
  const vm = await import('node:vm');
  const termSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-terminal.js'), 'utf8');
  const wsBlade = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/views/workspace/index.blade.php'), 'utf8');

  let confirmCalls = 0;
  const ctx = {
    window: {},
    document: { addEventListener() {} },
    confirm: () => { confirmCalls += 1; return false; },
  };
  ctx.window.confirm = ctx.confirm;
  vm.runInNewContext(termSrc, ctx);
  const T = ctx.window.WebSshTerminal;

  assert.equal(typeof T.isSecretPrompt, 'function', 'isSecretPrompt helper must be exported');
  assert.equal(T.isSecretPrompt('Password: '), true);
  assert.equal(T.isSecretPrompt('\x1b[33m[sudo] password for alice: \x1b[0m'), true);
  assert.equal(T.isSecretPrompt('Enter passphrase for key: '), true);
  assert.equal(T.isSecretPrompt('PIN:'), true);
  assert.equal(T.isSecretPrompt('Enter OTP: '), true);
  assert.equal(T.isSecretPrompt('Token: '), true);
  assert.equal(T.isSecretPrompt('Verification code: '), true);
  assert.equal(T.isSecretPrompt('Password: \r\n'), false);
  assert.equal(T.isSecretPrompt('sw# '), false);

  // Typing "S3cret" (and even "reload") at "Password: " must NOT call onCommand, must NOT buffer danger guard, and must NOT trigger confirm.
  const recorded = [];
  const s = { cmdBuf: '', lastOutputLine: T.updateOutputTail('', 'enable\r\nPassword: ') };
  for (const ch of 'S3cret') {
    T.handleTerminalData(ch, { session: s, dangerGuard: true, targetLabel: 'sw1', onCommand: (c) => recorded.push(c), sendData: () => {} });
  }
  T.handleTerminalData('\r', { session: s, dangerGuard: true, targetLabel: 'sw1', onCommand: (c) => recorded.push(c), sendData: () => {} });
  assert.deepEqual(recorded, [], 'password typed at Password: prompt must never reach onCommand');
  assert.equal(s.cmdBuf, '');

  // Password containing "reload" at secret prompt must NOT trigger danger confirm.
  s.lastOutputLine = T.updateOutputTail('', 'Password: ');
  for (const ch of 'reload') {
    T.handleTerminalData(ch, { session: s, dangerGuard: true, targetLabel: 'sw1', onCommand: (c) => recorded.push(c), sendData: () => {} });
  }
  T.handleTerminalData('\r', { session: s, dangerGuard: true, targetLabel: 'sw1', onCommand: (c) => recorded.push(c), sendData: () => {} });
  assert.equal(confirmCalls, 0, 'danger guard must not prompt while at a secret prompt');
  assert.deepEqual(recorded, []);

  // Broadcast mode: if ANY target session is at a secret prompt, skip onCommand.
  const sNormal = { cmdBuf: '', lastOutputLine: T.updateOutputTail('', 'sw1# ') };
  const sSecret = { cmdBuf: '', lastOutputLine: T.updateOutputTail('', 'Password: ') };
  for (const ch of 'MyBcastPass') {
    T.handleTerminalData(ch, {
      session: sNormal,
      dangerGuard: true,
      isSecretPrompt: () => [sNormal, sSecret].some((x) => T.isSecretPrompt(x.lastOutputLine)),
      onCommand: (c) => recorded.push(c),
      sendData: () => {},
    });
  }
  T.handleTerminalData('\r', {
    session: sNormal,
    dangerGuard: true,
    isSecretPrompt: () => [sNormal, sSecret].some((x) => T.isSecretPrompt(x.lastOutputLine)),
    onCommand: (c) => recorded.push(c),
    sendData: () => {},
  });
  assert.deepEqual(recorded, [], 'broadcast input when any target is at secret prompt must skip history');

  // After normal prompt "sw# ", "show version" still reaches onCommand.
  s.lastOutputLine = T.updateOutputTail(s.lastOutputLine, '\r\nsw# ');
  for (const ch of 'show version') {
    T.handleTerminalData(ch, { session: s, dangerGuard: true, targetLabel: 'sw1', onCommand: (c) => recorded.push(c), sendData: () => {} });
  }
  T.handleTerminalData('\r', { session: s, dangerGuard: true, targetLabel: 'sw1', onCommand: (c) => recorded.push(c), sendData: () => {} });
  assert.deepEqual(recorded, ['show version']);

  // Execute Workspace command-history script behavior in a sandboxed VM with mock localStorage:
  // must delete pre-existing webssh_cmd_history on load and never write command history to localStorage.
  const lsData = new Map([['webssh_cmd_history', '["old_leaked_pw"]']]);
  let lsSetCalls = 0;
  const mockLs = {
    getItem: (k) => (lsData.has(k) ? lsData.get(k) : null),
    setItem: (k, v) => { lsSetCalls += 1; lsData.set(k, String(v)); },
    removeItem: (k) => { lsData.delete(k); },
  };
  const histBlockMatch = wsBlade.match(/let cmdHistory = \[\];[\s\S]*?function recordCommandHistory\(cmd\) \{[\s\S]*?\n\s{4}\}/);
  assert.ok(histBlockMatch, 'expected cmdHistory block in workspace view');
  const histCtx = { localStorage: mockLs };
  vm.runInNewContext(`${histBlockMatch[0]}; this._rec = recordCommandHistory; this._hist = () => cmdHistory;`, histCtx);
  assert.equal(lsData.has('webssh_cmd_history'), false, 'existing webssh_cmd_history key must be deleted on page load');
  histCtx._rec('show version');
  assert.equal(lsSetCalls, 0, 'recordCommandHistory must keep history in memory only and never write to localStorage');
  assert.deepEqual(Array.from(histCtx._hist()), ['show version']);
});

test('v0.28.1 Item 2: proxy passes secret-prompt password unfiltered, never logs/records/echoes it, and resumes filtering after first Enter', async (t) => {
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const receivedLines = [];
  const fakeSsh = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          let awaitingPw = false;
          let lineBuf = '';
          sh.write('sw> ');
          sh.on('data', (chunk) => {
            for (const ch of chunk.toString('utf8')) {
              if (ch === '\r' || ch === '\n') {
                const line = lineBuf;
                lineBuf = '';
                if (line) receivedLines.push(line);
                if (awaitingPw) {
                  awaitingPw = false;
                  sh.write('\r\nsw# ');
                } else if (line.trim() === 'enable') {
                  awaitingPw = true;
                  sh.write('\r\nPassword: ');
                } else {
                  sh.write('\r\nsw# ');
                }
              } else {
                lineBuf += ch;
                if (!awaitingPw) sh.write(ch);
              }
            }
          });
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i2-'));
  const { httpServer } = createProxyServer({
    secret: SECRET, auditDir: tmpDir, recordTranscripts: true, strictHostKey: false, allowShareRw: true,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const tok = signTicket({
    typ: 'ssh', jti: 'jti-item2-pw-1', uid: 1, user: 'ops', device_id: 1, hostname: 'sw1',
    host: '127.0.0.1', port: sshPort,
    cmd_policy: { role: 'operator', deny: '\\breload\\b' },
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
  let sid = '';
  const wsOutputs = [];
  await new Promise((resolve) => {
    let stage = 0;
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') {
        sid = m.session_id;
        ws.send(JSON.stringify({ type: 'auth', username: 'ops', password: 'pw' }));
      } else if (m.type === 'output') {
        wsOutputs.push(m.data);
        const joined = wsOutputs.join('');
        if (stage === 0 && joined.includes('sw> ')) {
          stage = 1;
          ws.send(JSON.stringify({ type: 'input', data: 'enable\r' }));
        } else if (stage === 1 && joined.includes('Password: ')) {
          stage = 2;
          // Paste password with special chars AND a following forbidden command after the first newline!
          ws.send(JSON.stringify({ type: 'input', data: 'S3cr&t;Pw?\nreload\n' }));
          resolve();
        }
      }
    });
  });
  await until(() => /Command blocked/i.test(wsOutputs.join('')) || receivedLines.includes('reload'), 'verdict on reload');
  ws.close();
  await until(() => fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').includes('"session_end"'), 'session end');

  assert.ok(receivedLines.includes('S3cr&t;Pw?'), `device must receive password intact, got: ${JSON.stringify(receivedLines)}`);
  assert.ok(!receivedLines.includes('reload'), 'command pasted after first Enter at password prompt must be blocked');
  const allWsOut = wsOutputs.join('');
  assert.ok(!allWsOut.includes('S3cr&t;Pw?'), 'password must never appear in WS output');
  assert.match(allWsOut, /Command blocked/i, 'reload after password must be blocked');

  const auditText = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8');
  const txLog = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
  const txCast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8');
  assert.ok(!auditText.includes('S3cr&t;Pw?'), 'password must never appear in audit.jsonl');
  assert.ok(!txLog.includes('S3cr&t;Pw?'), 'password must never appear in .log transcript');
  assert.ok(!txCast.includes('S3cr&t;Pw?'), 'password must never appear in .cast recording');

  // Verify shared per-SSH-session secret-prompt state also applies to RW collaborators:
  // owner triggers "Password: ", RW collaborator enters "C0llab&Pw;?" and it passes intact without logging, then "reload" is blocked.
  const tok2 = signTicket({
    typ: 'ssh', jti: 'jti-item2-collab-owner', uid: 1, user: 'ops', device_id: 1, hostname: 'sw1',
    host: '127.0.0.1', port: sshPort,
    cmd_policy: { role: 'operator', deny: '\\breload\\b' },
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ownerWs2 = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok2)}`);
  let sid2 = '';
  await new Promise((resolve) => {
    ownerWs2.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') {
        sid2 = m.session_id;
        ownerWs2.send(JSON.stringify({ type: 'auth', username: 'ops', password: 'pw' }));
      } else if (m.type === 'output' && m.data.includes('sw> ')) {
        resolve();
      }
    });
  });
  const collabTok2 = signTicket({
    typ: 'collab', mode: 'collab', jti: 'jti-item2-collab-peer', uid: 2, user: 'alice',
    collab_session_id: sid2, access: 'rw',
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const collabWs2 = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(collabTok2)}`);
  const collabOut = [];
  const joinedP = new Promise((resolve) => {
    collabWs2.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'collab_joined') resolve();
      if (m.type === 'output') collabOut.push(m.data);
    });
  });
  ownerWs2.on('message', (raw) => {
    const m = JSON.parse(raw.toString('utf8'));
    if (m.type === 'collab_request') {
      ownerWs2.send(JSON.stringify({ type: 'collab_decision', req_id: m.req_id, approve: true }));
    }
  });
  await joinedP;
  ownerWs2.send(JSON.stringify({ type: 'input', data: 'enable\r' }));
  await until(() => collabOut.join('').includes('Password: '), 'password prompt');
  collabWs2.send(JSON.stringify({ type: 'input', data: 'C0llab&Pw;?\nreload\n' }));
  await until(() => /Command blocked/i.test(collabOut.join('')) || receivedLines.includes('reload'), 'collaborator verdict');
  collabWs2.terminate();
  ownerWs2.terminate();
  await new Promise((r) => setTimeout(r, 60));

  assert.ok(receivedLines.includes('C0llab&Pw;?'), 'RW collaborator password at shared secret prompt must reach device intact');
  assert.ok(!receivedLines.includes('reload'), 'RW collaborator command after password Enter must still be blocked');
  const auditText2 = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8');
  assert.ok(!auditText2.includes('C0llab&Pw;?'), 'RW collaborator password must never appear in audit.jsonl');
  assert.ok(!collabOut.join('').includes('C0llab&Pw;?'), 'RW collaborator password must never appear in WS output');
});

test('v0.28.1 Item 3: rejected host keys stay refused under strict=false, strict=true, trustNew=true, bulk, and scan while another key works', async (t) => {
  const { execSshCommand } = await import('../src/ssh-bridge.js');
  const hkDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i3-'));
  t.after(() => fs.rmSync(hkDir, { recursive: true, force: true }));
  const store = new HostKeyStore({ auditDir: hkDir });
  const badKey = Buffer.from('rejected-host-key-material');
  const goodKey = Buffer.from('legitimate-other-host-key');

  assert.equal(store.verify('10.8.8.8', 22, badKey, false, '', true).status, 'unknown');
  const rej = store.rejectPending('10.8.8.8:22', 'secadmin');
  assert.equal(rej.status, 'rejected');

  // Rejected key must remain refused under strict=false, strict=true, AND trustNew=true!
  assert.equal(store.verify('10.8.8.8', 22, badKey, false, '', false).status, 'rejected');
  assert.equal(store.verify('10.8.8.8', 22, badKey, false, '', true).status, 'rejected');
  assert.equal(store.verify('10.8.8.8', 22, badKey, true, '', false).status, 'rejected');
  assert.equal(store.verify('10.8.8.8', 22, badKey, true, '', true).status, 'rejected');

  // A different, legitimate key for the same host still follows normal TOFU rules (non-strict).
  const goodRes = store.verify('10.8.8.8', 22, goodKey, false, '', false);
  assert.equal(goodRes.status, 'tofu');
  // Rejected key is STILL rejected even after the legitimate key is trusted!
  assert.equal(store.verify('10.8.8.8', 22, badKey, true, '', false).status, 'rejected');

  // Admin explicitly seeding the previously rejected fingerprint clears the rejection.
  const badFp = HostKeyStore.fingerprint(badKey);
  store.seedFingerprints('10.8.8.8', 22, [badFp], '', 'secadmin');
  assert.equal(store.verify('10.8.8.8', 22, badKey, false, '', true).status, 'verified');

  // Live SSH server: rejected key refuses before sending credentials in non-strict interactive AND bulk.
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let passwordReceived = false;
  const fakeSsh = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password') passwordReceived = true;
      ctx.reject(['password']);
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const fps = await scanHostKeys({ host: '127.0.0.1', port: sshPort, timeoutMs: 3000 }, {});
  assert.ok(fps.length >= 1);

  const liveHk = new HostKeyStore({ auditDir: hkDir });
  // Trigger pending unknown key in strict mode, then reject it.
  await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'u', password: 'p', command: 'id' }, { secret: SECRET, hostKeys: liveHk, strictHostKey: true });
  liveHk.rejectPending(`127.0.0.1:${sshPort}`, 'secadmin');

  // Non-strict bulk with allowTofu=true must still refuse without sending password.
  const bulkRes = await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'u', password: 'NEVER_SEND', command: 'id', allowTofu: true }, { secret: SECRET, hostKeys: liveHk, strictHostKey: false });
  assert.equal(bulkRes.ok, false);
  assert.equal(passwordReceived, false, 'bulk must not send password to rejected host key');

  // Non-strict interactive WS with trustNewHostKey=true must also refuse and emit status:"rejected".
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: hkDir, recordTranscripts: false, hostKeys: liveHk, strictHostKey: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => { httpServer.close(); fakeSsh.close(); });

  const tok = signTicket({
    typ: 'ssh', jti: 'jti-item3-rej-1', uid: 1, user: 'admin', device_id: 1, hostname: 'sw',
    host: '127.0.0.1', port: sshPort, allow_trust_new_hostkey: true,
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const wsEvs = await new Promise((resolve) => {
    const evs = [];
    const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      evs.push(m);
      if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'admin', password: 'NEVER_SEND', trustNewHostKey: true }));
      if (m.type === 'error') { ws.terminate(); resolve(evs); }
    });
  });
  assert.equal(passwordReceived, false, 'interactive WS must not send password to rejected host key');
  assert.ok(wsEvs.some((e) => e.type === 'hostkey' && e.status === 'rejected'), 'proxy must emit hostkey status="rejected"');

  // Verify formatHostKeyBadge handles status "rejected".
  const vm = await import('node:vm');
  const termSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-terminal.js'), 'utf8');
  const ctx = { window: {}, document: { addEventListener() {} } };
  vm.runInNewContext(termSrc, ctx);
  const rejBadge = ctx.window.WebSshTerminal.formatHostKeyBadge('rejected', fps[0], 'Rejected by admin');
  assert.match(rejBadge.text, /rejected/i);
  assert.equal(rejBadge.cls, 'label label-danger');
});

test('v0.28.1 Item 4: bulk canary continues sequentially past down devices until first authenticated device, then fans out in parallel', async () => {
  // Case A: First device down, second device wrong password -> exactly 2 devices contacted, rest aborted.
  const contactedA = [];
  const mgrA = createBulkJobManager({
    maxConcurrent: 5,
    execFn: async (p) => {
      contactedA.push(p.hostname);
      if (p.hostname === 'sw1') {
        return { ok: false, authenticated: false, auth_failed: false, exit_code: null, stdout: '', stderr: 'connect ETIMEDOUT', duration_ms: 20 };
      }
      return { ok: false, authenticated: false, auth_failed: true, exit_code: null, stdout: '', stderr: 'All configured authentication methods failed', duration_ms: 15 };
    },
  });
  const targetsA = ['sw1', 'sw2', 'sw3', 'sw4', 'sw5'].map((h, i) => ({ device_id: i + 1, hostname: h, host: `10.0.0.${i + 1}`, port: 22 }));
  const jobA = mgrA.start({ uid: 1, actor: 'admin', username: 'ops', command: 'show ver', targets: targetsA, concurrency: 5 });
  await new Promise((resolve) => {
    const iv = setInterval(() => {
      if (mgrA.get(jobA.job_id).status !== 'running') { clearInterval(iv); resolve(); }
    }, 15);
  });
  const doneA = mgrA.get(jobA.job_id);
  assert.deepEqual(contactedA, ['sw1', 'sw2'], 'must contact exactly 2 devices when first is down and second fails auth');
  assert.equal(doneA.status, 'aborted');
  assert.equal(doneA.results.filter((r) => r.status === 'aborted').length, 3);

  // Case B: First two devices down, third authenticates -> rest (sw4..sw8) run in parallel!
  let curActive = 0;
  let peakDuringCanary = 0;
  let peakAfterCanary = 0;
  let sawAuthOk = false;
  const mgrB = createBulkJobManager({
    maxConcurrent: 4,
    execFn: async (p) => {
      curActive += 1;
      if (!sawAuthOk) peakDuringCanary = Math.max(peakDuringCanary, curActive);
      else peakAfterCanary = Math.max(peakAfterCanary, curActive);
      await new Promise((r) => setTimeout(r, 35));
      curActive -= 1;
      if (p.hostname === 'sw1' || p.hostname === 'sw2') {
        return { ok: false, authenticated: false, auth_failed: false, exit_code: null, stdout: '', stderr: 'ECONNREFUSED', duration_ms: 35 };
      }
      sawAuthOk = true;
      return { ok: true, authenticated: true, auth_failed: false, exit_code: 0, stdout: 'ok', stderr: '', duration_ms: 35 };
    },
  });
  const targetsB = ['sw1', 'sw2', 'sw3', 'sw4', 'sw5', 'sw6', 'sw7', 'sw8'].map((h, i) => ({ device_id: i + 1, hostname: h, host: `10.0.0.${i + 1}`, port: 22 }));
  const jobB = mgrB.start({ uid: 1, actor: 'admin', username: 'ops', command: 'show ver', targets: targetsB, concurrency: 4 });
  await new Promise((resolve) => {
    const iv = setInterval(() => {
      if (mgrB.get(jobB.job_id).status !== 'running') { clearInterval(iv); resolve(); }
    }, 15);
  });
  const doneB = mgrB.get(jobB.job_id);
  assert.equal(doneB.status, 'done');
  assert.equal(peakDuringCanary, 1, 'canary devices must execute strictly sequentially (concurrency 1)');
  assert.ok(peakAfterCanary >= 2, `remaining devices must run in parallel after auth succeeds (got peak ${peakAfterCanary})`);
});

test('v0.28.1 Item 5: execSshCommand returns explicit authenticated/auth_failed and Permission denied command stderr does not abort bulk job', async (t) => {
  const { execSshCommand } = await import('../src/ssh-bridge.js');
  const bulkMod = await import('../src/bulk-jobs.js');
  assert.equal('isAuthFailureError' in bulkMod, false, 'isAuthFailureError regex helper must be deleted');

  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const fakeSsh = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.password === 'goodpw') return ctx.accept();
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('exec', (acceptExec) => {
          const ch = acceptExec();
          ch.stderr.write('cat: /etc/shadow: Permission denied\n');
          ch.exit(1);
          ch.end();
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  t.after(() => fakeSsh.close());

  const permDeniedRes = await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'ops', password: 'goodpw', command: 'cat /etc/shadow', mode: 'exec' }, {});
  assert.equal(permDeniedRes.authenticated, true);
  assert.equal(permDeniedRes.auth_failed, false);
  assert.equal(permDeniedRes.ok, false);

  const badAuthRes = await execSshCommand({ host: '127.0.0.1', port: sshPort, username: 'ops', password: 'wrongpw', command: 'id', mode: 'exec' }, {});
  assert.equal(badAuthRes.authenticated, false);
  assert.equal(badAuthRes.auth_failed, true);

  // Bulk job with Permission denied command stderr MUST NOT abort second device.
  let calls = 0;
  const mgr = createBulkJobManager({
    maxConcurrent: 2,
    execFn: async (p) => {
      calls += 1;
      return execSshCommand(p, {});
    },
  });
  const job = mgr.start({
    uid: 1, actor: 'admin', username: 'ops', password: 'goodpw', command: 'cat /etc/shadow', mode: 'exec',
    targets: [
      { device_id: 1, hostname: 'h1', host: '127.0.0.1', port: sshPort },
      { device_id: 2, hostname: 'h2', host: '127.0.0.1', port: sshPort },
    ],
  });
  await new Promise((resolve) => {
    const iv = setInterval(() => {
      if (mgr.get(job.job_id).status !== 'running') { clearInterval(iv); resolve(); }
    }, 20);
  });
  assert.equal(calls, 2, 'Permission denied from command stderr must NOT abort bulk job');
  assert.equal(mgr.get(job.job_id).status, 'done');
});

test('v0.28.1 Item 6: SIGTERM graceful shutdown records session_end proxy_shutdown, flushes unterminated transcript line, and exits 0', async (t) => {
  const { spawn } = await import('node:child_process');
  const net = await import('node:net');
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const fakeSsh = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('UNTERMINATED_LAST_LINE_WITHOUT_NL');
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;

  // Pick a free ephemeral port for the child server.js process.
  const freePort = await new Promise((resolve) => {
    const probe = net.createServer();
    probe.listen(0, '127.0.0.1', () => {
      const p = probe.address().port;
      probe.close(() => resolve(p));
    });
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i6-sigterm-'));
  const child = spawn(process.execPath, [path.resolve(import.meta.dirname, '../src/server.js')], {
    env: {
      ...process.env,
      WEBSSH_BIND: '127.0.0.1',
      WEBSSH_PORT: String(freePort),
      WEBSSH_SECRET: SECRET,
      WEBSSH_ALLOW_UNRESTRICTED_ORIGIN: 'true',
      WEBSSH_AUDIT_DIR: tmpDir,
      WEBSSH_RECORD_TRANSCRIPTS: 'true',
      WEBSSH_STRICT_HOSTKEY: 'false',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => {
    try { child.kill('SIGKILL'); } catch {}
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server.js did not start in time')), 5000);
    child.stdout.on('data', (d) => {
      if (d.toString('utf8').includes('Listening on')) { clearTimeout(timer); resolve(); }
    });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`server.js exited early with ${code}`)); });
  });

  const tok = signTicket({
    typ: 'ssh', jti: 'jti-sigterm-1', uid: 1, user: 'ops', device_id: 1, hostname: 'sw-shutdown',
    host: '127.0.0.1', port: sshPort,
    iat: Math.floor(Date.now() / 1000) + 1, exp: Math.floor(Date.now() / 1000) + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${freePort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
  let sid = '';
  await new Promise((resolve, reject) => {
    ws.on('error', reject);
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') {
        sid = m.session_id;
        ws.send(JSON.stringify({ type: 'auth', username: 'ops', password: 'pw' }));
      } else if (m.type === 'output' && m.data.includes('UNTERMINATED_LAST_LINE_WITHOUT_NL')) {
        resolve();
      }
    });
  });

  const exitInfo = await new Promise((resolve) => {
    const timer = setTimeout(() => { child.kill('SIGKILL'); resolve({ code: -1, signal: 'TIMEOUT' }); }, 6000);
    child.once('exit', (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    child.kill('SIGTERM');
  });
  ws.terminate();

  assert.equal(exitInfo.code, 0, `expected exit code 0 on SIGTERM, got ${JSON.stringify(exitInfo)}`);
  const auditLines = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  const endRec = auditLines.find((r) => r.event === 'session_end' && r.session_id === sid);
  assert.ok(endRec, 'expected session_end record in audit.jsonl after SIGTERM');
  assert.equal(endRec.status, 'proxy_shutdown');
  const txText = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
  assert.ok(txText.includes('UNTERMINATED_LAST_LINE_WITHOUT_NL'), 'transcript must flush unterminated last line on SIGTERM');
});

test('v0.28.1 Item 8: streaming RouterOS /snmp community section-aware redaction & new vendor patterns', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-i8-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true });
  const sid = '11111111-2222-4333-8444-555555555555';
  const tx = audit.createTranscript(sid, { user: 'ops', hostname: 'mt1', host: '10.0.0.1', port: 22, started_at: new Date().toISOString() });
  tx.write('/snmp community\r\n');
  tx.write('set [ find default=yes ] addresses=10.0.0.0/8 name=s3cret\r\n');
  tx.write('/interface bridge\r\n');
  tx.write('add name=bridge1\r\n');
  await tx.close();
  const log = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
  const cast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8');
  assert.ok(!log.includes('s3cret') && log.includes('name=[REDACTED]'));
  assert.ok(log.includes('add name=bridge1'), '/interface bridge name=bridge1 must remain unchanged');
  assert.ok(!cast.includes('s3cret') && cast.includes('name=[REDACTED]'));
});

test('v0.28.1 Item 9: documented WEBSSH_COMMAND_POLICIES example allows safe RouterOS print commands and blocks comment=print and reboot', () => {
  const readme = fs.readFileSync(path.resolve(import.meta.dirname, '../../docs/CONFIGURATION.md'), 'utf8');
  const m = readme.match(/WEBSSH_COMMAND_POLICIES='([^']+)'/);
  assert.ok(m, 'docs/CONFIGURATION.md must include WEBSSH_COMMAND_POLICIES example');
  const parsed = JSON.parse(m[1]);
  const pol = compileCommandPolicy({ role: 'readonly', ...parsed.readonly });
  assert.equal(pol.invalid, false);
  assert.equal(evaluateCommandPolicy('/interface print', pol).allowed, true);
  assert.equal(evaluateCommandPolicy('/ip firewall filter print stats', pol).allowed, true);
  assert.equal(evaluateCommandPolicy('/interface set ether1 disabled=yes comment=print', pol).allowed, false);
  assert.equal(evaluateCommandPolicy('/system reboot', pol).allowed, false);
});

test('v0.28.1 Item 10: late WS input after SSH stream close does not re-arm idleTimer', async (t) => {
  const EventEmitter = (await import('node:events')).default;
  const { attachSshBridge } = await import('../src/ssh-bridge.js');
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const srv = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('sw# ');
          sh.on('data', (d) => {
            if (d.toString().includes('exit')) { sh.write('bye\r\n'); sh.exit(0); sh.end(); }
          });
        });
      });
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const sshPort = srv.address().port;
  t.after(() => srv.close());

  const beforeTimeouts = process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length;
  const ws = new EventEmitter();
  ws.readyState = 1;
  ws.bufferedAmount = 0;
  ws.close = () => { ws.readyState = 2; };
  const activeSessions = new Map();
  let gotClosed;
  const closedP = new Promise((r) => { gotClosed = r; });
  ws.send = (raw) => {
    const m = JSON.parse(raw);
    if (m.type === 'ready') Promise.resolve().then(() => ws.emit('message', JSON.stringify({ type: 'auth', username: 'a', password: 'b' })));
    else if (m.type === 'output' && m.data.includes('sw#')) Promise.resolve().then(() => ws.emit('message', JSON.stringify({ type: 'input', data: 'exit\n' })));
    else if (m.type === 'closed') gotClosed();
  };

  attachSshBridge(ws, {
    jti: 'jti-item10-late-1', uid: 1, user: 'paul', device_id: 1, hostname: 'sw',
    host: '127.0.0.1', port: sshPort,
  }, { secret: SECRET, idleTimeoutSeconds: 3600, activeSessions });

  await closedP;
  // Simulate in-flight WS input arriving after stream.on('close') -> cleanup() already ran!
  ws.emit('message', JSON.stringify({ type: 'input', data: 'exit\n' }));
  ws.readyState = 3;
  ws.emit('close');
  await new Promise((r) => setTimeout(r, 30));

  const afterTimeouts = process.getActiveResourcesInfo().filter((r) => r === 'Timeout').length;
  assert.equal(afterTimeouts, beforeTimeouts, `late WS input after cleanup must not leak idleTimer (before=${beforeTimeouts}, after=${afterTimeouts})`);
});

// ═══════════════════════════════════════════════════════════════════════════
// v0.29.0 Regression Tests (Items 1, 3, 4, 5, 6, 7, 9, 11)
// (Items 8 & 10 are covered by v0.28.1 graceful shutdown & scalable sensitive-device tests)
// ═══════════════════════════════════════════════════════════════════════════

test('v0.29.0 Item 1: RW collaborator enforces BOTH owner and joiner policies and refuses invalid joiner policy', async (t) => {
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const receivedByDevice = [];
  const fakeSsh = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          let buf = '';
          sh.write('SW1# ');
          sh.on('data', (d) => {
            for (const ch of d.toString('utf8')) {
              if (ch === '\x15') { buf = ''; continue; }
              if (ch === '\r' || ch === '\n') {
                if (buf.trim()) receivedByDevice.push(buf.trim());
                buf = '';
                sh.write('\r\nSW1# ');
              } else {
                buf += ch;
                sh.write(ch);
              }
            }
          });
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v29-i1-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  const { httpServer } = createProxyServer({
    secret: SECRET, auditDir: tmpDir, recordTranscripts: false, hostKeys: hk, strictHostKey: false, allowShareRw: true,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const openOwner = async (jti, cmdPolicy = undefined) => {
    const now = Math.floor(Date.now() / 1000);
    const tok = signTicket({
      typ: 'ssh', jti, uid: 1, user: 'owner', device_id: 10, hostname: 'sw1',
      host: '127.0.0.1', port: sshPort, legacy: false,
      ...(cmdPolicy ? { cmd_policy: cmdPolicy } : {}),
      iat: now, exp: now + 30,
    }, SECRET);
    const ows = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
    const sid = await new Promise((resolve, reject) => {
      ows.on('error', reject);
      ows.on('message', (raw) => {
        const m = JSON.parse(raw.toString('utf8'));
        if (m.type === 'ready') ows.send(JSON.stringify({ type: 'auth', username: 'admin', password: 'ok', cols: 80, rows: 24 }));
        if (m.type === 'connected') resolve(m.session_id);
      });
    });
    return { ows, sid };
  };

  const joinCollab = async (ows, sid, jti, cmdPolicy = undefined) => {
    const now = Math.floor(Date.now() / 1000);
    const cTok = signTicket({
      typ: 'collab', mode: 'collab', jti, uid: 2, user: 'joiner',
      collab_session_id: sid, access: 'rw', invite_iat: now,
      ...(cmdPolicy ? { cmd_policy: cmdPolicy } : {}),
      iat: now, exp: now + 30,
    }, SECRET);
    const cws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(cTok)}`);
    const msgs = [];
    const onOwnerReq = (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'collab_request') {
        ows.send(JSON.stringify({ type: 'collab_decision', req_id: m.req_id, approve: true }));
      }
    };
    ows.on('message', onOwnerReq);
    const joined = await new Promise((resolve) => {
      cws.on('unexpected-response', (_req, res) => resolve({ ok: false, httpStatus: res.statusCode }));
      cws.on('error', () => {});
      cws.on('close', () => resolve({ ok: false, msgs }));
      cws.on('message', (raw) => {
        const m = JSON.parse(raw.toString('utf8'));
        msgs.push(m);
        if (m.type === 'collab_joined') resolve({ ok: true, msgs });
        if (m.type === 'error') resolve({ ok: false, error: m.message, msgs });
      });
    });
    ows.off('message', onOwnerReq);
    return { cws, msgs, joined };
  };

  // Case A: Restricted joiner + unrestricted owner -> joiner's "reload" MUST be blocked, "show ver" allowed.
  const sessA = await openOwner('jti-i1-owner-a');
  const colA = await joinCollab(sessA.ows, sessA.sid, 'jti-i1-join-a', { role: 'readonly', allow: '^show\\b' });
  assert.equal(colA.joined.ok, true, 'restricted joiner should join unrestricted owner');
  colA.cws.send(JSON.stringify({ type: 'input', data: 'reload\r' }));
  colA.cws.send(JSON.stringify({ type: 'input', data: 'show ver\r' }));
  await new Promise((r) => setTimeout(r, 150));
  assert.ok(!receivedByDevice.includes('reload'), 'restricted joiner reload must NOT reach device');
  assert.ok(receivedByDevice.includes('show ver'), 'restricted joiner show ver must reach device');
  assert.ok(colA.msgs.some((m) => m.type === 'output' && String(m.data).includes('Command blocked')), 'restricted joiner must see block notice');

  // Case B: Invalid joiner policy -> join MUST be refused!
  const colInvalid = await joinCollab(sessA.ows, sessA.sid, 'jti-i1-join-bad', { role: 'broken', allow: '[unclosed' });
  assert.equal(colInvalid.joined.ok, false, 'invalid joiner command policy must refuse collab join');
  colA.cws.close();
  sessA.ows.close();

  // Case C: Unrestricted joiner + restricted owner -> owner policy blocks joiner's "reload".
  receivedByDevice.length = 0;
  const sessC = await openOwner('jti-i1-owner-c', { role: 'owner-ro', allow: '^show\\b' });
  const colC = await joinCollab(sessC.ows, sessC.sid, 'jti-i1-join-c');
  assert.equal(colC.joined.ok, true);
  colC.cws.send(JSON.stringify({ type: 'input', data: 'reload\r' }));
  colC.cws.send(JSON.stringify({ type: 'input', data: 'show clock\r' }));
  await new Promise((r) => setTimeout(r, 150));
  assert.ok(!receivedByDevice.includes('reload'), 'restricted owner must still block unrestricted joiner reload');
  assert.ok(receivedByDevice.includes('show clock'), 'allowed command must pass');
  colC.cws.close();
  sessC.ows.close();
});

test('v0.29.0 Item 3: evaluateCommandPolicy matches shared command-policy JSON fixture', () => {
  const fixture = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '../../tests/fixtures/command-policy.json'), 'utf8'));
  assert.ok(fixture.length >= 15);
  for (const tc of fixture) {
    const compiled = compileCommandPolicy(tc.policy);
    const res = evaluateCommandPolicy(tc.command, compiled);
    assert.equal(res.allowed, tc.allowed, `JS command-policy mismatch [${tc.name}]: ${tc.command}`);
  }
});

test('v0.29.0 Item 4: passwords/secrets under allow policy pass through without logging/echo (owner, RW collab, Enable secret:, Ctrl-C clear)', async (t) => {
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const receivedSecrets = [];
  const receivedCommands = [];
  const fakeSsh = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          let awaitingPw = false;
          let buf = '';
          sh.write('SW1> ');
          sh.on('data', (d) => {
            for (const ch of d.toString('utf8')) {
              if (ch === '\x03') {
                buf = '';
                awaitingPw = false;
                sh.write('^C\r\nSW1> ');
                continue;
              }
              if (ch === '\x15') { buf = ''; continue; }
              if (ch === '\r' || ch === '\n') {
                const line = buf;
                buf = '';
                if (awaitingPw) {
                  receivedSecrets.push(line);
                  awaitingPw = false;
                  sh.write('\r\nSW1# ');
                } else {
                  if (line.trim()) receivedCommands.push(line.trim());
                  if (line.trim() === 'enable') {
                    awaitingPw = true;
                    sh.write('\r\nEnable secret: ');
                  } else {
                    sh.write('\r\nSW1# ');
                  }
                }
              } else {
                buf += ch;
                if (!awaitingPw) sh.write(ch);
              }
            }
          });
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v29-i4-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  const { httpServer } = createProxyServer({
    secret: SECRET, auditDir: tmpDir, recordTranscripts: true, hostKeys: hk, strictHostKey: false, allowShareRw: true,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const now = Math.floor(Date.now() / 1000);
  const ownerTok = signTicket({
    typ: 'ssh', jti: 'jti-i4-owner-1', uid: 1, user: 'owner', device_id: 10, hostname: 'sw1',
    host: '127.0.0.1', port: sshPort, legacy: false,
    cmd_policy: { role: 'ro', allow: '^(show|enable)\\b' },
    iat: now, exp: now + 30,
  }, SECRET);
  const ows = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(ownerTok)}`);
  const allWsMessages = [];
  const sid = await new Promise((resolve, reject) => {
    ows.on('error', reject);
    ows.on('message', (raw) => {
      const text = raw.toString('utf8');
      allWsMessages.push(text);
      const m = JSON.parse(text);
      if (m.type === 'ready') ows.send(JSON.stringify({ type: 'auth', username: 'admin', password: 'ok', cols: 80, rows: 24 }));
      if (m.type === 'connected') resolve(m.session_id);
      if (m.type === 'collab_request') ows.send(JSON.stringify({ type: 'collab_decision', req_id: m.req_id, approve: true }));
    });
  });

  // Join an RW collaborator too so we test both owner and RW collaborator secret handling.
  const colTok = signTicket({
    typ: 'collab', mode: 'collab', jti: 'jti-i4-col-1', uid: 2, user: 'peer',
    collab_session_id: sid, access: 'rw', invite_iat: now,
    cmd_policy: { role: 'ro', allow: '^(show|enable)\\b' },
    iat: now, exp: now + 30,
  }, SECRET);
  const cws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(colTok)}`);
  await new Promise((resolve) => {
    cws.on('message', (raw) => {
      const text = raw.toString('utf8');
      allWsMessages.push(text);
      if (JSON.parse(text).type === 'collab_joined') resolve();
    });
  });

  // Owner runs enable, sees "Enable secret:", types secret containing special chars -> reaches device, NOT logged/echoed.
  ows.send(JSON.stringify({ type: 'input', data: 'enable\r' }));
  await new Promise((r) => setTimeout(r, 120));
  ows.send(JSON.stringify({ type: 'input', data: 'OwnerEn4ble?Sec;\r' }));
  await new Promise((r) => setTimeout(r, 120));
  ows.send(JSON.stringify({ type: 'input', data: 'reload\r' }));
  await new Promise((r) => setTimeout(r, 120));

  // RW collaborator runs enable, sees "Enable secret:", types secret -> reaches device, NOT logged/echoed.
  cws.send(JSON.stringify({ type: 'input', data: 'enable\r' }));
  await new Promise((r) => setTimeout(r, 120));
  cws.send(JSON.stringify({ type: 'input', data: 'CollabEn4ble!Sec\r' }));
  await new Promise((r) => setTimeout(r, 120));

  // Ctrl-C at secret prompt clears secret state immediately (even before device output arrives) so reload is blocked.
  ows.send(JSON.stringify({ type: 'input', data: 'enable\r' }));
  await new Promise((r) => setTimeout(r, 120));
  ows.send(JSON.stringify({ type: 'input', data: '\x03reload\r' }));
  await new Promise((r) => setTimeout(r, 120));

  cws.close();
  ows.close();
  await new Promise((r) => setTimeout(r, 120));

  assert.ok(receivedSecrets.includes('OwnerEn4ble?Sec;'), 'owner enable secret must reach device');
  assert.ok(receivedSecrets.includes('CollabEn4ble!Sec'), 'collab enable secret must reach device');
  assert.ok(!receivedCommands.includes('reload'), 'reload after Enter or Ctrl-C must still be blocked');

  const auditRaw = fs.existsSync(path.join(tmpDir, 'audit.jsonl')) ? fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8') : '';
  assert.ok(!auditRaw.includes('OwnerEn4ble?Sec;'), 'owner secret must never appear in audit.jsonl');
  assert.ok(!auditRaw.includes('CollabEn4ble!Sec'), 'collab secret must never appear in audit.jsonl');
  const joinedWs = allWsMessages.join('\n');
  assert.ok(!joinedWs.includes('OwnerEn4ble?Sec;'), 'owner secret must never appear in any WebSocket message');
  assert.ok(!joinedWs.includes('CollabEn4ble!Sec'), 'collab secret must never appear in any WebSocket message');
});

test('v0.29.0 Item 5: bulk canary sequences until first auth_state=ok, aborts on auth_state=failed, ignores command Permission denied', async (t) => {
  const { execSshCommand } = await import('../src/ssh-bridge.js');
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const fakeSsh = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'password' && ctx.password === 'goodpw') ctx.accept();
      else ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('exec', (acceptExec, _rej, info) => {
          const ch = acceptExec();
          if (info.command === 'cat /etc/shadow') {
            ch.stderr.write('cat: /etc/shadow: Permission denied\n');
            ch.exit(1);
            ch.end();
          } else {
            ch.write('ok\n');
            ch.exit(0);
            ch.end();
          }
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v29-i5-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  const fps = await scanHostKeys({ host: '127.0.0.1', port: sshPort, timeoutMs: 3000 }, {});
  t.after(() => {
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1) Unknown host key -> auth_state must be 'not_attempted'.
  const resUnk = await execSshCommand(
    { host: '127.0.0.1', port: sshPort, username: 'ops', password: 'wrong', command: 'show ver', mode: 'exec' },
    { secret: SECRET, hostKeys: hk, strictHostKey: true },
  );
  assert.equal(resUnk.auth_state, 'not_attempted');

  // Seed host key for remaining real SSH tests.
  hk.seedFingerprints('127.0.0.1', sshPort, fps, '', 'admin');

  // 2) Bad password -> auth_state must be 'failed'.
  const resBadPw = await execSshCommand(
    { host: '127.0.0.1', port: sshPort, username: 'ops', password: 'wrong', command: 'show ver', mode: 'exec' },
    { secret: SECRET, hostKeys: hk, strictHostKey: true },
  );
  assert.equal(resBadPw.ok, false);
  assert.equal(resBadPw.auth_state, 'failed');

  // 3) Successful login whose command prints "Permission denied" -> auth_state must be 'ok'!
  const resPermDeniedCmd = await execSshCommand(
    { host: '127.0.0.1', port: sshPort, username: 'ops', password: 'goodpw', command: 'cat /etc/shadow', mode: 'exec' },
    { secret: SECRET, hostKeys: hk, strictHostKey: true },
  );
  assert.equal(resPermDeniedCmd.ok, false);
  assert.equal(resPermDeniedCmd.auth_state, 'ok');
  assert.match(resPermDeniedCmd.stderr, /Permission denied/);

  // 4) Manager: canary timeout -> unknown host key -> bad password: runs strictly sequentially (maxInFlight===1) and aborts remaining 7 devices!
  let inFlight = 0;
  let maxInFlight = 0;
  const contacted = [];
  const mgr1 = createBulkJobManager({
    maxConcurrent: 5,
    execFn: async (p) => {
      inFlight += 1;
      maxInFlight = Math.max(maxInFlight, inFlight);
      contacted.push(p.hostname);
      await new Promise((r) => setTimeout(r, 25));
      inFlight -= 1;
      if (p.hostname === 'd0') return { ok: false, status: 'error', auth_state: 'not_attempted', stdout: '', stderr: 'ETIMEDOUT', duration_ms: 25 };
      if (p.hostname === 'd1') return { ok: false, status: 'error', auth_state: 'not_attempted', stdout: '', stderr: 'Untrusted SSH host key', duration_ms: 25 };
      if (p.hostname === 'd2') return { ok: false, status: 'error', auth_state: 'failed', stdout: '', stderr: 'All configured authentication methods failed', duration_ms: 25 };
      return { ok: true, status: 'ok', auth_state: 'ok', stdout: 'ok', stderr: '', duration_ms: 25 };
    },
  });
  const j1 = mgr1.start({
    uid: 1, actor: 'admin', username: 'ops', command: 'show ver', concurrency: 5,
    targets: Array.from({ length: 10 }, (_, i) => ({ device_id: i + 1, hostname: `d${i}`, host: `10.0.0.${i + 1}`, port: 22 })),
  });
  await new Promise((resolve) => {
    const iv = setInterval(() => { if (mgr1.get(j1.job_id).status !== 'running') { clearInterval(iv); resolve(); } }, 20);
  });
  const j1Done = mgr1.get(j1.job_id);
  assert.equal(maxInFlight, 1, 'canary must run strictly one at a time until auth_state=ok');
  assert.deepEqual(contacted, ['d0', 'd1', 'd2'], 'must abort after first real auth failure on d2');
  assert.equal(j1Done.status, 'aborted');
  assert.equal(j1Done.results.filter((r) => r.status === 'aborted').length, 7);

  // 5) Manager: d0 authenticates (auth_state='ok') but command outputs "Permission denied" -> must NOT abort and MUST fan out remaining devices!
  let maxInFlight2 = 0;
  let inFlight2 = 0;
  const mgr2 = createBulkJobManager({
    maxConcurrent: 4,
    execFn: async (p) => {
      inFlight2 += 1;
      maxInFlight2 = Math.max(maxInFlight2, inFlight2);
      await new Promise((r) => setTimeout(r, 30));
      inFlight2 -= 1;
      if (p.hostname === 'd0') {
        return { ok: false, status: 'error', auth_state: 'ok', exit_code: 1, stdout: '', stderr: 'cat: /etc/shadow: Permission denied', duration_ms: 30 };
      }
      return { ok: true, status: 'ok', auth_state: 'ok', exit_code: 0, stdout: 'ok', stderr: '', duration_ms: 30 };
    },
  });
  const j2 = mgr2.start({
    uid: 1, actor: 'admin', username: 'ops', command: 'cat /etc/shadow', concurrency: 4,
    targets: Array.from({ length: 5 }, (_, i) => ({ device_id: i + 1, hostname: `d${i}`, host: `10.0.1.${i + 1}`, port: 22 })),
  });
  await new Promise((resolve) => {
    const iv = setInterval(() => { if (mgr2.get(j2.job_id).status !== 'running') { clearInterval(iv); resolve(); } }, 20);
  });
  const j2Done = mgr2.get(j2.job_id);
  assert.equal(j2Done.status, 'done', 'command Permission denied after successful login must NOT abort job');
  assert.equal(j2Done.results.length, 5);
  assert.ok(maxInFlight2 >= 2, 'remaining devices should fan out once first device authenticated');
});

test('v0.29.0 Item 6: bulk shell waits for prompt across long silence and reports ok:false status:incomplete on timeout', async (t) => {
  const { execSshCommand } = await import('../src/ssh-bridge.js');
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const fakeSsh = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          let buf = '';
          sh.write('Router# ');
          sh.on('data', (d) => {
            buf += d.toString('utf8');
            if (!buf.includes('\n')) return;
            const cmd = buf.trim();
            buf = '';
            if (cmd === 'long-pause') {
              sh.write('part-one\r\n');
              setTimeout(() => {
                sh.write('part-two\r\nRouter# ');
              }, 3600); // > idleNoPromptMs (3200ms at timeoutMs=8000)
            } else if (cmd === 'never-returns-prompt') {
              sh.write('partial-chunk-1\r\n');
            } else if (cmd === 'exit') {
              sh.end();
            }
          });
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v29-i6-'));
  const hk = new HostKeyStore({ auditDir: tmpDir });
  const fps = await scanHostKeys({ host: '127.0.0.1', port: sshPort, timeoutMs: 3000 }, {});
  hk.seedFingerprints('127.0.0.1', sshPort, fps, '', 'admin');
  t.after(() => {
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1) Long silence (3.6s > idle heuristic 3.2s) with known prompt -> waits and captures BOTH parts!
  const resPause = await execSshCommand(
    { host: '127.0.0.1', port: sshPort, username: 'ops', password: 'ok', command: 'long-pause', mode: 'shell', timeoutMs: 8000 },
    { secret: SECRET, hostKeys: hk, strictHostKey: true },
  );
  assert.equal(resPause.ok, true);
  assert.match(resPause.stdout, /part-one/);
  assert.match(resPause.stdout, /part-two/, 'shell mode must wait for prompt instead of cutting off after silence');

  // 2) Prompt never returns before timeout -> ok:false, status:'incomplete', keeps partial stdout!
  const resInc = await execSshCommand(
    { host: '127.0.0.1', port: sshPort, username: 'ops', password: 'ok', command: 'never-returns-prompt', mode: 'shell', timeoutMs: 3200 },
    { secret: SECRET, hostKeys: hk, strictHostKey: true },
  );
  assert.equal(resInc.ok, false);
  assert.equal(resInc.status, 'incomplete');
  assert.match(resInc.stdout, /partial-chunk-1/, 'incomplete result must preserve partial output');
});

test('v0.29.0 Item 7: input, resize, and SFTP messages arriving after cleanup() do not re-arm idleTimer', async (t) => {
  const { EventEmitter } = await import('node:events');
  const { attachSshBridge } = await import('../src/ssh-bridge.js');
  const { privateKey: rsaKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const fakeSsh = new SshServer({ hostKeys: [rsaKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (ok) => ok());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('SW1# ');
          sh.on('data', () => {});
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;
  t.after(() => fakeSsh.close());

  const fakeWs = new EventEmitter();
  fakeWs.readyState = 1;
  fakeWs.bufferedAmount = 0;
  let connectedResolve;
  const connected = new Promise((r) => { connectedResolve = r; });
  fakeWs.send = (raw) => {
    const m = JSON.parse(raw);
    if (m.type === 'connected') connectedResolve(m.session_id);
  };
  fakeWs.close = () => { fakeWs.readyState = 3; };

  const activeSessions = new Map();
  const ticket = {
    typ: 'ssh', jti: 'jti-i7-cleanup-1', uid: 1, user: 'admin', device_id: 1,
    hostname: 'sw1', host: '127.0.0.1', port: sshPort, legacy: false,
    exp: Math.floor(Date.now() / 1000) + 30,
  };
  const origSetTimeout = globalThis.setTimeout;
  const armedTimers = [];
  let recordArmed = false;
  globalThis.setTimeout = (fn, delay, ...args) => {
    const h = origSetTimeout(fn, delay, ...args);
    if (recordArmed) armedTimers.push({ delay, h });
    return h;
  };
  try {
    attachSshBridge(fakeWs, ticket, {
      secret: SECRET, idleTimeoutSeconds: 3600, activeSessions,
    });
    fakeWs.emit('message', JSON.stringify({ type: 'auth', username: 'admin', password: 'ok', cols: 80, rows: 24 }));
    await connected;
    fakeWs.emit('close');
    recordArmed = true;
    fakeWs.emit('message', JSON.stringify({ type: 'input', data: 'late-key' }));
    fakeWs.emit('message', JSON.stringify({ type: 'resize', cols: 100, rows: 30 }));
    fakeWs.emit('message', JSON.stringify({ type: 'sftp_list', path: '.' }));
    const idleRearmed = armedTimers.filter((x) => x.delay >= 60_000);
    for (const x of armedTimers) clearTimeout(x.h);
    assert.equal(idleRearmed.length, 0, 'no idle timer may be re-armed after cleanup()');
  } finally {
    globalThis.setTimeout = origSetTimeout;
  }
});

test('v0.29.0 Item 9: streaming transcript redacts multi-line RouterOS /snmp community and backslash-wrapped password', async (t) => {
  const redDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v29-i9-'));
  t.after(() => fs.rmSync(redDir, { recursive: true, force: true }));
  const redAudit = new AuditLogger({ auditDir: redDir, recordTranscripts: true, redactSecrets: true });
  const sid = 'bbbbbbbb-cccc-4ddd-8eee-ffffffffffff';
  const tx = redAudit.createTranscript(sid, {
    user: 'ops', hostname: 'mt1', host: '10.0.0.2', port: 22, started_at: new Date().toISOString(),
  });
  tx.write('/snmp community\n');
  tx.write('set [ find default=yes ] name=STREAM_SECRET\n');
  tx.write('/interface ethernet\n');
  tx.write('set [ find default-name=ether1 ] name=uplink01\n');
  tx.write('add name=bob password=\\\n');
  tx.write('    "WRAPPED SECRET" service=l2tp\n');
  await tx.close();
  await new Promise((r) => setTimeout(r, 60));
  const log = fs.readFileSync(path.join(redDir, 'transcripts', `${sid}.log`), 'utf8');
  assert.ok(!log.includes('STREAM_SECRET'), 'multi-line /snmp community secret must be redacted');
  assert.ok(log.includes('name=[REDACTED]'), 'multi-line /snmp community name must be replaced');
  assert.ok(log.includes('name=uplink01'), 'name= outside /snmp community must NOT be redacted');
  assert.ok(!log.includes('WRAPPED SECRET'), 'backslash-wrapped RouterOS password must be redacted');
  assert.ok(log.includes('password="[REDACTED]"'), 'wrapped quoted password must be replaced');
});

test('v0.29.0 Item 11: DANGER_RE matches wr er, write er, rel, relo at start of line without matching show reload or release', async () => {
  const vm = await import('node:vm');
  const commonSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-common.js'), 'utf8');
  const ctx = { window: {} };
  vm.runInNewContext(commonSrc, ctx);
  const re = ctx.window.WebSshCommon.DANGER_RE;

  for (const dangerous of ['wr er', '  wr er', 'write er', 'write erase', 'rel', 'relo', 'reload', 'reload in 5', 'show ver\nrelo', 'show ver\nwr er']) {
    assert.equal(re.test(dangerous), true, `DANGER_RE should match "${dangerous}"`);
  }
  for (const safe of ['show reload', 'show rel', 'release', 'release dhcp', 'show version', 'show release notes']) {
    assert.equal(re.test(safe), false, `DANGER_RE must NOT match "${safe}"`);
  }
});

// ── v0.30.1 ──────────────────────────────────────────────────────────────────

/** Poll until cond() is truthy (or fail after timeoutMs), so tests do not depend on machine speed. */
async function until(cond, label, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return;
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.fail(`timed out waiting for: ${label}`);
}

/**
 * Mock switch that echoes input, supports Ctrl-U, and prompts for a password after "enable".
 * "ask" is a single-key command: it prompts for a password without waiting for Enter.
 */
async function startEchoSwitch(t, { mask = '' } = {}) {
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const executed = [];
  const passwords = [];
  const srv = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => client.on('session', (accept) => {
      const s = accept();
      s.on('pty', (ok) => ok());
      s.on('shell', (acceptShell) => {
        const sh = acceptShell();
        let line = '';
        let atPw = false;
        sh.write('sw# ');
        sh.on('data', (chunk) => {
          for (const ch of chunk.toString('utf8')) {
            if (ch === '\r') {
              if (atPw) {
                passwords.push(line);
                atPw = false;
                sh.write('\r\nsw# ');
              } else {
                executed.push(line);
                atPw = line === 'enable';
                sh.write(atPw ? '\r\nPassword: ' : '\r\nsw# ');
              }
              line = '';
            } else if (ch === '\x03' || ch === '\x04') {
              line = '';
              atPw = false;
              sh.write('\r\nsw# ');
            } else if (ch === '\x15') {
              line = '';
              if (!atPw) sh.write('\r\x1b[Ksw# ');
            } else if (ch === '~' && !atPw) {
              line = '';
              atPw = true;
              sh.write('\r\nPassword: ');
            } else {
              line += ch;
              sh.write(atPw ? mask : ch);
            }
          }
        });
      });
    }));
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-291-'));
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: dir, recordTranscripts: true, allowShareRw: true });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  t.after(() => { httpServer.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });

  const now = () => Math.floor(Date.now() / 1000);
  const open = (ticket) => {
    const sock = new WebSocket(`ws://127.0.0.1:${httpServer.address().port}/plugin/webssh/ws?ticket=${encodeURIComponent(signTicket({
      jti: crypto.randomBytes(12).toString('hex'), iat: now(), exp: now() + 30, ...ticket,
    }, SECRET))}`);
    const c = { sock, out: '', msgs: [], send: (data) => sock.send(JSON.stringify({ type: 'input', data })) };
    sock.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      c.msgs.push(m);
      if (m.type === 'output') c.out += m.data;
      if (m.type === 'ready') sock.send(JSON.stringify({ type: 'auth', username: 'u', password: 'p' }));
      if (m.type === 'collab_request') sock.send(JSON.stringify({ type: 'collab_decision', req_id: m.req_id, approve: true }));
    });
    return c;
  };
  const owner = async (cmdPolicy) => {
    const c = open({ typ: 'ssh', uid: 1, user: 'bob', device_id: 1, hostname: 'sw', host: '127.0.0.1', port: srv.address().port, ...(cmdPolicy ? { cmd_policy: cmdPolicy } : {}) });
    await until(() => c.out.includes('sw# '), 'shell prompt');
    c.sid = c.msgs.find((m) => m.type === 'ready').session_id;
    return c;
  };
  const collaborator = async (sid, cmdPolicy) => {
    const c = open({ typ: 'collab', mode: 'collab', uid: 2, user: 'alice', collab_session_id: sid, access: 'rw', ...(cmdPolicy ? { cmd_policy: cmdPolicy } : {}) });
    await until(() => c.msgs.some((m) => m.type === 'collab_joined'), 'collaborator joined');
    return c;
  };
  const audit = () => (fs.existsSync(path.join(dir, 'audit.jsonl')) ? fs.readFileSync(path.join(dir, 'audit.jsonl'), 'utf8') : '');
  const recordings = () => fs.readdirSync(path.join(dir, 'transcripts')).map((f) => fs.readFileSync(path.join(dir, 'transcripts', f), 'utf8')).join('');
  const blocked = () => audit().split('\n').filter((l) => l.includes('"command_blocked"')).length;
  return { executed, passwords, owner, collaborator, audit, recordings, blocked };
}

const ALLOW_SHOW = { role: 'readonly', allow: '^show\\b' };
const DENY_RELOAD = { role: 'operator', deny: '\\breload\\b' };

test('v0.30.1: typed text that looks like a password prompt does not bypass command policies', async (t) => {
  const sw = await startEchoSwitch(t);
  for (const [policy, bait] of [[ALLOW_SHOW, 'x password:'], [DENY_RELOAD, 'pin:'], [ALLOW_SHOW, 'show token:']]) {
    const c = await sw.owner(policy);
    const before = sw.blocked();
    c.send(bait);
    await until(() => c.out.includes(bait), `echo of "${bait}"`);
    c.send('\x15reload\r');
    await until(() => sw.blocked() > before || sw.executed.includes('reload'), 'verdict on reload');
    assert.ok(!sw.executed.includes('reload'), `reload must be blocked after "${bait}"`);

    // Still blocked when the bait line is rewritten a second time without submitting it.
    c.send(bait);
    c.send('\x03');
    c.send(bait);
    await until(() => c.out.split(bait).length > 3, 'second echo');
    c.send('\x15reload\r');
    await until(() => sw.blocked() > before + 1 || sw.executed.includes('reload'), 'second verdict');
    assert.ok(!sw.executed.includes('reload'));
    c.sock.terminate();
  }
});

test('v0.30.1: a late echo of an already submitted line is not mistaken for a password prompt', async () => {
  const { createSecretState, trackSecretOutput } = await import('../src/ssh-bridge.js');
  const pol = compileCommandPolicy(DENY_RELOAD);
  const shared = createSecretState();
  const st = { buf: '', inEsc: false, escKind: '', prevCr: false };
  trackSecretOutput(shared, 'sw# ');
  filterPolicyInput('note password: x\r', st, pol, shared);
  for (const ch of 'note password: x') {
    trackSecretOutput(shared, ch);
    assert.equal(shared.atSecretPrompt, false, `echo up to "${ch}" must not open a password prompt`);
  }
  trackSecretOutput(shared, '\r\nPassword: ');
  assert.equal(shared.atSecretPrompt, true, 'a real prompt is still recognised');
});

test('v0.30.1: owner and collaborator share one command line, so neither can finish a blocked command for the other', async (t) => {
  const sw = await startEchoSwitch(t);
  // Owner has no policy; the collaborator does. Then the reverse split.
  const free = await sw.owner(null);
  const limited = await sw.collaborator(free.sid, DENY_RELOAD);
  free.send('x password:');
  await until(() => limited.out.includes('x password:'), 'echo to collaborator');
  limited.send('\x15reload\r');
  await until(() => sw.blocked() === 1 || sw.executed.includes('reload'), 'collaborator verdict');
  assert.ok(!sw.executed.includes('reload'), 'bait typed by the owner must not free the collaborator');
  free.sock.terminate();

  const owner = await sw.owner(DENY_RELOAD);
  const peer = await sw.collaborator(owner.sid, null);
  owner.send('reloa');
  await until(() => peer.out.includes('reloa'), 'partial command echo');
  peer.send('d\r');
  await until(() => sw.blocked() === 2 || sw.executed.includes('reload'), 'split command verdict');
  assert.ok(!sw.executed.includes('reload'), 'a command split between two people must be blocked');
  owner.sock.terminate();
});

test('v0.30.1: real password prompts still accept special characters and never record them', async (t) => {
  for (const mask of ['', '*']) {
    const sw = await startEchoSwitch(t, { mask });
    const c = await sw.owner(DENY_RELOAD);
    c.send('enable\r');
    await until(() => c.out.includes('Password: '), 'password prompt');
    // One character at a time, so a masking device has time to echo "*" between them.
    for (const ch of 'S3cr&t;Pw?') {
      c.send(ch);
      await new Promise((r) => setTimeout(r, 15));
    }
    c.send('\r');
    await until(() => sw.passwords.length === 1 || sw.blocked() > 0, 'password submitted');
    assert.deepEqual(sw.passwords, ['S3cr&t;Pw?'], `password must arrive intact (mask "${mask}")`);

    // Leaving the prompt with Ctrl-C or Ctrl-D must not open a gap for the next command.
    let n = sw.blocked();
    for (const leave of ['\x03', '\x04']) {
      const prompts = c.out.split('Password: ').length;
      c.send('enable\r');
      await until(() => c.out.split('Password: ').length > prompts, 'password prompt');
      c.send(`${leave}reload\r`);
      if (leave === '\x03') {
        await until(() => sw.blocked() > n || sw.executed.includes('reload'), 'verdict after Ctrl-C');
        n = sw.blocked();
      } else {
        await until(() => sw.passwords.length === 2 || sw.executed.includes('reload'), 'line consumed by the prompt');
      }
      assert.ok(!sw.executed.includes('reload'));
    }
    c.sock.terminate();
    await until(() => sw.audit().includes('"session_end"'), 'session end');
    assert.ok(!sw.audit().includes('S3cr&t;Pw?') && !c.out.includes('S3cr&t;Pw?') && !sw.recordings().includes('S3cr&t;Pw?'));
  }
});

test('v0.30.1: a password blocked at an unconfirmed prompt is hidden from the audit log and the screen', async (t) => {
  const sw = await startEchoSwitch(t);
  const c = await sw.owner(DENY_RELOAD);
  c.send('~'); // single key without Enter, then the device asks for a password
  await until(() => c.out.includes('Password: '), 'password prompt');
  c.send('S3cr&t;Pw\r');
  await until(() => sw.blocked() === 1 || sw.passwords.length === 1, 'verdict');
  // The device is still asking: a second attempt, and one after Ctrl-U, must stay hidden too.
  c.send('S3cr&t;Pw\r');
  await until(() => sw.blocked() === 2, 'second verdict');
  c.send('\x15S3cr&t;Pw\r');
  await until(() => sw.blocked() === 3, 'third verdict');
  assert.ok(!sw.audit().includes('S3cr&t;Pw'), 'password must not reach audit.jsonl');
  assert.ok(!c.out.includes('S3cr&t;Pw'), 'password must not be printed');

  // Back at the normal prompt, blocked commands are recorded in full again.
  const prompts = c.out.split('sw# ').length;
  c.send('\x03');
  await until(() => c.out.split('sw# ').length > prompts, 'normal prompt');
  c.send('reload\r');
  await until(() => sw.blocked() === 4, 'reload blocked');
  assert.ok(sw.audit().includes('"command":"reload"'));
  c.sock.terminate();
});

test('v0.30.1: browser danger guard stays active when the user types text that looks like a password prompt', async () => {
  const vm = await import('node:vm');
  let asked = 0;
  const w = { confirm: () => { asked += 1; return false; }, document: {} };
  w.window = w;
  vm.createContext(w);
  for (const f of ['webssh-common.js', 'webssh-terminal.js']) {
    vm.runInContext(fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets', f), 'utf8'), w);
  }
  const T = w.WebSshTerminal;
  const commands = [];
  const s = { cmdBuf: '' };
  const type = (keys) => { for (const k of keys) T.handleTerminalData(k, { session: s, dangerGuard: true, isSecretPrompt: () => T.atSecretPrompt(s), sendData() {}, onCommand: (x) => commands.push(x) }); };
  T.trackOutput(s, 'sw# ', 'cmdBuf');
  type('x password:');
  T.trackOutput(s, 'x password:', 'cmdBuf');
  assert.equal(T.atSecretPrompt(s), false);
  type('\x15reload\r');
  assert.equal(asked, 1, 'reload must still ask for confirmation');

  type('enable\r');
  T.trackOutput(s, '\r\nPassword: ', 'cmdBuf');
  assert.equal(T.atSecretPrompt(s), true);
  type('S3');
  T.trackOutput(s, '**', 'cmdBuf');
  assert.equal(T.atSecretPrompt(s), true, 'masked input keeps the prompt open');
  type('cret\r');
  assert.equal(T.atSecretPrompt(s), false);
  assert.deepEqual(commands, ['enable'], 'password must not be saved as a command');
});

test('v0.30.1: scanning or seeding a host never re-trusts a rejected key', async (t) => {
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const srv = new SshServer({ hostKeys: [hk] }, (c) => c.on('error', () => {}));
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-291hk-'));
  const { httpServer, hostKeys } = createProxyServer({ secret: SECRET, auditDir: dir });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  t.after(() => { httpServer.close(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  const post = async (p, body) => {
    const r = await fetch(`http://127.0.0.1:${httpServer.address().port}/internal/hostkeys/${p}`, {
      method: 'POST', headers: { 'x-webssh-internal-token': SECRET }, body: JSON.stringify({ approved_by: 'admin', ...body }),
    });
    return { status: r.status, json: await r.json() };
  };
  const key = `127.0.0.1:${port}`;
  const row = () => hostKeys.listAll().find((r) => r.key === key);

  const first = await post('scan', { host: '127.0.0.1', port });
  assert.equal(first.status, 200);
  const fp = first.json.fingerprint;

  // Turn the scanned key into a rejected one, with a different trusted key in place.
  const trusted = HostKeyStore.fingerprint(Buffer.from('trusted'));
  hostKeys.seedFingerprints('127.0.0.1', port, [trusted]);
  hostKeys.entries[key].pending_fingerprint = fp;
  assert.equal((await post('reject', { key })).status, 200);

  for (const [p, body] of [['scan', { host: '127.0.0.1', port }], ['seed', { host: '127.0.0.1', port, fingerprints: [fp] }]]) {
    const res = await post(p, body);
    assert.equal(res.status, 409, `${p} must refuse a rejected key`);
    assert.deepEqual(res.json.rejected_fingerprints, [fp]);
    assert.match(res.json.error, /rejected/i);
    assert.equal(row().fingerprint, trusted, 'the trusted key must not change');
    assert.deepEqual(row().rejected_fingerprints, [fp]);
  }

  // Only approving that exact fingerprint clears the rejection.
  assert.equal((await post('approve', { key, fingerprint: fp })).status, 200);
  assert.equal(row().fingerprint, fp);
  assert.equal((await post('scan', { host: '127.0.0.1', port })).status, 200);
});

test('v0.30.1: bulk jobs write bulk_start and record proxy_shutdown/aborted bulk_exec on SIGTERM with exit 0', async (t) => {
  const { spawn } = await import('node:child_process');
  const net = await import('node:net');
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const startedCmds = [];
  const fakeSsh = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('exec', (acceptExec, _reject, info) => {
          acceptExec();
          startedCmds.push(info.command);
        });
      });
    });
  });
  await new Promise((r) => fakeSsh.listen(0, '127.0.0.1', r));
  const sshPort = fakeSsh.address().port;

  const freePort = await new Promise((resolve) => {
    const probe = net.createServer();
    probe.listen(0, '127.0.0.1', () => {
      const p = probe.address().port;
      probe.close(() => resolve(p));
    });
  });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v301-bulk-'));
  const child = spawn(process.execPath, [path.resolve(import.meta.dirname, '../src/server.js')], {
    env: {
      ...process.env,
      WEBSSH_BIND: '127.0.0.1',
      WEBSSH_PORT: String(freePort),
      WEBSSH_SECRET: SECRET,
      WEBSSH_ALLOW_UNRESTRICTED_ORIGIN: 'true',
      WEBSSH_AUDIT_DIR: tmpDir,
      WEBSSH_RECORD_TRANSCRIPTS: 'false',
      WEBSSH_STRICT_HOSTKEY: 'false',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => {
    try { child.kill('SIGKILL'); } catch {}
    fakeSsh.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('server.js did not start in time')), 5000);
    child.stdout.on('data', (d) => {
      if (d.toString('utf8').includes('Listening on')) { clearTimeout(timer); resolve(); }
    });
    child.on('exit', (code) => { clearTimeout(timer); reject(new Error(`server.js exited early with ${code}`)); });
  });

  const startResp = await fetch(`http://127.0.0.1:${freePort}/internal/bulk/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({
      uid: 7, actor: 'netops', username: 'ops', password: 'pw',
      command: 'show slow-running', mode: 'exec', allowTofu: true,
      reason: 'CHG-301-BULK', break_glass: true, concurrency: 1, timeoutMs: 25000,
      targets: [
        { device_id: 101, hostname: 'sw-run-1', host: '127.0.0.1', port: sshPort },
        { device_id: 102, hostname: 'sw-wait-2', host: '127.0.0.1', port: sshPort },
        { device_id: 103, hostname: 'sw-wait-3', host: '127.0.0.1', port: sshPort },
      ],
    }),
  });
  assert.equal(startResp.status, 202);
  await waitForCondition(
    () => startedCmds.includes('show slow-running'),
    5000,
    15,
    'bulk job target 1 reaching device'
  );

  const exitInfo = await new Promise((resolve) => {
    const timer = setTimeout(() => { child.kill('SIGKILL'); resolve({ code: -1, signal: 'TIMEOUT' }); }, 6000);
    child.once('exit', (code, signal) => { clearTimeout(timer); resolve({ code, signal }); });
    child.kill('SIGTERM');
  });

  assert.equal(exitInfo.code, 0, `expected exit code 0 on SIGTERM during bulk, got ${JSON.stringify(exitInfo)}`);
  const recs = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  const start101 = recs.find((r) => r.event === 'bulk_start' && r.device_id === 101);
  assert.ok(start101 && start101.reason === 'CHG-301-BULK' && start101.break_glass === true);
  assert.equal(recs.some((r) => r.event === 'bulk_start' && (r.device_id === 102 || r.device_id === 103)), false);

  const exec101 = recs.filter((r) => r.event === 'bulk_exec' && r.device_id === 101);
  const exec102 = recs.filter((r) => r.event === 'bulk_exec' && r.device_id === 102);
  const exec103 = recs.filter((r) => r.event === 'bulk_exec' && r.device_id === 103);
  assert.equal(exec101.length, 1);
  assert.equal(exec101[0].ok, false);
  assert.equal(exec101[0].status, 'proxy_shutdown');
  assert.equal(exec101[0].reason, 'CHG-301-BULK');
  assert.equal(exec101[0].break_glass, true);
  for (const arr of [exec102, exec103]) {
    assert.equal(arr.length, 1);
    assert.equal(arr[0].ok, false);
    assert.equal(arr[0].status, 'aborted');
    assert.equal(arr[0].reason, 'CHG-301-BULK');
    assert.equal(arr[0].break_glass, true);
  }
});

test('v0.30.1: streaming transcript redacts RouterOS v7 /snmp/community paths and prompts while preserving /interface/bridge', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v301-ros7-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true });
  const sid = '22222222-3333-4444-8555-666666666666';
  const tx = audit.createTranscript(sid, { user: 'ops', hostname: 'mt7', host: '10.0.0.7', port: 22, started_at: new Date().toISOString() });
  tx.write('[admin@R] > /snmp/community/add name=s3cret\r\n');
  tx.write('/snmp/community/set 0 name=s3cret\r\n');
  tx.write('[admin@R] /snmp/community> set 0 name=s3cret\r\n');
  tx.write('[admin@R] /interface/bridge> add name=bridge1\r\n');
  await tx.close();
  const log = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
  assert.ok(!log.includes('s3cret'), `RouterOS v7 secrets leaked into transcript:\n${log}`);
  assert.ok(log.includes('[admin@R] /interface/bridge> add name=bridge1'));
});

test('v0.30.1: shared secret-prompts.json fixture matches identically in proxy and frontend isSecretPrompt()', async () => {
  const vm = await import('node:vm');
  const fixture = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '../../tests/fixtures/secret-prompts.json'), 'utf8'));
  const termSrc = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-terminal.js'), 'utf8');
  const ctx = { window: {}, document: { addEventListener() {} } };
  vm.runInNewContext(termSrc, ctx);
  const feIsSecretPrompt = ctx.window.WebSshTerminal.isSecretPrompt;

  for (const row of fixture) {
    assert.equal(isSecretPrompt(row.input), row.expected, `proxy isSecretPrompt failed for ${row.name}: ${JSON.stringify(row.input)}`);
    assert.equal(feIsSecretPrompt(row.input), row.expected, `frontend isSecretPrompt failed for ${row.name}: ${JSON.stringify(row.input)}`);
  }
});

test('v0.30.2: char-by-char streaming createTranscript redacts RouterOS print/terse and Cisco tacacs/radius blocks in .log and .cast', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v302-redact-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true });
  const sid = '33333333-4444-4555-8666-777777777777';
  const tx = audit.createTranscript(sid, { user: 'ops', hostname: 'r1', host: '10.0.0.1', port: 22, started_at: new Date().toISOString() });

  const streamPayload = [
    '[admin@R1] > /snmp/community/print\r\n',
    'Columns: NAME, ADDRESSES\r\n',
    '#   NAME    ADDRESSES\r\n',
    '0 * SECRET_TBL  10.0.0.0/8\r\n',
    '[admin@R1] > /snmp/community/print terse\r\n',
    '0 name=SECRET_TERSE addresses=10.0.0.0/8\r\n',
    '[admin@R1] > /interface print terse\r\n',
    '0 name=ether1\r\n',
    'tacacs server T1\r\n',
    ' address ipv4 10.0.0.1\r\n',
    ' key 7 SECRET_TACACS\r\n',
    '!\r\n',
    'radius server R1\r\n',
    ' address ipv4 10.0.0.2\r\n',
    ' key SECRET_RADIUS\r\n',
    '!\r\n',
    'key chain OSPF\r\n',
  ].join('');

  for (const ch of streamPayload) {
    tx.write(ch);
  }
  await tx.close();

  const log = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
  const cast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8');

  for (const secret of ['SECRET_TBL', 'SECRET_TERSE', 'SECRET_TACACS', 'SECRET_RADIUS']) {
    assert.ok(!log.includes(secret), `transcript .log leaked ${secret}:\n${log}`);
    assert.ok(!cast.includes(secret), `recording .cast leaked ${secret}:\n${cast}`);
  }
  assert.ok(log.includes('0 * [REDACTED]  10.0.0.0/8'), 'RouterOS print table NAME column must be redacted');
  assert.ok(log.includes('0 name=[REDACTED] addresses=10.0.0.0/8'), 'RouterOS terse name= must be redacted');
  assert.ok(log.includes('0 name=ether1'), '/interface print terse name=ether1 must remain unchanged');
  assert.ok(log.includes(' key 7 [REDACTED]'), 'Cisco tacacs server key 7 must be redacted');
  assert.ok(log.includes(' key [REDACTED]'), 'Cisco radius server key must be redacted');
  assert.ok(log.includes('key chain OSPF'), 'ordinary line key chain OSPF after block must remain unchanged');
});

test('v0.30.2 (PR #31 review 1a-1c): char-by-char streaming redacts shortened/relative RouterOS commands, Cisco config-mode AAA keys, and --More-- paged keys in .log and .cast', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v302-rev-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true });
  const sid = '44444444-5555-4666-8777-888888888888';
  const tx = audit.createTranscript(sid, { user: 'ops', hostname: 'r1', host: '10.0.0.1', port: 22, started_at: new Date().toISOString() });

  const bs10 = '\b'.repeat(10);
  const sp10 = ' '.repeat(10);
  const streamPayload = [
    // 1a: all 5 shortened / relative RouterOS variants
    '[admin@R1] > /snmp/community/pr\r\nColumns: NAME, ADDRESSES\r\n#   NAME    ADDRESSES\r\n0 * SECRET_A1  10.0.0.0/8\r\n',
    '[admin@R1] > /snmp comm pri\r\nColumns: NAME, ADDRESSES\r\n#   NAME    ADDRESSES\r\n0 * SECRET_A2  10.0.0.0/8\r\n',
    '[admin@R1] > snmp/community/print\r\nColumns: NAME, ADDRESSES\r\n#   NAME    ADDRESSES\r\n0 * SECRET_A3  10.0.0.0/8\r\n',
    '[admin@R1] /snmp> community/print\r\nColumns: NAME, ADDRESSES\r\n#   NAME    ADDRESSES\r\n0 * SECRET_A4  10.0.0.0/8\r\n',
    '[admin@R1] /snmp/community> pr\r\nColumns: NAME, ADDRESSES\r\n#   NAME    ADDRESSES\r\n0 * SECRET_A5  10.0.0.0/8\r\n',
    // Unchanged RouterOS tables
    '[admin@R1] > /ip/address/print\r\nColumns: ADDRESS, NETWORK, INTERFACE\r\n#   ADDRESS          NETWORK      INTERFACE\r\n0   10.0.0.1/24      10.0.0.0     ether1\r\n',
    '[admin@R1] > /interface/print\r\nColumns: NAME, TYPE\r\n#   NAME    TYPE\r\n0 R ether1  ether\r\n',
    // 1b: Cisco config mode when key is not the first line
    'sw(config)#tacacs server T1\r\nsw(config-server-tacacs)#address ipv4 10.0.0.1\r\nsw(config-server-tacacs)#key 7 SECRET_B1\r\nsw(config-server-tacacs)#exit\r\n',
    'sw(config)#radius server R1\r\nsw(config-server-radius)#address ipv4 10.0.0.2\r\nsw(config-server-radius)#key SECRET_B2\r\nsw(config-server-radius)#end\r\n',
    // 1c: Paging inside tacacs/radius server block (both backspace and CR forms)
    `tacacs server T2\r\n address ipv4 10.0.0.3\r\n --More-- ${bs10}${sp10}${bs10} key 7 SECRET_C1\r\n!\r\n`,
    'radius server R2\r\n address ipv4 10.0.0.4\r\n --More-- \r         \r key 7 SECRET_C2\r\n!\r\n',
    // Ordinary unchanged lines
    'neighbor PG description password reset\r\n',
    'key chain OSPF\r\n',
  ].join('');

  for (const ch of streamPayload) {
    tx.write(ch);
  }
  await tx.close();

  const log = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
  const cast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8');

  for (const secret of ['SECRET_A1', 'SECRET_A2', 'SECRET_A3', 'SECRET_A4', 'SECRET_A5', 'SECRET_B1', 'SECRET_B2', 'SECRET_C1', 'SECRET_C2']) {
    assert.ok(!log.includes(secret), `transcript .log leaked ${secret}:\n${log}`);
    assert.ok(!cast.includes(secret), `recording .cast leaked ${secret}:\n${cast}`);
  }
  assert.ok(log.includes('0   10.0.0.1/24      10.0.0.0     ether1'), '/ip/address/print must stay unchanged');
  assert.ok(log.includes('0 R ether1  ether'), '/interface/print must stay unchanged');
  assert.ok(log.includes('neighbor PG description password reset'), 'neighbor PG description password reset must stay unchanged');
  assert.ok(log.includes('key chain OSPF'), 'key chain OSPF must stay unchanged');
});

test('v0.30.2 (PR #31 reg 1): cursor movement C/G with huge counts and repeated moves is bounded without cutting long normal text', () => {
  const digits400 = '9'.repeat(400);
  const cases = [
    ['C_999999999', '\x1b[999999999Cx\n'],
    ['G_999999999', '\x1b[999999999Gx\n'],
    ['C_400digits', `\x1b[${digits400}Cx\n`],
    ['G_400digits', `\x1b[${digits400}Gx\n`],
    ['C_5000x9999', `${'\x1b[9999C'.repeat(5000)}x\n`],
  ];
  for (const [label, input] of cases) {
    const t0 = Date.now();
    const outStrip = stripAnsi(input);
    const outRender = renderTerminalText(input);
    const outRedact = redactSecrets(input);
    const elapsed = Date.now() - t0;
    assert.ok(elapsed < 1000, `${label} took ${elapsed}ms (>= 1000ms)`);
    assert.ok(outStrip.length <= 4200, `${label} stripAnsi output too large: ${outStrip.length}`);
    assert.ok(outRender.length <= 4200, `${label} renderTerminalText output too large: ${outRender.length}`);
    assert.ok(outRedact.length <= 4200, `${label} redactSecrets output too large: ${outRedact.length}`);
    assert.ok(outRender.includes('x'), `${label} renderTerminalText lost trailing character x`);
    assert.ok(outRedact.includes('x'), `${label} lost trailing character x`);
  }
  // Normal text longer than 4096 must not be cut (plain or colored).
  const longText = 'A'.repeat(6000);
  const coloredLong = `\x1b[32m${longText}\x1b[0m\r\n`;
  assert.equal(stripAnsi(coloredLong), `${longText}\n`, 'long colored line must not be cut by stripAnsi');
  assert.equal(renderTerminalText(coloredLong), `${longText}\n`, 'long colored line must not be cut by renderTerminalText');
  assert.equal(redactSecrets(coloredLong), `${longText}\n`, 'long colored line must not be cut by redactSecrets');
});

test('v0.30.2 (PR #31 reg 2): erased secrets never leak into .log or .cast (chunk & char-by-char), colors stay in .cast, and overwritten non-secrets stay in .log', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v302-reg2-'));
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true });

  const erase45 = '\b \b'.repeat(45);
  const coloredLine = '\x1b[1;32m[admin@R1]\x1b[0m > \x1b[36mshow version\x1b[0m\r\n';
  const payload = [
    'sw(config)#snmp-server community SECRET_E1 RO\r\x1b[Ksw(config)#show version\r\n',
    'sw# username bob password SECRET_E2\r\x1b[Ksw# show clock\r\n',
    `sw(config)#snmp-server community SECRET_E3 RO${erase45}exit\r\n`,
    '[admin@R1] > /ppp secret add name=x password=SECRET_E4\r\x1b[K[admin@R1] > /ip address print\r\n',
    // Overwritten text without secrets must stay visible in .log
    'sw# show interface brief\r\x1b[Ksw# show clock\r\n',
    // Colored line without secrets must be written unchanged to .cast
    coloredLine,
    // Erased /snmp/community/print replaced by /ip/address/print must NOT corrupt multi-line state
    '[admin@R1] > /snmp/community/print\r\x1b[K[admin@R1] > /ip/address/print\r\n',
    'Columns: ADDRESS, NETWORK, INTERFACE\r\n',
    '#   ADDRESS          NETWORK      INTERFACE\r\n',
    '0   10.0.0.1/24      10.0.0.0     ether1\r\n',
    // Inside tacacs block: erased key followed by ! must redact key and close block
    'tacacs server T9\r\n',
    ' address ipv4 10.0.0.9\r\n',
    ' key 7 SECRET_E5\r\x1b[K!\r\n',
    'key chain OSPF\r\n',
  ].join('');

  for (const mode of ['whole', 'char']) {
    const sid = mode === 'whole'
      ? '55555555-1111-4222-8333-444444444444'
      : '55555555-2222-4222-8333-444444444444';
    const tx = audit.createTranscript(sid, { user: 'ops', hostname: 'sw1', host: '10.0.0.1', port: 22, started_at: new Date().toISOString() });
    if (mode === 'whole') {
      tx.write(payload);
    } else {
      for (const ch of payload) tx.write(ch);
    }
    await tx.close();

    const log = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
    const cast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8');

    for (const secret of ['SECRET_E1', 'SECRET_E2', 'SECRET_E3', 'SECRET_E4', 'SECRET_E5']) {
      assert.ok(!log.includes(secret), `[${mode}] .log leaked ${secret}:\n${log}`);
      assert.ok(!cast.includes(secret), `[${mode}] .cast leaked ${secret}:\n${cast}`);
    }
    // .log keeps erased text with secrets redacted
    assert.ok(log.includes('sw(config)#snmp-server community [REDACTED] RO'), `[${mode}] .log missing redacted case 1`);
    assert.ok(log.includes('sw# username bob password [REDACTED]'), `[${mode}] .log missing redacted case 2`);
    assert.ok(log.includes('password=[REDACTED]'), `[${mode}] .log missing redacted case 4`);
    assert.ok(log.includes(' key 7 [REDACTED]'), `[${mode}] .log missing redacted case 5`);
    // .log keeps overwritten non-secret text
    assert.ok(log.includes('sw# show interface brief'), `[${mode}] .log lost overwritten non-secret text`);
    assert.ok(log.includes('sw# show clock'), `[${mode}] .log missing final non-secret text`);
    // Multi-line state remained accurate
    assert.ok(log.includes('0   10.0.0.1/24      10.0.0.0     ether1'), `[${mode}] /ip/address/print was altered`);
    assert.ok(log.includes('key chain OSPF'), `[${mode}] key chain OSPF was altered`);
    // Colored line without secrets is written identically in .cast
    const castPayloads = cast.trim().split('\n').slice(1).map((l) => JSON.parse(l)[2]);
    assert.ok(castPayloads.includes(coloredLine), `[${mode}] colored non-secret line was modified in .cast`);
  }
});

test('v0.30.3: /healthz reports the proxy version so LibreNMS can detect a mismatch', async (t) => {
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-303-')) });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  t.after(() => httpServer.close());
  const body = await (await fetch(`http://127.0.0.1:${httpServer.address().port}/healthz`)).json();
  const pkg = JSON.parse(fs.readFileSync(path.resolve(import.meta.dirname, '../package.json'), 'utf8'));
  assert.deepEqual(body, { ok: true, version: pkg.version, active_sessions: 0 });
});

test('v0.30.3: explainConnectionFailure always gives a readable message', async () => {
  const vm = await import('node:vm');
  const src = fs.readFileSync(path.resolve(import.meta.dirname, '../../resources/assets/webssh-common.js'), 'utf8');
  const explain = (fetchImpl) => {
    const w = { document: {}, fetch: fetchImpl };
    w.window = w;
    vm.createContext(w);
    vm.runInContext(src, w);
    return w.WebSshCommon.explainConnectionFailure('/status');
  };
  assert.equal(await explain(async () => ({ ok: true, json: async () => ({ message: 'The proxy is not running.' }) })), 'The proxy is not running.');
  for (const broken of [async () => ({ ok: false }), async () => ({ ok: true, json: async () => ({}) }), async () => ({ ok: true, json: async () => { throw new Error('html'); } }), async () => { throw new Error('offline'); }]) {
    assert.match(await explain(broken), /Could not connect to the WebSSH proxy/);
  }
});

test('v0.31.1 1.1: ssh ticket rejects command policy pattern longer than 256 bytes', () => {
  const now = Math.floor(Date.now() / 1000);
  const tok = signTicket({
    typ: 'ssh', jti: 'jti-long-allow-311', uid: 1, user: 'u',
    device_id: 1, hostname: 'h', host: '10.0.0.1', port: 22, legacy: false,
    cmd_policy: { role: 'r', allow: '^show\\s+' + 'a'.repeat(260) },
    iat: now, exp: now + 30,
  }, SECRET);
  assert.throws(() => verifyTicket(tok, SECRET, new ReplayGuard(), now), /Invalid command policy/);
});

test('v0.31.1 1.4: keyboard-interactive prompt pauses handshake timer and closes on expiry without empty answers', async (t) => {
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let receivedKiAnswers = null;
  const sshServer = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      if (ctx.method === 'keyboard-interactive') {
        ctx.prompt([{ prompt: 'OTP code: ', echo: false }], (answers) => {
          receivedKiAnswers = answers;
          if (answers[0] === '123456') ctx.accept();
          else ctx.reject();
        });
      } else {
        ctx.reject(['keyboard-interactive']);
      }
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (a) => a());
        s.on('shell', (a) => {
          const ch = a();
          ch.write('ok# ');
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-ki311-'));
  const { httpServer } = createProxyServer({
    secret: SECRET,
    auditDir: tmpDir,
    recordTranscripts: false,
    connectTimeoutMs: 1500,
    kiPromptTimeoutMs: 4000,
    maxLoginMs: 10000,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    sshServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // Case A: answer after 2000ms (> connectTimeoutMs 1500ms) succeeds!
  const now = Math.floor(Date.now() / 1000);
  const tokA = signTicket({
    typ: 'ssh', jti: 'jti-ki-ok-311-0001', uid: 1, user: 'alice',
    device_id: 1, hostname: 'mfa-sw', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: now, exp: now + 30,
  }, SECRET);
  const wsA = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokA)}`);
  const gotConnected = await new Promise((resolve) => {
    wsA.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') wsA.send(JSON.stringify({ type: 'auth', username: 'u', password: 'pw' }));
      if (m.type === 'kbd_interactive') {
        assert.ok(m.timeout_s >= 1, 'kbd_interactive must include timeout_s');
        setTimeout(() => {
          wsA.send(JSON.stringify({ type: 'kbd_interactive_response', responses: ['123456'] }));
        }, 2000);
      }
      if (m.type === 'connected') resolve(true);
      if (m.type === 'error') resolve(m.message);
    });
  });
  wsA.close();
  assert.equal(gotConnected, true, `expected connected after delayed OTP, got ${gotConnected}`);

  // Case B: no answer closes without sending empty answers to device.
  receivedKiAnswers = null;
  const tokB = signTicket({
    typ: 'ssh', jti: 'jti-ki-exp-311-002', uid: 1, user: 'alice',
    device_id: 1, hostname: 'mfa-sw', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: now, exp: now + 30,
  }, SECRET);
  const wsB = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokB)}`);
  const expiryMsg = await new Promise((resolve) => {
    wsB.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') wsB.send(JSON.stringify({ type: 'auth', username: 'u', password: 'pw' }));
      if (m.type === 'error') resolve(m.message);
    });
  });
  assert.match(expiryMsg, /code was not entered in time/i);
  assert.equal(receivedKiAnswers, null, 'must NOT send empty answers on OTP prompt expiry');
});

test('v0.31.1 1.5 (PR #36 item 1): WebSocket ping survives slow upload and download >5 intervals via throttled TCP relay, and terminates silent client with session_end', async (t) => {
  const net = await import('node:net');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-ping311-'));
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let uploadedSize = 0;
  const downloadBytes = Buffer.alloc(256 * 1024, 0x41);
  const sshServer = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (a) => a());
        s.on('shell', (a) => {
          const ch = a();
          ch.write('ok# ');
        });
        s.on('sftp', (acceptSftp) => {
          const sftp = acceptSftp();
          let handleCount = 0;
          const handles = new Map();
          sftp.on('OPEN', (reqid, filename, flags) => {
            const h = Buffer.alloc(4);
            h.writeUInt32BE(++handleCount, 0);
            handles.set(h.toString('hex'), { filename, flags, offset: 0, buf: [] });
            sftp.handle(reqid, h);
          });
          sftp.on('WRITE', (reqid, handle, offset, data) => {
            const st = handles.get(handle.toString('hex'));
            if (st) st.buf.push(data);
            sftp.status(reqid, 0);
          });
          sftp.on('STAT', (reqid) => {
            sftp.attrs(reqid, { mode: 0o100644, uid: 0, gid: 0, size: downloadBytes.length, atime: 0, mtime: 0 });
          });
          sftp.on('READ', (reqid, handle, offset, length) => {
            if (offset >= downloadBytes.length) {
              sftp.status(reqid, 1); // EOF
              return;
            }
            sftp.data(reqid, downloadBytes.subarray(offset, Math.min(downloadBytes.length, offset + length)));
          });
          sftp.on('CLOSE', (reqid, handle) => {
            const st = handles.get(handle.toString('hex'));
            if (st && st.buf.length > 0) {
              uploadedSize = Buffer.concat(st.buf).length;
            }
            handles.delete(handle.toString('hex'));
            sftp.status(reqid, 0);
          });
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const { httpServer } = createProxyServer({
    secret: SECRET,
    auditDir: tmpDir,
    recordTranscripts: false,
    wsPingIntervalMs: 500,
  });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;

  // Create a speed-limiting TCP relay with real backpressure between WebSocket client and proxy.
  const makeRelay = async (upRate, downRate, tickMs = 20) => {
    const relay = net.createServer((clientSock) => {
      const upstream = net.connect(proxyPort, '127.0.0.1');
      let upQueue = [];
      let downQueue = [];
      let upQueuedBytes = 0;
      let downQueuedBytes = 0;
      const pump = (queue, dest, maxBytes) => {
        if (!queue.length || dest.destroyed) return 0;
        let sent = 0;
        while (queue.length && sent < maxBytes) {
          const buf = queue[0];
          const take = Math.min(buf.length, maxBytes - sent);
          dest.write(take === buf.length ? buf : buf.subarray(0, take));
          if (take === buf.length) queue.shift();
          else queue[0] = buf.subarray(take);
          sent += take;
        }
        return sent;
      };
      const iv = setInterval(() => {
        upQueuedBytes -= pump(upQueue, upstream, upRate);
        if (upQueuedBytes < upRate * 2 && !clientSock.destroyed) clientSock.resume();
        downQueuedBytes -= pump(downQueue, clientSock, downRate);
        if (downQueuedBytes < downRate * 2 && !upstream.destroyed) upstream.resume();
      }, tickMs);
      clientSock.on('data', (d) => {
        upQueue.push(d);
        upQueuedBytes += d.length;
        if (upQueuedBytes >= upRate * 4) clientSock.pause();
      });
      upstream.on('data', (d) => {
        downQueue.push(d);
        downQueuedBytes += d.length;
        if (downQueuedBytes >= downRate * 4) upstream.pause();
      });
      const done = () => {
        clearInterval(iv);
        upQueue = [];
        downQueue = [];
        clientSock.destroy();
        upstream.destroy();
      };
      clientSock.on('close', done);
      upstream.on('close', done);
      clientSock.on('error', done);
      upstream.on('error', done);
    });
    await new Promise((r) => relay.listen(0, '127.0.0.1', r));
    return relay;
  };
  const upRelay = await makeRelay(1024, 256 * 1024, 20);
  const dnRelay = await makeRelay(256 * 1024, 8 * 1024, 20);
  const upRelayPort = upRelay.address().port;
  const dnRelayPort = dnRelay.address().port;
  t.after(() => {
    upRelay.close();
    dnRelay.close();
    httpServer.close();
    sshServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const now = Math.floor(Date.now() / 1000);

  // 1) Slow upload (> 5 ping intervals of 500ms => > 2500ms) finishes cleanly even with autoPong: false.
  const tokUp = signTicket({
    typ: 'ssh', jti: 'jti-ping-up-311-001', uid: 1, user: 'uploader',
    device_id: 1, hostname: 'sw1', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: now, exp: now + 30,
  }, SECRET);
  const wsUp = new WebSocket(`ws://127.0.0.1:${upRelayPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokUp)}`, { autoPong: false });
  const uploadPayload = Buffer.alloc(128 * 1024, 0x42);
  const upStart = Date.now();
  const uploadResult = await new Promise((resolve) => {
    wsUp.on('close', (code) => resolve({ ok: false, code }));
    wsUp.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') wsUp.send(JSON.stringify({ type: 'auth', username: 'u', password: 'pw' }));
      if (m.type === 'connected') {
        wsUp.send(JSON.stringify({ type: 'sftp_upload', path: '/tmp/slow.bin', data: uploadPayload.toString('base64') }));
      }
      if (m.type === 'sftp_uploaded') resolve({ ok: true, size: m.size, elapsed: Date.now() - upStart });
    });
  });
  wsUp.close();
  assert.equal(uploadResult.ok, true, `slow upload must finish cleanly, got ${JSON.stringify(uploadResult)}`);
  assert.ok(uploadResult.elapsed > 2500, `slow upload finished too fast (${uploadResult.elapsed}ms) to exceed 5 ping intervals of 500ms`);
  assert.equal(uploadedSize, uploadPayload.length);

  // 2) Slow download (> 5 ping intervals of 500ms => > 2500ms) finishes cleanly via throttled relay.
  // Sends 4 x 256 KB files sequentially so total transfer spans >5 intervals while each individual
  // frame fits within 3*interval (on Linux loopback tcp_wmem+tcp_rmem ~10 MB absorbs a single SFTP
  // frame in-kernel so ws.bufferedAmount stays 0 and ping frames wait behind that frame).
  const tokDn = signTicket({
    typ: 'ssh', jti: 'jti-ping-dn-311-002', uid: 1, user: 'downloader',
    device_id: 1, hostname: 'sw1', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: now, exp: now + 30,
  }, SECRET);
  const wsDn = new WebSocket(`ws://127.0.0.1:${dnRelayPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokDn)}`, { autoPong: true });
  const dnStart = Date.now();
  const dnCount = 4;
  let dnGot = 0;
  let dnLastLen = 0;
  const downloadResult = await new Promise((resolve) => {
    wsDn.on('close', (code) => resolve({ ok: false, code, got: dnGot }));
    wsDn.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') wsDn.send(JSON.stringify({ type: 'auth', username: 'u', password: 'pw' }));
      if (m.type === 'connected') {
        wsDn.send(JSON.stringify({ type: 'sftp_download', path: '/tmp/slow0.bin' }));
      }
      if (m.type === 'sftp_file') {
        dnGot += 1;
        dnLastLen = Buffer.from(m.data, 'base64').length;
        if (dnGot < dnCount) {
          wsDn.send(JSON.stringify({ type: 'sftp_download', path: `/tmp/slow${dnGot}.bin` }));
        } else {
          resolve({ ok: true, got: dnGot, len: dnLastLen, elapsed: Date.now() - dnStart });
        }
      }
    });
  });
  wsDn.close();
  assert.equal(downloadResult.ok, true, `slow download must finish cleanly, got ${JSON.stringify(downloadResult)}`);
  assert.ok(downloadResult.elapsed > 2500, `slow download finished too fast (${downloadResult.elapsed}ms) to exceed 5 ping intervals of 500ms`);
  assert.equal(downloadResult.len, downloadBytes.length);

  // 3) Completely silent client is terminated after 3 missed checks and session_end is recorded.
  const tokDead = signTicket({
    typ: 'ssh', jti: 'jti-ping-dead-311', uid: 1, user: 'silent_user',
    device_id: 1, hostname: 'sw1', host: '127.0.0.1', port: sshPort, legacy: false,
    iat: now, exp: now + 30,
  }, SECRET);
  const wsDead = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tokDead)}`, { autoPong: false });
  const deadClosed = await new Promise((resolve) => {
    const timer = setTimeout(() => resolve(false), 5000);
    wsDead.once('close', () => { clearTimeout(timer); resolve(true); });
    wsDead.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') wsDead.send(JSON.stringify({ type: 'auth', username: 'u', password: 'pw' }));
    });
  });
  assert.equal(deadClosed, true, 'completely silent client must be terminated after 3 missed checks');
  await waitForCondition(() => {
    const f = path.join(tmpDir, 'audit.jsonl');
    if (!fs.existsSync(f)) return false;
    const rows = fs.readFileSync(f, 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse);
    return rows.some((r) => r.event === 'session_end' && r.user === 'silent_user');
  }, 2000, 20, 'session_end audit record for silent client');
});

test('v0.31.1 PR #36 item 8: /metrics webssh_bulk_active reports real running bulk target count', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-m36-'));
  let release1;
  let release2;
  const mgr = createBulkJobManager({
    execFn: (p) => new Promise((r) => {
      const finish = () => r({ ok: true, status: 'ok', exit_code: 0, stdout: 'ok', stderr: '', duration_ms: 5 });
      if (p.device_id === 1) release1 = finish;
      else release2 = finish;
    }),
    maxConcurrent: 5,
  });
  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false, bulkJobs: mgr });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    release1?.();
    release2?.();
    httpServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const getMetric = async () => {
    const txt = await (await fetch(`http://127.0.0.1:${proxyPort}/metrics`, {
      headers: { 'X-WebSSH-Internal-Token': SECRET },
    })).text();
    const m = txt.match(/webssh_bulk_active\s+(\d+)/);
    return m ? Number(m[1]) : -1;
  };
  assert.equal(await getMetric(), 0);
  const job = mgr.start({
    command: 'show ver',
    skipCanary: true,
    targets: [
      { device_id: 1, host: '10.0.0.1', port: 22 },
      { device_id: 2, host: '10.0.0.2', port: 22 },
    ],
  });
  await waitForCondition(async () => (await getMetric()) === 2, 2000, 15, 'bulk_active == 2');
  release1();
  release2();
  await waitForCondition(() => mgr.get(job.job_id)?.status === 'done', 2000, 15, 'job done');
  assert.equal(await getMetric(), 0);
});

test('v0.31.1 1.10.1 & 1.10.2: symlink startup executes entrypoint and oversized body returns HTTP 413', async (t) => {
  const { spawnSync } = await import('node:child_process');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-sym311-'));
  const linkPath = path.join(tmpDir, 'server-link.js');
  fs.symlinkSync(path.resolve(import.meta.dirname, '../src/server.js'), linkPath);
  const res = spawnSync(process.execPath, [linkPath], {
    env: { ...process.env, WEBSSH_SECRET: 'short' },
    encoding: 'utf8',
  });
  assert.equal(res.status, 1);
  assert.match(res.stderr, /WEBSSH_SECRET must be at least 32 characters/);

  const { httpServer } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: false });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
  const resp = await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/approve`, {
    method: 'POST',
    headers: { 'X-WebSSH-Internal-Token': SECRET, 'Content-Type': 'application/json' },
    body: JSON.stringify({ key: 'x'.repeat(70 * 1024), fingerprint: 'SHA256:abc' }),
  });
  assert.equal(resp.status, 413);
  const data = await resp.json();
  assert.equal(data.error, 'Request too large');
});

test('v0.31.1 1.10.6: bulk job manager enforces total output byte cap without deleting running jobs', async () => {
  const mgr = createBulkJobManager({
    execFn: async (p) => {
      if (p.command === 'hang') await new Promise((r) => setTimeout(r, 200));
      return { ok: true, status: 'ok', exit_code: 0, stdout: 'A'.repeat(1024), stderr: '', duration_ms: 1 };
    },
    maxTotalBytes: 2500,
  });
  const j1 = mgr.start({ command: 'ok1', targets: [{ device_id: 1, host: '10.0.0.1', port: 22 }] });
  await waitForCondition(() => mgr.get(j1.job_id)?.status === 'done', 2000, 15, 'j1 done');
  const j2 = mgr.start({ command: 'ok2', targets: [{ device_id: 2, host: '10.0.0.2', port: 22 }] });
  await waitForCondition(() => mgr.get(j2.job_id)?.status === 'done', 2000, 15, 'j2 done');
  const jRun = mgr.start({ command: 'hang', targets: [{ device_id: 3, host: '10.0.0.3', port: 22 }] });
  const j3 = mgr.start({ command: 'ok3', targets: [{ device_id: 4, host: '10.0.0.4', port: 22 }] });
  await waitForCondition(() => mgr.get(j3.job_id)?.status === 'done', 2000, 15, 'j3 done');
  assert.equal(mgr.get(j1.job_id), null, 'oldest finished job must be pruned when over byte cap');
  assert.ok(mgr.get(jRun.job_id) !== null, 'running job must never be pruned');
  await waitForCondition(() => mgr.get(jRun.job_id)?.status === 'done', 2000, 20, 'jRun done');
});

test('v0.32.0 2.5: AuditLogger assigns a UUID event_id to every record', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-evtid-'));
  try {
    const logger = new AuditLogger({ auditDir: tmpDir, recordTranscripts: false });
    logger.record({ event: 'session_end', uid: 1, user: 'alice', hostname: 'sw1', at: new Date().toISOString() });
    logger.record({ event: 'session_end', uid: 1, user: 'alice', hostname: 'sw1', at: new Date().toISOString() });
    const rows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
    assert.equal(rows.length, 2);
    assert.match(String(rows[0].event_id || ''), /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
    assert.match(String(rows[1].event_id || ''), /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i);
    assert.notEqual(rows[0].event_id, rows[1].event_id);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v0.32.0 2.2 & 2.4: createTranscript writes asciicast resize events (flushing pending buffer, skipping duplicates) and exposes castTruncated', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-castsz-'));
  try {
    const logger = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true, maxTranscriptBytes: 400 });
    const tr = logger.createTranscript('11111111-1111-1111-1111-111111111111', {
      user: 'alice', hostname: 'sw1', host: '10.0.0.1', port: 22, cols: 120, rows: 32, started_at: new Date().toISOString(),
    });
    assert.equal(typeof tr.resize, 'function', 'transcript.resize must exist');
    tr.write('snmp-server community s3cr3t RO'); // unterminated pending line
    tr.resize(120, 32); // unchanged — must be skipped
    tr.resize(200, 50);
    tr.resize(200, 50); // duplicate — must be skipped
    tr.write('after-resize\n');
    await tr.close();
    const castLines = fs.readFileSync(path.join(tmpDir, 'transcripts', '11111111-1111-1111-1111-111111111111.cast'), 'utf8')
      .trim().split('\n').map(JSON.parse);
    const resizeEvts = castLines.slice(1).filter((e) => e[1] === 'r');
    assert.equal(resizeEvts.length, 1, `expected exactly 1 resize event, got ${JSON.stringify(resizeEvts)}`);
    assert.equal(resizeEvts[0][2], '200x50');
    const firstOutIdx = castLines.findIndex((e, i) => i > 0 && e[1] === 'o' && String(e[2]).includes('[REDACTED]'));
    const resizeIdx = castLines.findIndex((e, i) => i > 0 && e[1] === 'r');
    assert.ok(firstOutIdx > 0 && firstOutIdx < resizeIdx, 'pending line must be flushed and redacted BEFORE resize event');
    assert.ok(!JSON.stringify(castLines).includes('s3cr3t'), 'secret must remain redacted when flushed by resize');

    // Truncation test
    const tr2 = logger.createTranscript('22222222-2222-2222-2222-222222222222', {
      user: 'alice', hostname: 'sw1', host: '10.0.0.1', port: 22, cols: 80, rows: 24, started_at: new Date().toISOString(),
    });
    tr2.write('X'.repeat(600) + '\n');
    await tr2.close();
    assert.equal(tr2.castTruncated, true, 'castTruncated must be true when .cast hits maxTranscriptBytes');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('v0.32.0 2.1: bulk cancel records bulk_cancel with user, marks waiting as cancelled, and does NOT abort running command', async () => {
  const auditEvents = [];
  let releaseRunning;
  const mgr = createBulkJobManager({
    execFn: (p) => new Promise((resolve) => {
      if (p.device_id === 1) {
        releaseRunning = () => resolve({ ok: true, status: 'ok', exit_code: 0, stdout: 'finished', stderr: '', duration_ms: 10 });
      } else {
        resolve({ ok: true, status: 'ok', exit_code: 0, stdout: 'later', stderr: '', duration_ms: 1 });
      }
    }),
    audit: { record: (e) => auditEvents.push(e) },
    maxConcurrent: 2,
  });
  const job = mgr.start({
    uid: 7,
    actor: 'alice',
    command: 'show ver',
    targets: [
      { device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 },
      { device_id: 2, hostname: 'sw2', host: '10.0.0.2', port: 22 },
      { device_id: 3, hostname: 'sw3', host: '10.0.0.3', port: 22 },
    ],
  });
  await waitForCondition(() => typeof releaseRunning === 'function', 2000, 15, 'canary running');
  const cancelledSnap = mgr.cancel(job.job_id, { user: 'carol', uid: 99 });
  assert.equal(cancelledSnap.status, 'cancelled');
  const cancelEvt = auditEvents.find((e) => e.event === 'bulk_cancel');
  assert.ok(cancelEvt, 'bulk_cancel audit event must be recorded');
  assert.equal(cancelEvt.user, 'carol');
  assert.equal(cancelEvt.uid, 99);
  const cancelledRows = cancelledSnap.results.filter((r) => r.status === 'cancelled');
  assert.equal(cancelledRows.length, 2, 'waiting devices must appear as cancelled');
  // Now finish the already-running device — it must still complete with ok:true!
  releaseRunning();
  await waitForCondition(() => mgr.get(job.job_id)?.results?.some((r) => r.device_id === 1), 2000, 15, 'running device still finishes');
  const finalSnap = mgr.get(job.job_id);
  const dev1 = finalSnap.results.find((r) => r.device_id === 1);
  assert.equal(dev1.ok, true);
  assert.equal(dev1.status, 'ok');
  assert.equal(finalSnap.results.length, 3);
});

test('v0.32.0 2.1 & 2.2: watch/collab events & size sync, admin kill metadata, approval claims, SFTP interrupted, hostkey events, and /internal/audit', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webssh-v320-'));
  const { privateKey: hk } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  let slowReadHold = null;
  const sshServer = new SshServer({ hostKeys: [hk] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (a) => a());
        s.on('shell', (a) => { const ch = a(); ch.write('sw# '); });
        s.on('sftp', (acceptSftp) => {
          const sftp = acceptSftp();
          let hc = 0;
          sftp.on('OPEN', (reqid) => { const h = Buffer.alloc(4); h.writeUInt32BE(++hc, 0); sftp.handle(reqid, h); });
          sftp.on('STAT', (reqid) => sftp.attrs(reqid, { mode: 0o100644, uid: 0, gid: 0, size: 65536, atime: 0, mtime: 0 }));
          sftp.on('READ', (reqid, h, offset) => {
            if (offset === 0) sftp.data(reqid, Buffer.alloc(1024, 0x41));
            else slowReadHold = () => sftp.status(reqid, 1);
          });
          sftp.on('CLOSE', (reqid) => sftp.status(reqid, 0));
        });
      });
    });
  });
  await new Promise((r) => sshServer.listen(0, '127.0.0.1', r));
  const sshPort = sshServer.address().port;

  const { httpServer, hostKeys } = createProxyServer({ secret: SECRET, auditDir: tmpDir, recordTranscripts: true });
  await new Promise((r) => httpServer.listen(0, '127.0.0.1', r));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    slowReadHold?.();
    httpServer.close();
    sshServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // /internal/audit rejects unauthorized, strips secrets, stores approval event
  const unauth = await fetch(`http://127.0.0.1:${proxyPort}/internal/audit`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ event: 'approval_requested' }),
  });
  assert.equal(unauth.status, 403);
  const okAud = await fetch(`http://127.0.0.1:${proxyPort}/internal/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({
      event: 'approval_requested', uid: 2, user: 'bob', device_id: 10, hostname: 'sw1',
      approval_id: '0123456789abcdef', reason: 'CHG-123', password: 'NEVER', otp: '123456', input: 'secret',
    }),
  });
  assert.equal(okAud.status, 201);

  // Hostkey seed, scan, reject audit events
  const seedFp = 'SHA256:' + 'A'.repeat(43);
  await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/seed`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ host: '10.1.2.3', port: 22, fingerprints: [seedFp], approved_by: 'seeder' }),
  });
  await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ host: '127.0.0.1', port: sshPort, approved_by: 'scanner' }),
  });
  // Queue a pending key and reject it
  hostKeys.verify('10.1.2.3', 22, Buffer.from('fake-new-key-for-reject'), false, '', true);
  await fetch(`http://127.0.0.1:${proxyPort}/internal/hostkeys/reject`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ key: '10.1.2.3:22', rejected_by: 'rejecter' }),
  });

  // Owner session with approval_id + approver
  const now = Math.floor(Date.now() / 1000);
  const tok = signTicket({
    typ: 'ssh', jti: 'jti-v320-owner-01', uid: 2, user: 'bob', device_id: 10, hostname: 'sw1',
    host: '127.0.0.1', port: sshPort, legacy: false, approval_id: '0123456789abcdef', approver: 'netadmin',
    iat: now, exp: now + 30,
  }, SECRET);
  const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
  let sid = '';
  await new Promise((resolve) => {
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'sshbob', password: 'pw', cols: 110, rows: 35 }));
      if (m.type === 'connected') { sid = m.session_id; resolve(); }
    });
  });

  // Attach watcher -> check cols/rows in watching & resize forwarding
  const wTok = signTicket({
    typ: 'watch', mode: 'watch', jti: 'jti-v320-watch-01', uid: 1, user: 'watcher_admin',
    watch_session_id: sid, iat: now, exp: now + 30,
  }, SECRET);
  const wWs = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(wTok)}`);
  const watchMsgs = [];
  await new Promise((resolve) => {
    wWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      watchMsgs.push(m);
      if (m.type === 'watching') resolve();
    });
  });
  assert.equal(watchMsgs[0].cols, 110);
  assert.equal(watchMsgs[0].rows, 35);
  ws.send(JSON.stringify({ type: 'resize', cols: 160, rows: 48 }));
  await waitForCondition(() => watchMsgs.some((m) => m.type === 'resize' && m.cols === 160 && m.rows === 48), 2000, 15, 'watcher received resize');
  wWs.close();
  await waitForCondition(() => {
    const f = path.join(tmpDir, 'audit.jsonl');
    return fs.existsSync(f) && fs.readFileSync(f, 'utf8').includes('"watch_end"');
  }, 2000, 15, 'watch_end recorded');

  // Start an SFTP download that stalls, then admin kill with killed_by/killed_by_uid
  ws.send(JSON.stringify({ type: 'sftp_download', path: '/tmp/stalled.bin' }));
  await waitForCondition(() => typeof slowReadHold === 'function', 2000, 15, 'sftp read stalled');
  await fetch(`http://127.0.0.1:${proxyPort}/internal/sessions/${sid}/kill`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ killed_by: 'superadmin', killed_by_uid: 42 }),
  });
  await waitForCondition(() => {
    const rows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
    return rows.some((r) => r.event === 'session_end' && r.session_id === sid);
  }, 2000, 15, 'session_end recorded');

  const rows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map(JSON.parse);
  const startEvt = rows.find((r) => r.event === 'session_start' && r.session_id === sid);
  const endEvt = rows.find((r) => r.event === 'session_end' && r.session_id === sid);
  const appEvt = rows.find((r) => r.event === 'approval_requested');
  const sftpEvts = rows.filter((r) => r.event === 'sftp_download' && r.session_id === sid);
  assert.equal(appEvt.password, undefined);
  assert.equal(appEvt.otp, undefined);
  assert.equal(appEvt.input, undefined);
  assert.equal(startEvt.approval_id, '0123456789abcdef');
  assert.equal(startEvt.approver, 'netadmin');
  assert.equal(endEvt.approval_id, '0123456789abcdef');
  assert.equal(endEvt.approver, 'netadmin');
  assert.equal(endEvt.status, 'admin_killed');
  assert.equal(endEvt.killed_by, 'superadmin');
  assert.equal(endEvt.killed_by_uid, 42);
  assert.equal(endEvt.ssh_authenticated, true);
  assert.equal(endEvt.cast_truncated, false);
  assert.equal(sftpEvts.length, 1, 'exactly one sftp_download record on interrupt');
  assert.equal(sftpEvts[0].ok, false);
  assert.equal(sftpEvts[0].error, 'interrupted');
  assert.equal(sftpEvts[0].size, 1024);
  assert.ok(rows.some((r) => r.event === 'watch_start' && r.watcher_user === 'watcher_admin' && r.watcher_uid === 1));
  assert.ok(rows.some((r) => r.event === 'watch_end' && r.watcher_user === 'watcher_admin' && r.watcher_uid === 1));
  assert.ok(rows.some((r) => r.event === 'hostkey_seeded' && r.user === 'seeder' && r.host === '10.1.2.3'));
  assert.ok(rows.some((r) => r.event === 'hostkey_scanned' && r.user === 'scanner' && r.port === sshPort));
  assert.ok(rows.some((r) => r.event === 'hostkey_rejected' && r.user === 'rejecter' && r.host === '10.1.2.3'));
});

test('v0.33.0: ticket redact claim controls transcript/.cast per session without proxy restart', async (t) => {
  const { privateKey: hostKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048, privateKeyEncoding: { type: 'pkcs1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' },
  });
  const secretValue = 'S3cr3tSnmpComm99';
  const lineWithSecret = `snmp-server community ${secretValue} RO\r\n`;

  const sshServer = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const session = accept();
        session.on('pty', (acceptPty) => acceptPty?.());
        session.on('shell', (acceptShell) => {
          const stream = acceptShell();
          stream.write('sw1# ');
          stream.on('data', (chunk) => {
            const text = chunk.toString('utf8');
            if (text.includes('DUMP_SECRET')) {
              stream.write(lineWithSecret);
              stream.write('sw1# ');
            } else if (text.includes('EXIT_NOW')) {
              stream.end();
              client.end();
            }
          });
        });
      });
    });
  });
  await new Promise((resolve) => sshServer.listen(0, '127.0.0.1', resolve));
  t.after(() => sshServer.close());
  const sshPort = sshServer.address().port;

  // Ticket-level verification: omitted -> null, non-boolean -> true (fail closed), tampered -> rejected.
  const now0 = Math.floor(Date.now() / 1000);
  const omitTok = signTicket({
    typ: 'ssh', jti: 'jti-v330-omit-01', uid: 1, user: 'alice', device_id: 1, hostname: 'sw1',
    host: '127.0.0.1', port: sshPort, legacy: false, iat: now0, exp: now0 + 30,
  }, SECRET);
  assert.equal(verifyTicket(omitTok, SECRET, new ReplayGuard(), now0).redact, null);

  for (const [label, badVal] of [['str', 'false'], ['num', 0], ['null', null], ['obj', {}]]) {
    const badTok = signTicket({
      typ: 'ssh', jti: `jti-v330-bad-${label}`, uid: 1, user: 'alice', device_id: 1, hostname: 'sw1',
      host: '127.0.0.1', port: sshPort, legacy: false, redact: badVal, iat: now0, exp: now0 + 30,
    }, SECRET);
    assert.equal(verifyTicket(badTok, SECRET, new ReplayGuard(), now0).redact, true, `non-boolean redact (${label}) must fail closed to true`);
  }

  const origTok = signTicket({
    typ: 'ssh', jti: 'jti-v330-tamper-01', uid: 1, user: 'alice', device_id: 1, hostname: 'sw1',
    host: '127.0.0.1', port: sshPort, legacy: false, redact: true, iat: now0, exp: now0 + 30,
  }, SECRET);
  const [encPart, sigPart] = origTok.split('.');
  const tamperedPayload = JSON.parse(Buffer.from(encPart, 'base64url').toString('utf8'));
  tamperedPayload.redact = false;
  const tamperedTok = `${Buffer.from(JSON.stringify(tamperedPayload)).toString('base64url')}.${sigPart}`;
  assert.throws(() => verifyTicket(tamperedTok, SECRET, new ReplayGuard(), now0), /signature/i);

  // Real proxy server with env/default redactSecrets: true. No restart between sessions.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-v330-'));
  const audit = new AuditLogger({ auditDir: tmpDir, recordTranscripts: true, redactSecrets: true });
  const { httpServer } = createProxyServer({
    secret: SECRET,
    auditDir: tmpDir,
    audit,
    recordTranscripts: true,
    redactSecrets: true,
    strictHostKey: false,
  });
  await new Promise((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
  const proxyPort = httpServer.address().port;
  t.after(() => {
    httpServer.close();
    sshServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // /internal/audit must accept setting_changed.
  const scResp = await fetch(`http://127.0.0.1:${proxyPort}/internal/audit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': SECRET },
    body: JSON.stringify({ event: 'setting_changed', setting: 'redact_secrets', old_value: true, new_value: false, user: 'netadmin', uid: 1 }),
  });
  assert.equal(scResp.status, 201, '/internal/audit must accept setting_changed');

  const runSession = async (jti, redactClaim, mutateBeforeDump = null) => {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      typ: 'ssh', jti, uid: 1, user: 'netadmin', device_id: 1, hostname: 'sw1',
      host: '127.0.0.1', port: sshPort, legacy: false, iat: now, exp: now + 30,
    };
    if (redactClaim !== undefined) payload.redact = redactClaim;
    const tok = signTicket(payload, SECRET);
    const ws = new WebSocket(`ws://127.0.0.1:${proxyPort}/plugin/webssh/ws?ticket=${encodeURIComponent(tok)}`);
    let sid = '';
    await new Promise((resolve) => {
      ws.on('message', (raw) => {
        const m = JSON.parse(raw.toString('utf8'));
        if (m.type === 'ready') ws.send(JSON.stringify({ type: 'auth', username: 'admin', password: 'pw', cols: 100, rows: 30 }));
        if (m.type === 'connected') { sid = m.session_id; resolve(); }
      });
    });
    if (mutateBeforeDump) mutateBeforeDump();
    let seenPromptAfter = false;
    ws.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8'));
      if (m.type === 'output' && String(m.data || '').includes(secretValue)) {
        seenPromptAfter = true;
      }
    });
    ws.send(JSON.stringify({ type: 'input', data: 'DUMP_SECRET\r' }));
    await waitForCondition(() => seenPromptAfter, 3000, 15, 'live terminal always receives real secret');
    ws.send(JSON.stringify({ type: 'input', data: 'EXIT_NOW\r' }));
    await waitForCondition(() => {
      const f = path.join(tmpDir, 'audit.jsonl');
      return fs.existsSync(f) && fs.readFileSync(f, 'utf8').includes(`"session_end"`) && fs.readFileSync(f, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)).some((r) => r.event === 'session_end' && r.session_id === sid);
    }, 3000, 15, `session_end recorded for ${jti}`);
    ws.close();
    const log = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.log`), 'utf8');
    const cast = fs.readFileSync(path.join(tmpDir, 'transcripts', `${sid}.cast`), 'utf8');
    const events = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l)).filter((r) => r.session_id === sid);
    return {
      sid,
      log,
      cast,
      start: events.find((e) => e.event === 'session_start'),
      end: events.find((e) => e.event === 'session_end'),
    };
  };

  // Session 1: redact: false -> secret saved in readable text in .log and .cast
  const sOff = await runSession('jti-v330-off-01', false);
  assert.ok(sOff.log.includes(secretValue), 'redact:false must keep secret in .log');
  assert.ok(sOff.cast.includes(secretValue), 'redact:false must keep secret in .cast');
  assert.equal(sOff.start.redacted, false);
  assert.equal(sOff.end.redacted, false);

  // Session 2: redact: true (no proxy restart!) -> secret redacted in .log and .cast
  const sOn = await runSession('jti-v330-on-01', true);
  assert.ok(!sOn.log.includes(secretValue) && sOn.log.includes('[REDACTED]'), 'redact:true must redact .log');
  assert.ok(!sOn.cast.includes(secretValue) && sOn.cast.includes('[REDACTED]'), 'redact:true must redact .cast');
  assert.equal(sOn.start.redacted, true);
  assert.equal(sOn.end.redacted, true);

  // Session 3: omitted redact claim -> falls back to proxy's default (true)
  const sOmit = await runSession('jti-v330-omit-02', undefined);
  assert.ok(!sOmit.log.includes(secretValue) && sOmit.log.includes('[REDACTED]'), 'omitted redact uses proxy env (true) for .log');
  assert.ok(!sOmit.cast.includes(secretValue) && sOmit.cast.includes('[REDACTED]'), 'omitted redact uses proxy env (true) for .cast');
  assert.equal(sOmit.start.redacted, true);
  assert.equal(sOmit.end.redacted, true);

  // Session 4: started with redact: true, audit.redactSecrets flipped mid-session -> still redacts
  const sMid = await runSession('jti-v330-mid-01', true, () => { audit.redactSecrets = false; });
  assert.ok(!sMid.log.includes(secretValue) && sMid.log.includes('[REDACTED]'), 'mid-session change must not alter open session .log');
  assert.ok(!sMid.cast.includes(secretValue) && sMid.cast.includes('[REDACTED]'), 'mid-session change must not alter open session .cast');
  assert.equal(sMid.start.redacted, true);
  assert.equal(sMid.end.redacted, true);

  // Confirm setting_changed was persisted.
  const allRows = fs.readFileSync(path.join(tmpDir, 'audit.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l));
  assert.ok(allRows.some((r) => r.event === 'setting_changed' && r.setting === 'redact_secrets' && r.old_value === true && r.new_value === false));
});
