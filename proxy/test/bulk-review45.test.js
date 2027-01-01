import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { createProxyServer } from '../src/server.js';
import { HostKeyStore } from '../src/hostkeys.js';
import { execSshCommand } from '../src/ssh-bridge.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '../..');
const require = createRequire(import.meta.url);
const { Server: SshServer } = require('ssh2');
const BulkUI = require(path.join(REPO, 'resources/assets/webssh-bulk-ui.js'));

const SECRET = 'review45-test-secret-0123456789abcdefghijklmnopqrstuvwxyz';
const INTERNAL_TOKEN = 'review45-internal-tok-0123456789abcdef';

function makeHostKey() {
  return crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
    publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  }).privateKey;
}

async function startMockSsh(hostKey, handler) {
  const server = new SshServer({ hostKeys: [hostKey] }, handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    port: server.address().port,
    close: () => {
      try { server.closeAllConnections?.(); } catch {}
      return new Promise((r) => {
        const t = setTimeout(r, 400);
        server.close(() => { clearTimeout(t); r(); });
      });
    },
  };
}

function readAuditEvents(auditDir) {
  const p = path.join(auditDir, 'audit.jsonl');
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

async function waitForJob(proxyPort, jobId, timeoutMs = 15000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const r = await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs/${jobId}`, {
      headers: { 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
    });
    const j = await r.json();
    if (j.status !== 'running') return j;
    await new Promise((res) => setTimeout(res, 50));
  }
  throw new Error(`Job ${jobId} timed out`);
}

test('PR45 item 1: proxy reports exact command_sent and status on real SSH servers and audit log', async (t) => {
  const hostKey = makeHostKey();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-rev45-i1-'));
  const arrived = {
    execTimeout: [],
    signal: [],
    exitOne: [],
    shellErr: [],
    authFail: [],
    shutdownMid: [],
  };

  let shutdownStarted = null;
  const shutdownReady = new Promise((r) => { shutdownStarted = r; });

  const srv = await startMockSsh(hostKey, (client) => {
    let user = '';
    client.on('error', () => {});
    client.on('authentication', (ctx) => {
      user = ctx.username;
      if (user === 'badauth') {
        ctx.reject(['password']);
        return;
      }
      if (ctx.method === 'password' && ctx.password === 'pw') {
        ctx.accept();
        return;
      }
      ctx.reject(['password']);
    });
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (acc) => acc());
        s.on('exec', (acceptExec, _rej, info) => {
          const ch = acceptExec();
          if (user === 'exectimeout') {
            arrived.execTimeout.push(info.command);
            ch.write('working...\n');
            // intentionally never close
            return;
          }
          if (user === 'siguser') {
            arrived.signal.push(info.command);
            ch.write('partial\n');
            ch.exit('TERM', false, 'terminated');
            ch.end();
            return;
          }
          if (user === 'exit1') {
            arrived.exitOne.push(info.command);
            ch.write('step 1 done\n');
            ch.stderr.write('step 2 failed: rejected by device\n');
            ch.exit(1);
            ch.end();
            return;
          }
          if (user === 'shutdownmid') {
            arrived.shutdownMid.push(info.command);
            ch.write('started\n');
            shutdownStarted();
            // stay open until proxy shutdown
            return;
          }
          ch.write('ok\n');
          ch.exit(0);
          ch.end();
        });
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          const prompt = user === 'shellerr' ? 'SW-ERR#' : 'SW-OK#';
          sh.write(`${prompt} `);
          let buf = '';
          sh.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (!buf.includes('\n')) return;
            const lines = buf.split('\n');
            buf = lines.pop();
            for (const line of lines) {
              const trimmed = line.trim();
              if (!trimmed) continue;
              if (trimmed === 'exit') {
                sh.exit(0);
                sh.end();
                return;
              }
              arrived.shellErr.push(trimmed);
              if (user === 'shellerr') {
                sh.write(`${trimmed}\r\n% Invalid input detected at '^' marker.\r\n${prompt} `);
              } else {
                sh.write(`${trimmed}\r\nOK\r\n${prompt} `);
              }
            }
          });
        });
      });
    });
  });

  // Closed port for connect failure
  const deadSrv = http.createServer();
  await new Promise((r) => deadSrv.listen(0, '127.0.0.1', r));
  const deadPort = deadSrv.address().port;
  await new Promise((r) => deadSrv.close(r));

  const hk = new HostKeyStore({ auditDir: tmpDir });
  const { httpServer: proxyServer, shutdown } = createProxyServer({
    secret: SECRET,
    internalToken: INTERNAL_TOKEN,
    auditDir: tmpDir,
    hostKeys: hk,
    strictHostKey: false,
    allowLegacyCrypto: false,
  });
  await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r));
  const proxyPort = proxyServer.address().port;

  t.after(async () => {
    await new Promise((r) => proxyServer.close(r));
    await srv.close();
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  });

  // 1a. Exec timeout
  const rTimeout = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'exectimeout', password: 'pw',
    command: 'show slow', mode: 'exec', timeoutMs: 3000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.equal(arrived.execTimeout.length, 1, 'server must have received exec timeout command');
  assert.equal(rTimeout.command_sent, true, 'exec timeout must report command_sent: true');
  assert.equal(rTimeout.status, 'timeout', 'exec timeout must report status: timeout');

  // 1b. Signal
  const rSig = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'siguser', password: 'pw',
    command: 'show sig', mode: 'exec', timeoutMs: 4000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.equal(arrived.signal.length, 1, 'server must have received signal command');
  assert.equal(rSig.command_sent, true, 'signal result must report command_sent: true');
  assert.equal(rSig.status, 'signal');

  // 1c. Exit code 1 after partial output (stderr contains "rejected")
  const rExit1 = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'exit1', password: 'pw',
    command: 'show partial-fail', mode: 'exec', timeoutMs: 4000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.equal(arrived.exitOne.length, 1, 'server must have received exit1 command');
  assert.equal(rExit1.command_sent, true, 'exit1 must report command_sent: true');
  assert.equal(rExit1.status, 'error');
  assert.notEqual(BulkUI.failureCategory(rExit1).key, 'hostkey', 'stderr word "rejected" must NOT classify exit1 as hostkey');

  // 1d. Shell CLI error
  const rShellErr = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'shellerr', password: 'pw',
    command: 'line1\nline2', mode: 'shell', timeoutMs: 4000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.ok(arrived.shellErr.length >= 1, `server must have received shell command (got ${JSON.stringify(rShellErr)})`);
  assert.equal(rShellErr.command_sent, true, 'shell CLI error must report command_sent: true');
  assert.equal(rShellErr.detected_prompt, 'SW-ERR#', 'shell result must report detected_prompt');

  // 1d2. Auto fallback from exec to shell (server rejects exec)
  const fallbackSrv = await startMockSsh(hostKey, (client) => {
    client.on('error', () => {});
    client.on('authentication', (ctx) => ctx.accept());
    client.on('ready', () => {
      client.on('session', (accept) => {
        const s = accept();
        s.on('pty', (acc) => acc());
        s.on('exec', (_acc, rej) => rej());
        s.on('shell', (acceptShell) => {
          const sh = acceptShell();
          sh.write('FB-SW# ');
          let buf = '';
          sh.on('data', (chunk) => {
            buf += chunk.toString('utf8');
            if (!buf.includes('\n')) return;
            const lines = buf.split('\n');
            buf = lines.pop();
            for (const line of lines) {
              const t = line.trim();
              if (!t) continue;
              if (t === 'exit') { sh.exit(0); sh.end(); return; }
              sh.write(`${t}\r\nOK\r\nFB-SW# `);
            }
          });
        });
      });
    });
  });
  const rFallback = await execSshCommand({
    host: '127.0.0.1', port: fallbackSrv.port, username: 'fb', password: 'pw',
    command: 'show ver', mode: 'auto', timeoutMs: 4000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  await fallbackSrv.close();
  assert.equal(rFallback.exec_mode, 'shell');
  assert.equal(rFallback.command_sent, true, 'auto exec->shell fallback must report command_sent: true');
  assert.equal(rFallback.detected_prompt, 'FB-SW#');

  // 1e. Auth failure
  const rAuth = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'badauth', password: 'wrong',
    command: 'show nope', mode: 'exec', timeoutMs: 4000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.equal(arrived.authFail.length, 0);
  assert.equal(rAuth.command_sent, false, 'auth failure must report command_sent: false');
  assert.equal(rAuth.status, 'auth_failed');

  // 1f. Connect refused
  const rConn = await execSshCommand({
    host: '127.0.0.1', port: deadPort, username: 'ok', password: 'pw',
    command: 'show nope', mode: 'exec', timeoutMs: 3000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.equal(rConn.command_sent, false, 'connect refused must report command_sent: false');
  assert.equal(rConn.status, 'connect_error');

  // 1g. Policy blocked
  const rPolicy = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'ok', password: 'pw',
    command: 'reload', cmd_policy: { role: 'readonly', allow: '^show\\b' },
    mode: 'exec', timeoutMs: 3000, allowTofu: true,
  }, { secret: SECRET, hostKeys: hk, strictHostKey: false });
  assert.equal(rPolicy.command_sent, false);
  assert.equal(rPolicy.status, 'policy_blocked');

  // 1h. Untrusted host key (fresh empty store)
  const freshDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-rev45-hk-'));
  const freshHk = new HostKeyStore({ auditDir: freshDir });
  const rHk = await execSshCommand({
    host: '127.0.0.1', port: srv.port, username: 'ok', password: 'pw',
    command: 'show nope', mode: 'exec', timeoutMs: 3000, allowTofu: false,
  }, { secret: SECRET, hostKeys: freshHk, strictHostKey: false });
  fs.rmSync(freshDir, { recursive: true, force: true });
  assert.equal(rHk.command_sent, false);
  assert.equal(rHk.status, 'host_key_error');

  // 1i. Bulk job audit log includes command_sent
  const startRes = await (await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
    body: JSON.stringify({
      username: 'exit1', password: 'pw', command: 'show audited', mode: 'exec',
      allowTofu: true, actor: 'alice', uid: 2,
      targets: [{ device_id: 10, hostname: 'sw10', host: '127.0.0.1', port: srv.port }],
    }),
  })).json();
  const doneJob = await waitForJob(proxyPort, startRes.job_id);
  assert.equal(doneJob.results[0].command_sent, true);
  const execAudit = readAuditEvents(tmpDir).find((e) => e.event === 'bulk_exec' && e.job_id === startRes.job_id);
  assert.ok(execAudit, 'bulk_exec audit event must exist');
  assert.equal(execAudit.command_sent, true, 'bulk_exec audit event must record command_sent');

  // 1j. proxy_shutdown mid-command reports command_sent: true in audit
  const sdStart = await (await fetch(`http://127.0.0.1:${proxyPort}/internal/bulk/jobs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
    body: JSON.stringify({
      username: 'shutdownmid', password: 'pw', command: 'show hang', mode: 'exec',
      allowTofu: true, actor: 'alice', uid: 2, skipCanary: true,
      targets: [{ device_id: 11, hostname: 'sw11', host: '127.0.0.1', port: srv.port }],
    }),
  })).json();
  await shutdownReady;
  await shutdown();
  const sdAudit = readAuditEvents(tmpDir).find((e) => e.event === 'bulk_exec' && e.job_id === sdStart.job_id);
  assert.ok(sdAudit, 'shutdown bulk_exec audit event must exist');
  assert.equal(sdAudit.status, 'proxy_shutdown');
  assert.equal(sdAudit.command_sent, true, 'shutdown while command was sent must audit command_sent: true');
});

test('PR45 items 1, 2, 3, 5: BulkUI grouping, retry safety, prompt handling, distinct groups, and diff after line 2000', () => {
  // Item 1: ONLY command_sent === false is preselected for retry; missing counts as unknown.
  const grouped1 = BulkUI.groupResults([
    { device_id: 1, hostname: 'a', ok: false, status: 'timeout', command_sent: true, stderr: 'Command timed out.' },
    { device_id: 2, hostname: 'b', ok: false, status: 'signal', command_sent: true, stderr: 'signal TERM' },
    { device_id: 3, hostname: 'c', ok: false, status: 'error', command_sent: true, stderr: 'Device rejected input' },
    { device_id: 4, hostname: 'd', ok: false, status: 'proxy_shutdown', command_sent: true, stderr: 'Proxy shutting down.' },
    { device_id: 5, hostname: 'e', ok: false, status: 'error', stderr: 'legacy proxy without field' },
    { device_id: 6, hostname: 'f', ok: false, status: 'auth_failed', command_sent: false, stderr: 'auth failed' },
    { device_id: 7, hostname: 'g', ok: false, status: 'connect_error', command_sent: false, stderr: 'ECONNREFUSED' },
  ]);
  assert.deepEqual(
    grouped1.retryFailed.map((r) => r.device_id).sort(),
    [6, 7],
    'Only command_sent === false may be preselected in retryFailed'
  );
  assert.deepEqual(
    grouped1.retryUnknown.map((r) => r.device_id).sort(),
    [1, 2, 3, 4, 5],
    'command_sent === true and missing command_sent must be in retryUnknown (unchecked)'
  );
  assert.equal(BulkUI.failureCategory({ ok: false, status: 'timeout', command_sent: true }).label, 'Timed out');
  assert.equal(BulkUI.failureCategory({ ok: false, status: 'error', command_sent: true, stderr: 'permission denied' }).key, 'cmd_error');

  // Item 2: never guess prompts in exec mode or without detected_prompt
  const cpu95 = BulkUI.normalizeForCompare('CPU usage\nCPU 95%', 'exec', null);
  const cpu12 = BulkUI.normalizeForCompare('CPU usage\nCPU 12%', 'exec', null);
  assert.notEqual(cpu95, cpu12, 'CPU 95% and CPU 12% must NOT normalize to equal text');
  for (const ch of ['%', '#', '>', '$']) {
    const out1 = `Line 1\nLast A${ch}`;
    const out2 = `Line 1\nLast B${ch}`;
    assert.notEqual(
      BulkUI.normalizeForCompare(out1, 'exec', null),
      BulkUI.normalizeForCompare(out2, 'exec', null),
      `Exec mode must not strip line ending with ${ch}`
    );
    assert.equal(
      BulkUI.normalizeForCompare(`Only${ch}`, 'exec', null),
      `Only${ch}`,
      `Single line ending with ${ch} must not be stripped`
    );
  }
  // Shell mode strips ONLY exact detected_prompt
  const gShell = BulkUI.groupResults([
    { device_id: 1, hostname: 'sw1', ok: true, status: 'unknown', exec_mode: 'shell', detected_prompt: 'SW1#', stdout: 'VLAN 10\nSW1#\n' },
    { device_id: 2, hostname: 'sw2', ok: true, status: 'unknown', exec_mode: 'shell', detected_prompt: 'SW2#', stdout: 'VLAN 10\nSW2#\n' },
    { device_id: 3, hostname: 'sw3', ok: true, status: 'unknown', exec_mode: 'shell', detected_prompt: 'SW3#', stdout: 'VLAN 10\nCPU 95%\n' },
  ]);
  assert.equal(gShell.counts.same, 2, 'Two switches with matching body and their own detected prompts must group together');
  assert.equal(gShell.counts.different, 1, 'Switch whose last line is CPU 95% (not detected_prompt) must stay separate');

  // Item 2b: forced hash collision MUST still compare full text
  const gCollide = BulkUI.groupResults([
    { device_id: 1, hostname: 'c1', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'OUTPUT ONE' },
    { device_id: 2, hostname: 'c2', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'OUTPUT TWO' },
  ], { hashFn: () => 'forced-same-hash' });
  assert.equal(gCollide.counts.same, 1, 'Hash collision must NOT merge distinct outputs');
  assert.equal(gCollide.counts.different, 1, 'Hash collision must keep second output separate');

  // Item 3: 3 distinct answers → 3 separate groups sorted largest first
  const g3 = BulkUI.groupResults([
    { device_id: 1, hostname: 's1', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'ANS-A' },
    { device_id: 2, hostname: 's2', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'ANS-A' },
    { device_id: 3, hostname: 's3', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'ANS-A' },
    { device_id: 4, hostname: 's4', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'ANS-B' },
    { device_id: 5, hostname: 's5', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'ANS-B' },
    { device_id: 6, hostname: 's6', ok: true, status: 'ok', exec_mode: 'exec', stdout: 'ANS-C' },
  ]);
  const ansGroups = g3.groups.filter((g) => g.kind === 'same' || g.kind === 'diff');
  assert.equal(ansGroups.length, 3, 'Three distinct outputs must produce 3 separate groups');
  assert.deepEqual(ansGroups.map((g) => g.items.length), [3, 2, 1], 'Groups must be sorted largest first');

  // Item 5: Difference after line 2,000
  const linesA = Array.from({ length: 2100 }, (_, i) => `line ${i + 1}`);
  const linesB = [...linesA];
  linesB[2054] = 'line 2055 CHANGED'; // 1-based line 2055
  const diff = BulkUI.computeBoundedDiff(linesA.join('\n'), linesB.join('\n'));
  assert.equal(diff.capped, true);
  assert.equal(diff.diffAfterLine, 2055, 'Must identify exact first differing line after 2,000');
  assert.ok(diff.afterLineContext && diff.afterLineContext.devLines.some((l) => l.includes('2055 CHANGED')), 'Must return surrounding context lines');
});

test('PR45 item 6: GET /internal/status requires internal token and exposes strict_hostkey + record_transcripts while /healthz does not', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wssh-rev45-i6-'));
  const { httpServer: proxyServer } = createProxyServer({
    secret: SECRET,
    internalToken: INTERNAL_TOKEN,
    auditDir: tmpDir,
    strictHostKey: true,
    recordTranscripts: false,
  });
  await new Promise((r) => proxyServer.listen(0, '127.0.0.1', r));
  const proxyPort = proxyServer.address().port;
  t.after(async () => {
    await new Promise((r) => proxyServer.close(r));
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch {}
  });

  // Public /healthz MUST NOT include strict_hostkey or record_transcripts
  const hz = await (await fetch(`http://127.0.0.1:${proxyPort}/healthz`)).json();
  assert.equal(hz.ok, true);
  assert.equal('strict_hostkey' in hz, false, '/healthz must not expose strict_hostkey');
  assert.equal('record_transcripts' in hz, false, '/healthz must not expose record_transcripts');

  // /internal/status rejects unauthenticated / wrong token
  assert.equal((await fetch(`http://127.0.0.1:${proxyPort}/internal/status`)).status, 403);
  assert.equal((await fetch(`http://127.0.0.1:${proxyPort}/internal/status`, {
    headers: { 'X-WebSSH-Internal-Token': 'wrong-token' },
  })).status, 403);

  // /internal/status with valid token returns real booleans
  const rOk = await fetch(`http://127.0.0.1:${proxyPort}/internal/status`, {
    headers: { 'X-WebSSH-Internal-Token': INTERNAL_TOKEN },
  });
  assert.equal(rOk.status, 200);
  const body = await rOk.json();
  assert.equal(body.strict_hostkey, true);
  assert.equal(body.record_transcripts, false);
});
