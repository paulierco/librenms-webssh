import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { createBulkJobManager } from '../src/bulk-jobs.js';
import { prepareSubmittedCommand, redactCommandText, redactCommandTextWithMeta } from '../src/command-audit.js';
import { createSecretState, filterPolicyInput, compileCommandPolicy, trackSecretOutput, trackUnfilteredInput } from '../src/ssh-bridge.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '../..');

test('prepareSubmittedCommand captures normal commands and marks edited/shared/overflow approximate', () => {
  const exact = prepareSubmittedCommand({ buf: 'show version', overflow: false, unknown: false, atSecretPrompt: false, auditSecretPrompt: false, auditAwaitPrompt: false, maybeSecret: false, sharedTouched: false });
  assert.deepEqual(exact, { command: 'show version', approximate: false, truncated: false });

  const tabEdited = prepareSubmittedCommand({ buf: 'show int', overflow: false, unknown: true, atSecretPrompt: false, maybeSecret: false });
  assert.equal(tabEdited.approximate, true);

  const shared = prepareSubmittedCommand(
    { buf: 'show ip route', overflow: false, unknown: false, atSecretPrompt: false, maybeSecret: false },
    { isSharedSession: true }
  );
  assert.equal(shared.approximate, true);

  const sharedPrior = prepareSubmittedCommand({ buf: 'show ip route', sharedTouched: true, atSecretPrompt: false, maybeSecret: false });
  assert.equal(sharedPrior.approximate, true);

  const overflow = prepareSubmittedCommand({ buf: 'x'.repeat(200), overflow: true, unknown: false, atSecretPrompt: false, maybeSecret: false });
  assert.equal(overflow.approximate, true);
  assert.equal(overflow.truncated, true);
});

test('prepareSubmittedCommand drops empty, secret-prompt, auditAwaitPrompt, and maybeSecret lines', () => {
  assert.equal(prepareSubmittedCommand({ buf: '   ', atSecretPrompt: false, maybeSecret: false }), null);
  assert.equal(prepareSubmittedCommand({ buf: 'SuperSecret!', atSecretPrompt: true, maybeSecret: false }), null);
  assert.equal(prepareSubmittedCommand({ buf: 'SuperSecret!', auditSecretPrompt: true, maybeSecret: false }), null);
  assert.equal(prepareSubmittedCommand({ buf: 'SuperSecret!', auditAwaitPrompt: true, maybeSecret: false }), null);
  assert.equal(prepareSubmittedCommand({ buf: 'SuperSecret!', atSecretPrompt: false, maybeSecret: true }), null);
});

test('redactCommandText masks quoted, multiline, key=value, and standalone credential forms', () => {
  const cases = [
    ['enable secret 5 "one two"', ['one', 'two']],
    ["curl --password='one two' https://example.test", ['one', 'two']],
    ['/snmp set community=sample', ['sample']],
    ['password 0 sample', ['sample']],
    ['key 7 sample', ['sample']],
    ['secret sample', ['sample']],
    ['token=sample', ['sample']],
    ['snmp-server community s3cr3tComm RO', ['s3cr3tComm']],
    ['deny --password sample-three', ['sample-three']],
    ['/user set bob \\\n  password="multi secret val"', ['multi', 'secret val']],
    ['passphrase ascii "one two"', ['one', 'two']],
    ['set system root-authentication encrypted-password ENC "one two"', ['one', 'two']],
    ['password 1234\nshow version', ['1234']],
    ['password 1234 # comment', ['1234']],
    ['tool --token one\\ two', ['one', 'two']],
    ['tool --token "one two', ['one', 'two']],
    ['tool --token "one two"three', ['one', 'two', 'three']],
  ];
  for (const [input, forbidden] of cases) {
    const out = redactCommandText(input);
    for (const secret of forbidden) {
      assert.ok(!out.includes(secret), `secret "${secret}" leaked for input ${JSON.stringify(input)} → ${JSON.stringify(out)}`);
    }
  }
  assert.ok(redactCommandText('password 1234\nshow version').includes('show version'), 'independent next line must stay intact');
  assert.equal(redactCommandText('show interfaces status'), 'show interfaces status');
});

test('redactCommandTextWithMeta truncates after redaction and preserves Unicode boundaries', () => {
  const prefix = '😀'.repeat(60);
  const res = redactCommandTextWithMeta(`${prefix} --password=VeryLongSecretValue`, 50);
  assert.equal(res.truncated, true);
  assert.ok(!res.text.includes('VeryLongSecretValue'));
  // Ensure no broken surrogate pair
  assert.equal(res.text.replace(/\uFFFD/g, ''), res.text);
  // Short redacted result must NOT report truncated even if raw secret made it longer
  const shortRes = redactCommandTextWithMeta(`show ver --password=${'x'.repeat(120)}`, 64);
  assert.equal(shortRes.truncated, false);
});

test('pasted burst enable + password and standalone Password: without newline are suppressed', () => {
  const st = createSecretState();
  const captured = [];
  trackSecretOutput(st, 'sw1> ');
  // User sends "enable\rsample-password\r" in one burst before remote replies
  trackUnfilteredInput(st, 'enable\rsample-password\r', (snap) => {
    const p = prepareSubmittedCommand(snap);
    if (p) captured.push(p);
  });
  assert.deepEqual(captured.map((c) => c.command), ['enable']);

  // Standalone "Password:" without preceding newline while awaitNewline is true
  const st2 = createSecretState();
  trackUnfilteredInput(st2, 'enable\r');
  trackSecretOutput(st2, 'Password:');
  const captured2 = [];
  trackUnfilteredInput(st2, 'secret-value\r', (snap) => {
    const p = prepareSubmittedCommand(snap);
    if (p) captured2.push(p);
  });
  assert.equal(captured2.length, 0);

  // After normal prompt returns, subsequent command IS captured
  trackSecretOutput(st2, '\nsw1# ');
  trackUnfilteredInput(st2, 'show version\r', (snap) => {
    const p = prepareSubmittedCommand(snap);
    if (p) captured2.push(p);
  });
  assert.deepEqual(captured2.map((c) => c.command), ['show version']);

  // Partial "\r\nPass" without prompt terminator must NOT clear auditAwaitPrompt
  const st3 = createSecretState();
  trackSecretOutput(st3, 'sw1> ');
  trackUnfilteredInput(st3, 'enable\r');
  trackSecretOutput(st3, '\r\nPass');
  const captured3 = [];
  trackUnfilteredInput(st3, 'my-enable-pass\r', (snap) => {
    const p = prepareSubmittedCommand(snap);
    if (p) captured3.push(p);
  });
  assert.equal(captured3.length, 0);

  // Blocked password immediately after allowlisted "enable" must be hidden in command_blocked
  const st4 = createSecretState();
  trackSecretOutput(st4, 'sw1> ');
  const polState = { buf: '', inEsc: false, escKind: '', prevCr: false, overflow: false, warnedLineEdit: false };
  const compiled = compileCommandPolicy({ role: 'ops', allow: '^enable$' });
  const rEn = filterPolicyInput('enable\r', polState, compiled, st4);
  assert.equal(rEn.actions.some((a) => a.type === 'submit'), true);
  trackSecretOutput(st4, '\r\nPass');
  const rPw = filterPolicyInput('TopSecretEnablePw\r', polState, compiled, st4);
  const blocked = rPw.actions.find((a) => a.type === 'blocked');
  assert.ok(blocked, 'password must still be blocked by policy');
  assert.equal(blocked.command, '[hidden: possible password]');

  // Split "\r\n[sudo]" prompt must NOT clear auditAwaitPrompt
  const st5 = createSecretState();
  trackSecretOutput(st5, 'host$ ');
  const polState5 = { buf: '', inEsc: false, escKind: '', prevCr: false, overflow: false, warnedLineEdit: false };
  const compiled5 = compileCommandPolicy({ role: 'ops', allow: '^sudo id$' });
  filterPolicyInput('sudo id\r', polState5, compiled5, st5);
  trackSecretOutput(st5, '\r\n[sudo]');
  const captured5 = [];
  trackUnfilteredInput(st5, 'MySudoPw\r', (snap) => {
    const p = prepareSubmittedCommand(snap);
    if (p) captured5.push(p);
  });
  assert.equal(captured5.length, 0);
  const st6 = createSecretState();
  trackSecretOutput(st6, 'host$ ');
  const polState6 = { buf: '', inEsc: false, escKind: '', prevCr: false, overflow: false, warnedLineEdit: false };
  filterPolicyInput('sudo id\r', polState6, compiled5, st6);
  trackSecretOutput(st6, '\r\n[sudo]');
  const rSudoBlocked = filterPolicyInput('MySudoPw\r', polState6, compiled5, st6);
  assert.equal(rSudoBlocked.actions.find((a) => a.type === 'blocked')?.command, '[hidden: possible password]');

  // "Passcode> " must NOT clear auditAwaitPrompt
  const st7 = createSecretState();
  trackSecretOutput(st7, 'host$ ');
  const polState7 = { buf: '', inEsc: false, escKind: '', prevCr: false, overflow: false, warnedLineEdit: false };
  filterPolicyInput('sudo id\r', polState7, compiled5, st7);
  trackSecretOutput(st7, '\r\nPasscode> ');
  const captured7 = [];
  trackUnfilteredInput(st7, '998877\r', (snap) => {
    const p = prepareSubmittedCommand(snap);
    if (p) captured7.push(p);
  });
  assert.equal(captured7.length, 0);
});

test('bulk job audit redacts inline secrets in bulk_start, bulk_exec, and bulk_cancel', async () => {
  const events = [];
  let releaseSlow = null;
  const mgr = createBulkJobManager({
    audit: { record: (e) => events.push(e) },
    execFn: async () => ({ ok: true, status: 'ok', auth_state: 'ok', command_sent: true, stdout: 'ok\n', stderr: '' }),
  });
  mgr.start({
    uid: 1,
    actor: 'alice',
    username: 'ops',
    command: '/snmp set \\\n  community="Top Secret Comm"',
    targets: [{ device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 }],
  });
  await new Promise((r) => setTimeout(r, 40));

  const cancelMgr = createBulkJobManager({
    audit: { record: (e) => events.push(e) },
    execFn: () => new Promise((resolve) => {
      releaseSlow = () => resolve({ ok: false, status: 'cancelled', auth_state: 'not_attempted', command_sent: false, stdout: '', stderr: '' });
    }),
  });
  const slow = cancelMgr.start({
    uid: 1,
    actor: 'alice',
    username: 'ops',
    command: 'enable secret 5 CancelSecretPass',
    targets: [
      { device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 },
      { device_id: 2, hostname: 'sw2', host: '10.0.0.2', port: 22 },
    ],
  });
  await new Promise((r) => setTimeout(r, 15));
  cancelMgr.cancel(slow.job_id, { user: 'alice', uid: 1 });
  releaseSlow?.();
  await new Promise((r) => setTimeout(r, 20));

  const bulkStarts = events.filter((e) => e.event === 'bulk_start');
  const bulkExecs = events.filter((e) => e.event === 'bulk_exec');
  const bulkCancels = events.filter((e) => e.event === 'bulk_cancel');
  assert.ok(bulkStarts.length >= 2 && bulkExecs.length >= 1 && bulkCancels.length === 1);
  for (const ev of [...bulkStarts, ...bulkExecs, ...bulkCancels]) {
    const cmd = String(ev.command || '');
    assert.ok(!cmd.includes('Top Secret Comm') && !cmd.includes('CancelSecretPass'), `secret leaked in ${ev.event}: ${cmd}`);
  }
});

test('Session History renders command_submitted with approx label when approximate=true', () => {
  const src = fs.readFileSync(path.join(REPO, 'resources/assets/webssh-history.js'), 'utf8');
  let eventDescription = null;
  const noop = () => {};
  const stubEl = {
    getAttribute: () => '', setAttribute: noop, addEventListener: noop,
    querySelectorAll: () => [], classList: { add: noop, remove: noop, toggle: noop },
    style: {}, appendChild: noop, firstChild: null,
  };
  const sandbox = {
    URL, Date, console, encodeURIComponent,
    window: { location: { href: 'http://127.0.0.1/history' }, history: { replaceState: noop }, __capture: (fn) => { eventDescription = fn; } },
    document: { querySelector: () => stubEl, getElementById: () => stubEl, createElement: () => stubEl },
  };
  vm.runInNewContext(
    src.replace('    // Convert server UTC timestamps in the table to browser local time', '    if (window.__capture) window.__capture(eventDescription);\n    // Convert server UTC timestamps in the table to browser local time'),
    sandbox,
    { filename: 'webssh-history.js' }
  );
  assert.equal(eventDescription({ event: 'command_submitted', command: 'show ver', approximate: false }).text, 'Submitted: show ver');
  assert.equal(eventDescription({ event: 'command_submitted', command: 'show int', approximate: true }).text, 'Submitted (approx.): show int');
});
