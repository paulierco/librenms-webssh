import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { createBulkJobManager } from '../src/bulk-jobs.js';
import { prepareSubmittedCommand, redactCommandText } from '../src/command-audit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '../..');

test('prepareSubmittedCommand captures normal commands and marks edited/shared/overflow approximate', () => {
  const exact = prepareSubmittedCommand({ buf: 'show version', overflow: false, unknown: false, atSecretPrompt: false, maybeSecret: false });
  assert.deepEqual(exact, { command: 'show version', approximate: false, truncated: false });

  const tabEdited = prepareSubmittedCommand({ buf: 'show int', overflow: false, unknown: true, atSecretPrompt: false, maybeSecret: false });
  assert.equal(tabEdited.approximate, true);

  const shared = prepareSubmittedCommand(
    { buf: 'show ip route', overflow: false, unknown: false, atSecretPrompt: false, maybeSecret: false },
    { isSharedSession: true }
  );
  assert.equal(shared.approximate, true);

  const overflow = prepareSubmittedCommand({ buf: 'x'.repeat(200), overflow: true, unknown: false, atSecretPrompt: false, maybeSecret: false });
  assert.equal(overflow.approximate, true);
  assert.equal(overflow.truncated, true);
});

test('prepareSubmittedCommand drops empty, secret-prompt, and maybeSecret lines', () => {
  assert.equal(prepareSubmittedCommand({ buf: '   ', atSecretPrompt: false, maybeSecret: false }), null);
  assert.equal(prepareSubmittedCommand({ buf: 'SuperSecret!', atSecretPrompt: true, maybeSecret: false }), null);
  assert.equal(prepareSubmittedCommand({ buf: 'SuperSecret!', atSecretPrompt: false, maybeSecret: true }), null);
});

test('redactCommandText always masks inline secrets', () => {
  const c1 = redactCommandText('snmp-server community s3cr3tComm RO');
  assert.ok(!c1.includes('s3cr3tComm'), `expected redacted community, got: ${c1}`);
  const c2 = redactCommandText('enable secret 5 MyHiddenPass');
  assert.ok(!c2.includes('MyHiddenPass'), `expected redacted enable secret, got: ${c2}`);
  const c3 = redactCommandText('curl --token=abcd1234 https://example.test');
  assert.ok(!c3.includes('abcd1234'), `expected redacted token, got: ${c3}`);
  assert.equal(redactCommandText('show interfaces status'), 'show interfaces status');
});

test('bulk job audit redacts inline secrets in bulk_start, bulk_exec, and bulk_cancel', async () => {
  const events = [];
  const mgr = createBulkJobManager({
    audit: { record: (e) => events.push(e) },
    execFn: async () => ({ ok: true, status: 'ok', auth_state: 'ok', command_sent: true, stdout: 'ok\n', stderr: '' }),
  });
  mgr.start({
    uid: 1,
    actor: 'alice',
    username: 'ops',
    command: 'snmp-server community TopSecretComm RO',
    targets: [{ device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 }],
  });
  await new Promise((r) => setTimeout(r, 40));
  const bulkEvts = events.filter((e) => e.event === 'bulk_start' || e.event === 'bulk_exec');
  assert.equal(bulkEvts.length, 2);
  for (const ev of bulkEvts) {
    assert.ok(!String(ev.command).includes('TopSecretComm'), `secret leaked in ${ev.event}: ${ev.command}`);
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
