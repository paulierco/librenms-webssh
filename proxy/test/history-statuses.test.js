import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '../..');

function loadEventDescription() {
  const src = fs.readFileSync(path.join(REPO, 'resources/assets/webssh-history.js'), 'utf8');
  // Execute the real file inside a minimal DOM stub and extract eventDescription via a tiny hook.
  let exposed = null;
  const noop = () => {};
  const stubEl = {
    getAttribute: () => '',
    setAttribute: noop,
    addEventListener: noop,
    querySelectorAll: () => [],
    classList: { add: noop, remove: noop, toggle: noop },
    style: {},
    appendChild: noop,
    firstChild: null,
  };
  const sandbox = {
    URL,
    Date,
    console,
    encodeURIComponent,
    window: {
      location: { href: 'http://127.0.0.1/history' },
      history: { replaceState: noop },
      __capture: (fn) => { exposed = fn; },
    },
    document: {
      querySelector: () => stubEl,
      getElementById: () => stubEl,
      createElement: () => stubEl,
    },
  };
  const wrapped = src.replace(
    '    // Convert server UTC timestamps in the table to browser local time',
    '    if (window.__capture) window.__capture(eventDescription);\n    // Convert server UTC timestamps in the table to browser local time'
  );
  vm.runInNewContext(wrapped, sandbox, { filename: 'webssh-history.js' });
  assert.equal(typeof exposed, 'function', 'eventDescription must be defined in webssh-history.js');
  return exposed;
}

function extractBridgeStatuses() {
  const bridge = fs.readFileSync(path.join(REPO, 'proxy/src/ssh-bridge.js'), 'utf8');
  const found = new Set();
  for (const m of bridge.matchAll(/\bstatus\s*=\s*'([a-z0-9_]+)'/g)) {
    found.add(m[1]);
  }
  // Also include end statuses from session_end context
  assert.ok(found.size >= 10, `expected >= 10 statuses from ssh-bridge.js, got ${found.size}`);
  return Array.from(found).sort();
}

test('Item 3: every status emitted by ssh-bridge.js has an explicit non-"Closed by" description', () => {
  const eventDescription = loadEventDescription();
  const statuses = extractBridgeStatuses();
  const nonClosedBy = statuses.filter((s) => s !== 'client_closed');

  for (const st of nonClosedBy) {
    const info = eventDescription({ event: 'session_end', status: st, user: 'ana' });
    assert.ok(info && typeof info.text === 'string' && info.text.trim().length > 0, `status ${st} returned empty text`);
    assert.ok(!/^Closed by ana/i.test(info.text), `status ${st} wrongly rendered as "${info.text}"`);
    assert.notEqual(info.text, st, `status ${st} has no explicit human-readable text (fell through to raw status)`);
  }

  // client_closed IS rendered as "Closed by ana"
  const closedByUser = eventDescription({ event: 'session_end', status: 'client_closed', user: 'ana' });
  assert.equal(closedByUser.text, 'Closed by ana');
  assert.equal(closedByUser.tone, '');

  // Problem statuses carry err/warn tone and append error text when present
  const wsErr = eventDescription({ event: 'session_end', status: 'ws_error', user: 'ana', error: 'socket reset' });
  assert.equal(wsErr.tone, 'err');
  assert.match(wsErr.text, /socket reset/);

  for (const s of ['ssh_error', 'shell_error', 'jump_error']) {
    const info = eventDescription({ event: 'session_end', status: s, user: 'ana' });
    assert.equal(info.tone, 'err', `${s} must have err tone`);
  }
  for (const s of ['connect_timeout', 'auth_timeout', 'ki_timeout', 'login_timeout', 'idle_timeout', 'max_duration', 'proxy_shutdown']) {
    const info = eventDescription({ event: 'session_end', status: s, user: 'ana' });
    assert.equal(info.tone, 'warn', `${s} must have warn tone`);
  }

  // Unknown status falls back to the status itself (never "Closed by ana")
  const unk = eventDescription({ event: 'session_end', status: 'future_status_xyz', user: 'ana' });
  assert.equal(unk.text, 'future_status_xyz');
});

test('Item 3: collab, bulk, and host key events have clear descriptions', () => {
  const eventDescription = loadEventDescription();
  assert.notEqual(eventDescription({ event: 'collab_request', collab_user: 'bob' }).text, 'collab request');
  assert.match(eventDescription({ event: 'collab_denied', collab_user: 'bob' }).text, /denied/i);
  assert.match(eventDescription({ event: 'collab_timeout', collab_user: 'bob' }).text, /timed out/i);
  assert.match(eventDescription({ event: 'bulk_start', command: 'show ver' }).text, /show ver/);
  assert.match(eventDescription({ event: 'bulk_exec', command: 'show ver', ok: false, error: 'timeout' }).text, /timeout/i);
  assert.match(eventDescription({ event: 'bulk_cancel', command: 'show ver' }).text, /cancel/i);
  assert.match(eventDescription({ event: 'hostkey_replaced', host: '10.0.0.1', new_fingerprint: 'SHA256:abc' }).text, /SHA256:abc/);
  assert.match(eventDescription({ event: 'hostkey_rejected', host: '10.0.0.1', fingerprint: 'SHA256:bad' }).text, /reject/i);
  assert.match(eventDescription({ event: 'hostkey_scanned', host: '10.0.0.1' }).text, /scan/i);
  assert.match(eventDescription({ event: 'hostkey_seeded', host: '10.0.0.1' }).text, /added|seed/i);
});
