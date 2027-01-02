import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';
import { createAuthCooldown, formatCooldownWait } from '../src/auth-cooldown.js';
import { createBulkJobManager } from '../src/bulk-jobs.js';
import { createMetrics } from '../src/metrics.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(__dirname, '../..');

test('auth cooldown triggers after maxFailures, isolates uid/sshUser/scope, resets on success, and expires', () => {
  let now = 1_000_000;
  const cd = createAuthCooldown({
    maxFailures: 3,
    windowSeconds: 600,
    cooldownSeconds: 300,
    nowFn: () => now,
  });

  // 1st and 2nd failure stay allowed
  const h1 = cd.begin('target', 10, 'NetOps');
  assert.equal(h1.allowed, true);
  assert.equal(h1.markFailure().triggeredCooldown, false);
  h1.release();

  const h2 = cd.begin('target', 10, 'netops');
  assert.equal(h2.allowed, true);
  assert.equal(h2.markFailure().triggeredCooldown, false);
  h2.release();

  // 3rd failure triggers 5-minute cooldown
  const h3 = cd.begin('target', 10, 'netops');
  assert.equal(h3.allowed, true);
  const f3 = h3.markFailure();
  assert.equal(f3.triggeredCooldown, true);
  assert.equal(f3.retryAfterText, '5:00');
  h3.release();

  // Blocked for same uid + ssh_user (case-insensitive)
  now += 28_000;
  const blocked = cd.begin('target', 10, 'netops');
  assert.equal(blocked.allowed, false);
  assert.match(blocked.message, /Paused after 3 failed logins/);
  assert.equal(blocked.retryAfterText, '4:32');

  // Different LibreNMS uid sharing the same SSH username is NOT blocked
  const otherUid = cd.begin('target', 11, 'netops');
  assert.equal(otherUid.allowed, true);
  otherUid.release();
  // Same LibreNMS uid with a different SSH username is NOT blocked
  const otherUser = cd.begin('target', 10, 'admin');
  assert.equal(otherUser.allowed, true);
  otherUser.release();
  // Separate jump-host scope is NOT blocked
  const jumpScope = cd.begin('jump', 10, 'netops');
  assert.equal(jumpScope.allowed, true);
  jumpScope.release();

  // Cooldown expires cleanly
  now += 300_000;
  const afterExp = cd.begin('target', 10, 'netops');
  assert.equal(afterExp.allowed, true);
  // Success resets failure counter completely
  assert.equal(afterExp.markFailure().triggeredCooldown, false);
  afterExp.release();
  const okAttempt = cd.begin('target', 10, 'netops');
  assert.equal(okAttempt.allowed, true);
  okAttempt.markSuccess();
  okAttempt.release();
  assert.equal(cd.size(), 0);
});

test('auth cooldown caps burst retries after first failure while allowing clean parallel logins', () => {
  const cd = createAuthCooldown({ maxFailures: 3, windowSeconds: 600, cooldownSeconds: 300 });

  // Clean state (0 failures): 4 concurrent panes all proceed
  const clean = [1, 2, 3, 4].map(() => cd.begin('target', 1, 'ops'));
  assert.equal(clean.every((h) => h.allowed), true);
  clean.forEach((h) => h.release());

  // After 1 real auth failure, at most 2 more concurrent attempts may run (1 + 2 = 3)
  const bad = cd.begin('target', 1, 'ops');
  bad.markFailure();
  bad.release();

  const r1 = cd.begin('target', 1, 'ops');
  const r2 = cd.begin('target', 1, 'ops');
  const r3 = cd.begin('target', 1, 'ops');
  assert.equal(r1.allowed, true);
  assert.equal(r2.allowed, true);
  assert.equal(r3.allowed, false);
  assert.equal(r3.inFlightLimited, true);
  r1.release();
  r2.release();
});

test('auth cooldown release without markFailure does not count timeouts/hostkey/cancel errors', () => {
  const cd = createAuthCooldown({ maxFailures: 2, windowSeconds: 600, cooldownSeconds: 300 });
  for (let i = 0; i < 5; i += 1) {
    const h = cd.begin('target', 7, 'ops');
    assert.equal(h.allowed, true);
    h.release();
  }
  assert.equal(cd.size(), 0);
});

test('auth cooldown disables cleanly when maxFailures or cooldownSeconds is 0', () => {
  const cd = createAuthCooldown({ maxFailures: 0, cooldownSeconds: 300 });
  assert.equal(cd.enabled, false);
  const h = cd.begin('target', 1, 'ops');
  assert.equal(h.allowed, true);
  assert.equal(h.markFailure().triggeredCooldown, false);
  assert.equal(formatCooldownWait(272_000), '4:32');

  const cdZeroStr = createAuthCooldown({ maxFailures: '0', cooldownSeconds: '300' });
  assert.equal(cdZeroStr.enabled, false);
  const cdZeroDur = createAuthCooldown({ maxFailures: 3, cooldownSeconds: 0 });
  assert.equal(cdZeroDur.enabled, false);
});

test('overlapping markSuccess resets in place so subsequent failures still trigger cooldown', () => {
  const cd = createAuthCooldown({ maxFailures: 3, windowSeconds: 600, cooldownSeconds: 300 });
  const s = cd.begin('target', 5, 'ops');
  const f1 = cd.begin('target', 5, 'ops');
  const f2 = cd.begin('target', 5, 'ops');
  const f3 = cd.begin('target', 5, 'ops');
  assert.equal(s.allowed && f1.allowed && f2.allowed && f3.allowed, true);

  s.markSuccess();
  s.release();
  assert.equal(f1.markFailure().triggeredCooldown, false);
  f1.release();
  assert.equal(f2.markFailure().triggeredCooldown, false);
  f2.release();
  assert.equal(f3.markFailure().triggeredCooldown, true);
  f3.release();

  const blocked = cd.begin('target', 5, 'ops');
  assert.equal(blocked.allowed, false);
});

test('malformed cooldown config values fall back to safe defaults instead of disabling', () => {
  for (const bad of ['', '   ', '-1', 'NaN', 'Infinity', '1.5', -5, Number.NaN, Number.POSITIVE_INFINITY, 0.5]) {
    const cd = createAuthCooldown({ maxFailures: bad, windowSeconds: bad, cooldownSeconds: bad });
    assert.equal(cd.enabled, true, `bad value ${String(bad)} must not disable cooldown`);
    assert.equal(cd.maxFailures, 3);
    assert.equal(cd.windowSeconds, 600);
    assert.equal(cd.cooldownSeconds, 300);
  }
});

test('Bulk UI renders cooldown-only and mixed cooldown results without missing groups', () => {
  const src = fs.readFileSync(path.join(REPO, 'resources/assets/webssh-bulk-ui.js'), 'utf8');
  const sandbox = { window: {}, console };
  vm.runInNewContext(src, sandbox, { filename: 'webssh-bulk-ui.js' });
  const api = sandbox.window.WebSshBulkUI;

  const onlyCd = api.groupResults([
    { device_id: 1, hostname: 'sw1', ok: false, status: 'auth_cooldown', command_sent: false, stderr: 'Paused' },
  ]);
  assert.equal(onlyCd.groups.length, 1);
  assert.equal(onlyCd.groups[0].key, 'auth_cooldown');
  assert.equal(onlyCd.retryFailed.length, 1);

  const mixed = api.groupResults([
    { device_id: 1, hostname: 'sw1', ok: true, status: 'ok', command_sent: true, stdout: 'ok\n' },
    { device_id: 2, hostname: 'sw2', ok: false, status: 'auth_cooldown', command_sent: false, stderr: 'Paused' },
  ]);
  assert.ok(mixed.groups.some((g) => g.key === 'auth_cooldown'));
  assert.equal(mixed.counts.same, 1);
  assert.equal(mixed.counts.failed, 1);
});

test('Session History renders auth_cooldown even when ssh_authenticated is false', () => {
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
  const info = eventDescription({ event: 'session_end', status: 'auth_cooldown', ssh_authenticated: false, user: 'alice' });
  assert.match(info.text, /cooldown/i);
  assert.equal(info.tone, 'warn');
});

test('metrics render webssh_auth_cooldown_blocks_total and bulk canary aborts on auth_cooldown', async () => {
  const metrics = createMetrics();
  metrics.incAuthCooldownBlocks();
  assert.match(metrics.renderPrometheus(), /webssh_auth_cooldown_blocks_total 1/);

  let calls = 0;
  const mgr = createBulkJobManager({
    metrics,
    execFn: async () => {
      calls += 1;
      return { ok: false, status: 'auth_cooldown', auth_state: 'not_attempted', command_sent: false, stderr: 'Paused after 3 failed logins.' };
    },
  });
  const started = mgr.start({
    uid: 1,
    actor: 'alice',
    username: 'ops',
    command: 'show version',
    targets: [
      { device_id: 1, hostname: 'sw1', host: '10.0.0.1', port: 22 },
      { device_id: 2, hostname: 'sw2', host: '10.0.0.2', port: 22 },
    ],
  });
  await new Promise((r) => setTimeout(r, 40));
  const done = mgr.get(started.job_id);
  assert.equal(calls, 1, 'Bulk canary must abort remaining targets on auth_cooldown');
  assert.equal(done.status, 'aborted');
  assert.equal(done.results[1].status, 'aborted');
});
