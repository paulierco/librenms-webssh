import assert from 'node:assert/strict';
import test from 'node:test';
import { createAuthCooldown, formatCooldownWait } from '../src/auth-cooldown.js';
import { createBulkJobManager } from '../src/bulk-jobs.js';
import { createMetrics } from '../src/metrics.js';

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
