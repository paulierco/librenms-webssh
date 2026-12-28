import crypto from 'node:crypto';

const DEFAULT_RETENTION_MS = 4 * 60 * 60 * 1000;
const MAX_JOBS = 100;

/**
 * In-memory bounded background Bulk Command job manager (Issue #3).
 * Works on any LibreNMS deployment with zero Laravel queue worker setup.
 * Tests devices sequentially one at a time until one successfully authenticates
 * before fanning out in parallel, aborting on the first authentication failure
 * so a mistyped password never locks RADIUS/TACACS+ accounts even if earlier devices are down.
 */
export function createBulkJobManager({ execFn, audit, metrics, maxConcurrent = 10, retentionMs = DEFAULT_RETENTION_MS }) {
  /** @type {Map<string, any>} */
  const jobs = new Map();

  // Global semaphore enforcing maxConcurrent across ALL concurrent bulk jobs combined.
  let globalActive = 0;
  /** @type {Array<() => void>} */
  const waitQueue = [];
  const acquireSlot = () => new Promise((resolve) => {
    if (globalActive < maxConcurrent) {
      globalActive += 1;
      resolve();
    } else {
      waitQueue.push(() => {
        globalActive += 1;
        resolve();
      });
    }
  });
  const releaseSlot = () => {
    globalActive = Math.max(0, globalActive - 1);
    const next = waitQueue.shift();
    if (next) next();
  };

  function prune() {
    const cutoff = Date.now() - retentionMs;
    for (const [id, job] of jobs.entries()) {
      if (job.status !== 'running' && job.finishedMs && job.finishedMs < cutoff) {
        jobs.delete(id);
      }
    }
    while (jobs.size > MAX_JOBS) {
      const oldest = jobs.keys().next().value;
      if (!oldest) break;
      const j = jobs.get(oldest);
      if (j && j.status === 'running') break;
      jobs.delete(oldest);
    }
  }

  function start(payload) {
    prune();
    const targets = Array.isArray(payload.targets) ? payload.targets : [];
    const jobId = crypto.randomBytes(12).toString('hex');
    const concurrency = Math.max(1, Math.min(maxConcurrent, Number(payload.concurrency || maxConcurrent)));
    const job = {
      job_id: jobId,
      uid: Number(payload.uid || 0),
      actor: String(payload.actor || 'internal'),
      command: String(payload.command || ''),
      reason: payload.reason ? String(payload.reason).slice(0, 120) : null,
      break_glass: Boolean(payload.break_glass),
      status: targets.length === 0 ? 'done' : 'running',
      aborted_reason: null,
      cancelled: false,
      total: targets.length,
      completed: 0,
      results: [],
      created_at: new Date().toISOString(),
      finished_at: targets.length === 0 ? new Date().toISOString() : null,
      finishedMs: targets.length === 0 ? Date.now() : 0,
    };
    jobs.set(jobId, job);

    const runTarget = async (t) => {
      await acquireSlot();
      if (job.cancelled) {
        releaseSlot();
        return null;
      }
      metrics?.incBulk();
      let row;
      try {
        const res = await execFn({
          ...t,
          username: payload.username,
          password: payload.password,
          privateKey: payload.privateKey,
          sealedKey: payload.sealedKey,
          jti: payload.jti,
          passphrase: payload.passphrase,
          command: payload.command,
          cmd_policy: payload.cmd_policy || null,
          allowTofu: Boolean(payload.allowTofu),
          mode: payload.mode || 'auto',
          jump: payload.jump || null,
          jumpAuth: payload.jumpAuth || { sameAsTarget: true },
          timeoutMs: payload.timeoutMs || 15000,
        });
        const authState = res.auth_state === 'ok' || res.auth_state === 'failed' || res.auth_state === 'not_attempted'
          ? res.auth_state
          : (res.auth_failed ? 'failed' : (res.authenticated ? 'ok' : 'not_attempted'));
        row = {
          device_id: Number(t.device_id || 0),
          hostname: String(t.hostname || t.host || ''),
          host: `${t.host}:${Number(t.port || 22)}`,
          os: String(t.os || ''),
          ok: Boolean(res.ok),
          authenticated: Boolean(res.authenticated || authState === 'ok'),
          auth_failed: Boolean(res.auth_failed || authState === 'failed'),
          auth_state: authState,
          status: res.status || (res.ok ? 'ok' : 'error'),
          exit_code: res.exit_code ?? null,
          stdout: String(res.stdout || ''),
          stderr: String(res.stderr || ''),
          truncated: Boolean(res.truncated),
          duration_ms: Number(res.duration_ms || 0),
          exec_mode: res.exec_mode || String(payload.mode || 'auto'),
        };
      } catch (err) {
        row = {
          device_id: Number(t.device_id || 0),
          hostname: String(t.hostname || t.host || ''),
          host: `${t.host}:${Number(t.port || 22)}`,
          os: String(t.os || ''),
          ok: false,
          authenticated: false,
          auth_failed: false,
          auth_state: 'not_attempted',
          status: 'error',
          exit_code: null,
          stdout: '',
          stderr: err instanceof Error ? err.message : 'Execution error',
          truncated: false,
          duration_ms: 0,
        };
      } finally {
        releaseSlot();
      }
      audit?.record({
        event: 'bulk_exec',
        job_id: jobId,
        uid: job.uid,
        user: job.actor,
        ssh_user: String(payload.username || ''),
        device_id: row.device_id,
        hostname: row.hostname,
        host: String(t.host || ''),
        port: Number(t.port || 22),
        reason: job.reason,
        break_glass: job.break_glass,
        command: job.command,
        exec_mode: row.exec_mode || String(payload.mode || 'auto'),
        ok: row.ok,
        exit_code: row.exit_code,
        truncated: row.truncated,
        duration_ms: row.duration_ms,
        stdout_bytes: Buffer.byteLength(row.stdout, 'utf8'),
        stdout_sha256: crypto.createHash('sha256').update(row.stdout, 'utf8').digest('hex'),
        stderr_sha256: crypto.createHash('sha256').update(row.stderr, 'utf8').digest('hex'),
        at: new Date().toISOString(),
      });
      job.results.push(row);
      job.completed += 1;
      return row;
    };

    if (targets.length > 0) {
      (async () => {
        let nextIdx = 0;
        if (payload.skipCanary !== true) {
          let authenticatedOnce = false;
          while (nextIdx < targets.length && !job.cancelled && !authenticatedOnce) {
            const canary = await runTarget(targets[nextIdx]);
            nextIdx += 1;
            if (job.cancelled || !canary) {
              job.status = 'cancelled';
              job.finished_at = new Date().toISOString();
              job.finishedMs = Date.now();
              return;
            }
            if (canary.auth_state === 'failed' || canary.auth_failed) {
              const remainingCount = targets.length - nextIdx;
              const abortMsg = `Aborted remaining ${remainingCount} device(s) after authentication failure on canary device ${canary.hostname} (TACACS+/RADIUS lockout protection).`;
              job.aborted_reason = abortMsg;
              for (let i = nextIdx; i < targets.length; i += 1) {
                const t = targets[i];
                job.results.push({
                  device_id: Number(t.device_id || 0),
                  hostname: String(t.hostname || t.host || ''),
                  host: `${t.host}:${Number(t.port || 22)}`,
                  os: String(t.os || ''),
                  ok: false,
                  authenticated: false,
                  auth_failed: false,
                  auth_state: 'not_attempted',
                  status: 'aborted',
                  exit_code: null,
                  stdout: '',
                  stderr: abortMsg,
                  skipped: true,
                  truncated: false,
                  duration_ms: 0,
                  exec_mode: String(payload.mode || 'auto'),
                });
                job.completed += 1;
              }
              job.status = 'aborted';
              job.finished_at = new Date().toISOString();
              job.finishedMs = Date.now();
              return;
            }
            if (canary.auth_state === 'ok' || canary.authenticated || canary.ok) {
              authenticatedOnce = true;
            }
          }
        }

        if (nextIdx < targets.length && !job.cancelled) {
          const remaining = targets.length - nextIdx;
          const worker = async () => {
            while (nextIdx < targets.length && !job.cancelled) {
              const t = targets[nextIdx++];
              await runTarget(t);
            }
          };
          const workers = Array.from({ length: Math.min(concurrency, remaining) }, () => worker());
          await Promise.allSettled(workers);
        }

        job.status = job.cancelled ? 'cancelled' : 'done';
        job.finished_at = new Date().toISOString();
        job.finishedMs = Date.now();
      })();
    }

    return snapshot(job);
  }

  function snapshot(job) {
    return {
      job_id: job.job_id,
      uid: job.uid,
      actor: job.actor,
      command: job.command,
      reason: job.reason,
      status: job.status,
      aborted_reason: job.aborted_reason,
      total: job.total,
      completed: job.completed,
      results: job.results,
      created_at: job.created_at,
      finished_at: job.finished_at,
    };
  }

  function get(jobId) {
    prune();
    const job = jobs.get(String(jobId || ''));
    return job ? snapshot(job) : null;
  }

  function cancel(jobId) {
    const job = jobs.get(String(jobId || ''));
    if (!job) return null;
    if (job.status === 'running') {
      job.cancelled = true;
      job.status = 'cancelled';
      job.finished_at = new Date().toISOString();
      job.finishedMs = Date.now();
    }
    return snapshot(job);
  }

  return { start, get, cancel, count: () => jobs.size };
}
