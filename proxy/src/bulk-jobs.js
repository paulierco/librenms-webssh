import crypto from 'node:crypto';
import { redactCommandText } from './command-audit.js';

const DEFAULT_RETENTION_MS = 4 * 60 * 60 * 1000;
const MAX_JOBS = 100;
const DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024;

/**
 * In-memory bounded background Bulk Command job manager (Issue #3).
 * Works on any LibreNMS deployment with zero Laravel queue worker setup.
 * Tests devices sequentially one at a time until one successfully authenticates
 * before fanning out in parallel, aborting on the first authentication failure
 * so a mistyped password never locks RADIUS/TACACS+ accounts even if earlier devices are down.
 */
export function createBulkJobManager({ execFn, audit, metrics, maxConcurrent = 10, retentionMs = DEFAULT_RETENTION_MS, maxTotalBytes = DEFAULT_MAX_TOTAL_BYTES }) {
  /** @type {Map<string, any>} */
  const jobs = new Map();
  let shuttingDown = false;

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

  function jobBytes(job) {
    let total = 0;
    for (const r of job.results || []) {
      total += Buffer.byteLength(String(r.stdout || ''), 'utf8') + Buffer.byteLength(String(r.stderr || ''), 'utf8');
    }
    return total;
  }

  function prune() {
    const cutoff = Date.now() - retentionMs;
    for (const [id, job] of jobs.entries()) {
      if (job.status !== 'running' && job.finishedMs && job.finishedMs < cutoff) {
        jobs.delete(id);
      }
    }
    while (jobs.size > MAX_JOBS) {
      let oldestFinished = null;
      for (const [id, j] of jobs.entries()) {
        if (j.status !== 'running') {
          oldestFinished = id;
          break;
        }
      }
      if (!oldestFinished) break;
      jobs.delete(oldestFinished);
    }
    let totalBytes = 0;
    for (const j of jobs.values()) totalBytes += jobBytes(j);
    while (totalBytes > maxTotalBytes) {
      let oldestFinished = null;
      let oldestBytes = 0;
      for (const [id, j] of jobs.entries()) {
        if (j.status !== 'running') {
          oldestFinished = id;
          oldestBytes = jobBytes(j);
          break;
        }
      }
      if (!oldestFinished) break;
      jobs.delete(oldestFinished);
      totalBytes -= oldestBytes;
    }
  }

  function start(payload) {
    prune();
    const targets = Array.isArray(payload.targets) ? payload.targets : [];
    const jobId = crypto.randomBytes(12).toString('hex');
    const concurrency = Math.max(1, Math.min(maxConcurrent, Number(payload.concurrency || maxConcurrent)));
    const jumpHostLabel = payload.jump && payload.jump.host
      ? `${payload.jump.host}:${Number(payload.jump.port || 22)}`
      : null;
    const targetEntries = targets.map((t, idx) => ({
      idx,
      target: t,
      state: 'waiting',
      audited: false,
      commandSent: false,
      ac: null,
    }));
    const job = {
      job_id: jobId,
      uid: Number(payload.uid || 0),
      actor: String(payload.actor || 'internal'),
      ssh_user: String(payload.username || ''),
      jump_host: jumpHostLabel,
      mode: String(payload.mode || 'auto'),
      command: String(payload.command || ''),
      reason: payload.reason ? String(payload.reason).slice(0, 120) : null,
      break_glass: Boolean(payload.break_glass),
      status: targets.length === 0 ? 'done' : 'running',
      aborted_reason: null,
      cancelled: false,
      total: targets.length,
      completed: 0,
      results: [],
      targetEntries,
      created_at: new Date().toISOString(),
      finished_at: targets.length === 0 ? new Date().toISOString() : null,
      finishedMs: targets.length === 0 ? Date.now() : 0,
    };
    jobs.set(jobId, job);

    const runTarget = async (entry) => {
      const t = entry.target;
      await acquireSlot();
      if (job.cancelled || shuttingDown || entry.audited) {
        releaseSlot();
        return null;
      }
      entry.state = 'running';
      entry.ac = new AbortController();
      metrics?.incBulk();
      audit?.record({
        event: 'bulk_start',
        job_id: jobId,
        uid: job.uid,
        user: job.actor,
        ssh_user: job.ssh_user,
        device_id: Number(t.device_id || 0),
        hostname: String(t.hostname || t.host || ''),
        host: String(t.host || ''),
        port: Number(t.port || 22),
        jump_host: job.jump_host,
        reason: job.reason,
        break_glass: job.break_glass,
        command: redactCommandText(job.command),
        exec_mode: job.mode,
        at: new Date().toISOString(),
      });
      let row;
      try {
        const res = await execFn({
          ...t,
          uid: job.uid,
          actor: job.actor,
          job_id: jobId,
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
          signal: entry.ac.signal,
          onCommandSent: () => { entry.commandSent = true; },
        });
        const authState = res.auth_state === 'ok' || res.auth_state === 'failed' || res.auth_state === 'not_attempted'
          ? res.auth_state
          : (res.auth_failed ? 'failed' : (res.authenticated ? 'ok' : 'not_attempted'));
        const commandSentVal = typeof res.command_sent === 'boolean'
          ? res.command_sent
          : Boolean(entry.commandSent);
        row = {
          device_id: Number(t.device_id || 0),
          hostname: String(t.hostname || t.host || ''),
          host: `${t.host}:${Number(t.port || 22)}`,
          os: String(t.os || ''),
          ok: Boolean(res.ok),
          authenticated: Boolean(res.authenticated || authState === 'ok'),
          auth_failed: Boolean(res.auth_failed || authState === 'failed'),
          auth_state: authState,
          command_sent: commandSentVal,
          detected_prompt: typeof res.detected_prompt === 'string' && res.detected_prompt !== '' ? res.detected_prompt : null,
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
          command_sent: Boolean(entry.commandSent),
          detected_prompt: null,
          status: 'error',
          exit_code: null,
          stdout: '',
          stderr: err instanceof Error ? err.message : 'Execution error',
          truncated: false,
          duration_ms: 0,
        };
      } finally {
        entry.ac = null;
        releaseSlot();
      }
      if (entry.audited) {
        return null;
      }
      entry.state = 'done';
      entry.audited = true;
      audit?.record({
        event: 'bulk_exec',
        job_id: jobId,
        uid: job.uid,
        user: job.actor,
        ssh_user: job.ssh_user,
        device_id: row.device_id,
        hostname: row.hostname,
        host: String(t.host || ''),
        port: Number(t.port || 22),
        jump_host: job.jump_host,
        reason: job.reason,
        break_glass: job.break_glass,
        command: redactCommandText(job.command),
        exec_mode: row.exec_mode || job.mode,
        ok: row.ok,
        status: row.status,
        command_sent: row.command_sent,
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
      prune();
      return row;
    };

    if (targetEntries.length > 0) {
      (async () => {
        let nextIdx = 0;
        if (payload.skipCanary !== true) {
          let authenticatedOnce = false;
          while (nextIdx < targetEntries.length && !job.cancelled && !shuttingDown && !authenticatedOnce) {
            const canary = await runTarget(targetEntries[nextIdx]);
            nextIdx += 1;
            if (job.cancelled || shuttingDown || !canary) {
              if (!job.cancelled) {
                job.status = 'cancelled';
                job.finished_at = new Date().toISOString();
                job.finishedMs = Date.now();
              } else {
                const remainingWait = targetEntries.some((te) => te.state === 'running');
                if (!remainingWait) {
                  job.finished_at = job.finished_at || new Date().toISOString();
                  job.finishedMs = job.finishedMs || Date.now();
                }
              }
              return;
            }
            if (canary.auth_state === 'failed' || canary.auth_failed || canary.status === 'auth_cooldown') {
              const remainingCount = targetEntries.length - nextIdx;
              const abortMsg = canary.status === 'auth_cooldown'
                ? `Aborted remaining ${remainingCount} device(s): ${canary.stderr || 'login paused by auth cooldown.'}`
                : `Aborted remaining ${remainingCount} device(s) after authentication failure on canary device ${canary.hostname} (TACACS+/RADIUS lockout protection).`;
              job.aborted_reason = abortMsg;
              for (let i = nextIdx; i < targetEntries.length; i += 1) {
                const te = targetEntries[i];
                const t = te.target;
                te.state = 'done';
                te.audited = true;
                job.results.push({
                  device_id: Number(t.device_id || 0),
                  hostname: String(t.hostname || t.host || ''),
                  host: `${t.host}:${Number(t.port || 22)}`,
                  os: String(t.os || ''),
                  ok: false,
                  authenticated: false,
                  auth_failed: false,
                  auth_state: 'not_attempted',
                  command_sent: false,
                  detected_prompt: null,
                  status: 'aborted',
                  exit_code: null,
                  stdout: '',
                  stderr: abortMsg,
                  skipped: true,
                  truncated: false,
                  duration_ms: 0,
                  exec_mode: job.mode,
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

        if (nextIdx < targetEntries.length && !job.cancelled && !shuttingDown) {
          const remaining = targetEntries.length - nextIdx;
          const worker = async () => {
            while (nextIdx < targetEntries.length && !job.cancelled && !shuttingDown) {
              const entry = targetEntries[nextIdx++];
              await runTarget(entry);
            }
          };
          const workers = Array.from({ length: Math.min(concurrency, remaining) }, () => worker());
          await Promise.allSettled(workers);
        }

        job.status = (job.cancelled || shuttingDown) ? 'cancelled' : 'done';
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

  function cancel(jobId, actor = {}) {
    const job = jobs.get(String(jobId || ''));
    if (!job) return null;
    if (job.status === 'running') {
      const nowIso = new Date().toISOString();
      const actorUser = String(actor.user || job.actor || 'user').replace(/[\x00-\x1f\x7f]/g, '').slice(0, 128);
      const actorUid = Number(actor.uid ?? job.uid ?? 0);
      job.cancelled = true;
      job.status = 'cancelled';
      job.finished_at = nowIso;
      job.finishedMs = Date.now();
      let cancelledWaiting = 0;
      for (const entry of job.targetEntries || []) {
        if (entry.audited || entry.state !== 'waiting') continue;
        const t = entry.target;
        entry.state = 'done';
        entry.audited = true;
        cancelledWaiting += 1;
        job.results.push({
          device_id: Number(t.device_id || 0),
          hostname: String(t.hostname || t.host || ''),
          host: `${t.host}:${Number(t.port || 22)}`,
          os: String(t.os || ''),
          ok: false,
          authenticated: false,
          auth_failed: false,
          auth_state: 'not_attempted',
          command_sent: false,
          detected_prompt: null,
          status: 'cancelled',
          exit_code: null,
          stdout: '',
          stderr: 'Cancelled before command started.',
          skipped: true,
          truncated: false,
          duration_ms: 0,
          exec_mode: job.mode,
        });
        job.completed += 1;
      }
      audit?.record({
        event: 'bulk_cancel',
        job_id: job.job_id,
        uid: actorUid,
        user: actorUser,
        command: redactCommandText(job.command),
        reason: job.reason,
        cancelled_count: cancelledWaiting,
        at: nowIso,
      });
    }
    return snapshot(job);
  }

  function shutdown(recordAudit = true) {
    if (shuttingDown) return;
    shuttingDown = true;
    while (waitQueue.length > 0) {
      const next = waitQueue.shift();
      if (next) next();
    }
    const nowIso = new Date().toISOString();
    const emptyHash = crypto.createHash('sha256').update('', 'utf8').digest('hex');
    for (const job of jobs.values()) {
      if (job.status !== 'running') continue;
      job.cancelled = true;
      job.status = 'cancelled';
      job.finished_at = nowIso;
      job.finishedMs = Date.now();
      for (const entry of job.targetEntries || []) {
        if (entry.audited || entry.state === 'done') continue;
        const wasRunning = entry.state === 'running';
        entry.audited = true;
        entry.state = 'done';
        if (wasRunning && entry.ac) {
          try { entry.ac.abort(); } catch {}
        }
        if (recordAudit) {
          const t = entry.target;
          audit?.record({
            event: 'bulk_exec',
            job_id: job.job_id,
            uid: job.uid,
            user: job.actor,
            ssh_user: job.ssh_user,
            device_id: Number(t.device_id || 0),
            hostname: String(t.hostname || t.host || ''),
            host: String(t.host || ''),
            port: Number(t.port || 22),
            jump_host: job.jump_host,
            reason: job.reason,
            break_glass: job.break_glass,
            command: redactCommandText(job.command),
            exec_mode: job.mode,
            ok: false,
            status: wasRunning ? 'proxy_shutdown' : 'aborted',
            command_sent: wasRunning ? Boolean(entry.commandSent) : false,
            exit_code: null,
            truncated: false,
            duration_ms: 0,
            stdout_bytes: 0,
            stdout_sha256: emptyHash,
            stderr_sha256: emptyHash,
            at: nowIso,
          });
        }
      }
    }
  }

  function activeCount() {
    let active = 0;
    for (const job of jobs.values()) {
      for (const entry of job.targetEntries || []) {
        if (entry.state === 'running') active += 1;
      }
    }
    return active;
  }

  return { start, get, cancel, shutdown, activeCount, count: () => jobs.size };
}
