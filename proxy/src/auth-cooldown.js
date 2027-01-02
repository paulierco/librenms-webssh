/**
 * In-memory downstream SSH authentication cooldown tracker.
 *
 * Keyed strictly by (scope, LibreNMS uid, SSH username) across devices so one
 * mistyped password cannot lock a shared RADIUS/TACACS+ account across the
 * fleet, and one operator cannot lock out another user sharing an SSH username
 * or VPN/NAT IP address.
 *
 * Only confirmed SSH authentication failures (`err.level === 'client-authentication'`)
 * should be recorded via handle.markFailure(). Timeouts, host-key errors, DNS/TCP
 * errors, and cancelled prompts must only call handle.release().
 */
export function formatCooldownWait(ms) {
  const secs = Math.max(1, Math.ceil((Number(ms) || 0) / 1000));
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return `${m}:${String(s).padStart(2, '0')}`;
}

function parseStrictInt(value, fallback, min) {
  if (value === undefined || value === null) return fallback;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!/^\d+$/.test(trimmed)) return fallback;
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isSafeInteger(parsed) && parsed >= min ? parsed : fallback;
  }
  if (typeof value === 'number') {
    return Number.isSafeInteger(value) && value >= min ? value : fallback;
  }
  return fallback;
}

export function createAuthCooldown({
  maxFailures = 3,
  windowSeconds = 600,
  cooldownSeconds = 300,
  maxEntries = 2000,
  nowFn = () => Date.now(),
} = {}) {
  const limit = parseStrictInt(maxFailures, 3, 0);
  const windowMs = parseStrictInt(windowSeconds, 600, 1) * 1000;
  const cooldownMs = parseStrictInt(cooldownSeconds, 300, 0) * 1000;
  const cap = parseStrictInt(maxEntries, 2000, 10);
  const enabled = limit > 0 && cooldownMs > 0;

  /** @type {Map<string, { failures: number[], inFlight: number, cooldownUntilMs: number, updatedMs: number }>} */
  const entries = new Map();

  function keyFor(scope, uid, sshUser) {
    const cleanScope = scope === 'jump' ? 'jump' : 'target';
    const cleanUid = Number.isFinite(Number(uid)) ? Math.floor(Number(uid)) : 0;
    const cleanUser = String(sshUser || '').trim().toLowerCase().slice(0, 128);
    return `${cleanScope}:${cleanUid}:${cleanUser}`;
  }

  function pruneEntry(entry, now) {
    const cutoff = now - windowMs;
    if (entry.failures.length > 0) {
      entry.failures = entry.failures.filter((ts) => ts > cutoff);
    }
    if (entry.cooldownUntilMs > 0 && entry.cooldownUntilMs <= now) {
      entry.cooldownUntilMs = 0;
      entry.failures = [];
    }
  }

  function pruneAll(now) {
    for (const [k, entry] of entries.entries()) {
      pruneEntry(entry, now);
      if (entry.failures.length === 0 && entry.inFlight <= 0 && entry.cooldownUntilMs <= 0) {
        entries.delete(k);
      }
    }
    while (entries.size > cap) {
      let evictKey = null;
      let oldestMs = Infinity;
      for (const [k, entry] of entries.entries()) {
        if (entry.inFlight > 0) continue;
        if (entry.updatedMs < oldestMs) {
          oldestMs = entry.updatedMs;
          evictKey = k;
        }
      }
      if (!evictKey) break;
      entries.delete(evictKey);
    }
  }

  function blockedPayload(entry, now, inFlightLimited = false) {
    if (inFlightLimited) {
      return {
        allowed: false,
        inFlightLimited: true,
        retryAfterMs: 0,
        retryAfterS: 0,
        retryAfterText: '',
        failures: entry.failures.length,
        maxFailures: limit,
        cooldownUntilMs: 0,
        message: 'Another login attempt with these credentials is already in progress. Wait for it to finish before retrying.',
      };
    }
    const retryAfterMs = Math.max(1000, entry.cooldownUntilMs - now);
    const retryAfterText = formatCooldownWait(retryAfterMs);
    return {
      allowed: false,
      inFlightLimited: false,
      retryAfterMs,
      retryAfterS: Math.max(1, Math.ceil(retryAfterMs / 1000)),
      retryAfterText,
      failures: entry.failures.length || limit,
      maxFailures: limit,
      cooldownUntilMs: entry.cooldownUntilMs,
      message: `Paused after ${limit} failed logins to protect your account. Try again in ${retryAfterText}.`,
    };
  }

  function check(scope, uid, sshUser) {
    if (!enabled) return { allowed: true };
    const now = nowFn();
    const key = keyFor(scope, uid, sshUser);
    const entry = entries.get(key);
    if (!entry) return { allowed: true };
    pruneEntry(entry, now);
    if (entry.cooldownUntilMs > now) {
      return blockedPayload(entry, now, false);
    }
    if (entry.failures.length === 0 && entry.inFlight <= 0) {
      entries.delete(key);
    }
    return { allowed: true };
  }

  function begin(scope, uid, sshUser) {
    const noop = () => {};
    if (!enabled) {
      return { allowed: true, release: noop, markFailure: () => ({ triggeredCooldown: false, failures: 0 }), markSuccess: noop };
    }
    const now = nowFn();
    pruneAll(now);
    const key = keyFor(scope, uid, sshUser);
    let entry = entries.get(key);
    if (entry) {
      pruneEntry(entry, now);
      if (entry.cooldownUntilMs > now) {
        return blockedPayload(entry, now, false);
      }
      // Once at least one real auth failure happened in the window, cap concurrent
      // in-flight retries so opening 8 panes cannot burst past maxFailures at once.
      if (entry.failures.length > 0 && (entry.failures.length + entry.inFlight) >= limit) {
        return blockedPayload(entry, now, true);
      }
    } else {
      entry = { failures: [], inFlight: 0, cooldownUntilMs: 0, updatedMs: now };
      entries.set(key, entry);
    }

    entry.inFlight += 1;
    entry.updatedMs = now;
    let released = false;
    let recorded = false;

    const getLiveEntry = (t) => {
      let cur = entries.get(key);
      if (!cur) {
        cur = { failures: [], inFlight: 0, cooldownUntilMs: 0, updatedMs: t };
        entries.set(key, cur);
      }
      return cur;
    };

    const release = () => {
      if (released) return;
      released = true;
      entry.inFlight = Math.max(0, entry.inFlight - 1);
      const t = nowFn();
      pruneEntry(entry, t);
      if (entries.get(key) === entry && entry.failures.length === 0 && entry.inFlight <= 0 && entry.cooldownUntilMs <= 0) {
        entries.delete(key);
      }
    };

    const markFailure = () => {
      if (recorded) return { triggeredCooldown: false, failures: (entries.get(key) || entry).failures.length };
      recorded = true;
      const t = nowFn();
      const cur = getLiveEntry(t);
      pruneEntry(cur, t);
      cur.failures.push(t);
      cur.updatedMs = t;
      if (cur.failures.length >= limit) {
        cur.cooldownUntilMs = t + cooldownMs;
        return {
          triggeredCooldown: true,
          failures: cur.failures.length,
          maxFailures: limit,
          cooldownUntilMs: cur.cooldownUntilMs,
          retryAfterMs: cooldownMs,
          retryAfterS: Math.max(1, Math.ceil(cooldownMs / 1000)),
          retryAfterText: formatCooldownWait(cooldownMs),
        };
      }
      return {
        triggeredCooldown: false,
        failures: cur.failures.length,
        maxFailures: limit,
        cooldownUntilMs: 0,
        retryAfterMs: 0,
        retryAfterS: 0,
        retryAfterText: '',
      };
    };

    const markSuccess = () => {
      recorded = true;
      const cur = entries.get(key);
      if (cur) {
        // Reset in place so overlapping in-flight handles keep sharing the live entry.
        cur.failures = [];
        cur.cooldownUntilMs = 0;
        cur.updatedMs = nowFn();
        if (cur.inFlight <= 0) {
          entries.delete(key);
        }
      }
    };

    return { allowed: true, release, markFailure, markSuccess };
  }

  return {
    enabled,
    maxFailures: limit,
    windowSeconds: Math.floor(windowMs / 1000),
    cooldownSeconds: Math.floor(cooldownMs / 1000),
    check,
    begin,
    size: () => entries.size,
  };
}
