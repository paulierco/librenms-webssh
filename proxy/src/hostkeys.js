import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const LAST_SEEN_REFRESH_MS = 24 * 60 * 60 * 1000;

/**
 * Trust-On-First-Use (TOFU) SSH host key fingerprint store.
 * Stores SHA-256 fingerprints in <auditDir>/known_hosts.json using atomic temp+rename writes.
 */
export class HostKeyStore {
  constructor(options = {}) {
    this.auditDir = options.auditDir ? path.resolve(options.auditDir) : '';
    this.filePath = this.auditDir ? path.join(this.auditDir, 'known_hosts.json') : '';
    /** @type {Record<string, { fingerprint: string, first_seen: string, last_seen: string }>} */
    this.entries = {};
    this.corrupted = false;
    this.loadError = null;
    this.loadErrorCode = null;
    this.load();
  }

  static fingerprint(keyMaterial) {
    const buf = Buffer.isBuffer(keyMaterial)
      ? keyMaterial
      : Buffer.from(String(keyMaterial), 'utf8');
    const b64 = crypto.createHash('sha256').update(buf).digest('base64').replace(/=+$/, '');
    return `SHA256:${b64}`;
  }

  static makeKey(host, port, jumpScope = '') {
    const base = `${String(host).toLowerCase()}:${Number(port) || 22}`;
    const scope = String(jumpScope || '').trim().toLowerCase();
    return scope ? `${scope}|${base}` : base;
  }

  load() {
    this.corrupted = false;
    this.loadError = null;
    this.loadErrorCode = null;
    if (!this.filePath) return;
    if (!fs.existsSync(this.filePath)) {
      this.entries = {};
      return;
    }
    try {
      const raw = fs.readFileSync(this.filePath, 'utf8');
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('known_hosts.json root must be a JSON object');
      }
      this.entries = parsed;
    } catch (err) {
      this.entries = {};
      this.corrupted = true;
      this.loadError = err instanceof Error ? err.message : String(err);
      this.loadErrorCode = (err && typeof err === 'object' && typeof err.code === 'string') ? err.code : '';
      if (this.loadErrorCode === 'EACCES' || this.loadErrorCode === 'EPERM') {
        console.error(`[webssh-proxy] CRITICAL: known_hosts.json is not readable by the proxy process (${this.filePath}): ${this.loadError}. Fix ownership/permissions so the proxy user can read and write it.`);
      } else {
        console.error(`[webssh-proxy] CRITICAL: known_hosts.json is corrupted or unreadable (${this.filePath}): ${this.loadError}`);
      }
    }
  }

  /** Atomically write known_hosts.json via temp file + rename. Returns true on success. */
  save() {
    if (!this.filePath) return false;
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString('hex')}`;
    try {
      fs.mkdirSync(this.auditDir, { recursive: true, mode: 0o750 });
      fs.writeFileSync(tmpPath, JSON.stringify(this.entries, null, 2) + '\n', { mode: 0o640 });
      fs.renameSync(tmpPath, this.filePath);
      return true;
    } catch (err) {
      try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch {}
      console.error(`[webssh-proxy] Failed to persist known_hosts.json: ${err.message}`);
      return false;
    }
  }

  /**
   * Verify a host key against known_hosts.json.
   * Explicitly rejected fingerprints are always refused before any TOFU/trustNew logic.
   * When strict=true, unknown host keys are rejected and queued as pending instead of auto-trusted (TOFU).
   * @returns {{ status: 'tofu' | 'verified' | 'changed' | 'unknown' | 'rejected' | 'error', fingerprint: string, previousFingerprint: string | null, persisted: boolean, error?: string }}
   */
  verify(host, port, keyMaterial, trustNew = false, jumpScope = '', strict = false) {
    const fp = HostKeyStore.fingerprint(keyMaterial);
    if (this.corrupted) {
      const permissionError = this.loadErrorCode === 'EACCES' || this.loadErrorCode === 'EPERM';
      return {
        status: 'error',
        fingerprint: fp,
        previousFingerprint: null,
        persisted: false,
        error: permissionError
          ? `Host key database is unreadable (${this.loadError || 'permission denied'}): fix ownership/permissions on ${this.filePath} for the WebSSH proxy user.`
          : `Host key database is corrupted (${this.loadError || 'unreadable'}): restore or remove ${this.filePath} to re-establish host-key trust.`,
      };
    }

    const key = HostKeyStore.makeKey(host, port, jumpScope);
    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const existing = this.entries[key];
    const rejectedList = Array.isArray(existing?.rejected_fingerprints)
      ? existing.rejected_fingerprints.filter((x) => typeof x === 'string' && x)
      : [];

    if (rejectedList.includes(fp)) {
      return {
        status: 'rejected',
        fingerprint: fp,
        previousFingerprint: existing?.fingerprint || null,
        persisted: true,
        error: `SSH host key for ${host}:${port} (${fp}) was explicitly rejected by an administrator. Approve this rejected fingerprint at /plugin/webssh/host-keys to allow it.`,
      };
    }

    if (!existing || !existing.fingerprint) {
      if (strict && !trustNew) {
        const history = Array.isArray(existing?.history) ? existing.history.slice(-19) : [];
        if (!history.length || history[history.length - 1].fingerprint !== fp) {
          history.push({ action: 'pending_unknown', fingerprint: fp, at: now });
        }
        this.entries[key] = {
          fingerprint: '',
          pending_fingerprint: fp,
          pending_seen_at: now,
          first_seen: existing?.first_seen || now,
          last_seen: now,
          status: 'pending',
          ...(rejectedList.length ? { rejected_fingerprints: rejectedList.slice(-20) } : {}),
          history,
        };
        const persisted = this.save();
        return {
          status: 'unknown',
          fingerprint: fp,
          previousFingerprint: null,
          persisted,
          error: `Strict host key verification: unknown host key for ${host}:${port} (${fp}). Pre-seed or approve at /plugin/webssh/host-keys.`,
        };
      }
      this.entries[key] = {
        fingerprint: fp,
        first_seen: existing?.first_seen || now,
        last_seen: now,
        status: 'verified',
        ...(rejectedList.length ? { rejected_fingerprints: rejectedList.slice(-20) } : {}),
        ...(Array.isArray(existing?.history) ? { history: existing.history.slice(-20) } : {}),
      };
      const persisted = this.save();
      return { status: 'tofu', fingerprint: fp, previousFingerprint: null, persisted };
    }

    const pinned = [];
    if (existing.fingerprint) pinned.push(existing.fingerprint);
    if (Array.isArray(existing.fingerprints)) {
      for (const p of existing.fingerprints) {
        if (typeof p === 'string' && p && !pinned.includes(p)) pinned.push(p);
      }
    }
    if (pinned.includes(fp)) {
      const prevMs = Date.parse(existing.last_seen || '') || 0;
      let persisted = true;
      if (nowMs - prevMs >= LAST_SEEN_REFRESH_MS) {
        existing.last_seen = now;
        persisted = this.save();
      }
      return { status: 'verified', fingerprint: fp, previousFingerprint: null, persisted };
    }

    const prev = existing.fingerprint;
    if (trustNew) {
      const history = Array.isArray(existing.history) ? existing.history.slice(-19) : [];
      history.push({ action: 'replaced', previous: prev, fingerprint: fp, at: now });
      this.entries[key] = {
        fingerprint: fp,
        previous_fingerprint: prev,
        first_seen: now,
        last_seen: now,
        status: 'verified',
        ...(rejectedList.length ? { rejected_fingerprints: rejectedList.slice(-20) } : {}),
        history,
      };
      const persisted = this.save();
      return { status: 'tofu', fingerprint: fp, previousFingerprint: prev, persisted, replaced: true };
    }

    // Record pending key change for admin approval workflow (Issue #9) without overwriting trusted key.
    existing.pending_fingerprint = fp;
    existing.pending_seen_at = now;
    existing.status = 'pending';
    const history = Array.isArray(existing.history) ? existing.history.slice(-19) : [];
    if (!history.length || history[history.length - 1].fingerprint !== fp) {
      history.push({ action: 'pending_change', previous: prev, fingerprint: fp, at: now });
    }
    existing.history = history;
    this.save();

    return { status: 'changed', fingerprint: fp, previousFingerprint: prev, persisted: true, replaced: false };
  }

  /** List all known and pending host keys (Issue #9). */
  listAll() {
    return Object.entries(this.entries).map(([key, e]) => {
      const sep = key.indexOf('|');
      const scope = sep >= 0 ? key.slice(0, sep) : '';
      const hostPort = sep >= 0 ? key.slice(sep + 1) : key;
      const colon = hostPort.lastIndexOf(':');
      const host = colon >= 0 ? hostPort.slice(0, colon) : hostPort;
      const port = colon >= 0 ? Number(hostPort.slice(colon + 1)) || 22 : 22;
      return {
        key,
        scope,
        host,
        port,
        fingerprint: e.fingerprint || '',
        fingerprints: Array.isArray(e.fingerprints) && e.fingerprints.length ? e.fingerprints : (e.fingerprint ? [e.fingerprint] : []),
        previous_fingerprint: e.previous_fingerprint || null,
        pending_fingerprint: e.pending_fingerprint || null,
        rejected_fingerprints: Array.isArray(e.rejected_fingerprints) ? e.rejected_fingerprints : [],
        status: e.status || (e.pending_fingerprint ? 'pending' : (e.fingerprint ? 'verified' : 'rejected')),
        approved_by: e.approved_by || null,
        first_seen: e.first_seen || null,
        last_seen: e.last_seen || null,
        history: Array.isArray(e.history) ? e.history : [],
      };
    });
  }

  /**
   * Approve a pending host key change (or explicitly approve a previously rejected fingerprint).
   * When expectedFingerprint is provided, rejects mismatches to prevent TOCTOU approval races.
   */
  approvePending(key, approvedBy = 'admin', expectedFingerprint = '') {
    const existing = this.entries[key];
    if (!existing) return null;
    const now = new Date().toISOString();
    const expected = String(expectedFingerprint || '').trim();
    const rejectedList = Array.isArray(existing.rejected_fingerprints)
      ? existing.rejected_fingerprints.filter((x) => typeof x === 'string' && x)
      : [];
    let nextFp = existing.pending_fingerprint || existing.fingerprint || '';
    if (!existing.pending_fingerprint && expected && rejectedList.includes(expected)) {
      nextFp = expected;
    }
    if (!nextFp) return null;
    if (expected && expected !== nextFp) {
      return { conflict: true, expected, actual: nextFp };
    }
    const remainingRejected = rejectedList.filter((fp) => fp !== nextFp);
    const prevFp = existing.fingerprint || null;
    const history = Array.isArray(existing.history) ? existing.history.slice(-19) : [];
    history.push({ action: 'approved', previous: prevFp, fingerprint: nextFp, by: String(approvedBy), at: now });
    this.entries[key] = {
      fingerprint: nextFp,
      fingerprints: [nextFp],
      previous_fingerprint: prevFp && prevFp !== nextFp ? prevFp : (existing.previous_fingerprint || null),
      first_seen: existing.first_seen || now,
      last_seen: now,
      status: 'verified',
      approved_by: String(approvedBy),
      ...(remainingRejected.length ? { rejected_fingerprints: remainingRejected.slice(-20) } : {}),
      history,
    };
    this.save();
    return this.listAll().find((r) => r.key === key) || null;
  }

  /** Reject a pending host key change, preserving the previously trusted fingerprint (or marking rejected when none exists) and recording the rejected fingerprint. */
  rejectPending(key, rejectedBy = 'admin') {
    const existing = this.entries[key];
    if (!existing) return null;
    const now = new Date().toISOString();
    const rejectedFp = existing.pending_fingerprint || null;
    const history = Array.isArray(existing.history) ? existing.history.slice(-19) : [];
    history.push({ action: 'rejected', fingerprint: rejectedFp, by: String(rejectedBy), at: now });
    const rejectedList = Array.isArray(existing.rejected_fingerprints)
      ? existing.rejected_fingerprints.filter((x) => typeof x === 'string' && x)
      : [];
    if (rejectedFp) {
      const deduped = rejectedList.filter((x) => x !== rejectedFp);
      deduped.push(rejectedFp);
      existing.rejected_fingerprints = deduped.slice(-20);
    }
    delete existing.pending_fingerprint;
    delete existing.pending_seen_at;
    existing.status = existing.fingerprint ? 'verified' : 'rejected';
    existing.history = history;
    this.save();
    return this.listAll().find((r) => r.key === key) || null;
  }

  /**
   * Pre-seed one or more trusted host key fingerprints for a host:port:scope (Issue #21).
   * Automatic scans/seeds never clear an explicit rejection: if any scanned fingerprint
   * is on the host's rejected list, returns { rejectedConflict: true, rejected_fingerprints }
   * without modifying known_hosts.json.
   */
  seedFingerprints(host, port, fingerprints, scope = '', approvedBy = 'admin') {
    const rawList = Array.isArray(fingerprints) ? fingerprints : [fingerprints];
    const clean = [];
    for (const item of rawList) {
      const fp = String(item || '').trim();
      if (fp && /^SHA256:[A-Za-z0-9+/=]{32,64}$/.test(fp) && !clean.includes(fp)) {
        clean.push(fp);
      }
    }
    if (!clean.length) return null;
    const key = HostKeyStore.makeKey(host, port, scope);
    const existingRejected = (Array.isArray(this.entries[key]?.rejected_fingerprints) ? this.entries[key].rejected_fingerprints : [])
      .filter((x) => typeof x === 'string' && x);
    const rejectedMatches = clean.filter((fp) => existingRejected.includes(fp));
    if (rejectedMatches.length > 0) {
      return {
        rejectedConflict: true,
        key,
        rejected_fingerprints: rejectedMatches,
      };
    }
    const now = new Date().toISOString();
    const prev = this.entries[key]?.fingerprint || null;
    const history = Array.isArray(this.entries[key]?.history) ? this.entries[key].history.slice(-19) : [];
    history.push({ action: 'seeded', previous: prev, fingerprint: clean[0], count: clean.length, by: String(approvedBy), at: now });
    this.entries[key] = {
      fingerprint: clean[0],
      fingerprints: clean,
      previous_fingerprint: prev,
      first_seen: this.entries[key]?.first_seen || now,
      last_seen: now,
      status: 'verified',
      approved_by: String(approvedBy),
      ...(existingRejected.length ? { rejected_fingerprints: existingRejected.slice(-20) } : {}),
      history,
    };
    this.save();
    return this.listAll().find((r) => r.key === key) || null;
  }

  /** Pre-seed a single trusted host key fingerprint (backward-compatible wrapper). */
  seedFingerprint(host, port, fingerprint, scope = '', approvedBy = 'admin') {
    return this.seedFingerprints(host, port, [fingerprint], scope, approvedBy);
  }
}
