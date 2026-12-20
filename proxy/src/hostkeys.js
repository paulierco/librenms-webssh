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
      console.error(`[webssh-proxy] CRITICAL: known_hosts.json is corrupted or unreadable (${this.filePath}): ${this.loadError}`);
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
   * @returns {{ status: 'tofu' | 'verified' | 'changed' | 'error', fingerprint: string, previousFingerprint: string | null, persisted: boolean, error?: string }}
   */
  verify(host, port, keyMaterial, trustNew = false, jumpScope = '') {
    const fp = HostKeyStore.fingerprint(keyMaterial);
    if (this.corrupted) {
      return {
        status: 'error',
        fingerprint: fp,
        previousFingerprint: null,
        persisted: false,
        error: `Host key database is corrupted (${this.loadError || 'unreadable'})`,
      };
    }

    const key = HostKeyStore.makeKey(host, port, jumpScope);
    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const existing = this.entries[key];

    if (!existing || !existing.fingerprint) {
      this.entries[key] = { fingerprint: fp, first_seen: now, last_seen: now };
      const persisted = this.save();
      return { status: 'tofu', fingerprint: fp, previousFingerprint: null, persisted };
    }

    if (existing.fingerprint === fp) {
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
      this.entries[key] = { fingerprint: fp, first_seen: now, last_seen: now };
      const persisted = this.save();
      return { status: 'tofu', fingerprint: fp, previousFingerprint: prev, persisted, replaced: true };
    }

    return { status: 'changed', fingerprint: fp, previousFingerprint: prev, persisted: true, replaced: false };
  }
}
