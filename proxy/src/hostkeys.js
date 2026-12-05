import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/**
 * Trust-On-First-Use (TOFU) SSH host key fingerprint store.
 * Stores SHA-256 fingerprints per host:port in <auditDir>/known_hosts.json.
 */
export class HostKeyStore {
  constructor(options = {}) {
    this.auditDir = options.auditDir ? path.resolve(options.auditDir) : '';
    this.filePath = this.auditDir ? path.join(this.auditDir, 'known_hosts.json') : '';
    /** @type {Record<string, { fingerprint: string, first_seen: string, last_seen: string }>} */
    this.entries = {};
    this.load();
  }

  static fingerprint(keyMaterial) {
    const buf = Buffer.isBuffer(keyMaterial)
      ? keyMaterial
      : Buffer.from(String(keyMaterial), 'utf8');
    const b64 = crypto.createHash('sha256').update(buf).digest('base64').replace(/=+$/, '');
    return `SHA256:${b64}`;
  }

  load() {
    if (!this.filePath) return;
    try {
      if (fs.existsSync(this.filePath)) {
        const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8'));
        if (parsed && typeof parsed === 'object') {
          this.entries = parsed;
        }
      }
    } catch {
      this.entries = {};
    }
  }

  save() {
    if (!this.filePath) return;
    try {
      fs.mkdirSync(this.auditDir, { recursive: true, mode: 0o750 });
      fs.writeFileSync(this.filePath, JSON.stringify(this.entries, null, 2) + '\n', { mode: 0o640 });
    } catch {
      // Non-fatal if audit dir is read-only.
    }
  }

  /**
   * Verify a host key against known_hosts.json.
   * @returns {{ status: 'tofu' | 'verified' | 'changed', fingerprint: string, previousFingerprint: string | null }}
   */
  verify(host, port, keyMaterial, trustNew = false) {
    const key = `${String(host).toLowerCase()}:${Number(port) || 22}`;
    const fp = HostKeyStore.fingerprint(keyMaterial);
    const now = new Date().toISOString();
    const existing = this.entries[key];

    if (!existing || !existing.fingerprint) {
      this.entries[key] = { fingerprint: fp, first_seen: now, last_seen: now };
      this.save();
      return { status: 'tofu', fingerprint: fp, previousFingerprint: null };
    }

    if (existing.fingerprint === fp) {
      existing.last_seen = now;
      this.save();
      return { status: 'verified', fingerprint: fp, previousFingerprint: null };
    }

    const prev = existing.fingerprint;
    if (trustNew) {
      this.entries[key] = { fingerprint: fp, first_seen: now, last_seen: now };
      this.save();
      return { status: 'tofu', fingerprint: fp, previousFingerprint: prev };
    }

    return { status: 'changed', fingerprint: fp, previousFingerprint: prev };
  }
}
