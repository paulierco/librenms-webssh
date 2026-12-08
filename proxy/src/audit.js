import fs from 'node:fs';
import path from 'node:path';

const ANSI_RE = /(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])/g;

export function stripAnsi(text) {
  return String(text).replace(ANSI_RE, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export class AuditLogger {
  /**
   * @param {{ auditDir?: string, recordTranscripts?: boolean, maxTranscriptBytes?: number }} options
   */
  constructor(options = {}) {
    this.auditDir = options.auditDir ? path.resolve(options.auditDir) : '';
    this.recordTranscripts = Boolean(options.recordTranscripts);
    this.maxTranscriptBytes = Number(options.maxTranscriptBytes || 5 * 1024 * 1024);
    this.retentionDays = Math.max(0, Number(options.retentionDays ?? process.env.WEBSSH_AUDIT_RETENTION_DAYS ?? 0));
    this.enabled = this.auditDir !== '';
    if (this.enabled) {
      try {
        fs.mkdirSync(this.auditDir, { recursive: true, mode: 0o750 });
        if (this.recordTranscripts) {
          fs.mkdirSync(path.join(this.auditDir, 'transcripts'), { recursive: true, mode: 0o750 });
        }
        if (this.retentionDays > 0) {
          this.pruneOldTranscripts(this.retentionDays);
          // Periodically prune old transcripts every 6 hours without blocking process exit.
          this.pruneTimer = setInterval(() => this.pruneOldTranscripts(this.retentionDays), 6 * 60 * 60 * 1000);
          if (typeof this.pruneTimer.unref === 'function') {
            this.pruneTimer.unref();
          }
        }
      } catch (err) {
        console.error(`[webssh-proxy] Audit directory unavailable (${this.auditDir}): ${err.message}`);
        this.enabled = false;
      }
    }
  }

  /** Delete transcript .log files older than retentionDays. Returns deleted count. */
  pruneOldTranscripts(retentionDays = this.retentionDays, nowMs = Date.now()) {
    if (!this.enabled || retentionDays <= 0) return 0;
    const dir = path.join(this.auditDir, 'transcripts');
    if (!fs.existsSync(dir)) return 0;
    const cutoff = nowMs - retentionDays * 86400 * 1000;
    let deleted = 0;
    try {
      for (const name of fs.readdirSync(dir)) {
        if (!name.endsWith('.log')) continue;
        const full = path.join(dir, name);
        try {
          const st = fs.statSync(full);
          if (st.isFile() && st.mtimeMs < cutoff) {
            fs.unlinkSync(full);
            deleted += 1;
          }
        } catch {}
      }
    } catch {}
    return deleted;
  }

  /** Create a bounded sanitized transcript writer for one session. */
  createTranscript(sessionId, meta) {
    if (!this.enabled || !this.recordTranscripts) {
      return { write() {}, close() {}, recorded: false };
    }
    const safeId = String(sessionId).replace(/[^a-f0-9-]/gi, '').slice(0, 64);
    if (!safeId) {
      return { write() {}, close() {}, recorded: false };
    }
    const filePath = path.join(this.auditDir, 'transcripts', `${safeId}.log`);
    let written = 0;
    let truncated = false;
    let stream;
    try {
      stream = fs.createWriteStream(filePath, { flags: 'a', mode: 0o640 });
      stream.on('error', (err) => {
        console.error(`[webssh-proxy] Transcript stream error (${filePath}): ${err.message}`);
        truncated = true;
        try { stream?.destroy(); } catch {}
        stream = null;
      });
      const jumpNote = meta.jump_host ? ` | Jump: ${meta.jump_host}` : '';
      const reasonNote = meta.reason ? ` | Reason: ${meta.reason}` : '';
      const header = `# LibreNMS WebSSH Session ${safeId}\n# User: ${meta.user} | Device: ${meta.hostname} (${meta.host}:${meta.port})${jumpNote}${reasonNote} | Started: ${meta.started_at}\n\n`;
      stream.write(header);
      written += Buffer.byteLength(header);
    } catch {
      return { write() {}, close() {}, recorded: false };
    }

    const maxBytes = this.maxTranscriptBytes;
    return {
      recorded: true,
      write(chunk) {
        if (!stream || truncated) return;
        const clean = stripAnsi(chunk);
        const bytes = Buffer.byteLength(clean);
        if (written + bytes > maxBytes) {
          stream.write('\n[transcript truncated at size limit]\n');
          truncated = true;
          return;
        }
        written += bytes;
        stream.write(clean);
      },
      close() {
        if (stream) {
          stream.end();
          stream = null;
        }
      },
    };
  }

  record(entry) {
    if (!this.enabled) return;
    const line = JSON.stringify(entry) + '\n';
    try {
      fs.appendFileSync(path.join(this.auditDir, 'audit.jsonl'), line, { mode: 0o640 });
    } catch (err) {
      console.error(`[webssh-proxy] Failed to append audit record: ${err.message}`);
    }
  }
}
