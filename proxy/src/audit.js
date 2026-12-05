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
    this.enabled = this.auditDir !== '';
    if (this.enabled) {
      try {
        fs.mkdirSync(this.auditDir, { recursive: true, mode: 0o750 });
        if (this.recordTranscripts) {
          fs.mkdirSync(path.join(this.auditDir, 'transcripts'), { recursive: true, mode: 0o750 });
        }
      } catch (err) {
        console.error(`[webssh-proxy] Audit directory unavailable (${this.auditDir}): ${err.message}`);
        this.enabled = false;
      }
    }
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
