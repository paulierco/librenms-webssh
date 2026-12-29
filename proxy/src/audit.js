import fs from 'node:fs';
import path from 'node:path';

const ANSI_RE = /(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])/g;

export function stripAnsi(text) {
  return String(text).replace(ANSI_RE, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

const SECRET_PATTERNS = [
  // Cisco / IOS / NX-OS / Arista
  [/(\bsnmp-server\s+community\s+)(\S+)/gi, '$1[REDACTED]'],
  [/(\b(?:enable|line|tacacs-server|radius-server|ntp|crypto\s+isakmp|aaa)\b[^\n]*?\b(?:secret|password|key|pre-shared-key|shared-secret)\s+(?:\d+\s+)?)(\S+)/gi, '$1[REDACTED]'],
  [/(\busername\s+\S+[^\n]*?\b(?:secret|password)\s+(?:\d+\s+)?)(\S+)/gi, '$1[REDACTED]'],
  // Junos (set system root-authentication encrypted-password "...", set snmp community ..., set ... secret/password)
  [/(\bset\s+snmp\s+community\s+)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\bset\s+snmp\s+community\s+)([^\s"\n]+)/gi, '$1[REDACTED]'],
  [/(\bset\s+[^\n]*?\b(?:encrypted-password|plain-text-password|authentication-key|pre-shared-key|psksecret|password|secret)\s+(?:ENC\s+)?)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\bset\s+[^\n]*?\b(?:encrypted-password|plain-text-password|authentication-key|pre-shared-key|psksecret|password|secret)\s+(?:ENC\s+)?)([^\s"\n]+)/gi, '$1[REDACTED]'],
  // RouterOS (/ppp secret, /interface wireguard, /snmp community and v7 /snmp/community)
  [/(\b(?:password|secret|private-key|preshared-key|authentication-password|encryption-password)\s*=\s*)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\b(?:password|secret|private-key|preshared-key|authentication-password|encryption-password)\s*=\s*)([^\s"\n]+)/gi, '$1[REDACTED]'],
  [/(\/snmp(?:\/|\s+)community(?:\/|\s+)(?:add|set)\b[^\n]*?\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\/snmp(?:\/|\s+)community(?:\/|\s+)(?:add|set)\b[^\n]*?\bname=)([^\s"\n]+)/gi, '$1[REDACTED]'],
  // Alcatel-Lucent OmniSwitch (snmp community map / snmp community-map, quoted & unquoted, user <name> password <pw>)
  [/(\bsnmp\s+community[\s-]+map\s+)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\bsnmp\s+community[\s-]+map\s+)([^\s"\n]+)/gi, '$1[REDACTED]'],
  [/(\buser\s+\S+\s+password\s+)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\buser\s+\S+\s+password\s+)([^\s"\n]+)/gi, '$1[REDACTED]'],
  // Huawei / H3C / Comware (snmp-agent community read|write [cipher|simple] <secret>)
  [/(\bsnmp-agent\s+community\s+(?:read|write)\s+(?:(?:cipher|simple)\s+)?)(\S+)/gi, '$1[REDACTED]'],
  // Generic key/secret/token pairs (quoted with spaces before unquoted)
  [/(\b(?:pre-shared-key|shared-secret|wpa-psk|passphrase)\s*[:= ]\s*(?:0|7|ascii|hex)?\s*)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\b(?:pre-shared-key|shared-secret|wpa-psk|passphrase)\s*[:= ]\s*(?:0|7|ascii|hex)?\s*)([^\s"\n]+)/gi, '$1[REDACTED]'],
  [/(Authorization:\s*Bearer\s+)(\S+)/gi, '$1[REDACTED]'],
];

/**
 * Scrub common network device secrets before writing transcripts/recordings to disk.
 * Joins RouterOS backslash-wrapped continuation lines and maintains RouterOS section
 * context so `add`/`set` lines under `/snmp community` redact `name=` without affecting
 * `name=` in other sections (e.g. `/interface bridge`).
 */
export function redactSecrets(text, state = null) {
  const ctx = state && typeof state === 'object' ? state : { inRouterOsSnmpCommunity: false };
  const raw = String(text || '').replace(/\\\r?\n[ \t]*/g, '');
  const lines = raw.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i];
    const trimmed = line.trim();
    const promptMatch = trimmed.match(/^\[[^\]]+\]\s*(.*?)\s*>(.*)$/);
    if (promptMatch) {
      const promptPath = promptMatch[1].trim();
      const afterPrompt = promptMatch[2].trim();
      if (/^\/snmp(?:\/|\s+)community$/i.test(promptPath)) {
        ctx.inRouterOsSnmpCommunity = true;
        if (/^(?:add|set)\b/i.test(afterPrompt)) {
          const bracketEnd = line.indexOf(']');
          const gtIdx = line.indexOf('>', bracketEnd >= 0 ? bracketEnd : 0);
          if (gtIdx >= 0) {
            line = line.slice(0, gtIdx + 1) + line.slice(gtIdx + 1)
              .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
              .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
          }
        }
      } else if (/^\/snmp(?:\/|\s+)community$/i.test(afterPrompt)) {
        ctx.inRouterOsSnmpCommunity = true;
      } else {
        ctx.inRouterOsSnmpCommunity = false;
      }
    } else {
      if (/^\/snmp(?:\/|\s+)community$/i.test(trimmed)) {
        ctx.inRouterOsSnmpCommunity = true;
      } else if (trimmed.startsWith('/')) {
        ctx.inRouterOsSnmpCommunity = false;
      }
      if (ctx.inRouterOsSnmpCommunity && /^(?:add|set)\b/i.test(trimmed)) {
        line = line
          .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
          .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
      }
    }
    for (const [re, rep] of SECRET_PATTERNS) {
      line = line.replace(re, rep);
    }
    lines[i] = line;
  }
  return lines.join('\n');
}

export class AuditLogger {
  /**
   * @param {{ auditDir?: string, recordTranscripts?: boolean, maxTranscriptBytes?: number, redactSecrets?: boolean }} options
   */
  constructor(options = {}) {
    this.auditDir = options.auditDir ? path.resolve(options.auditDir) : '';
    this.recordTranscripts = Boolean(options.recordTranscripts);
    this.redactSecrets = options.redactSecrets !== undefined
      ? Boolean(options.redactSecrets)
      : (process.env.WEBSSH_REDACT_SECRETS !== 'false');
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
        if (!name.endsWith('.log') && !name.endsWith('.cast')) continue;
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

  /** Create a bounded sanitized transcript (.log) and timed asciicast v2 (.cast) writer for one session. */
  createTranscript(sessionId, meta) {
    if (!this.enabled || !this.recordTranscripts) {
      return { write() {}, close() {}, recorded: false, hasCast: false };
    }
    const safeId = String(sessionId).replace(/[^a-f0-9-]/gi, '').slice(0, 64);
    if (!safeId) {
      return { write() {}, close() {}, recorded: false, hasCast: false };
    }
    const filePath = path.join(this.auditDir, 'transcripts', `${safeId}.log`);
    const castPath = path.join(this.auditDir, 'transcripts', `${safeId}.cast`);
    const startedMs = Date.parse(meta.started_at || '') || Date.now();
    let written = 0;
    let castWritten = 0;
    let truncated = false;
    let castTruncated = false;
    let stream;
    let castStream = null;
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
      return { write() {}, close() {}, recorded: false, hasCast: false };
    }

    try {
      castStream = fs.createWriteStream(castPath, { flags: 'w', mode: 0o640 });
      castStream.on('error', (err) => {
        console.error(`[webssh-proxy] Cast stream error (${castPath}): ${err.message}`);
        castTruncated = true;
        try { castStream?.destroy(); } catch {}
        castStream = null;
      });
      const castHeader = JSON.stringify({
        version: 2,
        width: Number(meta.cols || 120),
        height: Number(meta.rows || 32),
        timestamp: Math.floor(startedMs / 1000),
        title: `${meta.user} @ ${meta.hostname}`,
      }) + '\n';
      castStream.write(castHeader);
      castWritten += Buffer.byteLength(castHeader);
    } catch {
      castStream = null;
    }

    const maxBytes = this.maxTranscriptBytes;
    const doRedact = this.redactSecrets;
    const MAX_LINE_BUF = 64 * 1024;
    let rawLineBuf = '';
    const redactState = { inRouterOsSnmpCommunity: false };
    let closePromise = null;

    const emitLine = (rawLine) => {
      if (!rawLine) return;
      const stripped = stripAnsi(rawLine);
      const redactedPlain = doRedact ? redactSecrets(stripped, redactState) : stripped;
      if (stream && !truncated) {
        const bytes = Buffer.byteLength(redactedPlain);
        if (written + bytes > maxBytes) {
          stream.write('\n[transcript truncated at size limit]\n');
          truncated = true;
        } else {
          written += bytes;
          stream.write(redactedPlain);
        }
      }
      if (castStream && !castTruncated) {
        const elapsed = Math.max(0, (Date.now() - startedMs) / 1000);
        // Match against ANSI-stripped line; if it contains a secret, write the redacted plain line to .cast.
        const payload = (doRedact && redactedPlain !== stripped) ? redactedPlain : rawLine;
        const line = JSON.stringify([Number(elapsed.toFixed(4)), 'o', payload]) + '\n';
        const bytes = Buffer.byteLength(line);
        if (castWritten + bytes > maxBytes) {
          castTruncated = true;
        } else {
          castWritten += bytes;
          castStream.write(line);
        }
      }
    };

    const flushPending = () => {
      if (rawLineBuf) {
        const tail = rawLineBuf;
        rawLineBuf = '';
        emitLine(tail);
      }
    };

    const endStream = (ws) => new Promise((resolve) => {
      if (!ws || ws.destroyed || ws.writableFinished) {
        resolve();
        return;
      }
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        resolve();
      };
      ws.once('finish', finish);
      ws.once('close', finish);
      ws.once('error', finish);
      try { ws.end(); } catch { finish(); }
    });

    return {
      recorded: true,
      hasCast: Boolean(castStream),
      write(chunk) {
        const str = String(chunk ?? '');
        if (!str) return;
        rawLineBuf += str;
        let searchFrom = 0;
        let nlIdx = rawLineBuf.indexOf('\n', searchFrom);
        while (nlIdx !== -1) {
          const candidate = rawLineBuf.slice(0, nlIdx + 1);
          // Hold RouterOS backslash-wrapped continuation lines until the next line arrives.
          if (/\\\r?\n$/.test(stripAnsi(candidate)) && rawLineBuf.length < MAX_LINE_BUF) {
            searchFrom = nlIdx + 1;
            nlIdx = rawLineBuf.indexOf('\n', searchFrom);
            continue;
          }
          rawLineBuf = rawLineBuf.slice(nlIdx + 1);
          emitLine(candidate);
          searchFrom = 0;
          nlIdx = rawLineBuf.indexOf('\n', searchFrom);
        }
        if (rawLineBuf.length > MAX_LINE_BUF) {
          flushPending();
        }
      },
      close() {
        if (closePromise) return closePromise;
        flushPending();
        const s1 = stream;
        const s2 = castStream;
        stream = null;
        castStream = null;
        closePromise = Promise.all([endStream(s1), endStream(s2)]).then(() => {});
        return closePromise;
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
    const ingestUrl = String(process.env.WEBSSH_LARAVEL_INGEST_URL || '').trim();
    const token = String(process.env.WEBSSH_INTERNAL_TOKEN || process.env.WEBSSH_SECRET || '');
    if (ingestUrl && token.length >= 32 && typeof fetch === 'function') {
      fetch(ingestUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-WebSSH-Internal-Token': token },
        body: line,
      }).catch(() => {});
    }
  }
}
