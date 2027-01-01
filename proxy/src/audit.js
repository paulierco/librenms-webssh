import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ANSI_RE = /(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])/g;
const TERMINAL_TOKEN_RE = /\x1b\[([0-?]*)([ -/]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|[\r\b]|[^\x1b\r\b]+/g;
export const MAX_TERMINAL_COL = 4096;

function parseCsiCount(param, max = MAX_TERMINAL_COL) {
  if (!param) return 1;
  const match = param.match(/^(\d+)/);
  if (!match) return 1;
  const digits = match[1].replace(/^0+/, '');
  if (!digits) return 1;
  if (digits.length > 9) return max;
  return Math.min(parseInt(digits, 10), max);
}

function renderTerminalLine(line) {
  if (!/[\x1b\r\b]/.test(line)) {
    return line;
  }
  const chars = [];
  let cursor = 0;
  TERMINAL_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = TERMINAL_TOKEN_RE.exec(line)) !== null) {
    const tok = m[0];
    if (tok === '\r') {
      cursor = 0;
    } else if (tok === '\b') {
      if (cursor > 0) cursor -= 1;
    } else if (tok.startsWith('\x1b')) {
      if (m[3] && !m[2]) {
        const param = m[1] || '';
        const finalCh = m[3];
        if (finalCh === 'K') {
          if (param === '' || param === '0') {
            if (cursor < chars.length) chars.length = cursor;
          } else if (param === '2') {
            chars.length = 0;
          } else if (param === '1') {
            const limit = Math.min(cursor + 1, chars.length);
            for (let k = 0; k < limit; k += 1) chars[k] = ' ';
          }
        } else if (finalCh === 'G') {
          cursor = Math.min(MAX_TERMINAL_COL, Math.max(0, parseCsiCount(param, MAX_TERMINAL_COL + 1) - 1));
        } else if (finalCh === 'D') {
          cursor = Math.max(0, cursor - parseCsiCount(param, Math.max(cursor, MAX_TERMINAL_COL)));
        } else if (finalCh === 'C') {
          cursor = Math.min(MAX_TERMINAL_COL, cursor + parseCsiCount(param, MAX_TERMINAL_COL));
        }
      }
    } else {
      if (cursor > chars.length) {
        const padTarget = Math.min(cursor, MAX_TERMINAL_COL);
        while (chars.length < padTarget) chars.push(' ');
        cursor = chars.length;
      }
      for (const ch of tok) {
        chars[cursor] = ch;
        cursor += 1;
      }
    }
  }
  while (chars.length > cursor && chars[chars.length - 1] === ' ') {
    chars.pop();
  }
  return chars.join('');
}

export function renderTerminalText(text) {
  const norm = String(text).replace(/\r\n/g, '\n');
  if (!/[\x1b\r\b]/.test(norm)) {
    return norm;
  }
  return norm.split('\n').map(renderTerminalLine).join('\n');
}

export function stripAnsi(text) {
  return String(text).replace(ANSI_RE, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function isRouterOsAbbrev(word, full, minLen = 1) {
  const w = word.toLowerCase();
  return w.length >= minLen && w.length <= full.length && full.startsWith(w);
}

/**
 * Resolve a RouterOS prompt path + typed command into an SNMP community action:
 * 'print', 'modify' (add/set), 'enter' (/snmp/community section), or null.
 */
function parseRouterOsSnmpAction(promptPath, typedCmd) {
  const promptSegs = String(promptPath || '')
    .split(/[\s/]+/)
    .filter(Boolean);
  const cmd = String(typedCmd || '').trim();
  const isAbsolute = cmd.startsWith('/');
  const segments = isAbsolute ? [] : [...promptSegs];
  let hasExtraTokens = false;

  if (cmd !== '') {
    const tokens = cmd.split(/\s+/);
    for (const tok of tokens) {
      if (!/^\/?(?:[a-z][a-z0-9-]*|\.\.)(?:\/(?:[a-z][a-z0-9-]*|\.\.))*\/?$/i.test(tok)) {
        hasExtraTokens = true;
        break;
      }
      for (const part of tok.split('/')) {
        if (!part) continue;
        if (part === '..') {
          segments.pop();
        } else {
          segments.push(part);
        }
      }
    }
  }

  if (segments.length < 2) return null;
  if (!isRouterOsAbbrev(segments[0], 'snmp', 2) || !isRouterOsAbbrev(segments[1], 'community', 1)) {
    return null;
  }
  if (segments.length === 2) {
    return hasExtraTokens ? null : 'enter';
  }
  const action = segments[2];
  if (isRouterOsAbbrev(action, 'print', 1)) return 'print';
  if (isRouterOsAbbrev(action, 'add', 1) || isRouterOsAbbrev(action, 'set', 1)) return 'modify';
  return null;
}

const SECRET_PATTERNS = [
  // Cisco / IOS / NX-OS / IOS-XR / Arista
  [/(\bsnmp-server\s+community\s+)(\S+)/gi, '$1[REDACTED]'],
  [/(\bsnmp-server\s+host\s+(?:vrf\s+\S+\s+)?\S+(?:\s+(?:vrf\s+\S+|traps|informs|version\s+(?:1|2c)|encrypted|clear))*\s+)(?!(?:vrf|traps|informs|version|encrypted|clear)(?:\s|$))(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\bsnmp-server\s+host\s+(?:vrf\s+\S+\s+)?\S+(?:\s+(?:vrf\s+\S+|traps|informs|version\s+(?:1|2c)|encrypted|clear))*\s+)(?!(?:vrf|traps|informs|version|encrypted|clear)(?:\s|$))([^\s"\n]+)/gi, '$1[REDACTED]'],
  [/(\bneighbor\s+\S+\s+password\s+(?:\d+\s+)?)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4'],
  [/(\bneighbor\s+\S+\s+password\s+(?:\d+\s+)?)([^\s"\n]+)/gi, '$1[REDACTED]'],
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

function redactRouterOsTableColumn(line, nameColIdx, colCount) {
  const prefixMatch = line.match(/^(\s*\d+\s+)/);
  if (!prefixMatch) return line;
  const offset = prefixMatch[1].length;
  const rest = line.slice(offset);
  const tokens = [];
  const tokenRe = /"[^"\n]*"|\S+/g;
  let m;
  while ((m = tokenRe.exec(rest)) !== null) {
    tokens.push({ value: m[0], start: offset + m.index, end: offset + m.index + m[0].length });
  }
  if (!tokens.length) return line;
  let dataStart = 0;
  if (tokens.length > 1) {
    const first = tokens[0].value;
    if (
      (colCount > 0 && tokens.length > colCount && /^[*A-Z]{1,4}$/.test(first))
      || /^\*+$/.test(first)
      || (colCount === 0 && first.includes('*') && /^[*A-Z]{1,4}$/.test(first))
    ) {
      dataStart = 1;
    }
  }
  const target = tokens[dataStart + nameColIdx];
  if (!target) return line;
  const replacement = target.value.startsWith('"') && target.value.endsWith('"') ? '"[REDACTED]"' : '[REDACTED]';
  return line.slice(0, target.start) + replacement + line.slice(target.end);
}

function initRedactState(state) {
  const ctx = state && typeof state === 'object' ? state : {};
  if (typeof ctx.inRouterOsSnmpCommunity !== 'boolean') ctx.inRouterOsSnmpCommunity = false;
  if (typeof ctx.inRouterOsSnmpPrint !== 'boolean') ctx.inRouterOsSnmpPrint = false;
  if (typeof ctx.routerOsSnmpNameCol !== 'number') ctx.routerOsSnmpNameCol = 0;
  if (typeof ctx.routerOsSnmpColCount !== 'number') ctx.routerOsSnmpColCount = 0;
  if (typeof ctx.inCiscoAaaServerBlock !== 'boolean') ctx.inCiscoAaaServerBlock = false;
  return ctx;
}

function redactPlainLines(plainText, ctx) {
  const raw = String(plainText || '');
  const lines = raw.split('\n');
  const lineCount = raw.endsWith('\n') ? lines.length - 1 : lines.length;
  for (let i = 0; i < lineCount; i += 1) {
    let line = lines[i];
    const trimmed = line.trim();

    // Multi-line Cisco `tacacs server <name>` / `radius server <name>` block context.
    const ciscoAaaPrompt = trimmed.match(/^([A-Za-z0-9_.:()-]+\(config[^)]*(?:tacacs|radius)[^)]*\)[#>])\s*(.*)$/i);
    if (/^(?:tacacs|radius)\s+server\s+\S+/i.test(line)
      || /^[A-Za-z0-9_.:()-]+(?:\([^)]*\))?[#>]\s*(?:tacacs|radius)\s+server\s+\S+/i.test(trimmed)) {
      ctx.inCiscoAaaServerBlock = true;
    } else if (ciscoAaaPrompt) {
      const subCmd = ciscoAaaPrompt[2].trim();
      if (/^(?:exit|end)\b/i.test(subCmd)) {
        ctx.inCiscoAaaServerBlock = false;
      } else {
        ctx.inCiscoAaaServerBlock = true;
        if (/^key\s+/i.test(subCmd)) {
          line = line
            .replace(/^(\s*[A-Za-z0-9_.:()-]+\(config[^)]*(?:tacacs|radius)[^)]*\)[#>]\s*key\s+(?:[067]\s+)?)(")([^"\n]*)(")/i, '$1$2[REDACTED]$4')
            .replace(/^(\s*[A-Za-z0-9_.:()-]+\(config[^)]*(?:tacacs|radius)[^)]*\)[#>]\s*key\s+(?:[067]\s+)?)([^\s"\n]+)/i, '$1[REDACTED]');
        }
      }
    } else if (ctx.inCiscoAaaServerBlock) {
      if (/^[ \t]+\S/.test(line)) {
        if (/^[ \t]+key\s+/i.test(line)) {
          line = line
            .replace(/^([ \t]+key\s+(?:[067]\s+)?)(")([^"\n]*)(")/i, '$1$2[REDACTED]$4')
            .replace(/^([ \t]+key\s+(?:[067]\s+)?)([^\s"\n]+)/i, '$1[REDACTED]');
        }
      } else if (/^--More--(?:\s|$)/i.test(trimmed)) {
        // Stay inside block across standalone pager lines.
      } else {
        ctx.inCiscoAaaServerBlock = false;
      }
    }

    // RouterOS prompt, `/snmp/community` section, and `/snmp/community/print` table/terse context.
    const promptMatch = trimmed.match(/^\[[^\]]+\]\s*(.*?)\s*>(.*)$/);
    if (promptMatch) {
      ctx.inRouterOsSnmpPrint = false;
      ctx.routerOsSnmpNameCol = 0;
      ctx.routerOsSnmpColCount = 0;
      const promptPath = promptMatch[1].trim();
      const afterPrompt = promptMatch[2].trim();
      const rosAction = parseRouterOsSnmpAction(promptPath, afterPrompt);
      if (rosAction === 'print') {
        ctx.inRouterOsSnmpPrint = true;
        ctx.inRouterOsSnmpCommunity = false;
      } else if (rosAction === 'modify') {
        ctx.inRouterOsSnmpCommunity = parseRouterOsSnmpAction(promptPath, '') === 'enter';
        const bracketEnd = line.indexOf(']');
        const gtIdx = line.indexOf('>', bracketEnd >= 0 ? bracketEnd : 0);
        if (gtIdx >= 0) {
          line = line.slice(0, gtIdx + 1) + line.slice(gtIdx + 1)
            .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
            .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
        }
      } else if (rosAction === 'enter') {
        ctx.inRouterOsSnmpCommunity = true;
      } else {
        ctx.inRouterOsSnmpCommunity = false;
      }
    } else if (trimmed.startsWith('/')) {
      ctx.inRouterOsSnmpPrint = false;
      ctx.routerOsSnmpNameCol = 0;
      ctx.routerOsSnmpColCount = 0;
      const rosAction = parseRouterOsSnmpAction('', trimmed);
      if (rosAction === 'print') {
        ctx.inRouterOsSnmpPrint = true;
        ctx.inRouterOsSnmpCommunity = false;
      } else if (rosAction === 'enter') {
        ctx.inRouterOsSnmpCommunity = true;
      } else if (rosAction === 'modify') {
        ctx.inRouterOsSnmpCommunity = false;
        line = line
          .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
          .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
      } else {
        ctx.inRouterOsSnmpCommunity = false;
      }
    } else if (ctx.inRouterOsSnmpPrint) {
      const colsMatch = trimmed.match(/^Columns:\s*(.+)$/i);
      const hdrMatch = trimmed.match(/^#\s+(.+)$/);
      if (colsMatch) {
        const cols = colsMatch[1].split(',').map((s) => s.trim().toUpperCase()).filter(Boolean);
        const nameIdx = cols.indexOf('NAME');
        if (nameIdx >= 0) {
          ctx.routerOsSnmpNameCol = nameIdx;
          ctx.routerOsSnmpColCount = cols.length;
        }
      } else if (/^Flags:\s/i.test(trimmed) || /^--More--(?:\s|$)/i.test(trimmed)) {
        // Stay inside RouterOS print output.
      } else if (hdrMatch) {
        const cols = hdrMatch[1].trim().split(/\s+/).map((s) => s.toUpperCase()).filter(Boolean);
        const nameIdx = cols.indexOf('NAME');
        if (nameIdx >= 0) {
          ctx.routerOsSnmpNameCol = nameIdx;
          ctx.routerOsSnmpColCount = cols.length;
        }
      } else if (/^\s*\d+(?:\s+|$)/.test(line)) {
        if (/\bname=/i.test(line)) {
          line = line
            .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
            .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
        } else {
          line = redactRouterOsTableColumn(line, ctx.routerOsSnmpNameCol, ctx.routerOsSnmpColCount);
        }
      } else if (/^[ \t]+\S/.test(line) && /\bname=/i.test(line)) {
        line = line
          .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
          .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
      } else if (trimmed !== '') {
        ctx.inRouterOsSnmpPrint = false;
        ctx.routerOsSnmpNameCol = 0;
        ctx.routerOsSnmpColCount = 0;
      }
    } else if (ctx.inRouterOsSnmpCommunity && /^(?:add|set)\b/i.test(trimmed)) {
      line = line
        .replace(/(\bname=)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
        .replace(/(\bname=)([^\s"\n]+)/gi, '$1[REDACTED]');
    }

    // Cisco / NX-OS SNMPv3 `snmp-server user ... auth <alg> <secret> priv [<alg>] <secret>`
    if (/\bsnmp-server\s+user\b/i.test(line)) {
      line = line
        .replace(/(\bauth\s+(?:md5|sha(?:-?2\s+(?:224|256|384|512)|-?(?:224|256|384|512))?)\s+(?:encrypted\s+)?)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
        .replace(/(\bauth\s+(?:md5|sha(?:-?2\s+(?:224|256|384|512)|-?(?:224|256|384|512))?)\s+(?:encrypted\s+)?)([^\s"\n]+)/gi, '$1[REDACTED]')
        .replace(/(\bpriv\s+(?:(?:3?des|aes(?:\s+(?:128|192|256)|-?(?:128|192|256))?)\s+)?(?:encrypted\s+)?)(")([^"\n]*)(")/gi, '$1$2[REDACTED]$4')
        .replace(/(\bpriv\s+(?:(?:3?des|aes(?:\s+(?:128|192|256)|-?(?:128|192|256))?)\s+)?(?:encrypted\s+)?)([^\s"\n]+)/gi, '$1[REDACTED]');
    }

    for (const [re, rep] of SECRET_PATTERNS) {
      line = line.replace(re, rep);
    }
    lines[i] = line;
  }
  return lines.join('\n');
}

/**
 * Evaluate one logical line in two forms:
 *   1. Rendered form (updates the persistent multi-line state `ctx`)
 *   2. v0.30.1 form (escape codes removed, single `\r` -> `\n`, runs on a copy of pre-line state)
 *
 * Returns `{ logText, hasSecret }` where `hasSecret` is true if either form matched a secret,
 * and `logText` preserves erased/overwritten text as in v0.30.1 with all secrets redacted.
 */
function evaluateLineTwoForms(rawLine, ctx) {
  const preStateCopy = { ...ctx };
  const rawPlain = stripAnsi(rawLine);
  const renderedPlain = renderTerminalLine(rawLine);

  const redactedRendered = redactPlainLines(renderedPlain, ctx);
  const renderedHadSecret = redactedRendered !== renderedPlain;

  if (rawPlain === renderedPlain) {
    return { logText: redactedRendered, hasSecret: renderedHadSecret };
  }

  const redactedRaw = redactPlainLines(rawPlain, preStateCopy);
  const rawHadSecret = redactedRaw !== rawPlain;

  if (!renderedHadSecret) {
    return rawHadSecret
      ? { logText: redactedRaw, hasSecret: true }
      : { logText: rawPlain, hasSecret: false };
  }
  if (!rawHadSecret) {
    return { logText: redactedRendered, hasSecret: true };
  }
  const recheckRendered = renderTerminalText(redactedRaw);
  const recheckRedacted = redactPlainLines(recheckRendered, { ...preStateCopy });
  return {
    logText: recheckRedacted === recheckRendered ? redactedRaw : recheckRedacted,
    hasSecret: true,
  };
}

function redactChunkTwoForms(text, state = null) {
  const ctx = initRedactState(state);
  const norm = String(text || '').replace(/\r\n/g, '\n');
  const joined = norm.replace(/\\\n[ \t]*/g, '');
  const lines = joined.split('\n');
  const lineCount = joined.endsWith('\n') ? lines.length - 1 : lines.length;
  let anySecret = false;
  for (let i = 0; i < lineCount; i += 1) {
    const res = evaluateLineTwoForms(lines[i], ctx);
    lines[i] = res.logText;
    if (res.hasSecret) anySecret = true;
  }
  return { logText: lines.join('\n'), hasSecret: anySecret };
}

/**
 * Scrub common network device secrets before writing transcripts/recordings to disk.
 * Joins RouterOS backslash-wrapped continuation lines and evaluates each line in both
 * its rendered form and its v0.30.1 form so neither erased nor paged secrets slip through.
 */
export function redactSecrets(text, state = null) {
  return redactChunkTwoForms(text, state).logText;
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
    const doRedact = typeof meta.redactSecrets === 'boolean' ? meta.redactSecrets : this.redactSecrets;
    const MAX_LINE_BUF = 64 * 1024;
    let rawLineBuf = '';
    let lastCols = Number(meta.cols || 120);
    let lastRows = Number(meta.rows || 32);
    const redactState = {
      inRouterOsSnmpCommunity: false,
      inRouterOsSnmpPrint: false,
      routerOsSnmpNameCol: 0,
      routerOsSnmpColCount: 0,
      inCiscoAaaServerBlock: false,
    };
    let closePromise = null;

    const emitLine = (rawLine) => {
      if (!rawLine) return;
      let logText;
      let hasSecret = false;
      if (doRedact) {
        const res = redactChunkTwoForms(rawLine, redactState);
        logText = res.logText;
        hasSecret = res.hasSecret;
      } else {
        logText = stripAnsi(rawLine);
      }
      if (stream && !truncated) {
        const bytes = Buffer.byteLength(logText);
        if (written + bytes > maxBytes) {
          stream.write('\n[transcript truncated at size limit]\n');
          truncated = true;
        } else {
          written += bytes;
          stream.write(logText);
        }
      }
      if (castStream && !castTruncated) {
        const elapsed = Math.max(0, (Date.now() - startedMs) / 1000);
        // Check both rendered and v0.30.1 forms; if either contains a secret, never write rawLine to .cast.
        const payload = (doRedact && hasSecret) ? logText : rawLine;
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
      get truncated() { return truncated; },
      get castTruncated() { return castTruncated; },
      resize(cols, rows) {
        const nextCols = Math.max(20, Math.min(400, Math.round(Number(cols) || 0)));
        const nextRows = Math.max(5, Math.min(160, Math.round(Number(rows) || 0)));
        if (nextCols === lastCols && nextRows === lastRows) return;
        lastCols = nextCols;
        lastRows = nextRows;
        flushPending();
        if (castStream && !castTruncated) {
          const elapsed = Math.max(0, (Date.now() - startedMs) / 1000);
          const line = JSON.stringify([Number(elapsed.toFixed(4)), 'r', `${nextCols}x${nextRows}`]) + '\n';
          const bytes = Buffer.byteLength(line);
          if (castWritten + bytes > maxBytes) {
            castTruncated = true;
          } else {
            castWritten += bytes;
            castStream.write(line);
          }
        }
      },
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
    const payload = (entry && typeof entry === 'object' && !entry.event_id)
      ? { event_id: crypto.randomUUID(), ...entry }
      : entry;
    const line = JSON.stringify(payload) + '\n';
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
