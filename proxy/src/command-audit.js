import { redactSecrets } from './audit.js';

const MAX_COMMAND_LEN = 512;
// Match:
//  1. Double/single-quoted values (terminated or unterminated to end-of-line, never crossing \n)
//  2. Unquoted values including backslash-escaped characters/spaces (e.g. one\ two)
const QOW = /(?:"(?:\\[^\n]|[^"\\\n])*"?|'(?:\\[^\n]|[^'\\\n])*'?|(?:\\[^\n]|[^\s;|&\\])+)/.source;
// Optional credential modifier (type digit, hash tag, encoding); redacted WITH the value so
// numeric secrets like `password 1234 # comment` are never mistaken for a safe modifier.
const MOD = /(?:(?:\d+|ascii|hex|utf8|ENC|md5|sha256|sha512|pbkdf2|scrypt|plain-text-password)[ \t]+)?/.source;

// Applied BEFORE line-oriented transcript redaction so quoted/escaped values are replaced
// atomically. Uses horizontal whitespace ([ \t]) strictly so patterns never span lines.
const CMD_SECRET_PATTERNS = [
  // CLI flags (--password=..., --token "a b", --token one\ two)
  new RegExp(`(--(?:password|passwd|pass|passphrase|secret|token|api[-_]?key|auth[-_]?token|community|psk|pre[-_]?shared[-_]?key)[ \\t]*[= \\t][ \\t]*)(?:${QOW})`, 'gi'),
  // Key=value forms (RouterOS /snmp set community=sample, token=sample, etc.)
  new RegExp(`(\\b(?:password|passwd|passphrase|secret|token|api[-_]?key|auth[-_]?token|community|psk|pre[-_]?shared[-_]?key)[ \\t]*=[ \\t]*)(?:${QOW})`, 'gi'),
  // Junos / Cisco / OmniSwitch / RouterOS credential statements (modifier + value both redacted)
  new RegExp(`(\\bencrypted-password[ \\t]+)${MOD}(?:${QOW})`, 'gi'),
  new RegExp(`(\\benable[ \\t]+(?:secret|password)[ \\t]+)${MOD}(?:${QOW})`, 'gi'),
  new RegExp(`(\\bsnmp-server[ \\t]+community[ \\t]+)${MOD}(?:${QOW})`, 'gi'),
  new RegExp(`(\\b(?:password|passwd|passphrase)[ \\t]+)${MOD}(?:${QOW})`, 'gi'),
  new RegExp(`(\\bkey[ \\t]+)\\d+[ \\t]+(?:${QOW})`, 'gi'),
  new RegExp(`(\\bsecret[ \\t]+)${MOD}(?:${QOW})`, 'gi'),
];

/**
 * Redact inline secrets in a submitted or bulk command string before writing to audit logs.
 * Always applied regardless of the recording redaction toggle.
 * Preserves newlines and backslash continuations while matching, then redacts before truncating.
 */
export function redactCommandText(rawCommand, maxLen = MAX_COMMAND_LEN) {
  const { text } = redactCommandTextWithMeta(rawCommand, maxLen);
  return text;
}

export function redactCommandTextWithMeta(rawCommand, maxLen = MAX_COMMAND_LEN) {
  let s = String(rawCommand ?? '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (!s.trim()) return { text: '', truncated: false };

  // Join backslash line continuations so split commands/secrets match as one statement.
  s = s.replace(/\\\n[ \t]*/g, '');

  for (const re of CMD_SECRET_PATTERNS) {
    re.lastIndex = 0;
    s = s.replace(re, '$1[REDACTED]');
  }

  // Defense-in-depth: run existing transcript secret redactor with newlines intact.
  const trailingNl = s.endsWith('\n') ? '' : '\n';
  s = redactSecrets(s + trailingNl).trimEnd();

  // Flatten control chars / remaining newlines for single-line audit display.
  s = s.replace(/[\x00-\x1f\x7f]+/g, ' ').replace(/\s{2,}/g, ' ').trim();
  if (!s) return { text: '', truncated: false };

  const cap = Math.max(16, Math.floor(Number(maxLen) || MAX_COMMAND_LEN));
  const codePoints = Array.from(s);
  if (codePoints.length > cap) {
    return { text: `${codePoints.slice(0, cap).join('')}…`, truncated: true };
  }
  return { text: s, truncated: false };
}

/**
 * Decide whether a submitted interactive command line should be recorded,
 * and whether it must be flagged approximate (heuristic).
 *
 * Returns null if the line must be dropped (empty, secret prompt, maybeSecret,
 * or submitted before positive normal-prompt confirmation after a prior Enter).
 */
export function prepareSubmittedCommand(snapshot, { isSharedSession = false, maxLen = MAX_COMMAND_LEN } = {}) {
  if (!snapshot) return null;
  if (snapshot.atSecretPrompt || snapshot.auditSecretPrompt || snapshot.maybeSecret || snapshot.auditAwaitPrompt) {
    return null;
  }
  const raw = String(snapshot.buf ?? '').trim();
  if (!raw) return null;

  const { text, truncated } = redactCommandTextWithMeta(raw, maxLen);
  if (!text) return null;

  return {
    command: text,
    approximate: Boolean(snapshot.unknown || snapshot.overflow || isSharedSession || snapshot.sharedTouched),
    truncated: Boolean(snapshot.overflow || truncated),
  };
}
