import { redactSecrets } from './audit.js';

const MAX_COMMAND_LEN = 512;

// Catch common CLI flag/argument secret forms that line-oriented device-config redactors may miss.
const EXTRA_CMD_SECRET_PATTERNS = [
  /(--(?:password|passwd|pass|passphrase|secret|token|api[-_]?key|auth[-_]?token|community)\s*[= ]\s*)("[^"]*"|'[^']*'|[^\s;|&]+)/gi,
  /\b(passphrase\s+)("[^"]*"|'[^']*'|[^\s;|&]+)/gi,
  /\b(enable\s+secret\s+(?:\d+\s+)?)("[^"]*"|'[^']*'|[^\s;|&]+)/gi,
  /\b(snmp-server\s+community\s+)("[^"]*"|'[^']*'|[^\s;|&]+)/gi,
];

/**
 * Redact inline secrets in a submitted command string before writing it to audit logs.
 * Always applied regardless of the recording redaction toggle.
 */
export function redactCommandText(rawCommand, maxLen = MAX_COMMAND_LEN) {
  const cleaned = String(rawCommand ?? '')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .trim();
  if (!cleaned) return '';

  let redacted = redactSecrets(`${cleaned}\n`).trimEnd();
  for (const re of EXTRA_CMD_SECRET_PATTERNS) {
    re.lastIndex = 0;
    redacted = redacted.replace(re, '$1[REDACTED]');
  }
  const cap = Math.max(16, Math.floor(Number(maxLen) || MAX_COMMAND_LEN));
  return redacted.length > cap ? `${redacted.slice(0, cap)}…` : redacted;
}

/**
 * Decide whether a submitted interactive command line should be recorded,
 * and whether it must be flagged approximate (heuristic).
 *
 * Returns null if the line must be dropped (empty, secret prompt, or maybeSecret).
 */
export function prepareSubmittedCommand(snapshot, { isSharedSession = false, maxLen = MAX_COMMAND_LEN } = {}) {
  if (!snapshot) return null;
  if (snapshot.atSecretPrompt || snapshot.maybeSecret) return null;
  const raw = String(snapshot.buf ?? '').trim();
  if (!raw) return null;

  const redacted = redactCommandText(raw, maxLen);
  if (!redacted) return null;

  return {
    command: redacted,
    approximate: Boolean(snapshot.unknown || snapshot.overflow || isSharedSession),
    truncated: Boolean(snapshot.overflow || raw.length > maxLen),
  };
}
