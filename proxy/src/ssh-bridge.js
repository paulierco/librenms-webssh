import crypto from 'node:crypto';
import dns from 'node:dns';
import net from 'node:net';
import { StringDecoder } from 'node:string_decoder';
import { Client as SshClient } from 'ssh2';
import { HostKeyStore } from './hostkeys.js';
import { prepareSubmittedCommand, redactCommandText } from './command-audit.js';
import { unsealKey } from './ticket.js';

const PAGER_RE = /(--\s*more\s*--|---\(more(?:\s+\d+%)?\)---|->\s*more\s*<-|press any key to continue|\[more\]|\bmore:\s*$)/i;

export function isReadOnlyCommand(cmd) {
  const c = String(cmd || '').trim();
  if (!c || /[;&|`$<>]/.test(c)) return false;
  return /^(show|display|get|cat|uname|uptime|whoami|id|df|free|ls|ps|ip\s+(addr|route|link|neigh|br)|\/system\s+\S+\s+print|\/interface\s+.*print|\/ip\s+.*print|\/log\s+print)\b/i.test(c);
}

export function isSimplePasswordPrompt(prompts) {
  if (!Array.isArray(prompts) || prompts.length !== 1) return false;
  const text = String(prompts[0]?.prompt || '');
  if (/(otp|token|code|verification|duo|2fa|mfa|authenticator|new\s+password|retype|confirm|challenge)/i.test(text)) {
    return false;
  }
  return /(password|passcode)/i.test(text);
}

export function classifySshError(message) {
  const m = String(message || '').toLowerCase();
  if (m.includes('no matching host key') || m.includes('no matching key exchange') || m.includes('no matching cipher') || m.includes('handshake failed')) {
    return 'The remote device only supports legacy SSH algorithms. Enable "Legacy SSH" and retry.';
  }
  if (m.includes('econnrefused')) {
    return 'TCP connection refused. Verify SSH is enabled on the device and the TCP port is correct.';
  }
  if (m.includes('etimedout') || m.includes('timed out') || m.includes('ehostunreach') || m.includes('enetunreach')) {
    return 'The device is unreachable from the WebSSH proxy. Check firewall/ACL rules or select a Jump Host.';
  }
  if (m.includes('enotfound') || m.includes('eai_again')) {
    return 'DNS resolution failed for the target hostname. Check DNS or configure a static IP in LibreNMS.';
  }
  if (m.includes('all configured authentication methods failed') || m.includes('authentication')) {
    return 'Authentication was rejected by the device. Verify username, password/SSH key, or RADIUS/TACACS+ permissions.';
  }
  if (m.includes('host key')) {
    return 'SSH host key verification failed. Confirm whether the device was replaced or its SSH keys were rotated.';
  }
  return 'Check network reachability, SSH service status, and credentials on the target device.';
}

const MODERN_AND_LEGACY_ALGORITHMS = {
  kex: [
    'curve25519-sha256',
    'curve25519-sha256@libssh.org',
    'ecdh-sha2-nistp256',
    'ecdh-sha2-nistp384',
    'ecdh-sha2-nistp521',
    'diffie-hellman-group-exchange-sha256',
    'diffie-hellman-group14-sha256',
    'diffie-hellman-group14-sha1',
    'diffie-hellman-group-exchange-sha1',
    'diffie-hellman-group1-sha1',
  ],
  serverHostKey: [
    'ssh-ed25519',
    'ecdsa-sha2-nistp256',
    'ecdsa-sha2-nistp384',
    'ecdsa-sha2-nistp521',
    'rsa-sha2-512',
    'rsa-sha2-256',
    'ssh-rsa',
    'ssh-dss',
  ],
  cipher: [
    'aes128-gcm@openssh.com',
    'aes256-gcm@openssh.com',
    'aes128-ctr',
    'aes192-ctr',
    'aes256-ctr',
    'aes128-cbc',
    'aes192-cbc',
    'aes256-cbc',
    '3des-cbc',
  ],
  hmac: [
    'hmac-sha2-256-etm@openssh.com',
    'hmac-sha2-512-etm@openssh.com',
    'hmac-sha1-etm@openssh.com',
    'hmac-sha2-256',
    'hmac-sha2-512',
    'hmac-sha1',
    'hmac-md5',
    'hmac-sha1-96',
    'hmac-md5-96',
  ],
};

function sendJson(ws, obj) {
  if (ws.readyState === 1) {
    ws.send(JSON.stringify(obj));
  }
}

function clampDim(val, fallback, min, max) {
  const n = Number(val);
  return Number.isInteger(n) && n >= min && n <= max ? n : fallback;
}

/**
 * Compile and evaluate optional per-role proxy-side command guardrail (accident prevention;
 * authoritative command authorization remains device-side TACACS+/RBAC).
 * Fails CLOSED (`{ invalid: true, error }`) if a policy pattern is invalid in JS RegExp.
 */
export function compileCommandPolicy(policy) {
  if (!policy || typeof policy !== 'object') return null;
  if (policy.invalid) {
    return { role: String(policy.role || ''), invalid: true, error: String(policy.error || 'Invalid command policy') };
  }
  let allowRe = null;
  let denyRe = null;
  let sawAny = false;
  try {
    if (typeof policy.allow === 'string' && policy.allow.trim()) {
      sawAny = true;
      if (policy.allow.length > 256) throw new Error('allow pattern exceeds 256 characters');
      allowRe = new RegExp(policy.allow, 'i');
    }
    if (typeof policy.deny === 'string' && policy.deny.trim()) {
      sawAny = true;
      if (policy.deny.length > 256) throw new Error('deny pattern exceeds 256 characters');
      denyRe = new RegExp(policy.deny, 'i');
    }
  } catch (err) {
    return {
      role: String(policy.role || ''),
      invalid: true,
      error: `Invalid command policy regex: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!sawAny) return null;
  return { role: String(policy.role || ''), allowRe, denyRe, invalid: false };
}

const SAFE_ALLOW_PIPE_FILTER_RE = /^(?:include|inc|i|exclude|exc|e|begin|beg|b|section|count|match|except|grep|egrep|head|tail|wc|no-more)(?:\s|$)/i;

export function evaluateCommandPolicy(line, compiled) {
  const policies = Array.isArray(compiled) ? compiled.filter(Boolean) : (compiled ? [compiled] : []);
  if (policies.length === 0) return { allowed: true };
  for (const pol of policies) {
    if (pol.invalid) {
      return { allowed: false, reason: pol.error || 'invalid command policy (fail-closed)', role: pol.role || '' };
    }
  }
  const normalized = String(line || '').replace(/\r\n/g, '\n');
  const firstRole = policies[0].role || 'policy';
  if (/[\x00-\x09\x0b-\x1f\x7f]/.test(normalized)) {
    return { allowed: false, reason: `control characters are not permitted for role "${firstRole}"`, role: firstRole };
  }
  if (normalized.includes('?')) {
    return { allowed: false, reason: `inline help character "?" is not permitted for role "${firstRole}"`, role: firstRole };
  }
  if (/[;&`]|\|\||\$\(/.test(normalized)) {
    return { allowed: false, reason: `command chaining or substitution is not permitted for role "${firstRole}"`, role: firstRole };
  }
  if (!normalized.trim()) return { allowed: true };
  const lines = normalized.split('\n').map((s) => s.trim()).filter(Boolean);
  for (const pol of policies) {
    const role = pol.role || 'policy';
    for (const seg of lines) {
      if (pol.denyRe && pol.denyRe.test(seg)) {
        return { allowed: false, reason: `matches deny rule for role "${role}"`, role };
      }
      if (pol.allowRe) {
        if (/[>[\]{}]/.test(seg)) {
          return { allowed: false, reason: `redirection or command substitution characters (>, [, ], {, }) are not permitted under allow rule for role "${role}"`, role };
        }
        if (seg.includes('|')) {
          const pipeSegs = seg.split('|');
          for (let i = 1; i < pipeSegs.length; i += 1) {
            const filterPart = pipeSegs[i].trim();
            if (!filterPart || !SAFE_ALLOW_PIPE_FILTER_RE.test(filterPart)) {
              return { allowed: false, reason: `pipe segment is not an allowed output filter for role "${role}"`, role };
            }
          }
        }
        if (!pol.allowRe.test(seg)) {
          return { allowed: false, reason: `not permitted by allow rule for role "${role}"`, role };
        }
      }
    }
  }
  return { allowed: true };
}

const SHELL_CLI_ERROR_LINE_RE = /^(?:%\s*(?:Invalid input|Incomplete command|Ambiguous command|Unrecognized command|Unknown command)|ERROR:|Syntax error\b|Unknown command\b|bad command name\b|expected end of command\b|[\w./-]+:\s+(?:command )?not found\b|(?:bash|sh|ash|zsh):\s+.*(?:not found|Permission denied)\b|command not found\b|Permission denied\b)/i;

/**
 * Shared CLI error detector for Bulk shell mode (used by both normal settle and close paths).
 * Inspects only the first few non-empty lines after the echoed command, anchored to line start,
 * so healthy output (e.g. `show log` containing "Permission denied") is not misclassified.
 */
export function detectShellCliError(output, command = '') {
  const clean = String(output || '')
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\r/g, '');
  const lines = clean.split('\n').map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return false;
  const cmdTrim = String(command || '').trim();
  let startIdx = 0;
  if (cmdTrim) {
    const first = lines[0];
    if (first === cmdTrim) {
      startIdx = 1;
    } else if (first.endsWith(cmdTrim)) {
      const prefix = first.slice(0, first.length - cmdTrim.length);
      if (/[#>$%]\s*$/.test(prefix)) {
        startIdx = 1;
      }
    }
  }
  return lines.slice(startIdx, startIdx + 4).some((l) => SHELL_CLI_ERROR_LINE_RE.test(l));
}

const SHELL_PROMPT_LINE_RE = /^[A-Za-z0-9_.()/:@\[\]~ -]{1,80}[#>$%]\s*$/;

function extractShellPrompt(text) {
  const clean = String(text || '').replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '').replace(/\r/g, '');
  const lines = clean.split('\n').map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return '';
  const last = lines[lines.length - 1];
  return SHELL_PROMPT_LINE_RE.test(last) ? last : '';
}

const MAX_POLICY_LINE_LEN = 1024;
const SECRET_PROMPT_ANSI_RE = /(?:\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1bO[A-Za-z]|\x1b[@-Z\\-_])/g;
const SECRET_PROMPT_RE = /(?:\b(?:password|passcode|passphrase|secret|pin|otp|token|verification\s+code)\b[^\r\n]*:|(?:^|\s)password\s*>)\s*$/i;

export function updateOutputTail(prevTail, chunk) {
  const clean = String(chunk || '').replace(SECRET_PROMPT_ANSI_RE, '');
  const combined = String(prevTail || '') + clean;
  const cut = Math.max(combined.lastIndexOf('\n'), combined.lastIndexOf('\r'));
  const tail = cut >= 0 ? combined.slice(cut + 1) : combined;
  return tail.slice(-512);
}

export function isSecretPrompt(text) {
  const clean = String(text || '').replace(SECRET_PROMPT_ANSI_RE, '');
  const cut = Math.max(clean.lastIndexOf('\n'), clean.lastIndexOf('\r'));
  const lastLine = cut >= 0 ? clean.slice(cut + 1) : clean;
  if (!lastLine) return false;
  return SECRET_PROMPT_RE.test(lastLine);
}

/**
 * Command-line state of one SSH session, shared by the owner and every collaborator.
 *  - buf/overflow: what has been typed on the current line, by anyone.
 *  - unknown: an unrestricted participant used history, completion or cursor keys,
 *    so buf may differ from what the device holds.
 *  - dirty: something was typed since the last submitted Enter. Text on such a line may
 *    be our own echo, so it is never trusted as a password prompt.
 *  - awaitNewline: Enter was sent but the device has not started a new line yet.
 *  - maybeSecret: the line may contain a password and must not be logged or displayed.
 */
export function createSecretState() {
  return {
    lastOutputLine: '',
    atSecretPrompt: false,
    auditSecretPrompt: false,
    auditAwaitPrompt: false,
    sharedTouched: false,
    buf: '',
    overflow: false,
    unknown: false,
    dirty: false,
    awaitNewline: false,
    maybeSecret: false,
  };
}

/** Update the shared state with device output (stdout or stderr). */
export function trackSecretOutput(shared, chunk) {
  const clean = String(chunk || '').replace(SECRET_PROMPT_ANSI_RE, '');
  // Devices that mask input print "*" per character; that does not end the prompt.
  const masked = (shared.atSecretPrompt || shared.auditSecretPrompt) && /^[*\u2022\x07\b ]*$/.test(clean);
  shared.lastOutputLine = updateOutputTail(shared.lastOutputLine, chunk);
  const sawNewline = clean.includes('\n');
  if (sawNewline) shared.awaitNewline = false;
  if (masked) return;
  const match = SECRET_PROMPT_RE.exec(shared.lastOutputLine);
  shared.atSecretPrompt = Boolean(match) && !shared.dirty && !shared.awaitNewline;
  // Audit-only check catches standalone "Password:" even without a preceding newline.
  shared.auditSecretPrompt = Boolean(match) && !shared.dirty;
  if (shared.auditAwaitPrompt) {
    if (match) {
      shared.auditAwaitPrompt = false;
    } else if (
      !shared.dirty
      && shared.lastOutputLine
      && /[#>$%]\s*$/.test(shared.lastOutputLine)
      && !/\b(?:sudo|pass(?:word|wd|phrase|code)?|secret|token|otp|verification|code|login|pin|challenge|auth)\b/i.test(shared.lastOutputLine)
    ) {
      // Only resume audit capture on positive recognition of a normal prompt.
      shared.auditAwaitPrompt = false;
    }
  }
  if (match && shared.dirty && !shared.buf.includes(match[0].trim())) shared.maybeSecret = true;
  else if (!match && !shared.buf && shared.lastOutputLine) shared.maybeSecret = false; // back at a normal prompt
}

function markSubmitted(shared) {
  Object.assign(shared, createSecretState(), { awaitNewline: true, auditAwaitPrompt: true });
}

function appendToLine(line, ch) {
  if (line.buf.length >= MAX_POLICY_LINE_LEN) {
    line.overflow = true;
    return false;
  }
  line.buf += ch;
  return true;
}

// Replies the browser terminal sends by itself (cursor position, device attributes, focus)
// and bracketed-paste markers. They do not edit the command line.
const TERMINAL_REPLY_RE = /\x1b\[(?:[?>]?[\d;]*[Rcn]|[IO]|20[01]~)/g;

/** Update the shared state with input that is sent without a command policy. */
export function trackUnfilteredInput(shared, data, onSubmit = null) {
  for (const ch of String(data || '').replace(TERMINAL_REPLY_RE, '')) {
    if (ch === '\r' || ch === '\n') {
      if (onSubmit) {
        onSubmit({
          buf: shared.buf,
          overflow: shared.overflow,
          unknown: shared.unknown,
          atSecretPrompt: shared.atSecretPrompt,
          auditSecretPrompt: shared.auditSecretPrompt,
          auditAwaitPrompt: shared.auditAwaitPrompt,
          sharedTouched: shared.sharedTouched,
          maybeSecret: shared.maybeSecret,
        });
      }
      markSubmitted(shared);
      continue;
    }
    if (ch === '\x03' || ch === '\x15') {
      shared.buf = '';
      shared.overflow = false;
      shared.dirty = true;
      if (shared.atSecretPrompt) shared.maybeSecret = true;
      shared.atSecretPrompt = false;
      // Ctrl-U may keep text to the right of the cursor, so only Ctrl-C makes the line known again.
      if (ch === '\x03') shared.unknown = false;
      continue;
    }
    if (shared.atSecretPrompt) shared.maybeSecret = true;
    else shared.dirty = true;
    if (ch === '\x7f' || ch === '\b') shared.buf = shared.buf.slice(0, -1);
    else if (ch < ' ' || ch === '?') shared.unknown = true;
    else appendToLine(shared, ch);
  }
}

/**
 * Filter terminal input under an active command guardrail.
 * Drops escape sequences, editing control chars, and `?` (Cisco inline help),
 * and blocks commands exceeding 1024 chars so the proxy shadow buffer cannot
 * diverge from the remote line buffer.
 * `shared` (see createSecretState) holds the command line of the SSH session. While
 * shared.atSecretPrompt is true, printable input passes through unevaluated up to the
 * first Enter, Ctrl-C or Ctrl-U; everything after that is filtered again.
 */
export function filterPolicyInput(data, state, compiled, shared = null) {
  const line = shared || state;
  const actions = [];
  let droppedControl = false;
  for (const ch of String(data || '')) {
    if (state.inEsc) {
      if (state.escKind === '') {
        if (ch === '[') state.escKind = 'csi';
        else if (ch === 'O') state.escKind = 'ss3';
        else state.inEsc = false;
      } else if (state.escKind === 'csi') {
        const code = ch.charCodeAt(0);
        if (code >= 0x40 && code <= 0x7e) {
          state.inEsc = false;
          state.escKind = '';
        }
      } else {
        state.inEsc = false;
        state.escKind = '';
      }
      droppedControl = true;
      continue;
    }
    const code = ch.charCodeAt(0);
    if (ch === '\x1b') {
      state.inEsc = true;
      state.escKind = '';
      droppedControl = true;
      continue;
    }
    if (ch === '\x03' || ch === '\x15') {
      line.buf = '';
      line.overflow = false;
      line.dirty = true;
      if (line.atSecretPrompt) line.maybeSecret = true;
      line.atSecretPrompt = false;
      if (ch === '\x03') line.unknown = false;
      state.prevCr = false;
      actions.push({ type: 'write', data: ch });
      continue;
    }
    if (ch === '\n' && state.prevCr) {
      state.prevCr = false;
      continue;
    }
    if (line.atSecretPrompt) {
      state.prevCr = false;
      if (ch === '\r' || ch === '\n') {
        markSubmitted(line);
        state.prevCr = (ch === '\r');
      } else if (ch === '\x7f' || ch === '\b') {
        line.buf = line.buf.slice(0, -1);
      } else if (code < 0x20) {
        droppedControl = true;
        continue;
      } else {
        // Kept so that the line is still evaluated as a whole if this turns out not to be a prompt.
        appendToLine(line, ch);
        line.maybeSecret = true;
      }
      actions.push({ type: 'passthrough', data: ch });
      continue;
    }
    if (ch === '\x7f' || ch === '\b') {
      line.buf = line.buf.slice(0, -1);
      line.dirty = true;
      state.prevCr = false;
      actions.push({ type: 'write', data: ch });
      continue;
    }
    if (ch === '\r' || ch === '\n') {
      state.prevCr = (ch === '\r');
      const submitted = line.buf;
      let reason = '';
      let role = '';
      if (line.unknown) {
        reason = 'line was edited by another participant; press Ctrl-C and retype it';
      } else if (line.overflow) {
        reason = 'command exceeds 1024-char policy limit';
      } else {
        const verdict = evaluateCommandPolicy(submitted, compiled);
        if (!verdict.allowed) {
          reason = verdict.reason || 'not allowed';
          role = verdict.role || '';
        }
      }
      if (reason) {
        const hideBlocked = Boolean(line.maybeSecret || line.auditSecretPrompt || line.auditAwaitPrompt);
        actions.push({ type: 'blocked', command: hideBlocked ? '[hidden: possible password]' : submitted, reason, role });
        line.buf = '';
        line.overflow = false;
        line.dirty = true; // The caller clears the remote line; Enter was not sent.
      } else {
        actions.push({
          type: 'submit',
          data: ch,
          command: submitted,
          secretSnapshot: {
            buf: submitted,
            overflow: line.overflow,
            unknown: line.unknown,
            atSecretPrompt: line.atSecretPrompt,
            auditSecretPrompt: line.auditSecretPrompt,
            auditAwaitPrompt: line.auditAwaitPrompt,
            sharedTouched: line.sharedTouched,
            maybeSecret: line.maybeSecret,
          },
        });
        markSubmitted(line);
      }
      continue;
    }
    if (code < 0x20 || ch === '?') {
      droppedControl = true;
      continue;
    }
    state.prevCr = false;
    if (!appendToLine(line, ch)) {
      droppedControl = true;
      continue;
    }
    line.dirty = true;
    actions.push({ type: 'write', data: ch });
  }
  return { actions, droppedControl };
}

/**
 * Bridge one authenticated WebSocket connection to an SSH PTY session.
 */
export function attachSshBridge(ws, ticket, options) {
  const sessionId = crypto.randomUUID();
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  // Lock redaction choice at session start: ticket claim wins; missing claim falls back to proxy env/config.
  const sessionRedact = typeof ticket.redact === 'boolean'
    ? ticket.redact
    : (options.redactSecrets !== undefined
        ? Boolean(options.redactSecrets)
        : (typeof options.audit?.redactSecrets === 'boolean'
            ? options.audit.redactSecrets
            : (process.env.WEBSSH_REDACT_SECRETS !== 'false')));
  const idleTimeoutMs = Math.max(60, Number(options.idleTimeoutSeconds || 3600)) * 1000;
  const maxSessionSeconds = Math.max(0, Number(options.maxSessionSeconds ?? process.env.WEBSSH_MAX_SESSION_SECONDS ?? 0));
  const connectTimeoutMs = Math.max(50, Number(options.connectTimeoutMs ?? (Number(options.connectTimeoutSeconds || 15) * 1000)));
  const kiPromptTimeoutMs = Math.max(50, Number(options.kiPromptTimeoutMs ?? 60000));
  const maxLoginMs = Math.max(100, Number(options.maxLoginMs ?? 180000));
  // Many network switches (e.g. MikroTik RouterOS, OmniSwitch) ignore OpenSSH keepalive@openssh.com
  // global requests, which causes ssh2 to abort with "Keepalive timeout". Default to 0 (disabled).
  const sshKeepaliveMs = Math.max(0, Number(options.sshKeepaliveMs ?? process.env.WEBSSH_SSH_KEEPALIVE_MS ?? 0));

  let ssh = null;
  let jumpSsh = null;
  let tcpSock = null;
  let jumpSock = null;
  let tcpTimer = null;
  let loginTimer = null;
  let maxLoginTimer = null;
  let stream = null;
  let sftpClient = null;
  let authenticated = false;
  let sessionReady = false;
  let closed = false;
  let authMethod = 'none';
  let sshUser = '';
  let status = 'disconnected';
  let bytesIn = 0;
  let bytesOut = 0;
  let currentCols = 120;
  let currentRows = 32;
  let killedBy = '';
  let killedByUid = 0;
  let idleTimer = null;
  let maxSessionTimer = null;
  let backpressureTimer = null;
  let pendingKiFinish = null;
  let pendingKiTimer = null;
  let kiAutoAnswered = false;
  let targetCooldownHandle = null;
  let jumpCooldownHandle = null;
  let transcript = { write() {}, resize() {}, close() {}, recorded: false, hasCast: false, truncated: false, castTruncated: false };
  const activeSftpTransfers = new Set();
  const compiledCmdPolicy = compileCommandPolicy(ticket.cmd_policy);
  if (compiledCmdPolicy && compiledCmdPolicy.invalid) {
    sendJson(ws, { type: 'error', message: `Session refused (fail-closed): ${compiledCmdPolicy.error || 'invalid command policy'}` });
    try { ws.close(1008, 'invalid_command_policy'); } catch {}
    return;
  }
  const ownerPolicyState = { buf: '', inEsc: false, escKind: '', prevCr: false, overflow: false, warnedLineEdit: false };
  // Shared per-SSH-session secret prompt state (shared across owner and RW collaborators).
  const sessionSecretState = createSecretState();
  const jumpHostLabel = ticket.jump ? `${ticket.jump.host}:${ticket.jump.port}` : null;
  const reasonLabel = ticket.reason || null;
  const MAX_SFTP_BYTES = 10 * 1024 * 1024;
  const MAX_CLIENT_BUFFERED = 1024 * 1024;
  const maxCollabsPerSession = Math.max(1, Number(options.maxCollabsPerSession || 4));
  const maxPendingCollabs = Math.max(1, Number(options.maxPendingCollabs || 5));
  const recordCommands = Boolean(options.recordCommands);
  const recordSubmittedCommand = (snapshot, actorUid, actorUser, isCollab = false) => {
    if (!recordCommands) return;
    const prepared = prepareSubmittedCommand(snapshot, {
      isSharedSession: isCollab || collaborators.size > 0,
    });
    if (!prepared) return;
    options.audit?.record({
      event: 'command_submitted',
      session_id: sessionId,
      uid: Number(actorUid || 0),
      user: String(actorUser || ''),
      ssh_user: sshUser || null,
      device_id: ticket.device_id,
      hostname: ticket.hostname,
      host: ticket.host,
      port: ticket.port,
      command: prepared.command,
      approximate: prepared.approximate,
      truncated: prepared.truncated,
      ...(isCollab ? { collab: true } : {}),
      at: new Date().toISOString(),
    });
  };
  const watchers = new Map();
  const watcherDropCounts = new Map();
  const collaborators = new Map(); // ws -> { id, user, uid, access, cmdBuf }
  const collabDropCounts = new Map();
  const pendingCollabs = new Map(); // reqId -> { ws, user, uid, access, timer }
  let shareRevokedBefore = 0;
  let recentOutput = '';

  const auditCollab = (event, details = {}) => {
    options.audit?.record({
      event,
      session_id: sessionId,
      owner_uid: ticket.uid,
      owner_user: ticket.user,
      device_id: ticket.device_id,
      ad_hoc: Boolean(ticket.ad_hoc),
      hostname: ticket.hostname,
      host: ticket.host,
      at: new Date().toISOString(),
      ...details,
    });
  };

  const notifyWatchers = () => {
    const users = Array.from(new Set(Array.from(watchers.values()).map((w) => w.user))).filter(Boolean);
    sendJson(ws, { type: 'watchers', count: watchers.size, users });
  };

  const notifyCollaborators = () => {
    const list = Array.from(collaborators.values()).map((c) => ({ id: c.id, user: c.user, access: c.access }));
    sendJson(ws, { type: 'collaborators', count: list.length, list });
  };

  const emitDiag = (step, label, stepStatus, ms = 0, detail = '', hint = '') => {
    sendJson(ws, {
      type: 'diag',
      step,
      label,
      status: stepStatus,
      ms: Math.max(0, Math.round(ms)),
      detail: String(detail || ''),
      hint: String(hint || ''),
    });
  };
  let phaseStep = 'tcp';
  let phaseLabel = `TCP connection to port ${ticket.port}`;
  let phaseStartedMs = Date.now();
  let initSent = false;
  let initTimer = null;
  const initCommand = typeof ticket.init_command === 'string'
    ? ticket.init_command.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 128)
    : '';

  const MAX_WATCHER_BUFFERED = 512 * 1024;
  const broadcastOutput = (str) => {
    recentOutput = (recentOutput + str).slice(-16384);
    for (const w of Array.from(watchers.keys())) {
      if (w.readyState !== 1) continue;
      const watcherEntry = watchers.get(w);
      if (w.bufferedAmount <= MAX_WATCHER_BUFFERED) {
        watcherDropCounts.set(w, 0);
        sendJson(w, { type: 'output', data: str });
      } else {
        const drops = (watcherDropCounts.get(w) || 0) + 1;
        watcherDropCounts.set(w, drops);
        if (drops >= 20 || w.bufferedAmount > MAX_WATCHER_BUFFERED * 8) {
          watchers.delete(w);
          watcherDropCounts.delete(w);
          watcherEntry?.end?.('slow_watcher');
          try {
            sendJson(w, { type: 'error', message: 'Disconnected: watcher connection too slow.' });
            w.close(1008, 'slow_watcher');
          } catch {}
          notifyWatchers();
        }
      }
    }
    for (const cw of Array.from(collaborators.keys())) {
      if (cw.readyState !== 1) continue;
      if (cw.bufferedAmount <= MAX_WATCHER_BUFFERED) {
        collabDropCounts.set(cw, 0);
        sendJson(cw, { type: 'output', data: str });
      } else {
        const drops = (collabDropCounts.get(cw) || 0) + 1;
        collabDropCounts.set(cw, drops);
        if (drops >= 20 || cw.bufferedAmount > MAX_WATCHER_BUFFERED * 8) {
          const info = collaborators.get(cw);
          collaborators.delete(cw);
          collabDropCounts.delete(cw);
          if (info) {
            auditCollab('collab_left', { collab_id: info.id, collab_user: info.user, collab_uid: info.uid, access: info.access, reason: 'slow_connection' });
            transcript.write(`\n[WebSSH] Collaborator ${info.user} disconnected (connection too slow)\n`);
          }
          try {
            sendJson(cw, { type: 'error', message: 'Disconnected: collaborator connection too slow.' });
            cw.close(1008, 'slow_collaborator');
          } catch {}
          notifyCollaborators();
        }
      }
    }
  };

  const pauseLoginTimer = () => {
    if (loginTimer) { clearTimeout(loginTimer); loginTimer = null; }
  };

  const startLoginTimer = () => {
    if (closed || sessionReady) return;
    pauseLoginTimer();
    loginTimer = setTimeout(() => {
      if (!closed && !sessionReady) {
        status = 'connect_timeout';
        emitDiag(phaseStep, phaseLabel, 'error', Date.now() - phaseStartedMs, 'Timed out while waiting for SSH handshake.');
        sendJson(ws, { type: 'error', message: 'SSH error: Timed out while waiting for handshake.' });
        cleanup();
      }
    }, connectTimeoutMs);
  };

  const startMaxLoginTimer = () => {
    if (closed || sessionReady || maxLoginTimer) return;
    maxLoginTimer = setTimeout(() => {
      if (!closed && !sessionReady) {
        status = 'login_timeout';
        sendJson(ws, { type: 'error', message: 'Login took too long. Connect again to try again.' });
        cleanup();
      }
    }, maxLoginMs);
  };

  const handleKeyboardInteractive = (name, instructions, prompts, finish, fallbackPass) => {
    if (closed) {
      finish([]);
      return;
    }
    if (!Array.isArray(prompts) || prompts.length === 0) {
      finish([]);
      return;
    }
    if (fallbackPass && !kiAutoAnswered && isSimplePasswordPrompt(prompts)) {
      kiAutoAnswered = true;
      finish([fallbackPass]);
      return;
    }
    // Pause the SSH handshake timer while waiting for the user to type a one-time code.
    pauseLoginTimer();
    if (pendingKiTimer) clearTimeout(pendingKiTimer);
    pendingKiFinish = finish;
    sendJson(ws, {
      type: 'kbd_interactive',
      name: String(name || ''),
      instructions: String(instructions || ''),
      timeout_s: Math.max(1, Math.ceil(kiPromptTimeoutMs / 1000)),
      prompts: prompts.map((p) => ({
        prompt: String(p?.prompt || 'Prompt:'),
        echo: Boolean(p?.echo),
      })),
    });
    pendingKiTimer = setTimeout(() => {
      if (pendingKiFinish && !closed) {
        pendingKiFinish = null;
        status = 'ki_timeout';
        sendJson(ws, { type: 'error', message: 'The code was not entered in time. Connect again to get a new prompt.' });
        cleanup();
      }
    }, kiPromptTimeoutMs);
  };

  const resetIdle = () => {
    if (closed) return;
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      status = 'idle_timeout';
      sendJson(ws, { type: 'error', message: 'Session closed due to inactivity.' });
      cleanup();
    }, idleTimeoutMs);
  };

  const authTimer = setTimeout(() => {
    if (!authenticated && !closed) {
      status = 'auth_timeout';
      sendJson(ws, { type: 'error', message: 'Authentication timed out.' });
      cleanup();
    }
  }, 30000);

  let cleanupPromise = null;
  const cleanup = () => {
    if (closed) return cleanupPromise || Promise.resolve();
    closed = true;
    options.activeSessions?.delete(sessionId);
    clearTimeout(authTimer);
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
    if (maxSessionTimer) { clearTimeout(maxSessionTimer); maxSessionTimer = null; }
    if (backpressureTimer) { clearInterval(backpressureTimer); backpressureTimer = null; }
    if (pendingKiTimer) { clearTimeout(pendingKiTimer); pendingKiTimer = null; }
    if (loginTimer) { clearTimeout(loginTimer); loginTimer = null; }
    if (maxLoginTimer) { clearTimeout(maxLoginTimer); maxLoginTimer = null; }
    if (initTimer) { clearTimeout(initTimer); initTimer = null; }
    if (tcpTimer) { clearTimeout(tcpTimer); tcpTimer = null; }
    pendingKiFinish = null;
    try { targetCooldownHandle?.release(); } catch {}
    targetCooldownHandle = null;
    try { jumpCooldownHandle?.release(); } catch {}
    jumpCooldownHandle = null;
    watcherDropCounts.clear();
    collabDropCounts.clear();
    const curTcp = tcpSock; tcpSock = null;
    const curJumpSock = jumpSock; jumpSock = null;
    const curSftp = sftpClient; sftpClient = null;
    const curStream = stream; stream = null;
    const curSsh = ssh; ssh = null;
    const curJump = jumpSsh; jumpSsh = null;
    try { curTcp?.destroy(); } catch {}
    try { curJumpSock?.destroy(); } catch {}
    try { curSftp?.end(); } catch {}
    try { curStream?.end(); } catch {}
    try { curSsh?.end(); curSsh?.destroy?.(); } catch {}
    try { curJump?.end(); curJump?.destroy?.(); } catch {}
    for (const transfer of Array.from(activeSftpTransfers)) {
      try { transfer.interrupt(); } catch {}
    }
    activeSftpTransfers.clear();
    let txFlushPromise = Promise.resolve();
    try {
      const maybeP = transcript.close();
      if (maybeP && typeof maybeP.then === 'function') txFlushPromise = maybeP;
    } catch {}
    cleanupPromise = txFlushPromise;
    try {
      for (const [w, wInfo] of Array.from(watchers.entries())) {
        try { wInfo?.end?.('session_ended'); } catch {}
        sendJson(w, { type: 'closed', message: 'Watched SSH session ended.' });
        try { w.close(); } catch {}
      }
      watchers.clear();
      for (const cw of collaborators.keys()) {
        sendJson(cw, { type: 'closed', message: 'Shared SSH session ended.' });
        try { cw.close(); } catch {}
      }
      collaborators.clear();
      for (const pending of pendingCollabs.values()) {
        clearTimeout(pending.timer);
        sendJson(pending.ws, { type: 'closed', message: 'Shared SSH session ended.' });
        try { pending.ws.close(); } catch {}
      }
      pendingCollabs.clear();
    } catch {}
    try {
      if (ws.readyState === 0 || ws.readyState === 1) {
        ws.close();
      }
    } catch {}
    const endedMs = Date.now();
    options.audit?.record({
      event: 'session_end',
      session_id: sessionId,
      uid: ticket.uid,
      user: ticket.user,
      ssh_user: sshUser || null,
      device_id: ticket.device_id,
      ad_hoc: Boolean(ticket.ad_hoc),
      hostname: ticket.hostname,
      host: ticket.host,
      port: ticket.port,
      jump_host: jumpHostLabel,
      reason: reasonLabel,
      cred_ref: ticket.cred_ref || null,
      break_glass: Boolean(ticket.break_glass),
      approval_id: ticket.approval_id || null,
      approver: ticket.approver || null,
      auth_method: authMethod,
      ssh_authenticated: Boolean(sessionReady),
      status,
      killed_by: status === 'admin_killed' && killedBy ? killedBy : null,
      killed_by_uid: status === 'admin_killed' && killedByUid ? killedByUid : null,
      started_at: startedAt,
      ended_at: new Date(endedMs).toISOString(),
      duration_s: Math.max(0, Math.round((endedMs - startedMs) / 1000)),
      bytes_in: bytesIn,
      bytes_out: bytesOut,
      has_transcript: transcript.recorded,
      has_cast: Boolean(transcript.hasCast),
      transcript_truncated: Boolean(transcript.truncated),
      cast_truncated: Boolean(transcript.castTruncated),
      redacted: sessionRedact,
    });
    return cleanupPromise;
  };

  options.activeSessions?.set(sessionId, {
    snapshot: () => ({
      session_id: sessionId,
      uid: ticket.uid,
      user: ticket.user,
      ssh_user: sshUser || null,
      device_id: ticket.device_id,
      ad_hoc: Boolean(ticket.ad_hoc),
      hostname: ticket.hostname,
      host: ticket.host,
      port: ticket.port,
      jump_host: jumpHostLabel,
      reason: reasonLabel,
      cred_ref: ticket.cred_ref || null,
      break_glass: Boolean(ticket.break_glass),
      approval_id: ticket.approval_id || null,
      approver: ticket.approver || null,
      auth_method: authMethod,
      status,
      cols: currentCols,
      rows: currentRows,
      started_at: startedAt,
      duration_s: Math.max(0, Math.round((Date.now() - startedMs) / 1000)),
    }),
    kill: (message, meta = {}) => {
      status = 'admin_killed';
      if (meta && typeof meta.killedBy === 'string' && meta.killedBy) killedBy = meta.killedBy;
      if (meta && Number(meta.killedByUid) > 0) killedByUid = Number(meta.killedByUid);
      sendJson(ws, { type: 'closed', message: message || 'Disconnected by administrator.' });
      return cleanup();
    },
    shutdown: (message) => {
      status = 'proxy_shutdown';
      sendJson(ws, { type: 'closed', message: message || 'Proxy shutting down.' });
      return cleanup();
    },
    addWatcher: (watcherWs, watcherUser = 'admin', watcherUid = 0) => {
      const wUser = String(watcherUser || 'admin');
      const wUid = Number(watcherUid || 0);
      let watchEnded = false;
      const endWatch = (reason = 'watcher_closed') => {
        if (watchEnded) return;
        watchEnded = true;
        options.audit?.record({
          event: 'watch_end',
          session_id: sessionId,
          uid: ticket.uid,
          user: ticket.user,
          watcher_uid: wUid,
          watcher_user: wUser,
          device_id: ticket.device_id,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          reason,
          at: new Date().toISOString(),
        });
      };
      watchers.set(watcherWs, { user: wUser, uid: wUid, end: endWatch });
      options.audit?.record({
        event: 'watch_start',
        session_id: sessionId,
        uid: ticket.uid,
        user: ticket.user,
        watcher_uid: wUid,
        watcher_user: wUser,
        device_id: ticket.device_id,
        hostname: ticket.hostname,
        host: ticket.host,
        port: ticket.port,
        at: new Date().toISOString(),
      });
      notifyWatchers();
      sendJson(watcherWs, {
        type: 'watching',
        session_id: sessionId,
        hostname: ticket.hostname,
        host: ticket.host,
        port: ticket.port,
        user: ticket.user,
        cols: currentCols,
        rows: currentRows,
      });
      if (recentOutput) {
        sendJson(watcherWs, { type: 'output', data: recentOutput });
      }
      const remove = () => {
        if (watchers.delete(watcherWs)) {
          endWatch('watcher_closed');
          notifyWatchers();
        }
      };
      watcherWs.on('close', remove);
      watcherWs.on('error', remove);
    },
    requestCollab: (collabWs, collabUser, access = 'ro', collabUid = 0, inviteIat = 0, collabCmdPolicy = null) => {
      if (closed || status !== 'connected') {
        sendJson(collabWs, { type: 'error', message: 'Target session is not connected.' });
        try { collabWs.close(); } catch {}
        return;
      }
      const compiledCollabPolicy = compileCommandPolicy(collabCmdPolicy);
      if (compiledCollabPolicy && compiledCollabPolicy.invalid) {
        sendJson(collabWs, { type: 'error', message: `Join refused (fail-closed): ${compiledCollabPolicy.error || 'invalid command policy'}` });
        try { collabWs.close(1008, 'invalid_command_policy'); } catch {}
        return;
      }
      if (shareRevokedBefore > 0 && Number(inviteIat || 0) <= shareRevokedBefore) {
        sendJson(collabWs, { type: 'error', message: 'This share invitation was revoked by the session owner.' });
        try { collabWs.close(); } catch {}
        return;
      }
      if (collaborators.size >= maxCollabsPerSession) {
        sendJson(collabWs, { type: 'error', message: `Session collaborator limit reached (${maxCollabsPerSession}).` });
        try { collabWs.close(); } catch {}
        return;
      }
      if (pendingCollabs.size >= maxPendingCollabs) {
        sendJson(collabWs, { type: 'error', message: `Too many pending join requests (${maxPendingCollabs}).` });
        try { collabWs.close(); } catch {}
        return;
      }
      const reqId = crypto.randomBytes(8).toString('hex');
      const mode = access === 'rw' ? 'rw' : 'ro';
      const reqTimer = setTimeout(() => {
        const p = pendingCollabs.get(reqId);
        if (!p) return;
        pendingCollabs.delete(reqId);
        auditCollab('collab_timeout', { collab_user: p.user, collab_uid: p.uid, access: p.access });
        sendJson(p.ws, { type: 'error', message: 'Join request timed out waiting for owner approval.' });
        try { p.ws.close(); } catch {}
      }, 60000);
      pendingCollabs.set(reqId, {
        ws: collabWs,
        user: String(collabUser || 'user'),
        uid: Number(collabUid || 0),
        access: mode,
        compiledPolicy: compiledCollabPolicy,
        timer: reqTimer,
      });
      auditCollab('collab_request', { collab_user: String(collabUser || 'user'), collab_uid: Number(collabUid || 0), access: mode });
      sendJson(collabWs, {
        type: 'collab_waiting',
        hostname: ticket.hostname,
        owner: ticket.user,
        access: mode,
        message: `Waiting for ${ticket.user} to approve your join request…`,
      });
      sendJson(ws, {
        type: 'collab_request',
        req_id: reqId,
        user: String(collabUser || 'user'),
        access: mode,
      });
      const cancelPending = () => {
        const p = pendingCollabs.get(reqId);
        if (p) {
          clearTimeout(p.timer);
          pendingCollabs.delete(reqId);
        }
      };
      collabWs.once('close', cancelPending);
      collabWs.once('error', cancelPending);
    },
  });

  function ensureSftp(cb) {
    if (closed || !ssh || status !== 'connected') {
      cb(new Error('SSH session is not connected.'));
      return;
    }
    if (sftpClient) {
      cb(null, sftpClient);
      return;
    }
    ssh.sftp((err, sftp) => {
      if (closed) {
        try { sftp?.end(); } catch {}
        return;
      }
      if (err) {
        cb(err);
        return;
      }
      sftpClient = sftp;
      cb(null, sftp);
    });
  }

  sendJson(ws, { type: 'ready', session_id: sessionId, host: ticket.host, port: ticket.port });

  ws.on('message', (raw) => {
    if (closed) return;
    let msg;
    try {
      msg = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8'));
    } catch {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    if (!authenticated) {
      if (msg.type !== 'auth') return;
      const clientUsername = typeof msg.username === 'string' ? msg.username.trim() : '';
      const isBrokered = Boolean(ticket.brokered || ticket.cred_ref);
      // Issue #17: never let client override broker-returned username.
      const username = (isBrokered && ticket.broker_username) ? ticket.broker_username : clientUsername;
      if (!username || username.length > 128 || /[\x00-\x1f\x7f]/.test(username)) {
        sendJson(ws, { type: 'error', message: 'Invalid SSH username.' });
        return;
      }
      if (isBrokered && ticket.jump && ticket.jump.scope === 'user') {
        sendJson(ws, { type: 'error', message: 'Personal jump hosts cannot be used with brokered credentials.' });
        return;
      }
      let password = isBrokered ? '' : (typeof msg.password === 'string' ? msg.password : '');
      const sealedPassword = typeof msg.sealedPassword === 'string' ? msg.sealedPassword.trim() : '';
      let privateKey = isBrokered ? '' : (typeof msg.privateKey === 'string' ? msg.privateKey.trim() : '');
      const sealedKey = typeof msg.sealedKey === 'string' ? msg.sealedKey.trim() : '';
      const passphrase = typeof msg.passphrase === 'string' ? msg.passphrase : undefined;
      if (!password && sealedPassword) {
        try {
          password = unsealKey(sealedPassword, options.secret, ticket.jti, options.secretPrevious);
        } catch {
          sendJson(ws, { type: 'error', message: 'Brokered SSH password could not be decrypted for this session.' });
          return;
        }
      }
      if (!privateKey && sealedKey) {
        try {
          privateKey = unsealKey(sealedKey, options.secret, ticket.jti, options.secretPrevious);
        } catch {
          sendJson(ws, { type: 'error', message: 'Saved SSH key could not be decrypted for this session.' });
          return;
        }
      }
      if (!password && !privateKey) {
        sendJson(ws, { type: 'error', message: 'Enter a password or SSH private key.' });
        return;
      }

      // Check auth cooldown BEFORE contacting target or jump host (never bans by IP or global username).
      const targetCd = options.authCooldown?.begin('target', ticket.uid, username);
      if (targetCd && !targetCd.allowed) {
        status = 'auth_cooldown';
        sshUser = username;
        options.metrics?.incAuthCooldownBlocks();
        options.audit?.record({
          event: 'auth_cooldown',
          session_id: sessionId,
          scope: 'target',
          uid: ticket.uid,
          user: ticket.user,
          ssh_user: username,
          device_id: ticket.device_id,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          jump_host: jumpHostLabel,
          failures: targetCd.failures,
          retry_after_s: targetCd.retryAfterS,
          in_flight_limited: Boolean(targetCd.inFlightLimited),
          at: new Date().toISOString(),
        });
        sendJson(ws, { type: 'error', message: targetCd.message, hint: 'Wait for the cooldown to expire or verify your password before retrying.' });
        cleanup();
        return;
      }
      targetCooldownHandle = targetCd?.allowed ? targetCd : null;

      if (ticket.jump) {
        const jAuthPre = (msg.jumpAuth && typeof msg.jumpAuth === 'object') ? msg.jumpAuth : {};
        const reusePre = !isBrokered && jAuthPre.sameAsTarget !== false;
        const jUserPre = reusePre ? username : (typeof jAuthPre.username === 'string' ? jAuthPre.username.trim() : '');
        if (jUserPre) {
          const jumpCd = options.authCooldown?.begin('jump', ticket.uid, jUserPre);
          if (jumpCd && !jumpCd.allowed) {
            targetCooldownHandle?.release();
            targetCooldownHandle = null;
            status = 'auth_cooldown';
            sshUser = username;
            options.metrics?.incAuthCooldownBlocks();
            options.audit?.record({
              event: 'auth_cooldown',
              session_id: sessionId,
              scope: 'jump',
              uid: ticket.uid,
              user: ticket.user,
              ssh_user: jUserPre,
              device_id: ticket.device_id,
              hostname: ticket.hostname,
              host: ticket.jump.host,
              port: ticket.jump.port,
              jump_host: jumpHostLabel,
              failures: jumpCd.failures,
              retry_after_s: jumpCd.retryAfterS,
              in_flight_limited: Boolean(jumpCd.inFlightLimited),
              at: new Date().toISOString(),
            });
            sendJson(ws, { type: 'error', message: jumpCd.message, hint: 'Jump host login is paused to protect your account.' });
            cleanup();
            return;
          }
          jumpCooldownHandle = jumpCd?.allowed ? jumpCd : null;
        }
      }

      authenticated = true;
      clearTimeout(authTimer);
      sshUser = username;
      authMethod = isBrokered ? 'broker' : (sealedKey ? 'saved_key' : (privateKey ? 'key' : 'password'));

      const cols = clampDim(msg.cols, 120, 20, 400);
      const rows = clampDim(msg.rows, 32, 5, 160);
      currentCols = cols;
      currentRows = rows;

      const trustNewHostKey = Boolean(msg.trustNewHostKey) && Boolean(ticket.allow_trust_new_hostkey);
      let hostKeyVerificationError = null;
      ssh = new SshClient();
      const connectCfg = {
        host: ticket.host,
        port: ticket.port,
        username,
        readyTimeout: 0,
        keepaliveInterval: sshKeepaliveMs,
        keepaliveCountMax: 20,
        tryKeyboard: !privateKey,
        hostVerifier: (keyMaterial) => {
          if (!options.hostKeys) return true;
          const strict = Boolean(options.strictHostKey);
          const res = options.hostKeys.verify(ticket.host, ticket.port, keyMaterial, trustNewHostKey, jumpHostLabel || '', strict);
          if (res.replaced) {
            options.metrics?.incHostkeyChanges();
            options.audit?.record({
              event: 'hostkey_replaced',
              session_id: sessionId,
              uid: ticket.uid,
              user: ticket.user,
              device_id: ticket.device_id,
              hostname: ticket.hostname,
              host: ticket.host,
              port: ticket.port,
              scope: jumpHostLabel || 'target',
              previous_fingerprint: res.previousFingerprint,
              new_fingerprint: res.fingerprint,
              persisted: res.persisted,
              at: new Date().toISOString(),
            });
          }
          sendJson(ws, {
            type: 'hostkey',
            status: res.status,
            fingerprint: res.fingerprint,
            previousFingerprint: res.previousFingerprint,
            persisted: res.persisted,
            error: res.error || null,
          });
          if (res.status === 'error' || res.status === 'unknown' || res.status === 'rejected') {
            hostKeyVerificationError = res.error || (res.status === 'rejected'
              ? `SSH host key for ${ticket.host}:${ticket.port} was rejected by an administrator.`
              : 'Host key verification failed.');
            return false;
          }
          if (res.status === 'changed' && !trustNewHostKey) {
            hostKeyVerificationError = `Host key changed for ${ticket.host}:${ticket.port} (previous ${res.previousFingerprint || 'unknown'}, new ${res.fingerprint || 'unknown'}).`;
            options.metrics?.incHostkeyChanges();
            return false;
          }
          return true;
        },
      };
      if (privateKey) {
        connectCfg.privateKey = privateKey;
        if (passphrase) connectCfg.passphrase = passphrase;
      } else {
        connectCfg.password = password;
      }
      if (ticket.legacy && options.allowLegacyCrypto !== false) {
        connectCfg.algorithms = MODERN_AND_LEGACY_ALGORITHMS;
      }

      ssh.on('keyboard-interactive', (name, instructions, _lang, prompts, finish) => {
        handleKeyboardInteractive(name, instructions, prompts, finish, password);
      });

      ssh.on('handshake', (negotiated) => {
        emitDiag('handshake', 'SSH algorithm negotiation', 'ok', Date.now() - phaseStartedMs,
          [negotiated?.kex, negotiated?.serverHostKey, negotiated?.cs?.cipher].filter(Boolean).join(' · '));
        phaseStep = 'auth';
        phaseLabel = 'SSH authentication';
        phaseStartedMs = Date.now();
      });

      ssh.on('ready', () => {
        if (closed || !ssh) return;
        sessionReady = true;
        targetCooldownHandle?.markSuccess();
        targetCooldownHandle?.release();
        targetCooldownHandle = null;
        pauseLoginTimer();
        if (maxLoginTimer) { clearTimeout(maxLoginTimer); maxLoginTimer = null; }
        status = 'connected';
        options.metrics?.incSessions();
        options.metrics?.observeConnectLatency(Date.now() - startedMs);
        emitDiag('auth', 'SSH authentication', 'ok', Date.now() - phaseStartedMs, `Authenticated as ${username}`);
        phaseStep = 'shell';
        phaseLabel = 'PTY shell initialization';
        phaseStartedMs = Date.now();
        if (maxSessionSeconds > 0 && !maxSessionTimer) {
          maxSessionTimer = setTimeout(() => {
            status = 'max_duration';
            sendJson(ws, { type: 'error', message: 'Session closed: maximum session duration reached.' });
            cleanup();
          }, maxSessionSeconds * 1000);
        }
        transcript = options.audit?.createTranscript(sessionId, {
          user: ticket.user,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          jump_host: jumpHostLabel,
          reason: reasonLabel,
          started_at: startedAt,
          cols,
          rows,
          redactSecrets: sessionRedact,
        }) || transcript;

        options.audit?.record({
          event: 'session_start',
          session_id: sessionId,
          uid: ticket.uid,
          user: ticket.user,
          ssh_user: sshUser || null,
          device_id: ticket.device_id,
          ad_hoc: Boolean(ticket.ad_hoc),
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          jump_host: jumpHostLabel,
          reason: reasonLabel,
          cred_ref: ticket.cred_ref || null,
          break_glass: Boolean(ticket.break_glass),
          approval_id: ticket.approval_id || null,
          approver: ticket.approver || null,
          auth_method: authMethod,
          redacted: sessionRedact,
          started_at: startedAt,
          at: new Date().toISOString(),
        });

        ssh.shell({ term: 'xterm-256color', cols, rows }, (err, sh) => {
          if (closed) {
            try { sh?.end(); } catch {}
            return;
          }
          if (err) {
            status = 'shell_error';
            sendJson(ws, { type: 'error', message: `SSH shell failed: ${err.message}` });
            cleanup();
            return;
          }
          stream = sh;
          resetIdle();
          emitDiag('shell', 'PTY shell ready', 'ok', Date.now() - phaseStartedMs, `${cols}×${rows}`);
          sendJson(ws, { type: 'connected', session_id: sessionId });

          const sendInitOnce = () => {
            if (!initCommand || initSent || closed || !stream) return;
            initSent = true;
            if (initTimer) { clearTimeout(initTimer); initTimer = null; }
            trackUnfilteredInput(sessionSecretState, `${initCommand}\n`);
            stream.write(`${initCommand}\n`);
            emitDiag('init', 'Auto-pagination profile', 'ok', 0, `Sent "${initCommand}"`);
          };
          if (initCommand) {
            initTimer = setTimeout(sendInitOnce, 900);
          }

          const stdoutDecoder = new StringDecoder('utf8');
          const stderrDecoder = new StringDecoder('utf8');
          stream.on('data', (chunk) => {
            if (closed) return;
            const str = stdoutDecoder.write(chunk);
            bytesOut += chunk.length;
            if (str) {
              trackSecretOutput(sessionSecretState, str);
              transcript.write(str);
              sendJson(ws, { type: 'output', data: str });
              broadcastOutput(str);
              if (initCommand && !initSent) {
                if (initTimer) clearTimeout(initTimer);
                initTimer = setTimeout(sendInitOnce, 400);
              }
            }
            if (ws.bufferedAmount > MAX_CLIENT_BUFFERED && stream && typeof stream.pause === 'function') {
              stream.pause();
              if (!backpressureTimer) {
                backpressureTimer = setInterval(() => {
                  if (closed || !stream) {
                    clearInterval(backpressureTimer);
                    backpressureTimer = null;
                    return;
                  }
                  if (ws.bufferedAmount < MAX_CLIENT_BUFFERED / 2) {
                    clearInterval(backpressureTimer);
                    backpressureTimer = null;
                    if (typeof stream.resume === 'function') stream.resume();
                  }
                }, 50);
              }
            }
          });
          stream.stderr?.on('data', (chunk) => {
            if (closed) return;
            const str = stderrDecoder.write(chunk);
            bytesOut += chunk.length;
            if (str) {
              trackSecretOutput(sessionSecretState, str);
              transcript.write(str);
              sendJson(ws, { type: 'output', data: str });
              broadcastOutput(str);
            }
          });
          stream.on('close', () => {
            const tail = stdoutDecoder.end() + stderrDecoder.end();
            if (tail) {
              transcript.write(tail);
              sendJson(ws, { type: 'output', data: tail });
              broadcastOutput(tail);
            }
            status = 'closed';
            sendJson(ws, { type: 'closed', message: 'Remote SSH session closed.' });
            cleanup();
          });
        });
      });

      ssh.on('error', (err) => {
        if (closed) return;
        status = 'ssh_error';
        const errorMessage = hostKeyVerificationError || err.message;
        const isConfirmedAuthFail = !hostKeyVerificationError && err && err.level === 'client-authentication';
        if (isConfirmedAuthFail) {
          const cdRes = targetCooldownHandle?.markFailure();
          targetCooldownHandle?.release();
          targetCooldownHandle = null;
          options.metrics?.incAuthFailures();
          options.audit?.record({
            event: 'auth_failed',
            session_id: sessionId,
            scope: 'target',
            uid: ticket.uid,
            user: ticket.user,
            ssh_user: username,
            device_id: ticket.device_id,
            hostname: ticket.hostname,
            host: ticket.host,
            port: ticket.port,
            jump_host: jumpHostLabel,
            failures: cdRes?.failures || 1,
            cooldown_triggered: Boolean(cdRes?.triggeredCooldown),
            retry_after_s: cdRes?.retryAfterS || 0,
            at: new Date().toISOString(),
          });
        }
        const hint = hostKeyVerificationError
          ? 'Verify the host key fingerprint or fix access to the WebSSH proxy known_hosts.json file, then retry.'
          : classifySshError(err.message);
        emitDiag(phaseStep, phaseLabel, 'error', Date.now() - phaseStartedMs, errorMessage, hint);
        sendJson(ws, { type: 'error', message: `SSH error: ${errorMessage}`, hint });
        cleanup();
      });

      ssh.on('end', () => {
        if (status === 'connected') status = 'closed';
        cleanup();
      });

      const connectTargetDirect = () => {
        const dnsStart = Date.now();
        const isIp = net.isIP(ticket.host) !== 0;
        const afterDns = (resolvedIp) => {
          if (closed) return;
          emitDiag('dns', 'DNS resolution', 'ok', Date.now() - dnsStart, isIp ? `${ticket.host} (direct IP)` : `${ticket.host} → ${resolvedIp}`);
          phaseStep = 'tcp';
          phaseLabel = `TCP connection to port ${ticket.port}`;
          phaseStartedMs = Date.now();
          tcpSock = net.createConnection({ host: resolvedIp, port: ticket.port });
          tcpTimer = setTimeout(() => {
            tcpSock?.destroy(new Error(`TCP connection to ${ticket.host}:${ticket.port} timed out (ETIMEDOUT)`));
          }, connectTimeoutMs);
          tcpSock.once('connect', () => {
            if (tcpTimer) { clearTimeout(tcpTimer); tcpTimer = null; }
            if (closed) { try { tcpSock?.destroy(); } catch {} return; }
            try { tcpSock.setKeepAlive(true, 30000); } catch {}
            emitDiag('tcp', `TCP connection to port ${ticket.port}`, 'ok', Date.now() - phaseStartedMs, `${resolvedIp}:${ticket.port}`);
            phaseStep = 'handshake';
            phaseLabel = 'SSH algorithm negotiation';
            phaseStartedMs = Date.now();
            startMaxLoginTimer();
            startLoginTimer();
            const sockCfg = { ...connectCfg, sock: tcpSock };
            delete sockCfg.host;
            delete sockCfg.port;
            try {
              ssh.connect(sockCfg);
            } catch (err) {
              status = 'ssh_error';
              const hint = classifySshError(err.message);
              emitDiag('handshake', 'SSH algorithm negotiation', 'error', Date.now() - phaseStartedMs, err.message, hint);
              sendJson(ws, { type: 'error', message: `Connection error: ${err.message}`, hint });
              cleanup();
            }
          });
          tcpSock.once('error', (err) => {
            if (tcpTimer) { clearTimeout(tcpTimer); tcpTimer = null; }
            status = 'ssh_error';
            const hint = classifySshError(err.message);
            emitDiag('tcp', `TCP connection to port ${ticket.port}`, 'error', Date.now() - phaseStartedMs, err.message, hint);
            sendJson(ws, { type: 'error', message: `SSH error: ${err.message}`, hint });
            cleanup();
          });
        };
        if (isIp) {
          afterDns(ticket.host);
        } else {
          dns.promises.lookup(ticket.host).then((r) => afterDns(r.address)).catch((err) => {
            status = 'ssh_error';
            const hint = classifySshError(err.message);
            emitDiag('dns', 'DNS resolution', 'error', Date.now() - dnsStart, err.message, hint);
            sendJson(ws, { type: 'error', message: `DNS error: ${err.message}`, hint });
            cleanup();
          });
        }
      };

      if (ticket.jump) {
        phaseStep = 'jump';
        phaseLabel = `Jump host (${ticket.jump.host}:${ticket.jump.port})`;
        phaseStartedMs = Date.now();
        const jAuth = (msg.jumpAuth && typeof msg.jumpAuth === 'object') ? msg.jumpAuth : {};
        // Issue #17: NEVER reuse brokered target credentials for a jump host.
        const isBrokeredSession = Boolean(ticket.brokered || ticket.cred_ref);
        if (isBrokeredSession && ticket.jump.scope === 'user') {
          status = 'jump_error';
          sendJson(ws, { type: 'error', message: 'Personal jump hosts cannot be used with brokered credentials.' });
          cleanup();
          return;
        }
        const reuse = !isBrokeredSession && jAuth.sameAsTarget !== false;
        const jUser = reuse ? username : (typeof jAuth.username === 'string' ? jAuth.username.trim() : '');
        const jPass = reuse ? password : (typeof jAuth.password === 'string' ? jAuth.password : '');
        let jKey = reuse ? privateKey : (typeof jAuth.privateKey === 'string' ? jAuth.privateKey.trim() : '');
        const jSealed = reuse ? '' : (typeof jAuth.sealedKey === 'string' ? jAuth.sealedKey.trim() : '');
        const jPassphrase = reuse ? passphrase : (typeof jAuth.passphrase === 'string' ? jAuth.passphrase : undefined);

        if (isBrokeredSession && jAuth.sameAsTarget !== false && !jUser) {
          status = 'jump_error';
          sendJson(ws, { type: 'error', message: 'Separate jump host credentials are required when using brokered credentials.' });
          cleanup();
          return;
        }

        if (!jKey && jSealed) {
          try {
            jKey = unsealKey(jSealed, options.secret, ticket.jti, options.secretPrevious);
          } catch {
            status = 'jump_error';
            sendJson(ws, { type: 'error', message: 'Saved jump host SSH key could not be decrypted.' });
            cleanup();
            return;
          }
        }
        if (!jUser || (!jPass && !jKey)) {
          status = 'jump_error';
          sendJson(ws, { type: 'error', message: 'Jump host credentials are required.' });
          cleanup();
          return;
        }

        jumpSsh = new SshClient();
        const jumpCfg = {
          host: ticket.jump.host,
          port: ticket.jump.port,
          username: jUser,
          readyTimeout: 0,
          keepaliveInterval: sshKeepaliveMs,
          keepaliveCountMax: 20,
          tryKeyboard: !jKey,
          hostVerifier: (keyMaterial) => {
            if (!options.hostKeys) return true;
            const strict = Boolean(options.strictHostKey);
            const res = options.hostKeys.verify(ticket.jump.host, ticket.jump.port, keyMaterial, trustNewHostKey, 'jump', strict);
            if (res.replaced) {
              options.audit?.record({
                event: 'hostkey_replaced',
                session_id: sessionId,
                uid: ticket.uid,
                user: ticket.user,
                device_id: ticket.device_id,
                hostname: ticket.hostname,
                host: ticket.jump.host,
                port: ticket.jump.port,
                scope: 'jump',
                previous_fingerprint: res.previousFingerprint,
                new_fingerprint: res.fingerprint,
                persisted: res.persisted,
                at: new Date().toISOString(),
              });
            }
            if (res.status === 'error' || res.status === 'unknown' || res.status === 'rejected') {
              sendJson(ws, {
                type: 'hostkey',
                status: res.status,
                fingerprint: res.fingerprint,
                previousFingerprint: res.previousFingerprint,
                scope: 'jump',
                error: res.error || null,
              });
              sendJson(ws, { type: 'error', message: `Jump host key verification error: ${res.error}` });
              return false;
            }
            if (res.status === 'changed') {
              sendJson(ws, {
                type: 'hostkey',
                status: 'changed',
                fingerprint: res.fingerprint,
                previousFingerprint: res.previousFingerprint,
                scope: 'jump',
              });
              if (!trustNewHostKey) {
                return false;
              }
            }
            return true;
          },
        };
        if (jKey) {
          jumpCfg.privateKey = jKey;
          if (jPassphrase) jumpCfg.passphrase = jPassphrase;
        } else {
          jumpCfg.password = jPass;
        }
        if (ticket.legacy && options.allowLegacyCrypto !== false) {
          jumpCfg.algorithms = MODERN_AND_LEGACY_ALGORITHMS;
        }

        jumpSsh.on('keyboard-interactive', (name, instructions, _lang, prompts, finish) => {
          handleKeyboardInteractive(name, instructions, prompts, finish, jPass);
        });
        jumpSsh.on('ready', () => {
          if (closed || !jumpSsh) return;
          jumpCooldownHandle?.markSuccess();
          jumpCooldownHandle?.release();
          jumpCooldownHandle = null;
          jumpSsh.forwardOut('127.0.0.1', 0, ticket.host, ticket.port, (err, channel) => {
            if (closed) {
              try { channel?.end(); } catch {}
              return;
            }
            if (err) {
              status = 'jump_error';
              const hint = classifySshError(err.message);
              emitDiag('jump', `Jump host (${ticket.jump.host}:${ticket.jump.port})`, 'error', Date.now() - phaseStartedMs, err.message, hint);
              sendJson(ws, { type: 'error', message: `Jump host tunnel failed: ${err.message}`, hint });
              cleanup();
              return;
            }
            emitDiag('jump', `Jump tunnel via ${ticket.jump.host}:${ticket.jump.port}`, 'ok', Date.now() - phaseStartedMs, `Forwarded to ${ticket.host}:${ticket.port}`);
            phaseStep = 'handshake';
            phaseLabel = 'SSH algorithm negotiation';
            phaseStartedMs = Date.now();
            startLoginTimer();
            const tunneledCfg = { ...connectCfg, sock: channel };
            delete tunneledCfg.host;
            delete tunneledCfg.port;
            try {
              ssh.connect(tunneledCfg);
            } catch (e) {
              status = 'ssh_error';
              const hint = classifySshError(e.message);
              emitDiag('handshake', 'SSH algorithm negotiation', 'error', Date.now() - phaseStartedMs, e.message, hint);
              sendJson(ws, { type: 'error', message: `Target connection error: ${e.message}`, hint });
              cleanup();
            }
          });
        });
        jumpSsh.on('error', (err) => {
          if (closed) return;
          status = 'jump_error';
          if (err && err.level === 'client-authentication') {
            const cdRes = jumpCooldownHandle?.markFailure();
            jumpCooldownHandle?.release();
            jumpCooldownHandle = null;
            options.audit?.record({
              event: 'auth_failed',
              session_id: sessionId,
              scope: 'jump',
              uid: ticket.uid,
              user: ticket.user,
              ssh_user: jUser,
              device_id: ticket.device_id,
              hostname: ticket.hostname,
              host: ticket.jump.host,
              port: ticket.jump.port,
              jump_host: jumpHostLabel,
              failures: cdRes?.failures || 1,
              cooldown_triggered: Boolean(cdRes?.triggeredCooldown),
              retry_after_s: cdRes?.retryAfterS || 0,
              at: new Date().toISOString(),
            });
            options.metrics?.incAuthFailures();
          }
          const hint = classifySshError(err.message);
          emitDiag('jump', `Jump host (${ticket.jump.host}:${ticket.jump.port})`, 'error', Date.now() - phaseStartedMs, err.message, hint);
          sendJson(ws, { type: 'error', message: `Jump host error: ${err.message}`, hint });
          cleanup();
        });
        try {
          jumpSock = net.createConnection({ host: ticket.jump.host, port: ticket.jump.port });
          tcpTimer = setTimeout(() => {
            jumpSock?.destroy(new Error(`TCP connection to jump host ${ticket.jump.host}:${ticket.jump.port} timed out (ETIMEDOUT)`));
          }, connectTimeoutMs);
          jumpSock.once('connect', () => {
            if (tcpTimer) { clearTimeout(tcpTimer); tcpTimer = null; }
            if (closed) { try { jumpSock?.destroy(); } catch {} return; }
            try { jumpSock.setKeepAlive(true, 30000); } catch {}
            startMaxLoginTimer();
            startLoginTimer();
            const jSockCfg = { ...jumpCfg, sock: jumpSock };
            delete jSockCfg.host;
            delete jSockCfg.port;
            try {
              jumpSsh.connect(jSockCfg);
            } catch (err) {
              status = 'jump_error';
              const hint = classifySshError(err.message);
              emitDiag('jump', `Jump host (${ticket.jump.host}:${ticket.jump.port})`, 'error', Date.now() - phaseStartedMs, err.message, hint);
              sendJson(ws, { type: 'error', message: `Jump host error: ${err.message}`, hint });
              cleanup();
            }
          });
          jumpSock.once('error', (err) => {
            if (tcpTimer) { clearTimeout(tcpTimer); tcpTimer = null; }
            status = 'jump_error';
            const hint = classifySshError(err.message);
            emitDiag('jump', `Jump host (${ticket.jump.host}:${ticket.jump.port})`, 'error', Date.now() - phaseStartedMs, err.message, hint);
            sendJson(ws, { type: 'error', message: `Jump host error: ${err.message}`, hint });
            cleanup();
          });
        } catch (err) {
          status = 'jump_error';
          const hint = classifySshError(err.message);
          emitDiag('jump', `Jump host (${ticket.jump.host}:${ticket.jump.port})`, 'error', Date.now() - phaseStartedMs, err.message, hint);
          sendJson(ws, { type: 'error', message: `Jump host error: ${err.message}`, hint });
          cleanup();
        }
      } else {
        connectTargetDirect();
      }
      return;
    }

    if (msg.type === 'collab_decision' && typeof msg.req_id === 'string') {
      const pending = pendingCollabs.get(msg.req_id);
      if (!pending) return;
      clearTimeout(pending.timer);
      pendingCollabs.delete(msg.req_id);
      if (!msg.approve) {
        auditCollab('collab_denied', { collab_user: pending.user, collab_uid: pending.uid, access: pending.access });
        sendJson(pending.ws, { type: 'error', message: 'Join request denied by session owner.' });
        try { pending.ws.close(); } catch {}
        return;
      }
      if (collaborators.size >= maxCollabsPerSession) {
        sendJson(pending.ws, { type: 'error', message: `Session collaborator limit reached (${maxCollabsPerSession}).` });
        try { pending.ws.close(); } catch {}
        return;
      }
      const collabId = crypto.randomBytes(6).toString('hex');
      const effectiveAccess = (pending.access === 'rw' && options.allowShareRw !== false) ? 'rw' : 'ro';
      const entry = {
        id: collabId,
        user: pending.user,
        uid: pending.uid,
        access: effectiveAccess,
        compiledPolicy: pending.compiledPolicy || null,
        policyState: { buf: '', overflow: false, inEsc: false, escKind: '', prevCr: false, warnedLineEdit: false },
      };
      collaborators.set(pending.ws, entry);
      options.metrics?.incCollabJoins();
      auditCollab('collab_approved', { collab_id: collabId, collab_user: entry.user, collab_uid: entry.uid, access: entry.access });
      transcript.write(`\n[WebSSH] Collaborator ${entry.user} joined (${entry.access})\n`);
      notifyCollaborators();
      sendJson(pending.ws, {
        type: 'collab_joined',
        collab_id: collabId,
        session_id: sessionId,
        hostname: ticket.hostname,
        host: ticket.host,
        port: ticket.port,
        owner: ticket.user,
        access: entry.access,
        cols: currentCols,
        rows: currentRows,
      });
      if (recentOutput) {
        sendJson(pending.ws, { type: 'output', data: recentOutput });
      }
      pending.ws.on('message', (cRaw) => {
        if (closed || !collaborators.has(pending.ws) || entry.access !== 'rw' || !stream) return;
        let cMsg;
        try { cMsg = JSON.parse(typeof cRaw === 'string' ? cRaw : cRaw.toString('utf8')); } catch { return; }
        if (cMsg && cMsg.type === 'input' && typeof cMsg.data === 'string') {
          if (closed || !collaborators.has(pending.ws) || !stream) return;
          const activePolicies = [compiledCmdPolicy, entry.compiledPolicy].filter(Boolean);
          sessionSecretState.sharedTouched = true;
          if (activePolicies.length > 0) {
            const res = filterPolicyInput(cMsg.data, entry.policyState, activePolicies, sessionSecretState);
            if (res.droppedControl && !entry.policyState.warnedLineEdit) {
              entry.policyState.warnedLineEdit = true;
              sendJson(pending.ws, { type: 'output', data: '\r\n\x1b[33m[WebSSH Policy] Line editing, Tab completion, and history keys are disabled under the session policy.\x1b[0m\r\n' });
            }
            for (const act of res.actions) {
              if (act.type === 'blocked') {
                const safeBlockedCmd = redactCommandText(act.command);
                stream.write('\x15');
                options.metrics?.incBlockedCommands();
                options.audit?.record({
                  event: 'command_blocked',
                  session_id: sessionId,
                  uid: entry.uid,
                  user: entry.user,
                  ssh_user: sshUser || null,
                  device_id: ticket.device_id,
                  hostname: ticket.hostname,
                  host: ticket.host,
                  port: ticket.port,
                  command: safeBlockedCmd,
                  role: act.role || compiledCmdPolicy?.role || entry.compiledPolicy?.role || '',
                  reason: act.reason,
                  collab: true,
                  at: new Date().toISOString(),
                });
                sendJson(pending.ws, { type: 'output', data: `\r\n\x1b[31m[WebSSH Policy] Command blocked (${act.reason}): ${safeBlockedCmd.slice(0, 120)}\x1b[0m\r\n` });
              } else {
                if (act.type === 'submit' && act.secretSnapshot) {
                  recordSubmittedCommand(act.secretSnapshot, entry.uid, entry.user, true);
                }
                bytesIn += Buffer.byteLength(act.data, 'utf8');
                stream.write(act.data);
              }
            }
            resetIdle();
            return;
          }
          // Do NOT write raw collaborator input to transcript — the remote device's echoed
          // output is already recorded by stream.on('data'), avoiding plaintext password capture.
          bytesIn += Buffer.byteLength(cMsg.data, 'utf8');
          trackUnfilteredInput(sessionSecretState, cMsg.data, (snap) => recordSubmittedCommand(snap, entry.uid, entry.user, true));
          stream.write(cMsg.data);
          resetIdle();
        } else if (cMsg && cMsg.type === 'ping') {
          sendJson(pending.ws, { type: 'pong' });
        }
      });
      const removeCollab = () => {
        if (collaborators.delete(pending.ws)) {
          auditCollab('collab_left', { collab_id: entry.id, collab_user: entry.user, collab_uid: entry.uid, access: entry.access });
          transcript.write(`\n[WebSSH] Collaborator ${entry.user} left\n`);
          notifyCollaborators();
        }
      };
      pending.ws.on('close', removeCollab);
      pending.ws.on('error', removeCollab);
      return;
    }

    if (msg.type === 'collab_revoke' || msg.type === 'collab_revoke_all') {
      const targetId = typeof msg.collab_id === 'string' ? msg.collab_id : '';
      if (msg.type === 'collab_revoke_all') {
        shareRevokedBefore = Math.floor(Date.now() / 1000);
        for (const [reqId, pending] of Array.from(pendingCollabs.entries())) {
          clearTimeout(pending.timer);
          pendingCollabs.delete(reqId);
          sendJson(pending.ws, { type: 'closed', message: 'Pending join request cancelled by session owner.' });
          try { pending.ws.close(); } catch {}
        }
      }
      for (const [cw, info] of Array.from(collaborators.entries())) {
        if (msg.type === 'collab_revoke_all' || info.id === targetId) {
          collaborators.delete(cw);
          auditCollab('collab_revoked', { collab_id: info.id, collab_user: info.user, collab_uid: info.uid, access: info.access });
          sendJson(cw, { type: 'closed', message: 'Access revoked by session owner.' });
          try { cw.close(); } catch {}
        }
      }
      notifyCollaborators();
      return;
    }

    if (msg.type === 'kbd_interactive_cancel') {
      pendingKiFinish = null;
      if (pendingKiTimer) {
        clearTimeout(pendingKiTimer);
        pendingKiTimer = null;
      }
      status = 'cancelled';
      sendJson(ws, { type: 'closed', message: 'Authentication cancelled.' });
      cleanup();
      return;
    }

    if (msg.type === 'kbd_interactive_response' && pendingKiFinish) {
      const fn = pendingKiFinish;
      pendingKiFinish = null;
      if (pendingKiTimer) {
        clearTimeout(pendingKiTimer);
        pendingKiTimer = null;
      }
      startLoginTimer();
      const answers = Array.isArray(msg.responses) ? msg.responses.map((v) => String(v ?? '')) : [];
      fn(answers);
      return;
    }

    if (msg.type === 'input' && stream && typeof msg.data === 'string') {
      if (compiledCmdPolicy) {
        const res = filterPolicyInput(msg.data, ownerPolicyState, compiledCmdPolicy, sessionSecretState);
        if (res.droppedControl && !ownerPolicyState.warnedLineEdit) {
          ownerPolicyState.warnedLineEdit = true;
          sendJson(ws, { type: 'output', data: '\r\n\x1b[33m[WebSSH Policy] Line editing, Tab completion, and history keys are disabled under your role policy.\x1b[0m\r\n' });
        }
        for (const act of res.actions) {
          if (act.type === 'blocked') {
            const safeBlockedCmd = redactCommandText(act.command);
            stream.write('\x15'); // Ctrl-U clears remote line without submitting.
            options.metrics?.incBlockedCommands();
            options.audit?.record({
              event: 'command_blocked',
              session_id: sessionId,
              uid: ticket.uid,
              user: ticket.user,
              ssh_user: sshUser || null,
              device_id: ticket.device_id,
              hostname: ticket.hostname,
              host: ticket.host,
              port: ticket.port,
              command: safeBlockedCmd,
              role: act.role || compiledCmdPolicy.role,
              reason: act.reason,
              at: new Date().toISOString(),
            });
            sendJson(ws, { type: 'output', data: `\r\n\x1b[31m[WebSSH Policy] Command blocked (${act.reason}): ${safeBlockedCmd.slice(0, 120)}\x1b[0m\r\n` });
          } else {
            if (act.type === 'submit' && act.secretSnapshot) {
              recordSubmittedCommand(act.secretSnapshot, ticket.uid, ticket.user, false);
            }
            bytesIn += Buffer.byteLength(act.data, 'utf8');
            stream.write(act.data);
          }
        }
        resetIdle();
      } else {
        bytesIn += Buffer.byteLength(msg.data, 'utf8');
        trackUnfilteredInput(sessionSecretState, msg.data, (snap) => recordSubmittedCommand(snap, ticket.uid, ticket.user, false));
        stream.write(msg.data);
        resetIdle();
      }
    } else if (msg.type === 'resize' && stream) {
      const cols = clampDim(msg.cols, 120, 20, 400);
      const rows = clampDim(msg.rows, 32, 5, 160);
      stream.setWindow(rows, cols, 0, 0);
      if (cols !== currentCols || rows !== currentRows) {
        currentCols = cols;
        currentRows = rows;
        transcript.resize?.(cols, rows);
        for (const w of watchers.keys()) {
          if (w.readyState === 1) sendJson(w, { type: 'resize', cols, rows });
        }
        for (const cw of collaborators.keys()) {
          if (cw.readyState === 1) sendJson(cw, { type: 'resize', cols, rows });
        }
      }
      resetIdle();
    } else if (msg.type === 'ping') {
      sendJson(ws, { type: 'pong' });
    } else if (msg.type === 'sftp_list' || msg.type === 'sftp_download' || msg.type === 'sftp_upload') {
      if (ticket.abilities && ticket.abilities.sftp === false) {
        sendJson(ws, { type: 'sftp_error', message: 'SFTP is disabled for your role (WebSshPolicy: sftp).' });
        return;
      }
      if (msg.type === 'sftp_list') {
      resetIdle();
      const reqPath = typeof msg.path === 'string' && msg.path.trim() !== '' ? msg.path.trim() : '.';
      ensureSftp((err, sftp) => {
        if (closed) return;
        if (err) {
          sendJson(ws, { type: 'sftp_error', message: `SFTP unavailable: ${err.message}` });
          return;
        }
        sftp.realpath(reqPath, (rpErr, absPath) => {
          if (closed) return;
          const targetPath = rpErr ? reqPath : absPath;
          sftp.readdir(targetPath, (rdErr, list) => {
            if (closed) return;
            if (rdErr) {
              sendJson(ws, { type: 'sftp_error', message: `Cannot list ${targetPath}: ${rdErr.message}` });
              return;
            }
            const entries = (list || [])
              .map((item) => ({
                name: item.filename,
                isDir: Boolean(item.longname?.startsWith('d') || (item.attrs && (item.attrs.mode & 0o40000) === 0o40000)),
                size: Number(item.attrs?.size ?? 0),
                mtime: Number(item.attrs?.mtime ?? 0),
              }))
              .sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : (a.isDir ? -1 : 1)));
            sendJson(ws, { type: 'sftp_list', path: targetPath, entries });
            resetIdle();
          });
        });
      });
    } else if (msg.type === 'sftp_download' && typeof msg.path === 'string') {
      const filePath = msg.path.trim();
      const chunks = [];
      let total = 0;
      let aborted = false;
      const finishDownload = (ok, size, errText = null) => {
        if (aborted) return false;
        aborted = true;
        activeSftpTransfers.delete(dlTracker);
        options.audit?.record({
          event: 'sftp_download',
          session_id: sessionId,
          uid: ticket.uid,
          user: ticket.user,
          ssh_user: sshUser || null,
          device_id: ticket.device_id,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          path: filePath,
          size,
          ok,
          ...(errText ? { error: errText } : {}),
          at: new Date().toISOString(),
        });
        return true;
      };
      const dlTracker = {
        interrupt: () => {
          finishDownload(false, total, 'interrupted');
        },
      };
      activeSftpTransfers.add(dlTracker);
      ensureSftp((err, sftp) => {
        if (closed || aborted) {
          activeSftpTransfers.delete(dlTracker);
          return;
        }
        if (err) {
          finishDownload(false, 0, String(err.message || 'sftp_unavailable').slice(0, 200));
          sendJson(ws, { type: 'sftp_error', message: `SFTP unavailable: ${err.message}` });
          return;
        }
        sftp.stat(filePath, (stErr, stats) => {
          if (closed || aborted) return;
          if (stErr) {
            finishDownload(false, 0, String(stErr.message || 'stat_error').slice(0, 200));
            sendJson(ws, { type: 'sftp_error', message: `Cannot stat ${filePath}: ${stErr.message}` });
            return;
          }
          if (stats.size > MAX_SFTP_BYTES) {
            finishDownload(false, Number(stats.size || 0), 'exceeds_limit');
            sendJson(ws, { type: 'sftp_error', message: 'File exceeds 10 MB SFTP download limit.' });
            return;
          }
          const rs = sftp.createReadStream(filePath);
          rs.on('data', (chunk) => {
            if (aborted || closed) {
              try { rs.destroy(); } catch {}
              return;
            }
            total += chunk.length;
            if (total > MAX_SFTP_BYTES) {
              try { rs.destroy(); } catch {}
              finishDownload(false, total, 'exceeds_limit');
              sendJson(ws, { type: 'sftp_error', message: 'File exceeded 10 MB SFTP download limit during transfer.' });
              return;
            }
            chunks.push(chunk);
          });
          rs.on('error', (rErr) => {
            if (aborted || closed) return;
            finishDownload(false, total, String(rErr.message || 'read_error').slice(0, 200));
            sendJson(ws, { type: 'sftp_error', message: `Download failed: ${rErr.message}` });
          });
          rs.on('end', () => {
            if (aborted || closed) return;
            const filename = filePath.split('/').filter(Boolean).pop() || 'download.bin';
            const dataBuf = Buffer.concat(chunks);
            finishDownload(true, dataBuf.length);
            sendJson(ws, {
              type: 'sftp_file',
              path: filePath,
              filename,
              data: dataBuf.toString('base64'),
            });
            resetIdle();
          });
        });
      });
    } else if (msg.type === 'sftp_upload' && typeof msg.path === 'string' && typeof msg.data === 'string') {
      const filePath = msg.path.trim();
      let buf;
      try {
        buf = Buffer.from(msg.data, 'base64');
      } catch {
        sendJson(ws, { type: 'sftp_error', message: 'Invalid upload payload.' });
        return;
      }
      if (buf.length > MAX_SFTP_BYTES) {
        options.audit?.record({
          event: 'sftp_upload',
          session_id: sessionId,
          uid: ticket.uid,
          user: ticket.user,
          ssh_user: sshUser || null,
          device_id: ticket.device_id,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          path: filePath,
          size: buf.length,
          ok: false,
          error: 'exceeds_limit',
          at: new Date().toISOString(),
        });
        sendJson(ws, { type: 'sftp_error', message: 'File exceeds 10 MB SFTP upload limit.' });
        return;
      }
      let uploadDone = false;
      let uploadBytesSent = 0;
      const finishUpload = (ok, size, errText = null) => {
        if (uploadDone) return false;
        uploadDone = true;
        activeSftpTransfers.delete(ulTracker);
        options.audit?.record({
          event: 'sftp_upload',
          session_id: sessionId,
          uid: ticket.uid,
          user: ticket.user,
          ssh_user: sshUser || null,
          device_id: ticket.device_id,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          path: filePath,
          size,
          ok,
          ...(errText ? { error: errText } : {}),
          at: new Date().toISOString(),
        });
        return true;
      };
      const ulTracker = {
        interrupt: () => {
          finishUpload(false, uploadBytesSent, 'interrupted');
        },
      };
      activeSftpTransfers.add(ulTracker);
      ensureSftp((err, sftp) => {
        if (closed || uploadDone) {
          activeSftpTransfers.delete(ulTracker);
          return;
        }
        if (err) {
          finishUpload(false, 0, String(err.message || 'sftp_unavailable').slice(0, 200));
          sendJson(ws, { type: 'sftp_error', message: `SFTP unavailable: ${err.message}` });
          return;
        }
        const wsStream = sftp.createWriteStream(filePath);
        wsStream.on('error', (wErr) => {
          if (uploadDone || closed) return;
          finishUpload(false, uploadBytesSent || buf.length, String(wErr.message || 'write_error').slice(0, 200));
          sendJson(ws, { type: 'sftp_error', message: `Upload failed: ${wErr.message}` });
        });
        wsStream.on('close', () => {
          if (uploadDone || closed) return;
          finishUpload(true, buf.length);
          sendJson(ws, { type: 'sftp_uploaded', path: filePath, size: buf.length });
          resetIdle();
        });
        const CHUNK = 32 * 1024;
        let offset = 0;
        const pumpUpload = () => {
          while (!uploadDone && !closed && offset < buf.length) {
            const slice = buf.subarray(offset, Math.min(buf.length, offset + CHUNK));
            offset += slice.length;
            uploadBytesSent = offset;
            if (!wsStream.write(slice)) {
              wsStream.once('drain', pumpUpload);
              return;
            }
          }
          if (!uploadDone && !closed) wsStream.end();
        };
        pumpUpload();
      });
      }
    }
  });

  ws.on('close', () => {
    if (status === 'connected') status = 'client_closed';
    cleanup();
  });

  ws.on('error', () => {
    if (status === 'connected') status = 'ws_error';
    cleanup();
  });
}

/**
 * Execute a single non-interactive SSH command (used by Bulk Command Runner).
 */
export function execSshCommand(params, options = {}) {
  return new Promise((resolve) => {
    const started = Date.now();
    const timeoutMs = Math.max(3000, Math.min(30000, Number(params.timeoutMs || 15000)));
    let settled = false;
    let ssh = null;
    let jumpSsh = null;
    let timer = null;
    let shellSettleTimer = null;
    let shellExitTimer = null;
    let stdout = '';
    let stderr = '';
    let truncated = false;
    let authenticated = false;
    let authFailed = false;
    let commandSent = false;
    let detectedPrompt = '';
    let targetCooldownHandle = null;
    let jumpCooldownHandle = null;
    const markCommandSent = () => {
      commandSent = true;
      try { params.onCommandSent?.(); } catch {}
    };
    const MAX_OUT = 256 * 1024;
    const jumpScope = params.jump && params.jump.host ? `${params.jump.host}:${Number(params.jump.port || 22)}` : '';

    const finish = (result) => {
      if (settled) return;
      settled = true;
      try { targetCooldownHandle?.release(); } catch {}
      targetCooldownHandle = null;
      try { jumpCooldownHandle?.release(); } catch {}
      jumpCooldownHandle = null;
      if (options.signal && onAbort) {
        try { options.signal.removeEventListener('abort', onAbort); } catch {}
      }
      if (timer) { clearTimeout(timer); timer = null; }
      if (shellSettleTimer) { clearTimeout(shellSettleTimer); shellSettleTimer = null; }
      if (shellExitTimer) { clearTimeout(shellExitTimer); shellExitTimer = null; }
      try { ssh?.end(); ssh?.destroy?.(); } catch {}
      try { jumpSsh?.end(); jumpSsh?.destroy?.(); } catch {}
      const authState = authFailed ? 'failed' : (authenticated ? 'ok' : 'not_attempted');
      resolve({
        authenticated,
        auth_failed: authFailed,
        auth_state: authState,
        ...result,
        command_sent: commandSent,
        detected_prompt: detectedPrompt || null,
        truncated,
        duration_ms: Date.now() - started,
      });
    };

    const onAbort = () => {
      finish({ ok: false, status: 'proxy_shutdown', exit_code: null, stdout, stderr: stderr || 'Proxy shutting down.' });
    };
    if (options.signal) {
      if (options.signal.aborted) {
        onAbort();
        return;
      }
      options.signal.addEventListener('abort', onAbort, { once: true });
    }

    const bulkPolicy = compileCommandPolicy(params.cmd_policy);
    if (bulkPolicy) {
      const verdict = evaluateCommandPolicy(String(params.command || ''), bulkPolicy);
      if (!verdict.allowed) {
        options.metrics?.incBlockedCommands();
        finish({ ok: false, status: 'policy_blocked', exit_code: null, stdout: '', stderr: `Command blocked by policy: ${verdict.reason}` });
        return;
      }
    }

    let hostKeyError = null;
    // Refuse unknown host keys in unattended bulk mode before sending credentials unless
    // explicitly opted in via allowTofu AND global WEBSSH_STRICT_HOSTKEY is disabled.
    const strictBulk = Boolean(options.strictHostKey) || params.allowTofu !== true;
    const makeHostVerifier = (h, p, scope) => (keyMaterial) => {
      if (!options.hostKeys) return true;
      const res = options.hostKeys.verify(h, p, keyMaterial, false, scope, strictBulk);
      if (res.status === 'error') {
        hostKeyError = res.error || 'Host key verification error.';
        return false;
      }
      if (res.status === 'changed') {
        hostKeyError = `Host key changed for ${h}:${p} (previous ${res.previousFingerprint || 'unknown'}, new ${res.fingerprint || 'unknown'}).`;
        return false;
      }
      if (res.status === 'rejected') {
        hostKeyError = res.error || `SSH host key for ${h}:${p} (${res.fingerprint}) was rejected by an administrator.`;
        return false;
      }
      if (res.status === 'unknown') {
        hostKeyError = `Untrusted SSH host key for ${h}:${p} (${res.fingerprint}). Pre-seed or connect interactively first before running Bulk commands.`;
        return false;
      }
      return true;
    };

    let onTimeout = null;
    timer = setTimeout(() => {
      if (onTimeout) {
        onTimeout();
        return;
      }
      finish({ ok: false, status: 'timeout', exit_code: null, stdout, stderr: stderr || 'Command timed out.' });
    }, timeoutMs);

    const username = String(params.username || '').trim();
    const password = String(params.password || '');
    let privateKey = String(params.privateKey || '').trim();
    const passphrase = params.passphrase ? String(params.passphrase) : undefined;
    if (!privateKey && params.sealedKey && params.jti) {
      try {
        privateKey = unsealKey(String(params.sealedKey), options.secret, String(params.jti), options.secretPrevious);
      } catch {
        finish({ ok: false, status: 'missing_credentials', exit_code: null, stdout: '', stderr: 'Failed to decrypt saved SSH key.' });
        return;
      }
    }
    if (!username || (!password && !privateKey)) {
      finish({ ok: false, status: 'missing_credentials', exit_code: null, stdout: '', stderr: 'Missing credentials.' });
      return;
    }

    const bulkTargetCd = options.authCooldown?.begin('target', params.uid, username);
    if (bulkTargetCd && !bulkTargetCd.allowed) {
      options.metrics?.incAuthCooldownBlocks();
      options.audit?.record({
        event: 'auth_cooldown',
        job_id: params.job_id || null,
        scope: 'target',
        uid: Number(params.uid || 0),
        user: String(params.actor || 'internal'),
        ssh_user: username,
        device_id: Number(params.device_id || 0),
        hostname: String(params.hostname || params.host || ''),
        host: String(params.host || ''),
        port: Number(params.port || 22),
        jump_host: jumpScope || null,
        failures: bulkTargetCd.failures,
        retry_after_s: bulkTargetCd.retryAfterS,
        in_flight_limited: Boolean(bulkTargetCd.inFlightLimited),
        at: new Date().toISOString(),
      });
      finish({ ok: false, status: 'auth_cooldown', exit_code: null, stdout: '', stderr: bulkTargetCd.message });
      return;
    }
    targetCooldownHandle = bulkTargetCd?.allowed ? bulkTargetCd : null;

    ssh = new SshClient();
    const cfg = {
      host: params.host,
      port: Number(params.port || 22),
      username,
      readyTimeout: timeoutMs,
      tryKeyboard: !privateKey,
      hostVerifier: makeHostVerifier(params.host, Number(params.port || 22), jumpScope),
    };
    if (privateKey) {
      cfg.privateKey = privateKey;
      if (passphrase) cfg.passphrase = passphrase;
    } else {
      cfg.password = password;
    }
    if (params.legacy && options.allowLegacyCrypto !== false) {
      cfg.algorithms = MODERN_AND_LEGACY_ALGORITHMS;
    }

    const execMode = ['exec', 'shell', 'auto'].includes(String(params.mode || '').toLowerCase())
      ? String(params.mode).toLowerCase()
      : 'exec';
    const bulkInitCmd = typeof params.initCommand === 'string'
      ? params.initCommand.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 128)
      : '';
    const bulkCmd = String(params.command || '');

    const runViaShell = () => {
      ssh.shell({ term: 'vt100', cols: 200, rows: 60 }, (err, sh) => {
        if (err) {
          finish({ ok: false, status: commandSent ? 'error' : 'connect_error', exit_code: null, stdout, stderr: err.message, exec_mode: 'shell' });
          return;
        }
        const dec = new StringDecoder('utf8');
        let phase = 'banner'; // banner -> init -> cmd -> done
        let pagerAdvances = 0;
        let buf = '';
        let bannerText = '';
        detectedPrompt = '';
        const idleNoPromptMs = Math.min(5000, Math.max(3000, Math.floor(timeoutMs * 0.4)));
        const idlePromptMs = 450;

        const appendOut = (text) => {
          if (stdout.length + text.length > MAX_OUT) {
            stdout += text.slice(0, Math.max(0, MAX_OUT - stdout.length));
            truncated = true;
          } else {
            stdout += text;
          }
        };

        const cleanShellOut = () => stdout
          .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
          .replace(/\r/g, '')
          .replace(/--\s*more\s*--|---\(more(?:\s+\d+%)?\)---|->\s*more\s*<-|press any key to continue/gi, '')
          .trim();

        onTimeout = () => {
          if (phase === 'cmd') {
            const tail = dec.end();
            if (tail) appendOut(tail);
            finish({
              ok: false,
              status: 'incomplete',
              exit_code: null,
              stdout: cleanShellOut(),
              stderr: stderr || 'Command timed out before device prompt returned (partial output).',
              exec_mode: 'shell',
              init_command: bulkInitCmd,
            });
            return;
          }
          finish({
            ok: false,
            status: 'timeout',
            exit_code: null,
            stdout: cleanShellOut(),
            stderr: stderr || 'Command timed out.',
            exec_mode: 'shell',
            init_command: bulkInitCmd,
          });
        };

        const finishShellResult = () => {
          const cleaned = cleanShellOut();
          const cliError = detectShellCliError(cleaned, bulkCmd);
          finish({
            ok: !cliError,
            status: cliError ? 'error' : 'unknown',
            exit_code: null,
            stdout: cleaned,
            stderr: cliError ? (stderr || 'Device CLI reported a command error.') : stderr,
            exec_mode: 'shell',
            init_command: bulkInitCmd,
          });
        };

        const advancePhase = () => {
          if (settled) return;
          if (phase === 'banner') {
            if (!detectedPrompt) detectedPrompt = extractShellPrompt(bannerText);
            if (bulkInitCmd) {
              phase = 'init';
              bannerText = '';
              sh.write(`${bulkInitCmd}\n`);
              shellSettleTimer = setTimeout(advancePhase, 700);
            } else {
              phase = 'cmd';
              stdout = '';
              buf = '';
              markCommandSent();
              sh.write(`${bulkCmd}\n`);
              if (!detectedPrompt) {
                shellSettleTimer = setTimeout(advancePhase, idleNoPromptMs);
              }
            }
          } else if (phase === 'init') {
            const p2 = extractShellPrompt(bannerText);
            if (p2) detectedPrompt = p2;
            phase = 'cmd';
            stdout = '';
            buf = '';
            markCommandSent();
            sh.write(`${bulkCmd}\n`);
            if (!detectedPrompt) {
              shellSettleTimer = setTimeout(advancePhase, idleNoPromptMs);
            }
          } else if (phase === 'cmd') {
            phase = 'done';
            try { sh.write('exit\n'); } catch {}
            shellExitTimer = setTimeout(finishShellResult, 150);
          }
        };

        sh.on('data', (chunk) => {
          const text = dec.write(chunk);
          buf = (buf + text).slice(-512);
          if (phase === 'banner' || phase === 'init') {
            bannerText = (bannerText + text).slice(-1024);
            const maybePrompt = extractShellPrompt(bannerText);
            if (maybePrompt) detectedPrompt = maybePrompt;
          }
          if (phase === 'cmd') {
            appendOut(text);
            if (PAGER_RE.test(buf) && pagerAdvances < 120) {
              pagerAdvances += 1;
              buf = '';
              sh.write(' ');
              if (shellSettleTimer) { clearTimeout(shellSettleTimer); shellSettleTimer = null; }
              if (!detectedPrompt) {
                shellSettleTimer = setTimeout(advancePhase, idleNoPromptMs);
              }
              return;
            }
          }
          if (shellSettleTimer) { clearTimeout(shellSettleTimer); shellSettleTimer = null; }
          if (phase === 'cmd') {
            const tailPrompt = extractShellPrompt(buf);
            const hasNewline = stdout.includes('\n');
            if (detectedPrompt) {
              // When a prompt was detected before the command, wait for it to return until overall timeout.
              if (tailPrompt === detectedPrompt) {
                shellSettleTimer = setTimeout(advancePhase, idlePromptMs);
              }
            } else {
              const promptReturned = Boolean(tailPrompt && hasNewline);
              shellSettleTimer = setTimeout(advancePhase, promptReturned ? idlePromptMs : idleNoPromptMs);
            }
          } else {
            shellSettleTimer = setTimeout(advancePhase, 450);
          }
        });

        sh.on('close', () => {
          if (shellSettleTimer) { clearTimeout(shellSettleTimer); shellSettleTimer = null; }
          if (shellExitTimer) { clearTimeout(shellExitTimer); shellExitTimer = null; }
          const tail = dec.end();
          if (phase === 'cmd' && tail) appendOut(tail);
          if (phase !== 'done') {
            const cleaned = stdout
              .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
              .replace(/\r/g, '')
              .replace(/--\s*more\s*--|---\(more(?:\s+\d+%)?\)---|->\s*more\s*<-|press any key to continue/gi, '')
              .trim();
            finish({
              ok: false,
              status: 'disconnected',
              exit_code: null,
              stdout: cleaned,
              stderr: stderr || 'SSH shell closed before command completed.',
              exec_mode: 'shell',
              init_command: bulkInitCmd,
            });
            return;
          }
          finishShellResult();
        });

        // Kick off if device emits no banner at all.
        shellSettleTimer = setTimeout(advancePhase, 800);
      });
    };

    let sshDisconnected = false;
    ssh.on('end', () => { sshDisconnected = true; });
    ssh.on('close', () => {
      sshDisconnected = true;
      const closeFallback = setTimeout(() => {
        if (!settled) {
          finish({ ok: false, status: 'disconnected', exit_code: null, stdout, stderr: stderr || 'SSH connection closed before command completed.', exec_mode: execMode });
        }
      }, 0);
      closeFallback.unref?.();
    });

    ssh.on('keyboard-interactive', (_n, _i, _l, prompts, done) => {
      if (password && isSimplePasswordPrompt(prompts)) {
        done([password]);
      } else {
        authFailed = true;
        done([]);
        finish({ ok: false, status: 'auth_failed', exit_code: null, stdout, stderr: 'Interactive MFA/OTP prompt is not supported in bulk mode.' });
      }
    });
    ssh.on('error', (err) => {
      if (settled) return;
      if (!hostKeyError && err && err.level === 'client-authentication') {
        authFailed = true;
        const cdRes = targetCooldownHandle?.markFailure();
        targetCooldownHandle?.release();
        targetCooldownHandle = null;
        options.metrics?.incAuthFailures();
        options.audit?.record({
          event: 'auth_failed',
          job_id: params.job_id || null,
          scope: 'target',
          uid: Number(params.uid || 0),
          user: String(params.actor || 'internal'),
          ssh_user: username,
          device_id: Number(params.device_id || 0),
          hostname: String(params.hostname || params.host || ''),
          host: String(params.host || ''),
          port: Number(params.port || 22),
          jump_host: jumpScope || null,
          failures: cdRes?.failures || 1,
          cooldown_triggered: Boolean(cdRes?.triggeredCooldown),
          retry_after_s: cdRes?.retryAfterS || 0,
          at: new Date().toISOString(),
        });
      }
      const errStatus = hostKeyError
        ? 'host_key_error'
        : (authFailed ? 'auth_failed' : (authenticated ? 'error' : 'connect_error'));
      finish({ ok: false, status: errStatus, exit_code: null, stdout, stderr: hostKeyError || err.message });
    });
    ssh.on('ready', () => {
      if (settled) return;
      authenticated = true;
      targetCooldownHandle?.markSuccess();
      targetCooldownHandle?.release();
      targetCooldownHandle = null;
      if (execMode === 'shell') {
        runViaShell();
        return;
      }
      markCommandSent();
      ssh.exec(bulkCmd, (err, ch) => {
        if (err) {
          if (execMode === 'auto') {
            runViaShell();
            return;
          }
          finish({ ok: false, status: 'error', exit_code: null, stdout, stderr: err.message, exec_mode: 'exec' });
          return;
        }
        const outDec = new StringDecoder('utf8');
        const errDec = new StringDecoder('utf8');
        let exitCodeSeen = null;
        let exitSignalSeen = null;
        ch.on('exit', (code, signalName) => {
          if (typeof code === 'number') exitCodeSeen = code;
          else if (signalName) exitSignalSeen = String(signalName);
        });
        ch.on('data', (chunk) => {
          const text = outDec.write(chunk);
          if (stdout.length + text.length > MAX_OUT) {
            stdout += text.slice(0, Math.max(0, MAX_OUT - stdout.length));
            truncated = true;
          } else {
            stdout += text;
          }
        });
        ch.stderr?.on('data', (chunk) => {
          const text = errDec.write(chunk);
          if (stderr.length + text.length > MAX_OUT) {
            stderr += text.slice(0, Math.max(0, MAX_OUT - stderr.length));
            truncated = true;
          } else {
            stderr += text;
          }
        });
        ch.on('close', (code, signalName) => {
          stdout += outDec.end();
          stderr += errDec.end();
          if (execMode === 'auto' && PAGER_RE.test(stdout) && isReadOnlyCommand(bulkCmd)) {
            stdout = '';
            stderr = '';
            runViaShell();
            return;
          }
          const finalCode = typeof code === 'number' ? code : exitCodeSeen;
          const finalSignal = signalName ? String(signalName) : exitSignalSeen;
          if (typeof finalCode === 'number') {
            finish({
              ok: finalCode === 0,
              status: finalCode === 0 ? 'ok' : 'error',
              exit_code: finalCode,
              stdout,
              stderr,
              exec_mode: 'exec',
            });
            return;
          }
          if (finalSignal) {
            finish({
              ok: false,
              status: 'signal',
              exit_code: null,
              stdout,
              stderr: stderr || `Remote command terminated by signal ${finalSignal}.`,
              exec_mode: 'exec',
            });
            return;
          }
          if (sshDisconnected || Boolean(ssh?._sock?.destroyed)) {
            finish({
              ok: false,
              status: 'disconnected',
              exit_code: null,
              stdout,
              stderr: stderr || 'SSH connection closed before command completed.',
              exec_mode: 'exec',
            });
            return;
          }
          finish({
            ok: true,
            status: 'unknown',
            exit_code: null,
            stdout,
            stderr,
            exec_mode: 'exec',
          });
        });
      });
    });

    if (params.jump && params.jump.host) {
      if (params.brokered && params.jump.scope === 'user') {
        finish({ ok: false, status: 'connect_error', exit_code: null, stdout: '', stderr: 'Personal jump hosts cannot be used with brokered credentials.' });
        return;
      }
      const jAuth = params.jumpAuth || {};
      const reuse = !params.brokered && jAuth.sameAsTarget !== false;
      const jUser = reuse ? username : String(jAuth.username || '').trim();
      const jPass = reuse ? password : String(jAuth.password || '');
      let jKey = reuse ? privateKey : String(jAuth.privateKey || '').trim();
      const jPassphrase = reuse ? passphrase : (jAuth.passphrase ? String(jAuth.passphrase) : undefined);
      if (params.brokered && !jUser) {
        finish({ ok: false, status: 'missing_credentials', exit_code: null, stdout: '', stderr: 'Separate jump host credentials are required when using brokered credentials.' });
        return;
      }
      if (!jKey && jAuth.sealedKey && params.jti) {
        try {
          jKey = unsealKey(String(jAuth.sealedKey), options.secret, String(params.jti), options.secretPrevious);
        } catch {
          finish({ ok: false, status: 'missing_credentials', exit_code: null, stdout: '', stderr: 'Failed to decrypt saved jump key.' });
          return;
        }
      }
      if (jUser) {
        const bulkJumpCd = options.authCooldown?.begin('jump', params.uid, jUser);
        if (bulkJumpCd && !bulkJumpCd.allowed) {
          options.metrics?.incAuthCooldownBlocks();
          options.audit?.record({
            event: 'auth_cooldown',
            job_id: params.job_id || null,
            scope: 'jump',
            uid: Number(params.uid || 0),
            user: String(params.actor || 'internal'),
            ssh_user: jUser,
            device_id: Number(params.device_id || 0),
            hostname: String(params.hostname || params.host || ''),
            host: String(params.jump.host || ''),
            port: Number(params.jump.port || 22),
            jump_host: jumpScope || null,
            failures: bulkJumpCd.failures,
            retry_after_s: bulkJumpCd.retryAfterS,
            in_flight_limited: Boolean(bulkJumpCd.inFlightLimited),
            at: new Date().toISOString(),
          });
          finish({ ok: false, status: 'auth_cooldown', exit_code: null, stdout: '', stderr: bulkJumpCd.message });
          return;
        }
        jumpCooldownHandle = bulkJumpCd?.allowed ? bulkJumpCd : null;
      }
      jumpSsh = new SshClient();
      const jCfg = {
        host: params.jump.host,
        port: Number(params.jump.port || 22),
        username: jUser,
        readyTimeout: timeoutMs,
        tryKeyboard: !jKey,
        hostVerifier: makeHostVerifier(params.jump.host, Number(params.jump.port || 22), 'jump'),
      };
      if (jKey) {
        jCfg.privateKey = jKey;
        if (jPassphrase) jCfg.passphrase = jPassphrase;
      } else {
        jCfg.password = jPass;
      }
      if (params.legacy && options.allowLegacyCrypto !== false) {
        jCfg.algorithms = MODERN_AND_LEGACY_ALGORITHMS;
      }
      jumpSsh.on('keyboard-interactive', (_n, _i, _l, prompts, done) => {
        if (jPass && isSimplePasswordPrompt(prompts)) {
          done([jPass]);
        } else {
          authFailed = true;
          done([]);
          finish({ ok: false, status: 'auth_failed', exit_code: null, stdout, stderr: 'Jump host interactive MFA/OTP prompt is not supported in bulk mode.' });
        }
      });
      jumpSsh.on('error', (err) => {
        if (settled) return;
        if (!hostKeyError && err && err.level === 'client-authentication') {
          authFailed = true;
          const cdRes = jumpCooldownHandle?.markFailure();
          jumpCooldownHandle?.release();
          jumpCooldownHandle = null;
          options.metrics?.incAuthFailures();
          options.audit?.record({
            event: 'auth_failed',
            job_id: params.job_id || null,
            scope: 'jump',
            uid: Number(params.uid || 0),
            user: String(params.actor || 'internal'),
            ssh_user: jUser,
            device_id: Number(params.device_id || 0),
            hostname: String(params.hostname || params.host || ''),
            host: String(params.jump.host || ''),
            port: Number(params.jump.port || 22),
            jump_host: jumpScope || null,
            failures: cdRes?.failures || 1,
            cooldown_triggered: Boolean(cdRes?.triggeredCooldown),
            retry_after_s: cdRes?.retryAfterS || 0,
            at: new Date().toISOString(),
          });
        }
        const jStatus = hostKeyError ? 'host_key_error' : (authFailed ? 'auth_failed' : 'connect_error');
        finish({ ok: false, status: jStatus, exit_code: null, stdout, stderr: `Jump error: ${hostKeyError || err.message}` });
      });
      jumpSsh.on('ready', () => {
        if (settled) return;
        jumpCooldownHandle?.markSuccess();
        jumpCooldownHandle?.release();
        jumpCooldownHandle = null;
        jumpSsh.forwardOut('127.0.0.1', 0, params.host, Number(params.port || 22), (fErr, chan) => {
          if (settled) {
            try { chan?.end(); } catch {}
            return;
          }
          if (fErr) {
            finish({ ok: false, status: 'connect_error', exit_code: null, stdout, stderr: `Jump tunnel failed: ${fErr.message}` });
            return;
          }
          const tunneled = { ...cfg, sock: chan };
          delete tunneled.host;
          delete tunneled.port;
          try {
            ssh.connect(tunneled);
          } catch (e) {
            try { chan?.end(); } catch {}
            finish({ ok: false, status: 'connect_error', exit_code: null, stdout, stderr: `Target connection error: ${e.message}` });
          }
        });
      });
      try { jumpSsh.connect(jCfg); } catch (e) { finish({ ok: false, status: 'connect_error', exit_code: null, stdout, stderr: e.message }); }
    } else {
      try { ssh.connect(cfg); } catch (e) { finish({ ok: false, status: 'connect_error', exit_code: null, stdout, stderr: e.message }); }
    }
  });
}

/**
 * Scan SSH server host key fingerprints directly from the proxy (Issue #21).
 * Connects directly or through a jump host and probes ed25519, ecdsa, and rsa.
 */
export async function scanHostKeys(params, options = {}) {
  const host = String(params.host || '').trim();
  const port = Math.max(1, Math.min(65535, Number(params.port || 22)));
  const timeoutMs = Math.max(2000, Math.min(10000, Number(params.timeoutMs || 5000)));
  const keyGroups = [
    ['ssh-ed25519'],
    ['ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'],
    params.legacy && options.allowLegacyCrypto !== false
      ? ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ssh-dss']
      : ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa'],
  ];

  const probeOnce = (serverHostKey, sockFactory) => new Promise((resolve) => {
    let done = false;
    let captured = null;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(t);
      try { client.end(); client.destroy?.(); } catch {}
      resolve(captured);
    };
    const client = new SshClient();
    const t = setTimeout(finish, timeoutMs);
    client.on('error', finish);
    client.on('close', finish);
    const baseCfg = {
      username: 'webssh-hostkey-scan',
      password: '',
      readyTimeout: timeoutMs,
      algorithms: {
        ...(params.legacy && options.allowLegacyCrypto !== false ? MODERN_AND_LEGACY_ALGORITHMS : {}),
        serverHostKey,
      },
      hostVerifier: (keyMaterial) => {
        captured = HostKeyStore.fingerprint(keyMaterial);
        finish();
        return false;
      },
    };
    if (sockFactory) {
      sockFactory((err, sock) => {
        if (err || !sock) return finish();
        try { client.connect({ ...baseCfg, sock }); } catch { finish(); }
      });
    } else {
      try { client.connect({ ...baseCfg, host, port }); } catch { finish(); }
    }
  });

  const fingerprints = [];
  if (params.jump && params.jump.host) {
    const jAuth = params.jumpAuth || {};
    const jUser = String(jAuth.username || '').trim();
    const jPass = String(jAuth.password || '');
    const jKey = String(jAuth.privateKey || '').trim();
    if (!jUser || (!jPass && !jKey)) {
      throw new Error('Jump host credentials are required to scan through a jump host.');
    }
    const jumpClient = new SshClient();
    let jumpHostKeyErr = null;
    await new Promise((resolve, reject) => {
      const jt = setTimeout(() => { try { jumpClient.end(); jumpClient.destroy?.(); } catch {} reject(new Error('Jump host connection timed out.')); }, timeoutMs);
      jumpClient.once('ready', () => { clearTimeout(jt); resolve(); });
      jumpClient.once('error', (err) => { clearTimeout(jt); reject(new Error(`Jump host error: ${jumpHostKeyErr || err.message}`)); });
      const jCfg = {
        host: String(params.jump.host),
        port: Math.max(1, Math.min(65535, Number(params.jump.port || 22))),
        username: jUser,
        readyTimeout: timeoutMs,
        tryKeyboard: !jKey,
        hostVerifier: (keyMaterial) => {
          if (!options.hostKeys) return true;
          const strict = Boolean(options.strictHostKey);
          const r = options.hostKeys.verify(params.jump.host, Number(params.jump.port || 22), keyMaterial, false, 'jump', strict);
          if (r.status === 'unknown' || r.status === 'changed' || r.status === 'error' || r.status === 'rejected') {
            jumpHostKeyErr = r.error || `Jump host key rejected (${r.status}) for ${params.jump.host}:${Number(params.jump.port || 22)}`;
            return false;
          }
          return true;
        },
      };
      if (jKey) jCfg.privateKey = jKey;
      else jCfg.password = jPass;
      if (params.legacy && options.allowLegacyCrypto !== false) jCfg.algorithms = MODERN_AND_LEGACY_ALGORITHMS;
      jumpClient.on('keyboard-interactive', (_n, _i, _l, prompts, done) => {
        if (jPass && isSimplePasswordPrompt(prompts)) done([jPass]);
        else done([]);
      });
      try { jumpClient.connect(jCfg); } catch (e) { clearTimeout(jt); reject(e); }
    });
    try {
      for (const group of keyGroups) {
        const fp = await probeOnce(group, (cb) => jumpClient.forwardOut('127.0.0.1', 0, host, port, cb));
        if (fp && !fingerprints.includes(fp)) fingerprints.push(fp);
      }
    } finally {
      try { jumpClient.end(); jumpClient.destroy?.(); } catch {}
    }
  } else {
    for (const group of keyGroups) {
      const fp = await probeOnce(group, null);
      if (fp && !fingerprints.includes(fp)) fingerprints.push(fp);
    }
  }

  return fingerprints;
}
