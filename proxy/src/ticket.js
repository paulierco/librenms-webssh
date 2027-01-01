import crypto from 'node:crypto';
import net from 'node:net';

/**
 * Verify a short-lived HMAC-SHA256 signed ticket minted by LibreNMS.
 * Format: base64url(jsonPayload).base64url(hmacSha256)
 */
export function signTicket(payload, secret) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

/**
 * Unseal an AES-256-GCM key envelope created by PHP KeyVault::sealForProxy().
 * Bound strictly to the ticket's single-use jti via AAD.
 */
export function unsealKey(sealedBlob, secret, jti, previousSecret = '') {
  if (typeof sealedBlob !== 'string' || typeof secret !== 'string' || secret.length < 32 || !jti) {
    throw new Error('Invalid sealed key envelope');
  }
  const parts = sealedBlob.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error('Malformed sealed key envelope');
  }
  const iv = Buffer.from(parts[0], 'base64url');
  const tag = Buffer.from(parts[1], 'base64url');
  const ciphertext = Buffer.from(parts[2], 'base64url');
  if (iv.length !== 12 || tag.length !== 16 || ciphertext.length === 0) {
    throw new Error('Invalid sealed key parameters');
  }
  const tryDecrypt = (sec) => {
    const key = crypto.createHmac('sha256', sec).update('webssh-sealed-key-v1').digest();
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(Buffer.from(String(jti), 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  };
  try {
    return tryDecrypt(secret);
  } catch (err) {
    const prev = typeof previousSecret === 'string' ? previousSecret : '';
    if (prev.length >= 32 && prev !== secret) {
      return tryDecrypt(prev);
    }
    throw err;
  }
}

export class ReplayGuard {
  constructor() {
    /** @type {Map<string, number>} */
    this.seen = new Map();
  }

  /** Returns true if jti has NOT been seen before, and records it until exp. */
  consume(jti, exp, nowSec) {
    this.prune(nowSec);
    if (this.seen.has(jti)) {
      return false;
    }
    this.seen.set(jti, exp + 60);
    return true;
  }

  prune(nowSec) {
    if (this.seen.size < 256) return;
    for (const [key, expiresAt] of this.seen.entries()) {
      if (expiresAt <= nowSec) {
        this.seen.delete(key);
      }
    }
  }
}

export function isValidTargetHost(host) {
  if (typeof host !== 'string' || host.length === 0 || host.length > 253) {
    return false;
  }
  if (net.isIP(host) !== 0) {
    return true;
  }
  return /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i.test(host);
}

export function verifyTicket(token, secret, replayGuard, nowSec = Math.floor(Date.now() / 1000), opts = {}) {
  if (typeof secret !== 'string' || secret.length < 32) {
    throw new Error('Proxy secret not configured');
  }
  if (typeof token !== 'string' || token.length < 20 || token.length > 4096) {
    throw new Error('Malformed ticket');
  }
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new Error('Malformed ticket');
  }
  const [encoded, sig] = parts;
  let provided;
  try {
    provided = Buffer.from(sig, 'base64url');
  } catch {
    throw new Error('Invalid ticket signature');
  }
  const expected = crypto.createHmac('sha256', secret).update(encoded).digest();
  let sigOk = provided.length === expected.length && crypto.timingSafeEqual(provided, expected);
  const prevSecret = typeof opts.previousSecret === 'string' ? opts.previousSecret : '';
  if (!sigOk && prevSecret.length >= 32 && prevSecret !== secret) {
    const prevExpected = crypto.createHmac('sha256', prevSecret).update(encoded).digest();
    sigOk = provided.length === prevExpected.length && crypto.timingSafeEqual(provided, prevExpected);
  }
  if (!sigOk) {
    throw new Error('Invalid ticket signature');
  }

  let payload;
  try {
    payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Invalid ticket payload');
  }

  if (!payload || typeof payload !== 'object') {
    throw new Error('Invalid ticket payload');
  }
  const exp = Number(payload.exp);
  const iat = Number(payload.iat ?? 0);
  if (!Number.isFinite(exp) || exp <= nowSec || (iat > 0 && iat > nowSec + 30)) {
    throw new Error('Ticket expired');
  }
  const minIatSec = Number(opts.minIatSec ?? 0);
  if (minIatSec > 0 && (!Number.isFinite(iat) || iat <= 0 || iat < minIatSec)) {
    throw new Error('Ticket issued before proxy startup');
  }
  const typ = typeof payload.typ === 'string' ? payload.typ : '';
  if (typ === 'share_invite' || payload.mode === 'share_invite') {
    throw new Error('Share invite tokens cannot be used directly on WebSocket');
  }
  if (!['ssh', 'watch', 'collab'].includes(typ)) {
    throw new Error('Missing or invalid ticket type');
  }
  if (payload.mode === 'collab' || typ === 'collab') {
    if (typ !== 'collab') {
      throw new Error('Ticket type mismatch');
    }
    const collabSessionId = typeof payload.collab_session_id === 'string' ? payload.collab_session_id.trim() : '';
    if (!/^[a-f0-9-]{16,64}$/i.test(collabSessionId)) {
      throw new Error('Invalid collab session id');
    }
    if (typeof payload.jti !== 'string' || payload.jti.length < 8 || payload.jti.length > 128) {
      throw new Error('Missing ticket nonce');
    }
    if (typeof payload.user !== 'string' || payload.user.trim() === '') {
      throw new Error('Missing user');
    }
    if (replayGuard && !replayGuard.consume(payload.jti, exp, nowSec)) {
      throw new Error('Ticket already used');
    }
    let collabCmdPolicy = null;
    if (payload.cmd_policy !== undefined && payload.cmd_policy !== null) {
      if (typeof payload.cmd_policy !== 'object' || Array.isArray(payload.cmd_policy) || payload.cmd_policy.invalid) {
        throw new Error('Invalid command policy');
      }
      const allow = payload.cmd_policy.allow === undefined ? '' : payload.cmd_policy.allow;
      const deny = payload.cmd_policy.deny === undefined ? '' : payload.cmd_policy.deny;
      if (typeof allow !== 'string' || allow.length > 256 || typeof deny !== 'string' || deny.length > 256) {
        throw new Error('Invalid command policy');
      }
      try {
        if (allow.trim()) new RegExp(allow, 'i');
        if (deny.trim()) new RegExp(deny, 'i');
      } catch {
        throw new Error('Invalid command policy');
      }
      if (allow.trim() || deny.trim()) {
        collabCmdPolicy = {
          role: String(payload.cmd_policy.role || '').slice(0, 64),
          allow,
          deny,
        };
      }
    }
    return {
      typ: 'collab',
      mode: 'collab',
      jti: payload.jti,
      uid: Number(payload.uid ?? 0),
      user: String(payload.user).slice(0, 128),
      collab_session_id: collabSessionId,
      access: payload.access === 'rw' ? 'rw' : 'ro',
      invite_iat: Number(payload.invite_iat ?? payload.iat ?? 0),
      cmd_policy: collabCmdPolicy,
      exp,
    };
  }

  if (payload.mode === 'watch' || typ === 'watch') {
    if (typ !== 'watch') {
      throw new Error('Ticket type mismatch');
    }
    const watchSessionId = typeof payload.watch_session_id === 'string' ? payload.watch_session_id.trim() : '';
    if (!/^[a-f0-9-]{16,64}$/i.test(watchSessionId)) {
      throw new Error('Invalid watch session id');
    }
    if (typeof payload.jti !== 'string' || payload.jti.length < 8 || payload.jti.length > 128) {
      throw new Error('Missing ticket nonce');
    }
    if (typeof payload.user !== 'string' || payload.user.trim() === '') {
      throw new Error('Missing user');
    }
    if (replayGuard && !replayGuard.consume(payload.jti, exp, nowSec)) {
      throw new Error('Ticket already used');
    }
    return {
      typ: 'watch',
      mode: 'watch',
      jti: payload.jti,
      uid: Number(payload.uid ?? 0),
      user: String(payload.user).slice(0, 128),
      watch_session_id: watchSessionId,
      exp,
    };
  }

  if (payload.mode !== undefined && payload.mode !== 'ssh') {
    throw new Error('Ticket mode mismatch');
  }
  const port = Number(payload.port ?? 22);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid target port');
  }
  if (!isValidTargetHost(payload.host)) {
    throw new Error('Invalid target host');
  }
  if (typeof payload.jti !== 'string' || payload.jti.length < 8 || payload.jti.length > 128) {
    throw new Error('Missing ticket nonce');
  }
  if (typeof payload.user !== 'string' || payload.user.trim() === '') {
    throw new Error('Missing user');
  }
  if (replayGuard && !replayGuard.consume(payload.jti, exp, nowSec)) {
    throw new Error('Ticket already used');
  }

  let jump = null;
  if (payload.jump && typeof payload.jump === 'object') {
    const jPort = Number(payload.jump.port ?? 22);
    if (!isValidTargetHost(payload.jump.host) || !Number.isInteger(jPort) || jPort < 1 || jPort > 65535) {
      throw new Error('Invalid jump host');
    }
    jump = {
      host: payload.jump.host,
      display_host: typeof payload.jump.display_host === 'string' && payload.jump.display_host.trim()
        ? payload.jump.display_host.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 253)
        : undefined,
      port: jPort,
      scope: payload.jump.scope === 'global' ? 'global' : (payload.jump.scope === 'user' ? 'user' : ''),
    };
  }

  const reason = typeof payload.reason === 'string'
    ? payload.reason.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 120)
    : '';

  const initCommand = typeof payload.init_command === 'string'
    ? payload.init_command.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 128)
    : '';

  let cmdPolicy = null;
  if (payload.cmd_policy !== undefined && payload.cmd_policy !== null) {
    if (typeof payload.cmd_policy !== 'object' || Array.isArray(payload.cmd_policy) || payload.cmd_policy.invalid) {
      throw new Error('Invalid command policy');
    }
    const allow = payload.cmd_policy.allow === undefined ? '' : payload.cmd_policy.allow;
    const deny = payload.cmd_policy.deny === undefined ? '' : payload.cmd_policy.deny;
    if (typeof allow !== 'string' || allow.length > 256 || typeof deny !== 'string' || deny.length > 256) {
      throw new Error('Invalid command policy');
    }
    if (allow || deny) {
      cmdPolicy = {
        role: String(payload.cmd_policy.role || '').slice(0, 64),
        allow,
        deny,
      };
    }
  }

  const abilities = (payload.abilities && typeof payload.abilities === 'object')
    ? {
        sftp: !cmdPolicy && payload.abilities.sftp !== false,
        share_ro: payload.abilities.share_ro !== false,
        share_rw: Boolean(payload.abilities.share_rw),
        trust_hostkey: Boolean(payload.abilities.trust_hostkey),
      }
    : (cmdPolicy ? { sftp: false, share_ro: true, share_rw: false, trust_hostkey: false } : null);

  const brokerUser = typeof payload.broker_username === 'string'
    ? payload.broker_username.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 128)
    : '';
  const approvalId = typeof payload.approval_id === 'string' && /^[a-f0-9]{16,64}$/i.test(payload.approval_id.trim())
    ? payload.approval_id.trim()
    : '';
  const approver = typeof payload.approver === 'string'
    ? payload.approver.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 128)
    : '';
  // Optional claim: undefined -> null (proxy uses env setting); non-boolean -> true (fail closed).
  const redact = payload.redact === undefined
    ? null
    : (typeof payload.redact === 'boolean' ? payload.redact : true);

  return {
    typ: 'ssh',
    jti: payload.jti,
    uid: Number(payload.uid ?? 0),
    user: String(payload.user).slice(0, 128),
    device_id: Number(payload.device_id ?? 0),
    hostname: String(payload.hostname ?? payload.host).slice(0, 255),
    host: payload.host,
    port,
    legacy: Boolean(payload.legacy),
    jump,
    reason,
    init_command: initCommand,
    ad_hoc: Boolean(payload.ad_hoc),
    allow_trust_new_hostkey: Boolean(payload.allow_trust_new_hostkey),
    abilities,
    cmd_policy: cmdPolicy,
    cred_ref: typeof payload.cred_ref === 'string' ? payload.cred_ref.slice(0, 128) : '',
    brokered: Boolean(payload.brokered || payload.cred_ref),
    broker_username: brokerUser,
    break_glass: Boolean(payload.break_glass),
    approval_id: approvalId,
    approver,
    redact,
    exp,
  };
}
