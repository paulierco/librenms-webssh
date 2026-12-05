import crypto from 'node:crypto';
import { Client as SshClient } from 'ssh2';
import { unsealKey } from './ticket.js';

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
  ],
  cipher: [
    'aes128-gcm@openssh.com',
    'aes256-gcm@openssh.com',
    'aes128-ctr',
    'aes192-ctr',
    'aes256-ctr',
    'aes128-cbc',
    'aes256-cbc',
    '3des-cbc',
  ],
  hmac: [
    'hmac-sha2-256-etm@openssh.com',
    'hmac-sha2-512-etm@openssh.com',
    'hmac-sha2-256',
    'hmac-sha2-512',
    'hmac-sha1',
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
 * Bridge one authenticated WebSocket connection to an SSH PTY session.
 */
export function attachSshBridge(ws, ticket, options) {
  const sessionId = crypto.randomUUID();
  const startedMs = Date.now();
  const startedAt = new Date(startedMs).toISOString();
  const idleTimeoutMs = Math.max(60, Number(options.idleTimeoutSeconds || 900)) * 1000;
  const connectTimeoutMs = Math.max(3, Number(options.connectTimeoutSeconds || 15)) * 1000;

  let ssh = null;
  let jumpSsh = null;
  let stream = null;
  let authenticated = false;
  let closed = false;
  let authMethod = 'none';
  let sshUser = '';
  let status = 'disconnected';
  let bytesIn = 0;
  let bytesOut = 0;
  let idleTimer = null;
  let transcript = { write() {}, close() {}, recorded: false };
  const jumpHostLabel = ticket.jump ? `${ticket.jump.host}:${ticket.jump.port}` : null;

  const resetIdle = () => {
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

  const cleanup = () => {
    if (closed) return;
    closed = true;
    clearTimeout(authTimer);
    if (idleTimer) clearTimeout(idleTimer);
    try { stream?.end(); } catch {}
    try { ssh?.end(); } catch {}
    try { jumpSsh?.end(); } catch {}
    try { transcript.close(); } catch {}
    try {
      if (ws.readyState === 0 || ws.readyState === 1) {
        ws.close();
      }
    } catch {}
    const endedMs = Date.now();
    options.audit?.record({
      session_id: sessionId,
      uid: ticket.uid,
      user: ticket.user,
      ssh_user: sshUser || null,
      device_id: ticket.device_id,
      hostname: ticket.hostname,
      host: ticket.host,
      port: ticket.port,
      jump_host: jumpHostLabel,
      auth_method: authMethod,
      status,
      started_at: startedAt,
      ended_at: new Date(endedMs).toISOString(),
      duration_s: Math.max(0, Math.round((endedMs - startedMs) / 1000)),
      bytes_in: bytesIn,
      bytes_out: bytesOut,
      has_transcript: transcript.recorded,
    });
  };

  sendJson(ws, { type: 'ready', session_id: sessionId, host: ticket.host, port: ticket.port });

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(typeof raw === 'string' ? raw : raw.toString('utf8'));
    } catch {
      return;
    }
    if (!msg || typeof msg !== 'object') return;

    if (!authenticated) {
      if (msg.type !== 'auth') return;
      const username = typeof msg.username === 'string' ? msg.username.trim() : '';
      if (!username || username.length > 128 || /[\x00-\x1f\x7f]/.test(username)) {
        sendJson(ws, { type: 'error', message: 'Invalid SSH username.' });
        return;
      }
      const password = typeof msg.password === 'string' ? msg.password : '';
      let privateKey = typeof msg.privateKey === 'string' ? msg.privateKey.trim() : '';
      const sealedKey = typeof msg.sealedKey === 'string' ? msg.sealedKey.trim() : '';
      const passphrase = typeof msg.passphrase === 'string' ? msg.passphrase : undefined;
      if (!privateKey && sealedKey) {
        try {
          privateKey = unsealKey(sealedKey, options.secret, ticket.jti);
        } catch {
          sendJson(ws, { type: 'error', message: 'Saved SSH key could not be decrypted for this session.' });
          return;
        }
      }
      if (!password && !privateKey) {
        sendJson(ws, { type: 'error', message: 'Enter a password or SSH private key.' });
        return;
      }
      authenticated = true;
      clearTimeout(authTimer);
      sshUser = username;
      authMethod = sealedKey ? 'saved_key' : (privateKey ? 'key' : 'password');

      const cols = clampDim(msg.cols, 120, 20, 400);
      const rows = clampDim(msg.rows, 32, 5, 160);

      ssh = new SshClient();
      const connectCfg = {
        host: ticket.host,
        port: ticket.port,
        username,
        readyTimeout: connectTimeoutMs,
        keepaliveInterval: 15000,
        keepaliveCountMax: 3,
        tryKeyboard: !privateKey,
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

      ssh.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => {
        // Answer standard switch RADIUS/TACACS+/PAM password prompts automatically.
        finish(prompts.map(() => password));
      });

      ssh.on('ready', () => {
        status = 'connected';
        transcript = options.audit?.createTranscript(sessionId, {
          user: ticket.user,
          hostname: ticket.hostname,
          host: ticket.host,
          port: ticket.port,
          jump_host: jumpHostLabel,
          started_at: startedAt,
        }) || transcript;

        ssh.shell({ term: 'xterm-256color', cols, rows }, (err, sh) => {
          if (err) {
            status = 'shell_error';
            sendJson(ws, { type: 'error', message: `SSH shell failed: ${err.message}` });
            cleanup();
            return;
          }
          stream = sh;
          resetIdle();
          sendJson(ws, { type: 'connected', session_id: sessionId });

          stream.on('data', (chunk) => {
            const str = chunk.toString('utf8');
            bytesOut += chunk.length;
            transcript.write(str);
            sendJson(ws, { type: 'output', data: str });
            resetIdle();
          });
          stream.stderr?.on('data', (chunk) => {
            const str = chunk.toString('utf8');
            bytesOut += chunk.length;
            transcript.write(str);
            sendJson(ws, { type: 'output', data: str });
          });
          stream.on('close', () => {
            status = 'closed';
            sendJson(ws, { type: 'closed', message: 'Remote SSH session closed.' });
            cleanup();
          });
        });
      });

      ssh.on('error', (err) => {
        status = 'ssh_error';
        sendJson(ws, { type: 'error', message: `SSH error: ${err.message}` });
        cleanup();
      });

      ssh.on('end', () => {
        if (status === 'connected') status = 'closed';
        cleanup();
      });

      if (ticket.jump) {
        const jAuth = (msg.jumpAuth && typeof msg.jumpAuth === 'object') ? msg.jumpAuth : {};
        const reuse = jAuth.sameAsTarget !== false;
        const jUser = reuse ? username : (typeof jAuth.username === 'string' ? jAuth.username.trim() : '');
        const jPass = reuse ? password : (typeof jAuth.password === 'string' ? jAuth.password : '');
        let jKey = reuse ? privateKey : (typeof jAuth.privateKey === 'string' ? jAuth.privateKey.trim() : '');
        const jSealed = reuse ? '' : (typeof jAuth.sealedKey === 'string' ? jAuth.sealedKey.trim() : '');
        const jPassphrase = reuse ? passphrase : (typeof jAuth.passphrase === 'string' ? jAuth.passphrase : undefined);

        if (!jKey && jSealed) {
          try {
            jKey = unsealKey(jSealed, options.secret, ticket.jti);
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
          readyTimeout: connectTimeoutMs,
          keepaliveInterval: 15000,
          keepaliveCountMax: 3,
          tryKeyboard: !jKey,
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

        jumpSsh.on('keyboard-interactive', (_n, _i, _l, prompts, finish) => {
          finish(prompts.map(() => jPass));
        });
        jumpSsh.on('ready', () => {
          jumpSsh.forwardOut('127.0.0.1', 0, ticket.host, ticket.port, (err, channel) => {
            if (err) {
              status = 'jump_error';
              sendJson(ws, { type: 'error', message: `Jump host tunnel failed: ${err.message}` });
              cleanup();
              return;
            }
            const tunneledCfg = { ...connectCfg, sock: channel };
            delete tunneledCfg.host;
            delete tunneledCfg.port;
            try {
              ssh.connect(tunneledCfg);
            } catch (e) {
              status = 'ssh_error';
              sendJson(ws, { type: 'error', message: `Target connection error: ${e.message}` });
              cleanup();
            }
          });
        });
        jumpSsh.on('error', (err) => {
          status = 'jump_error';
          sendJson(ws, { type: 'error', message: `Jump host error: ${err.message}` });
          cleanup();
        });
        try {
          jumpSsh.connect(jumpCfg);
        } catch (err) {
          status = 'jump_error';
          sendJson(ws, { type: 'error', message: `Jump host error: ${err.message}` });
          cleanup();
        }
      } else {
        try {
          ssh.connect(connectCfg);
        } catch (err) {
          status = 'ssh_error';
          sendJson(ws, { type: 'error', message: `Connection error: ${err.message}` });
          cleanup();
        }
      }
      return;
    }

    if (msg.type === 'input' && stream && typeof msg.data === 'string') {
      bytesIn += Buffer.byteLength(msg.data, 'utf8');
      stream.write(msg.data);
      resetIdle();
    } else if (msg.type === 'resize' && stream) {
      const cols = clampDim(msg.cols, 120, 20, 400);
      const rows = clampDim(msg.rows, 32, 5, 160);
      stream.setWindow(rows, cols, 0, 0);
    } else if (msg.type === 'ping') {
      sendJson(ws, { type: 'pong' });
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
