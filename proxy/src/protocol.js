/**
 * Single source of truth for the WebSocket protocol between librenms-webssh-proxy
 * and the LibreNMS frontend views (Issue #5).
 *
 * Used by proxy/test/proxy.test.js to enforce bidirectional contract checks:
 * - Every message type emitted by proxy/src/* must be listed in SERVER_TO_CLIENT.
 * - Every msg.type handled in Blade views must be listed in SERVER_TO_CLIENT.
 * - Every message marked shared: true must be handled in both device tab and workspace views.
 */
export const SERVER_TO_CLIENT = {
  ready: { shared: true, fields: ['session_id', 'host', 'port'] },
  connected: { shared: true, fields: ['session_id'] },
  output: { shared: true, fields: ['data'] },
  closed: { shared: true, fields: ['message'] },
  error: { shared: true, fields: ['message', 'hint'] },
  hostkey: { shared: true, fields: ['status', 'scope', 'fingerprint', 'previousFingerprint', 'persisted', 'error'], statuses: ['tofu', 'verified', 'changed', 'unknown', 'rejected', 'error'] },
  kbd_interactive: { shared: true, fields: ['name', 'instructions', 'prompts'] },
  watchers: { shared: true, fields: ['users'] },
  sftp_list: { shared: true, fields: ['path', 'entries'] },
  sftp_file: { shared: true, fields: ['path', 'filename', 'data'] },
  sftp_uploaded: { shared: true, fields: ['path', 'size'] },
  sftp_error: { shared: true, fields: ['message'] },
  collaborators: { shared: false, views: ['workspace'], fields: ['users'] },
  collab_request: { shared: false, views: ['workspace'], fields: ['req_id', 'user', 'access'] },
  collab_waiting: { shared: false, views: ['share/join'], fields: ['hostname', 'owner', 'access', 'message'] },
  collab_joined: { shared: false, views: ['share/join'], fields: ['collab_id', 'session_id', 'hostname', 'host', 'port', 'owner', 'access', 'cols', 'rows'] },
  diag: { shared: false, views: ['workspace'], fields: ['step', 'label', 'status', 'ms', 'detail', 'hint'] },
  pong: { shared: false, views: ['workspace'], fields: [] },
  watching: { shared: false, views: ['audit'], fields: ['session_id', 'hostname', 'host', 'port', 'user', 'cols', 'rows'] },
  resize: { shared: false, views: ['audit', 'share/join'], fields: ['cols', 'rows'] },
};

export const CLIENT_TO_SERVER = {
  auth: { fields: ['username', 'password', 'privateKey', 'sealedKey', 'passphrase', 'cols', 'rows', 'trustNewHostKey', 'jumpAuth'] },
  input: { fields: ['data'] },
  resize: { fields: ['cols', 'rows'] },
  ping: { fields: [] },
  kbd_interactive_response: { fields: ['responses'] },
  sftp_list: { fields: ['path'] },
  sftp_download: { fields: ['path'] },
  sftp_upload: { fields: ['path', 'data'] },
  collab_decision: { fields: ['req_id', 'approve'] },
  collab_revoke: { fields: ['collab_id'] },
  collab_revoke_all: { fields: [] },
};
