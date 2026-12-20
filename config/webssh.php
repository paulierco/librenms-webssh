<?php

declare(strict_types=1);

return [
    // Shared HMAC-SHA256 secret between LibreNMS and librenms-webssh-proxy (min 32 chars).
    // The plugin stays hidden until this is configured.
    'secret' => (string) env('WEBSSH_SECRET', ''),

    // Public WebSocket path (relative to LibreNMS origin) or full wss:// URL proxied to the daemon.
    'ws_path' => (string) env('WEBSSH_WS_PATH', '/plugin/webssh/ws'),

    // Register the native SSH tab on LibreNMS device pages.
    'device_tab' => (bool) env('WEBSSH_DEVICE_TAB', true),

    // Access control: admin-only by default so read-only users cannot open SSH sessions.
    // Comma-separated LibreNMS roles (e.g. "admin,netops") or usernames.
    'allowed_roles' => (string) env('WEBSSH_ALLOWED_ROLES', 'admin'),
    'allowed_users' => (string) env('WEBSSH_ALLOWED_USERS', ''),

    // Separate permission control for Broadcast input (send keystrokes to multiple terminals at once).
    'allow_broadcast' => (bool) env('WEBSSH_ALLOW_BROADCAST', true),
    'broadcast_roles' => (string) env('WEBSSH_BROADCAST_ROLES', ''),

    // Separate permission control for Bulk Command Runner. When bulk_roles is empty, falls back to broadcast_roles.
    'allow_bulk' => (bool) env('WEBSSH_ALLOW_BULK', true),
    'bulk_roles' => (string) env('WEBSSH_BULK_ROLES', ''),

    // Default SSH TCP port, allowed user-requested port overrides (comma-separated), and optional per-device override JSON map:
    // '{"123":{"host":"10.0.0.5","port":2222,"legacy":true},"sw1.example.net":{"port":2200}}'
    'default_port' => (int) env('WEBSSH_DEFAULT_PORT', 22),
    'allowed_ports' => (string) env('WEBSSH_ALLOWED_PORTS', '22'),
    'device_map' => (string) env('WEBSSH_DEVICE_MAP', '{}'),

    // Short-lived ticket lifetime in seconds (clamped 10-120s).
    'ticket_ttl_seconds' => (int) env('WEBSSH_TICKET_TTL', 30),

    // Allow opt-in legacy SSH algorithms (diffie-hellman-group14-sha1, ssh-rsa, aes128-cbc)
    // for older network switches (OmniSwitch, older IOS/RouterOS).
    'allow_legacy_crypto' => (bool) env('WEBSSH_ALLOW_LEGACY_CRYPTO', true),

    // Directory where librenms-webssh-proxy writes audit.jsonl and optional session transcripts.
    'audit_dir' => rtrim((string) env('WEBSSH_AUDIT_DIR', '/var/log/librenms-webssh'), '/'),
    'audit_enabled' => (bool) env('WEBSSH_AUDIT_ENABLED', true),

    // Allow users to store encrypted SSH private keys in LibreNMS users_prefs (AES-256-GCM).
    // Keys are never returned to the browser in plaintext; passphrases are never stored.
    'allow_saved_keys' => (bool) env('WEBSSH_ALLOW_SAVED_KEYS', true),

    // Admin-defined jump servers (ProxyJump / bastion hosts) JSON map:
    // '{"dc1":{"name":"DC1 Bastion","host":"10.10.0.5","port":22}}'
    'jump_hosts' => (string) env('WEBSSH_JUMP_HOSTS', '{}'),
    // Allow users to save their own jump hosts in LibreNMS users_prefs.
    'allow_user_jump_hosts' => (bool) env('WEBSSH_ALLOW_USER_JUMP_HOSTS', true),

    // Default idle disconnect timeout shown in the UI (enforced by proxy).
    'idle_timeout_seconds' => (int) env('WEBSSH_IDLE_TIMEOUT', 3600),

    // Optional path for shared team settings templates JSON (defaults to storage/app/webssh-templates.json).
    'templates_file' => (string) env('WEBSSH_TEMPLATES_FILE', ''),

    // Optional directory for persistent historical diagnostic snapshots (defaults to storage/app/webssh-snapshots).
    'snapshots_dir' => (string) env('WEBSSH_SNAPSHOTS_DIR', ''),

    // Ad-hoc Quick Connect defaults (off by default; admins can toggle/update in WebSSH Settings).
    'allow_adhoc' => (bool) env('WEBSSH_ALLOW_ADHOC', false),
    'adhoc_allowed_cidrs' => (string) env('WEBSSH_ADHOC_ALLOWED_CIDRS', ''),
    'adhoc_allowed_ports' => (string) env('WEBSSH_ADHOC_ALLOWED_PORTS', '22'),
    'adhoc_roles' => (string) env('WEBSSH_ADHOC_ROLES', 'admin'),
    'adhoc_policy_file' => (string) env('WEBSSH_ADHOC_POLICY_FILE', ''),

    // Log WebSSH session start entries into LibreNMS's native device Eventlog.
    'eventlog_enabled' => (bool) env('WEBSSH_EVENTLOG_ENABLED', true),

    // Internal HTTP base URL of librenms-webssh-proxy for live active sessions & admin disconnect.
    'proxy_internal_url' => rtrim((string) env('WEBSSH_PROXY_INTERNAL_URL', 'http://127.0.0.1:8765'), '/'),

    // Maximum concurrent terminal tabs in the Global Network SSH Workspace (clamped 2-16).
    'workspace_max_tabs' => max(2, min(16, (int) env('WEBSSH_WORKSPACE_MAX_TABS', 8))),

    // Optional JSON map overriding per-OS pagination-disable init commands, e.g. '{"aos8":"no paging","aos6":""}'.
    'os_init_commands' => (string) env('WEBSSH_OS_INIT_COMMANDS', ''),
];
