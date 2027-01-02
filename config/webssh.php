<?php

declare(strict_types=1);

return [
    // Shared HMAC-SHA256 secret between LibreNMS and librenms-webssh-proxy (min 32 chars).
    // The plugin stays hidden until this is configured.
    'secret' => (string) env('WEBSSH_SECRET', ''),

    // Optional previous HMAC secret accepted during zero-downtime key rotation (Issue #2).
    'secret_previous' => (string) env('WEBSSH_SECRET_PREVIOUS', ''),

    // Optional separate token for proxy internal HTTP APIs (/internal/*, /metrics).
    // Falls back to WEBSSH_SECRET when unset so existing deployments keep working.
    'internal_token' => (string) env('WEBSSH_INTERNAL_TOKEN', ''),

    // Optional separate encryption key for the saved SSH key vault (min 32 chars).
    // Falls back to WEBSSH_SECRET when unset so existing deployments keep working.
    'vault_key' => (string) env('WEBSSH_VAULT_KEY', ''),

    // Public WebSocket path (relative to LibreNMS origin) or full wss:// URL proxied to the daemon.
    'ws_path' => (string) env('WEBSSH_WS_PATH', '/plugin/webssh/ws'),

    // Register the native SSH tab on LibreNMS device pages.
    'device_tab' => (bool) env('WEBSSH_DEVICE_TAB', true),

    // Access control: admin-only by default so read-only users cannot open SSH sessions.
    // Comma-separated LibreNMS roles (e.g. "admin,netops") or usernames.
    'allowed_roles' => (string) env('WEBSSH_ALLOWED_ROLES', 'admin'),
    'allowed_users' => (string) env('WEBSSH_ALLOWED_USERS', ''),

    // Optional comma-separated IPv4/IPv6 addresses or CIDRs allowed to start SSH connections/bulk jobs.
    // Empty = allow all client IPs. Non-string values (e.g. env `false`) or malformed entries fail closed.
    'allowed_client_cidrs' => env('WEBSSH_ALLOWED_CLIENT_CIDRS', ''),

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

    // Allow opt-in legacy SSH algorithms globally (false by default since v0.17.0 — Issue #16).
    // Prefer enabling per-OS via WEBSSH_LEGACY_OS or per-device via WEBSSH_DEVICE_MAP.
    'allow_legacy_crypto' => (bool) env('WEBSSH_ALLOW_LEGACY_CRYPTO', false),

    // Comma-separated LibreNMS OS slugs allowed to use legacy SSH algorithms (e.g. "aos6,routeros").
    'legacy_os' => (string) env('WEBSSH_LEGACY_OS', ''),

    // Allow Read-Write collaborative session sharing (false by default since v0.17.0 — Issue #16).
    'allow_share_rw' => (bool) env('WEBSSH_ALLOW_SHARE_RW', false),

    // Require users to check an acknowledgement box before connecting to devices with LibreNMS notes (Issue #15).
    'require_notes_ack' => (bool) env('WEBSSH_REQUIRE_NOTES_ACK', false),

    // Optional JSON overriding role lists per WebSshPolicy ability (Issue #7),
    // e.g. '{"sftp":"admin,netops","share.ro":"admin","bulk":"admin"}'.
    'ability_roles' => (string) env('WEBSSH_ABILITY_ROLES', ''),

    // Optional JSON defining proxy-enforced command allow/deny regex policies per role (Issue #12),
    // e.g. '{"readonly":{"allow":"^(show|display|get|ping|traceroute)\\b"},"operator":{"deny":"\\b(reload|write\\s+erase)\\b"}}'.
    'command_policies' => (string) env('WEBSSH_COMMAND_POLICIES', ''),

    // Pluggable credential brokering (Issue #10): none | librenms | vault | http
    'credential_provider' => (string) env('WEBSSH_CREDENTIAL_PROVIDER', 'none'),
    'credential_map' => (string) env('WEBSSH_CREDENTIAL_MAP', ''),
    'vault_addr' => (string) env('WEBSSH_VAULT_ADDR', ''),
    'vault_token' => (string) env('WEBSSH_VAULT_TOKEN', ''),
    'vault_mount' => (string) env('WEBSSH_VAULT_MOUNT', 'secret'),
    'vault_prefix' => (string) env('WEBSSH_VAULT_PREFIX', 'librenms/webssh'),
    'broker_url' => (string) env('WEBSSH_BROKER_URL', ''),
    'broker_token' => (string) env('WEBSSH_BROKER_TOKEN', ''),

    // Sensitive device group approval & break-glass policy (Issue #11)
    'sensitive_groups' => (string) env('WEBSSH_SENSITIVE_GROUPS', ''),
    'sensitive_reason_pattern' => (string) env('WEBSSH_SENSITIVE_REASON_PATTERN', '^CHG-\d+'),
    'require_second_person' => (bool) env('WEBSSH_REQUIRE_SECOND_PERSON', false),
    'allow_break_glass' => (bool) env('WEBSSH_ALLOW_BREAK_GLASS', false),
    'break_glass_roles' => (string) env('WEBSSH_BREAK_GLASS_ROLES', 'admin'),
    'break_glass_notify_email' => (string) env('WEBSSH_BREAK_GLASS_NOTIFY_EMAIL', ''),
    'approval_single_use' => (bool) env('WEBSSH_APPROVAL_SINGLE_USE', true),
    'approval_ttl_minutes' => max(1, min(120, (int) env('WEBSSH_APPROVAL_TTL_MINUTES', 15))),
    'approvals_file' => (string) env('WEBSSH_APPROVALS_FILE', ''),

    // Directory where librenms-webssh-proxy writes audit.jsonl and optional session transcripts.
    'audit_dir' => rtrim((string) env('WEBSSH_AUDIT_DIR', '/var/log/librenms-webssh'), '/'),
    'audit_enabled' => (bool) env('WEBSSH_AUDIT_ENABLED', true),
    // Recording (.log/.cast) retention days (mirrors proxy WEBSSH_AUDIT_RETENTION_DAYS for UI notices).
    'audit_retention_days' => max(0, (int) env('WEBSSH_AUDIT_RETENTION_DAYS', 0)),
    // Database audit row retention days for `php artisan webssh:prune-audit` (0 = keep forever).
    'audit_db_retention_days' => max(0, (int) env('WEBSSH_AUDIT_DB_RETENTION_DAYS', 0)),

    // Allow users to store encrypted SSH private keys in LibreNMS users_prefs (AES-256-GCM).
    // Keys are never returned to the browser in plaintext; passphrases are never stored.
    'allow_saved_keys' => (bool) env('WEBSSH_ALLOW_SAVED_KEYS', true),

    // Admin-defined jump servers (ProxyJump / bastion hosts) JSON map:
    // '{"dc1":{"name":"DC1 Bastion","host":"10.10.0.5","port":22}}'
    'jump_hosts' => (string) env('WEBSSH_JUMP_HOSTS', '{}'),
    // Allow users to save their own jump hosts in LibreNMS users_prefs (false by default since v0.24.0).
    'allow_user_jump_hosts' => (bool) env('WEBSSH_ALLOW_USER_JUMP_HOSTS', false),
    // Optional comma-separated CIDR allowlist for user-defined jump hosts (loopback/link-local/metadata are always blocked).
    'jump_allowed_cidrs' => (string) env('WEBSSH_JUMP_ALLOWED_CIDRS', ''),

    // Redact common network device secrets (SNMP communities, enable secrets, PSKs, etc.) in transcripts & snapshots.
    'redact_secrets' => (bool) env('WEBSSH_REDACT_SECRETS', true),
    // Optional path for admin-controlled "Hide secrets in recordings and snapshots" setting JSON.
    'redaction_policy_file' => (string) env('WEBSSH_REDACTION_POLICY_FILE', ''),
    // Share diagnostic snapshots across all device viewers (false = private to author + admins by default).
    'shared_snapshots' => (bool) env('WEBSSH_SHARED_SNAPSHOTS', false),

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

    // Bulk Command Runner bounded parallel batch size (clamped 1-20) and per-device HTTP timeout in seconds (clamped 5-30).
    // Default 10 x 15s keeps 25 devices (~3 batches) under standard 60s PHP-FPM/Nginx timeouts.
    'bulk_concurrency' => max(1, min(20, (int) env('WEBSSH_BULK_CONCURRENCY', 10))),
    'bulk_timeout_seconds' => max(5, min(30, (int) env('WEBSSH_BULK_TIMEOUT', 15))),
];
