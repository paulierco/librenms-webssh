# Security Policy

## Supported Versions

Security fixes are released on the latest `0.x` minor version.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public issue:

1. Use GitHub **Private Vulnerability Reporting** (Security Advisories) on `paulierco/librenms-webssh`, or contact the maintainer directly.
2. Include reproduction steps, affected version/commit, and impact assessment.
3. Expect an acknowledgement within 72 hours and coordinated disclosure once a fix is published.

## Security Model & Boundaries

- **Ticket & Target Binding:** SSH tickets are short-lived (default 30 s), single-use, HMAC-SHA256 signed, and strictly bound to a LibreNMS-resolved target host and port.
- **Process Separation:** Run `librenms-webssh-proxy` under its own unprivileged system user (`librenms-webssh`, separate from `librenms`). Because Laravel PHP still holds `WEBSSH_SECRET` in `/opt/librenms/.env` to sign tickets, this separation isolates the proxy process and protects `/var/log/librenms-webssh` (audit logs, transcripts, and `known_hosts.json`) from tampering by the web application—it does not hide `WEBSSH_SECRET` from PHP.
- **Secret Redaction:** Transcript and snapshot secret redaction (`WEBSSH_REDACT_SECRETS=true`) is **best-effort** (pattern-based line scrubbing). Restrict transcript access and avoid printing sensitive keys/secrets interactively where possible.
- **Command Guardrails vs. Device Authorization:** `WEBSSH_COMMAND_POLICIES` and the browser Danger Guard are **accidental-change guardrails only**. Authoritative per-command authorization MUST be enforced on network devices via TACACS+ / RADIUS / device RBAC.
- **Host Keys:** Set `WEBSSH_STRICT_HOSTKEY=true` in production and pre-seed or approve device host keys via `/plugin/webssh/host-keys`.
- **Secrets:** Separate `WEBSSH_SECRET`, `WEBSSH_INTERNAL_TOKEN`, and `WEBSSH_VAULT_KEY`, and rotate secrets with `WEBSSH_SECRET_PREVIOUS`.
