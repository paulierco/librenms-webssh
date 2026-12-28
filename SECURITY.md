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
- **Process Separation:** Run `librenms-webssh-proxy` under its own unprivileged system user (`librenms-webssh`, separate from `librenms`) so a compromised PHP web process cannot read `/etc/librenms-webssh-proxy.env` or tamper with proxy audit logs.
- **Command Guardrails vs. Device Authorization:** `WEBSSH_COMMAND_POLICIES` and the browser Danger Guard are **accidental-change guardrails only**. Authoritative per-command authorization MUST be enforced on network devices via TACACS+ / RADIUS / device RBAC.
- **Host Keys:** Set `WEBSSH_STRICT_HOSTKEY=true` in production and pre-seed or approve device host keys via `/plugin/webssh/host-keys`.
- **Secrets:** Separate `WEBSSH_SECRET`, `WEBSSH_INTERNAL_TOKEN`, and `WEBSSH_VAULT_KEY`, and rotate secrets with `WEBSSH_SECRET_PREVIOUS`.
