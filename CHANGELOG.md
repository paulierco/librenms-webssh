# Changelog

## v0.1.0

- Initial release of `community/librenms-webssh`:
  - Native LibreNMS device tab (`SSH`) with locally bundled `xterm.js` + `FitAddon` (zero CDN, zero iframe).
  - Admin-only RBAC by default (`WEBSSH_ALLOWED_ROLES` / `WEBSSH_ALLOWED_USERS`), inheriting LibreNMS local or LDAP authentication.
  - Server-side target resolution with 30-second single-use HMAC-SHA256 signed tickets (`TicketSigner`) and replay prevention.
  - Lightweight Node.js WebSocket-to-SSH bridge (`proxy/`) supporting password, keyboard-interactive (RADIUS/TACACS+/PAM), and private key auth, plus opt-in legacy SSH ciphers/KEX for older network switches.
  - OS-aware read-only Quick Commands (MikroTik RouterOS, Alcatel-Lucent OmniSwitch, Cisco IOS/NX-OS, Junos, Linux).
  - Append-only JSONL session audit log + sanitized transcript viewer/downloader per device and via LibreNMS **Plugins → WebSSH — Session History**.
