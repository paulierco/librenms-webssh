# Changelog

## v0.3.0

- Add **My settings** sub-tab stored server-side in LibreNMS's `users_prefs` table (default SSH username, terminal color theme, font size, copy-on-select) so preferences follow each user across browsers.
- Add per-user **Custom Quick Commands** manager (label, command, OS filter: All / RouterOS / OmniSwitch / Cisco / Junos / Linux) shown at the top of the Quick Commands dropdown.
- Add 4 terminal color themes (*Tokyo Night*, *Classic Black*, *Solarized Dark*, *Light*) applied live.
- Enforce admin-sees-all / non-admin-sees-own session history and transcript access scoping (`AccessGuard::canViewSession()`).
- Add live-refreshing device **Session history** tab (updates automatically on disconnect without page reload) and a live session duration timer (`00:00`) in the terminal bar.
- Add an inline **Session Transcript Modal** with live line filtering across both the device tab and **Overview → Plugins → WebSSH — Session History**.

## v0.2.2

- Fix fullscreen terminal sitting behind LibreNMS's sticky top navbar by raising `.wssh-term-shell.is-fullscreen` to `z-index: 99999`, edge-to-edge `inset: 0`, and locking background page scroll while fullscreen.

## v0.2.1

- Fix **Overview → Plugins → WebSSH — Session History** menu entry not appearing (LibreNMS `MenuComposer` invokes `MenuEntryHook::authorize()` without passing the logged-in user; switched to `auth()->user()`).
- Show an explicit **Exit fullscreen** label on the fullscreen toggle button while fullscreen is active.
- Format session durations (`2m 12s`) and status labels (`Closed`, `Idle timeout`, `SSH error`) cleanly on the Session History & Audit Log page.

## v0.2.0

- Auto-collapse the login bar while connected (moving Disconnect into the terminal header bar) to maximize terminal viewport height, expanding automatically on disconnect.
- Bundle `@xterm/addon-search` locally and add an in-terminal search bar (`Ctrl+F` or magnifying glass button) with Prev/Next navigation.
- Add **Copy-on-select** toggle (with subtle `Copied` toast) and a one-click **Paste** button.
- Add a browser `beforeunload` confirmation prompt while an SSH session is active to prevent accidental tab closure.
- Remember non-sensitive preferences (`wssh_font_size`, `wssh_copy_on_select`, and last SSH username per device) in `localStorage` (passwords and keys are never saved).

## v0.1.0

- Initial release of `community/librenms-webssh`:
  - Native LibreNMS device tab (`SSH`) with locally bundled `xterm.js` + `FitAddon` (zero CDN, zero iframe).
  - Admin-only RBAC by default (`WEBSSH_ALLOWED_ROLES` / `WEBSSH_ALLOWED_USERS`), inheriting LibreNMS local or LDAP authentication.
  - Server-side target resolution with 30-second single-use HMAC-SHA256 signed tickets (`TicketSigner`) and replay prevention.
  - Lightweight Node.js WebSocket-to-SSH bridge (`proxy/`) supporting password, keyboard-interactive (RADIUS/TACACS+/PAM), and private key auth, plus opt-in legacy SSH ciphers/KEX for older network switches.
  - OS-aware read-only Quick Commands (MikroTik RouterOS, Alcatel-Lucent OmniSwitch, Cisco IOS/NX-OS, Junos, Linux).
  - Append-only JSONL session audit log + sanitized transcript viewer/downloader per device and via LibreNMS **Plugins → WebSSH — Session History**.
