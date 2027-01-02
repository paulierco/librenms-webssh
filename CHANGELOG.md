# Changelog

## v0.38.0

- **SSH authentication cooldown (`#48`):** Pauses further login attempts per LibreNMS user and SSH username across interactive and bulk connections after repeated confirmed authentication failures (default 3 failures in 10 minutes → 5-minute pause; configurable via `WEBSSH_AUTH_COOLDOWN_MAX_FAILURES`, `WEBSSH_AUTH_COOLDOWN_WINDOW_SECONDS`, and `WEBSSH_AUTH_COOLDOWN_SECONDS`), with Prometheus metric `webssh_auth_cooldown_blocks_total`, retry countdown, explicit OTP cancellation, and `auth_cooldown` history/bulk rendering.
- **Opt-in command-level audit (`#49`):** Added `WEBSSH_RECORD_COMMANDS` (default `false`) to emit quote-aware, always-redacted `command_submitted` events in Session History and CSV export (skipping secret/unconfirmed prompts and marking edited or shared lines approximate), added the `commands` history filter, hardened blocked/bulk command redaction, and removed raw command text from LibreNMS Eventlog entries.
- **Scheduled access grants and client source-IP allowlist (`#50`):** Added admin-created, time-boxed access grants (UTC, max 30 days, multi-use or single-use, revocable, no anonymous links, existing LibreNMS users/devices only) with dynamic second-person enforcement, exclusive expiry checks, ticket deadline capping, and live-grant pruning preservation; added `WEBSSH_ALLOWED_CLIENT_CIDRS` (fail-closed on non-string or malformed values) covering interactive, ad-hoc, bulk, share-join, watch, and host-key scan endpoints while keeping read-only UI pages accessible.

## v0.37.0

- Added a standalone installable Workspace PWA route (`/plugin/webssh/app`) with its own auth-gated Web App Manifest (`/plugin/webssh/app/manifest.webmanifest`) and bundled SVG/PNG icons, with no service worker or offline caching.
- Added an **App window** link in the Workspace header that opens `/plugin/webssh/app` in a new tab so active SSH sessions stay open.
- Kept Workspace navigation and Quick open inside `/plugin/webssh/app` when running in the standalone layout, and preserved fullscreen and mobile sizing.
- Documented PWA installation requirements (HTTPS or `localhost`, browser differences) and Session history coverage in `docs/USER_GUIDE.md`.

## v0.36.0

- Grouped Bulk Runner results in the browser into same, different (with line-by-line diff), cut off, unknown, and failed answers.
- Added a "Show exact output" toggle so differences and raw output are always visible.
- Added "Retry failed" for failed devices only, asking for the password again and warning before retrying unknown results.
- Reorganized Settings into hash-routed sections with an unsaved-changes warning and confirmation dialogs naming deleted items.
- Added a secret-free System status section for admins that loads proxy status lazily without slowing down the page.
- Fixed split-view reconnect overwriting a changed username and focused the pane when a one-time code finishes in an inactive pane.

## v0.35.0

- Replaced the device tab connection bar with a centered sign-in card inside the empty terminal.
- Put port, jump host, reason, and older encryption under an expandable section that opens when needed.
- Added inline errors and an inline one-time code prompt inside the sign-in card.
- Never keep or refill passwords, keys, or passphrases after a disconnect or error.
- Simplified Session History to five columns with local times (UTC on hover) and a one-row filter bar.
- Clicking a history row now opens a details panel with Replay, Read, Download, and a combined timeline from the database and log files.
- Linking directly to an open session in Session History now works on reload, and unknown IDs show a short message.

## v0.34.0

- Added one shared menu across all WebSSH pages, with waiting approvals count for admins.
- Simplified the Workspace toolbar so secondary actions sit in a keyboard-friendly More menu.
- Moved layout choices and full screen beside the tabs, and Disconnect all / Close all into the tabs menu with confirmation.
- Moved saved workspaces into the left panel.
- Moved Broadcast to the bottom bar and highlighted only the visible terminals receiving input.
- Added Quick open (Ctrl+K outside terminals) to jump to tabs, workspaces, actions, or devices.
- Fixed Ctrl+F and Ctrl+Shift+H so they no longer send bytes to open terminals, while Ctrl+K still reaches the device.
- Kept automatic terminal replies working while menus are open, only on the terminal that was queried.
- Limited database CSV exports so memory stays flat on large history tables.

## v0.33.0

- Added an admin switch in Settings (**Recordings**) to turn hiding secrets in new recordings and snapshots on or off without restarting the proxy.
- Each session locks its setting when it starts; existing recordings do not change, and the live terminal always shows everything.
- Turning it off asks for confirmation and shows a warning in Settings and at the top of Session History. Every change is logged with who changed it and when, and unredacted recordings are marked in Session History.
- If the setting file cannot be read or is damaged, secrets stay hidden automatically.
- Fixed CSV exports so records from compressed log files appear in newest-first order matching Session History.

## v0.32.0

- Session History now records interrupted file transfers, live watch sessions, who disconnected a session, host key rejections and scans, cancelled bulk jobs, and every approval step.
- Session recordings now follow terminal resizes, and live watchers and collaborators see the session's real size scaled to fit.
- Session History now searches both the database and rotated log files with filters, 50-row Older/Newer pages, and larger CSV exports, while keeping each user strictly to their own records.
- Added clearer labels for bulk starts, shared sessions, timeouts, lost connections, proxy restarts, cut recordings, denied approvals, and failed logins.
- Added duplicate-free record IDs, optional pruning of old database history, and notices when a recording was removed by age.
- Session Replay now skips pauses longer than 2 seconds by default and supports searching the recording text.
- Cancelling a bulk job now leaves running commands to finish and lists unstarted devices as cancelled.

## v0.31.1

> **Node.js 20 is no longer supported.** Upgrade to Node.js 22 or 24 before updating the proxy.

- Fixed long text with non-English letters breaking tickets, snapshots, device notes, and wiping saved approvals.
- Fixed approvals being reused when the storage folder is read-only or damaged; storage errors now fail closed with HTTP 503 on check, create, consume, and decide, while empty/whitespace files are treated as empty lists.
- Fixed saved jump hosts being deleted during temporary DNS failures; DNS checks now run on save and on connect.
- Fixed one-time code (MFA/OTP) prompts timing out after 15 seconds; the prompt now has its own 60-second timer, shows remaining seconds, and closes the session on expiry instead of sending empty answers.
- Added 30-second WebSocket pings (counting pongs, incoming bytes, and draining output; terminating only after 3 quiet checks) and TCP keepalive on target and jump sockets to drop dead connections without cutting slow transfers.
- Updated `ws` to `>=8.23.4` to fix four denial-of-service vulnerabilities, raised `engines.node` to `>=22`, added PHP 8.5 and Node 24 to CI, fixed PHP 8.5 `fputcsv()` deprecation, and added Dependabot.
- Bulk Runner now rejects more than 25 selected devices with HTTP 422, reports skipped devices (including when all selected devices are skipped, using `"not available"` for missing/forbidden IDs), keeps Run disabled during active jobs, shows the real accessible group total, and returns 422 for invalid snapshot labels or empty output.
- Host key scans through a personal jump host now pin and scope by the jump host's IP address to match connections.
- Quick Connect now checks all LibreNMS-known IPv4 and IPv6 addresses of sensitive devices before allowing a connection.
- Fixed proxy startup through a symlink, returned HTTP 413 for oversized internal request bodies, removed unused `/internal/exec`, reported live bulk device count in `/metrics`, unified asset cache-busting versions, disconnected slow collaborators, capped finished bulk job memory at 64 MB, and distinguished credential provider reachability errors from missing credentials.

## v0.31.0

> **Action needed:** the package is now called `paulierco/librenms-webssh`. Follow [Upgrade from 0.30 or earlier](docs/INSTALL.md#upgrade-from-030-or-earlier).

- The README now covers the project status, Docker and how the plugin is built.
- New screenshots, and a shorter changelog.

## v0.30.3

- When a connection fails, the SSH tab and the Workspace now say whether the proxy is running.
- Admins see a warning when the proxy is down or its version differs from the plugin.
- The upgrade guide now checks that the proxy's system user exists.

## v0.30.2

- Redact RouterOS SNMP community print tables/terse output, Cisco `snmp-server host`/`user` secrets, multi-line `tacacs`/`radius server` keys, and BGP neighbor passwords in transcripts and snapshots.

## v0.30.1

### Security & Reliability
- Command policies can no longer be bypassed by typing text that looks like a password prompt.
- Command policies now check the whole command line when an owner and a collaborator type on it together.
- Scanning a host no longer re-trusts a host key that an administrator rejected (returns HTTP `409` across both proxy scan and `ssh-keyscan` fallback).
- The browser warning for dangerous commands stays active after typing text that looks like a password prompt.
- Possible passwords in blocked input are hidden in the audit log.
- Bulk commands (`/internal/bulk/jobs` and `/internal/exec`) now write `bulk_start` before each device and record `bulk_exec` with `proxy_shutdown` (in-progress) or `aborted` (waiting) on `SIGTERM`/`SIGINT` within the 5-second shutdown window, including `reason` and `break_glass`; `bulk_start` is included in the `bulk_exec` filter in `AuditLogReader` and `AuditDbStore`.
- RouterOS v7 slash-separated paths (`/snmp/community/add`, `/snmp/community/set`), `/snmp/community` section headers, and `[admin@R] /snmp/community>` prompts are now redacted in both proxy transcripts and PHP diagnostic snapshots without affecting other sections such as `[admin@R] /interface/bridge> add name=bridge1`.
- Secret-prompt detection now recognizes `new password>` and `repeat new password>` prompts alongside `secret` prompts in both proxy and browser (`tests/fixtures/secret-prompts.json`).
- Quick Connect sensitive-device DNS caching now uses Laravel's `Cache` facade (60-second TTL, skipping empty results and falling back to direct resolution when cache is unavailable) so it persists across PHP-FPM requests.

## v0.30.0

### UI Refresh & Documentation
- **Shared Design Refresh Across WebSSH Pages (#29):** Introduced a shared stylesheet partial (`resources/views/partials/styles.blade.php`) with unified light/dark design tokens matching `librenms-semaphore`, replacing duplicated inline styles across the Device SSH tab, Session History, Bulk Runner, Approvals, Host Keys, and My Settings pages. Added cleaner page headers (including device OS and hardware model on the SSH tab), underline tabs, soft status badges, status pills, empty states, and colored row edges highlighting failed, blocked, timed-out, or pending items.
- **Host Keys Fingerprint Wrapping (#29):** Wrapped long SHA-256 host key fingerprints on the Host Keys page so Approve and Reject actions remain visible without overflowing off-screen.
- **Rewritten README & Split Documentation (#26):** Streamlined `README.md` and split detailed operational guides into `docs/INSTALL.md`, `docs/CONFIGURATION.md`, and `docs/TROUBLESHOOTING.md`, alongside updated security boundary documentation in `SECURITY.md`.
- **Test Stability (#27):** Updated the proxy secret-prompt collaborator test to wait deterministically for output instead of fixed delays.

## v0.29.0

> **Upgrade notes:**
> - **Root-owned proxy directory:** `deploy/librenms-webssh-proxy.service` now runs the proxy from `/opt/librenms-webssh-proxy` (owned by `root:root`) instead of `/opt/librenms/vendor` so a compromised web app running as `librenms` cannot overwrite proxy code before the next restart. Follow the **Upgrading** steps in `README.md` to sync `/opt/librenms-webssh-proxy` and update the systemd unit.
> - **Removed legacy synchronous Bulk endpoint:** Removed the unused `/plugin/webssh/bulk/run` route and `WebSshBulkController::run()`; all bulk runs use `/plugin/webssh/bulk/jobs`.

### P1 Security Fixes
- **RW Collaborator Command Policy & `share.rw` Enforcement:** `WebSshShareController::joinTicket()` now resolves `WebSshPolicy::commandPolicyFor($user)`, refuses invalid joiner policies with HTTP `422`, downgrades RW join tickets to RO when the joining user lacks the `share.rw` ability, and embeds `cmd_policy` into signed collab tickets via `TicketSigner::issueCollabTicket()`. `proxy/src/ticket.js` validates `cmd_policy` on `collab` tickets, and `proxy/src/ssh-bridge.js` compiles and enforces **both** the session owner's and the joining collaborator's command policies on RW input (refusing invalid joiner policies fail-closed).
- **Device-Level Authorization for `watch`, `kill`, and Active Sessions:** `WebSshAuditController::activeSessions()`, `killSession()`, and `watchTicket()` now query the live session list from the proxy, load the target device, and require `Gate::allows('view', $device)` (or admin / session ownership for ad-hoc `device_id = 0` sessions), filtering `activeSessions()` for non-admins and returning HTTP `404` for unknown sessions, `403` for forbidden sessions, and `502` fail-closed when the proxy lookup fails.
- **Hardened `allow` Command Policies Against Escape Vectors:** When an `allow` rule is configured, both `WebSshPolicy::evaluateCommand()` and proxy `evaluateCommandPolicy()` (verified against a shared `tests/fixtures/command-policy.json` fixture) now reject `>`, `[`, `]`, `{`, and `}` (blocking redirection and RouterOS bracketed subcommands—note that RouterOS `>` comparisons are blocked under `allow` policies) and permit pipes `|` only when every subsequent segment starts with a safe read-only filter (`include`, `exclude`, `begin`, `section`, `count`, `match`, `except`, `grep`, `egrep`, `head`, `tail`, `wc`, `no-more`, and abbreviations `i`, `inc`, `e`, `exc`, `b`, `beg`). Deny-only policies keep their previous behavior.
- **Secret Prompt Passthrough Gaps Closed:** Extended `SECRET_PROMPT_RE` in `proxy/src/ssh-bridge.js` and `resources/assets/webssh-terminal.js` to also match `secret` prompts (e.g. `Enable secret:`), and cleared `sessionSecretState.atSecretPrompt` on `Ctrl-C` (`\x03`) in addition to Enter and new non-password prompts.

### P2 Reliability Fixes
- **Explicit Bulk `auth_state` Contract:** `execSshCommand()` now returns explicit `auth_state` (`"ok" | "failed" | "not_attempted"`) derived from the `ssh2` `ready` event and `err.level === "client-authentication"`, and `proxy/src/bulk-jobs.js` propagates and consumes `auth_state` alongside `authenticated` / `auth_failed` during sequential canary checks.
- **Prompt-Aware Bulk Shell Mode Timeout & `Incomplete` Status:** When `runViaShell()` detects a device prompt before sending the command, it now waits until that prompt returns (or until the overall command timeout) rather than cutting output short after a few seconds of silence. If the prompt never returns before timeout, `execSshCommand()` returns `ok: false`, `status: "incomplete"` with the partial output preserved, and the Bulk Runner UI displays an amber `Incomplete` badge.
- **Post-Cleanup SFTP & Callback Timer Guards:** Added `if (closed) return;` guards across `ensureSftp`, all SFTP list/download/upload callbacks, `handleKeyboardInteractive`, `ssh.on('ready')`, `ssh.shell`, and `jumpSsh` forwarding callbacks in `proxy/src/ssh-bridge.js` so late async callbacks after `cleanup()` can never re-arm `idleTimer` or leak handles.
- **Additional Secret Redaction Coverage:** Extended `proxy/src/audit.js` (including streaming `createTranscript().write()` continuation buffering), `src/Services/SnapshotStore.php`, and `tests/fixtures/secret-redaction.json` to join RouterOS backslash-wrapped continuation lines (`password=\` across lines), redact full quoted values containing spaces (`passphrase="My Wifi SECRET"`), and redact quoted AOS7/AOS8 `snmp community-map "SECRET"` lines.

### P3 Fixes & Documentation
- **Expanded `DANGER_RE` Abbreviations:** Added line-start whole-command matches for `wr er`, `write er`, `rel`, and `relo` to `DANGER_RE` in `resources/assets/webssh-common.js` (and fallback in `webssh-terminal.js`) without false positives on `show reload` or `release`.
- **Single Bulk Execution Path:** Removed the unused `runUrl` constant from `resources/views/bulk/index.blade.php`, removed the synchronous `/plugin/webssh/bulk/run` route and `WebSshBulkController::run()`, and migrated remaining controller test coverage to `startJob()`.
- **Root-Owned Proxy Deployment & Tamper-Protection Clarification:** Updated `deploy/librenms-webssh-proxy.service`, `README.md`, and `SECURITY.md` to run from a root-owned `/opt/librenms-webssh-proxy` copy instead of `/opt/librenms/vendor` and clarified the exact tamper-protection boundary.

*(Note: Graceful `SIGTERM`/`SIGINT` shutdown and scalable `whereHas('groups', ...)` Quick Connect sensitive-device lookups were already landed in `v0.28.1` and remain covered by their regression tests.)*

## Earlier versions

Versions 0.1 to 0.28 were early development releases from December 2026. They have known security problems and should not be used. Their details are in the [full changelog](https://github.com/paulierco/librenms-webssh/blob/v0.30.3/CHANGELOG.md).
