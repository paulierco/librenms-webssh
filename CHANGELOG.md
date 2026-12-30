# Changelog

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

## v0.28.1

> **Security notice:**
> - **Workspace command history:** Users who typed `enable`, `sudo`, or other interactive passwords in the Network SSH Workspace should consider changing them, because previous versions stored entered lines in browser `localStorage` (`webssh_cmd_history`). Loading `v0.28.1` automatically clears `webssh_cmd_history` from `localStorage` and keeps command history in memory only.
> - **Proxy command policies:** Administrators using `WEBSSH_COMMAND_POLICIES` should inspect `audit.jsonl` for `command_blocked` entries that may contain passwords typed at interactive prompts before this fix.

### P1 Security & Reliability Fixes
- **Browser Secret-Prompt Awareness & Memory-Only Command History:** Added `WebSshTerminal.isSecretPrompt()` and per-session output-tail tracking (`updateOutputTail()`) in `resources/assets/webssh-terminal.js` so lines entered at interactive secret prompts (`password`, `passcode`, `passphrase`, `PIN`, `OTP`, `token`, `verification code` ending with `:`) are never passed to `onCommand`, buffered in the danger guard, or prompted (including when *any* target in Broadcast mode is at a secret prompt). Removed `localStorage` persistence for `webssh_cmd_history` in Workspace and delete any pre-existing key on page load.
- **Proxy Secret-Prompt Passthrough Under Command Policies:** `proxy/src/ssh-bridge.js` tracks the last unterminated device output line per SSH session (shared across the session owner and read-write collaborators) using the same `isSecretPrompt()` rule; input at a secret prompt passes through unfiltered up to the first Enter without being evaluated, logged to `audit.jsonl`, echoed, or written to transcripts, and immediately resumes filtering after that Enter.
- **Persistent Rejected Host Keys:** `proxy/src/hostkeys.js` now retains a per-host `rejected_fingerprints` list (latest 20) checked before any TOFU/trust-new logic and refused (`status: "rejected"`) across non-strict, strict, `trustNew`, interactive target/jump, bulk, and scan paths before sending credentials. Different legitimate keys for the same host continue to work normally, and rejections are cleared only when an admin explicitly approves or seeds the fingerprint. Added `rejected` handling to `protocol.js`, `formatHostKeyBadge()`, both terminal views, and `/plugin/webssh/hostkeys`.
- **Sequential Bulk Canary Past Down Devices:** `proxy/src/bulk-jobs.js` and `WebSshBulkController::run()` now test devices one at a time sequentially until one device successfully authenticates before running the rest in parallel, aborting remaining targets immediately on the first authentication failure even when earlier devices are unreachable.
- **Explicit Bulk Auth-Failure Signaling:** `execSshCommand()` now returns explicit `authenticated` and `auth_failed` booleans (setting `auth_failed` only on `ssh2` `client-authentication` errors or unsupported MFA prompts on target/jump) instead of matching stderr text. Deleted `isAuthFailureError()` and `WebSshBulkController::isAuthFailureMessage()` so normal command errors like `cat: /etc/shadow: Permission denied` never abort bulk jobs.

### P2 Fixes
- **Graceful `SIGTERM`/`SIGINT` Shutdown for Proxy:** `proxy/src/server.js` now traps `SIGTERM` and `SIGINT`, stops accepting connections, closes active sessions through normal cleanup with `status: "proxy_shutdown"`, flushes pending/unterminated `.log` and `.cast` transcript streams, and exits `0` (5-second hard timeout; second signal exits immediately).
- **Scalable Quick Connect Sensitive-Device Lookup:** `WebSshWorkspaceController::adhocTicket()` now loads only devices belonging to configured `WEBSSH_SENSITIVE_GROUPS` in a single `whereHas('groups', ...)` query selecting only `device_id`, `hostname`, and `ip`, checks stored IPs and `WEBSSH_DEVICE_MAP` before resolving hostnames with a 60-second cache, logs a warning for unresolvable sensitive devices with no stored IP, and still fails closed with HTTP `503` on errors.
- **Additional Secret Redaction Patterns & RouterOS Section Awareness:** Added RouterOS `/snmp community` section-scoped `name=` redaction (leaving `name=` in other sections like `/interface bridge` intact), Alcatel `snmp community-map`, Huawei `snmp-agent community read|write [cipher|simple]`, and Junos `set snmp community` to `tests/fixtures/secret-redaction.json`, `proxy/src/audit.js` (including streaming transcripts), and `src/Services/SnapshotStore.php`.
- **Tightened README RouterOS Command Policy Example:** Replaced `/(interface|ip|system)\s+.*\bprint` with `/(interface|ip|system)(\s+[a-z0-9-]+)*\s+print` in `README.md` so commands like `/interface set ether1 disabled=yes comment=print` are blocked.
- **Fixed Proxy Idle-Timer Leak on Late WebSocket Input & Added CI Timeout:** Guarded `resetIdle()`, `ws.on('message')`, and `stream.on('data')` in `proxy/src/ssh-bridge.js` against running after `cleanup()` (and nulled out closed stream/socket handles) so late in-flight input during session close can never re-arm a 3,600-second `idleTimer` and hang `npm test`; added `timeout-minutes: 5` to the CI `proxy` job.

## v0.28.0

> **Upgrade notes:**
> - **Upgrading from `0.23` or earlier:** Follow the new *Upgrading from 0.23 or earlier* steps in `README.md` (create the `librenms-webssh` user/group, `chown -R librenms-webssh:librenms-webssh /var/log/librenms-webssh`, fix `/etc/librenms-webssh-proxy.env` ownership, install the updated systemd unit and `deploy/logrotate-webssh`, restart `librenms-webssh-proxy`, and restart PHP-FPM).
> - **Personal jump hosts configured by hostname:** Personal jump-host tickets now pin the validated resolved IP address in the ticket claim (`jump.host`) and keep the hostname for display only. If you previously trusted a personal jump host by hostname, its host key will need to be trusted again under the pinned IP address.
> - **Secret rotation:** Run `php artisan webssh:rekey-vault` before removing `WEBSSH_SECRET_PREVIOUS` to re-encrypt all saved user SSH keys onto the current vault secret.

### P1 Security & Governance Fixes
- **Bulk & Proxy Command Policy Bypass Hardening:** `WebSshPolicy::evaluateCommand()` and proxy `evaluateCommandPolicy()` now normalize `\r\n` to `\n`, reject all other control characters (`0x00–0x1F` except `\n`, and `0x7F`), reject `?`, reject `;`, `&`, `||`, backticks, and `$(` while keeping a single pipe `|`, and evaluate each line separately across `run()`, `startJob()`, and interactive sessions.
- **Strict Cross-Engine Regex Allowlist:** `WebSshPolicy::isValidCrossEngineRegex()` now uses an explicit allowlist of escapes (`\b \B \d \D \s \S \w \W` + escaped punctuation) and groups (`(`, `(?:`, `(?=`, `(?!`), rejecting PCRE-only constructs (`\A`, POSIX classes like `[:space:]`, possessive quantifiers, atomic groups, lookbehinds) fail-closed while preserving README and RouterOS rules.
- **Global Off-Switches Enforced Before Role Overrides:** `WebSshPolicy::allows()` now checks global switches (`allow_bulk`, `allow_broadcast`, `allow_share_rw`, `allow_break_glass`, and ad-hoc `enabled`) before `WEBSSH_ABILITY_ROLES` overrides, requires `bulk` for `bulk.sensitive`, and `WebSshBulkMenu` delegates authorization to `WebSshPolicy::allows($user, 'bulk')`.
- **Fail-Closed `WEBSSH_ABILITY_ROLES` Parsing:** Malformed or non-object `WEBSSH_ABILITY_ROLES` JSON now denies all abilities, logs an error, and displays an error banner on **My Settings**; unknown ability names display a warning banner; empty values preserve defaults.
- **Strict Host-Key Enforcement on Jump-Scoped Scans:** `/internal/hostkeys/scan` and `scanHostKeys()` now pass `strictHostKey` into jump host verification and reject `unknown`, `changed`, and `error` host keys before sending jump credentials.
- **Accurate Bulk Exec-Mode Exit Classification:** `execSshCommand()` no longer reports `ok: true, exit_code: 0` when no numeric exit code arrives — mid-command drops return `ok: false, status: "disconnected", exit_code: null`, signal termination returns `ok: false, status: "signal", exit_code: null`, and normal EOF/close without exit status returns `ok: true, status: "unknown", exit_code: null`.
- **Unified Bulk Validation & Break-Glass Auditing:** Consolidated `WebSshBulkController::run()` and `startJob()` validation into a shared `prepareBulkExecution()` method, notifying break-glass once per sensitive device only after validation passes and recording both `reason` and `break_glass` in `/internal/exec` and `bulk-jobs.js` `bulk_exec` audit entries.
- **Fail-Closed Quick Connect Sensitive-Device Check:** `WebSshWorkspaceController::adhocTicket()` now logs lookup errors and refuses with HTTP `503` (removing `limit(5)`), compares targets against all sensitive devices using `TargetResolver` overrides (`WEBSSH_DEVICE_MAP`) and DNS resolution, and `ChangeApprovalStore::isSensitiveDevice()` fails closed on errors.

### P2 Reliability, Auditing & UX Fixes
- **Line-Buffered Best-Effort Secret Redaction:** `proxy/src/audit.js` now buffers output per line (flushing on close) before redacting both `.log` and `.cast` transcripts so chunk-split secrets are scrubbed cleanly; both `proxy/src/audit.js` and `SnapshotStore.php` add RouterOS (`/ppp secret`, `/snmp community`, `/interface wireguard`), Junos (`encrypted-password`), and Alcatel (`snmp community map`, `user ... password`) patterns validated against a shared `tests/fixtures/secret-redaction.json` fixture.
- **Automatic Vault Re-Encryption & `webssh:rekey-vault`:** `KeyVault::retrievePlaintext()` re-encrypts keys onto the current vault secret when decrypted with a previous secret; added `php artisan webssh:rekey-vault`; `proxy/src/ticket.js` `unsealKey()` now falls back to `WEBSSH_SECRET_PREVIOUS`.
- **Personal Jump Host DNS Pinning:** `JumpHostStore::assertUserJumpTargetSafe()` refuses unresolvable hostnames and returns the validated IP address, which is pinned into personal jump-host ticket claims (`display_host` kept for UI display only).
- **Merged DB + JSONL Audit History:** Verified `AuditLogReader::recent()` merges `webssh_audit_events` rows with newer `audit.jsonl` records via `AuditDbStore::eventHash()` deduplication sorted newest-first.
- **Proxy User Upgrade Docs & Logrotate Fix:** Added *Upgrading from 0.23 or earlier* to `README.md`, updated `deploy/logrotate-webssh` to `create 0640 librenms-webssh librenms-webssh`, and clarified in `SECURITY.md` and `README.md` that the separate user isolates the proxy process and audit logs while PHP still holds `WEBSSH_SECRET`.
- **Accurate Bulk Shell CLI Error Detection & Badge:** Unified shell-mode error detection into shared `detectShellCliError()` checking only the first few non-empty lines after the echoed command anchored to line start (detecting RouterOS `bad command name`, `expected end of command`, `syntax error` while avoiding false positives on `show log`), and updated the Bulk UI badge from `OK (shell)` to neutral `Completed (unverified)`.
- **Terminal Paste Danger Guard Fix:** `webssh-terminal.js` `handleTerminalData()` now appends printable multi-character pastes (stripping escape sequences and bracketed-paste markers) to the line buffer so pasting `reload` without a newline and pressing Enter triggers the safety prompt, while deduplicating Workspace paste confirmations so users are never prompted twice.
- **Rejected Unknown Host-Key Status:** `HostKeyStore::rejectPending()` now marks rejected unknown keys (no trusted fingerprint) as `rejected` instead of `verified`, displayed with a `Rejected` badge in `/plugin/webssh/hostkeys` while remaining blocked in strict mode.
- **Clean Proxy Test Exit (No Open Handles):** Fixed open timer/socket handles in `proxy/src/server.js`, `proxy/src/ssh-bridge.js`, and `proxy/test/proxy.test.js` so `npm test` exits cleanly without `--test-force-exit`.

## v0.27.0

### UI & Feature Cleanup
- **Removed Quick Commands completely:** Removed `CommandSnippets`, personal snippet storage/routes (`/plugin/webssh/snippets`), the `Quick commands…` dropdown from the Device SSH tab, Network SSH Workspace, and Bulk Runner, and the **My custom quick commands** section from Settings (while keeping vendor-aware Troubleshooting Playbooks in Workspace intact and safely ignoring legacy `snippets` fields in older settings backup JSONs).
- **Restored inline terminal toolbar controls:** Removed the `⋯` overflow menu on both the Device SSH tab and Network SSH Workspace so font size (`A−`/`A+`), `Copy-on-select`, `Paste`, `Clear`, `Log`, `Fullscreen` (and Workspace snapshot/diff/history/bookmark/popout controls) are directly accessible inline on the terminal bar again, while keeping the compact `✓ Verified` host-key hover badge and shared `webssh-terminal.js` input/danger-guard module.

## v0.26.0

### Security & Stability Hardening
- **Malformed WebSocket Frame Crash Fix:** Attached an immediate `ws.on('error', () => {})` handler inside `wss.handleUpgrade` before all early rejections so malformed frames on rejected watch/collab/ticket sockets can never crash the proxy or drop live sessions.
- **Command-Chaining Guardrail & Proxy Bulk Enforcement:** `WebSshPolicy::evaluateCommand()` and `proxy/src/ssh-bridge.js` `evaluateCommandPolicy()` now reject shell/CLI chaining (`;`, `&&`, `||`, newlines) and command substitution (`` ` ``, `$(`) under `allow` rules (closing `show clock ; reload`); `execSshCommand()` also enforces `cmd_policy` on `/internal/exec` and `/internal/bulk/jobs`. Updated `README.md`'s example deny rule to also match Cisco abbreviations (`wr er`, `conf t`) and RouterOS `/` rules.
- **Bulk Host-Key Protection by Default:** Bulk `/internal/exec` and async bulk jobs now refuse unknown host keys *before* sending credentials unless an admin explicitly opts in to **Trust unknown host keys (TOFU)** (`allowTofu: true`, still blocked when `WEBSSH_STRICT_HOSTKEY=true`).
- **Fail-Closed Sensitive-Device Lookup & Complete Bulk Auditing:** `ChangeApprovalStore::isSensitiveDevice()` now fails **closed** (`true` + warning log) if device group lookup throws an exception. Bulk jobs now invoke `ChangeApprovalStore::notifyBreakGlass()`, record `[Reason: ...]` in Eventlog, and forward `reason` into proxy `bulk_exec` audit entries.
- **Unified Policy Enforcement Across Menus & Views:** Switched `WebSshBulkMenu` and `WebSshWorkspaceMenu` from legacy `AccessGuard` checks to `WebSshPolicy::allows()`, wired separate `canWatch` and `canKill` flags in `audit/index.blade.php` and `device/tabs/webssh.blade.php`, and wired `allowShareRw` / `canBulk` / `canShare` in `WebSshWorkspaceController` and `WebSshTab`.
- **Prevent Password Capture in Collaborator Transcripts:** Removed raw RW collaborator input logging from `.log` and `.cast` transcripts so non-echoed `enable`/`sudo` passwords typed by collaborators are never recorded (only non-secret join/leave markers are logged; echoed output continues to be recorded through the SSH stream).

### Reliability & UX Improvements
- **Bulk First-Device Canary Lockout Protection:** Both async `createBulkJobManager()` and synchronous `WebSshBulkController::run()` now test the first target alone before fanning out and immediately abort remaining targets on authentication failure, preventing a mistyped password from locking a RADIUS/TACACS+ account across 25 devices.
- **Prompt-Aware Bulk Shell Settling:** `runViaShell()` now captures the remote CLI prompt during banner/init, settles fast (`450 ms`) once the prompt returns, and waits `3–5 s` when the prompt has not returned yet so slow `ping` or `show tech` commands are not truncated after 1.2 s of silence.
- **Merged DB + JSONL Session History:** `AuditLogReader::recent()` now merges and deduplicates `webssh_audit_events` rows with `audit.jsonl` (newest-first), and `findSession()` falls back to `AuditDbStore::findSession()` so partial DB imports never hide newer file-backed sessions.
- **Honest Host-Key Trust Labels in Host Keys Admin UI:** Distinguished `TOFU (first contact)` from independently `Verified` keys in `/plugin/webssh/hostkeys`.
- **Workspace Share Modal, Saved-Key Passphrase & Accessibility:** Replaced `window.confirm("OK for read-write, Cancel for read-only")` with an explicit accessible **Share Active SSH Session** modal (`Cancel` / `Create Read-Only link` / `Create Read-Write link` + one-click Copy); kept the optional passphrase input visible for Saved SSH Keys in both Workspace and Bulk Runner; added ARIA labels across workspace controls.

## v0.25.0

### Structural Refactor, UI Cleanup & Controller Integration Tests
- **Shared Terminal Module (`resources/assets/webssh-terminal.js`):**
  - Extracted unified terminal input / danger-guard handling (`handleTerminalData`, guaranteeing `\x03` Ctrl-C on cancel across both single and broadcast sessions), `confirmSafePaste`, `playBellChime`, `formatHostKeyBadge`, and `initOverflowMenu` into a shared locally bundled asset allowlisted in `WebSshAssetController`.
  - Refactored both `device/tabs/webssh.blade.php` and `workspace/index.blade.php` onto `window.WebSshTerminal` so danger-guard, host-key badge, and toolbar behavior stay in lockstep.
- **Decluttered Terminal Toolbar & Compact Host-Key Badge:**
  - Kept high-frequency controls visible in the terminal bar (Quick commands / Playbooks, Search, Files, Share, `⋯` More, Disconnect) and grouped secondary controls (Font A−/A+, Copy-on-select, Paste, Snapshot/Diff/History/Bookmark/Timestamps, Clear, Download log, Fullscreen/Popout) into a compact `⋯` overflow menu.
  - Replaced noisy inline host-key hashes with a compact `🔒 Verified` / `🔒 First use` / `⚠ Key changed` / `⚠ Unverified key` badge that shows the full `SHA256:...` fingerprint on hover and copies it on click.
- **Real Controller & Policy Integration Test Suite (`tests/integration.php`):**
  - Added standalone controller-execution integration tests invoking `WebSshDeviceController`, `WebSshBulkController`, `WebSshWorkspaceController`, `WebSshShareController`, `WebSshAuditController`, `WebSshPreferencesController`, `WebSshHostKeyController`, `WebSshApprovalController`, and `WebSshTab` across roles (`admin`, `operator`, denied-ability overrides).
  - Verified live HTTP status codes for `WEBSSH_ABILITY_ROLES` denials (`403`), Bulk command guardrails & fail-closed invalid regex (`403`/`422`), `require_notes_ack` (`422` → `200`), second-person approval lifecycle (`202` → dedup → approve → reason-mismatch `202` → matching `200` → single-use replay `202`), broker ability & personal-jump block (`403`), ad-hoc sensitive-device block (`403`), host-key approval fingerprint check (`422`), and CSV formula escaping.
  - Wired `tests/integration.php` into `composer.json` and `.github/workflows/ci.yml`.

## v0.24.0

> **Safer defaults & deployment notes:**
> - `WEBSSH_ALLOW_USER_JUMP_HOSTS` now defaults to **`false`** (prefer admin-defined `WEBSSH_JUMP_HOSTS`; when enabled, personal jump hosts hard-block loopback/link-local/metadata IPs, enforce `WEBSSH_ALLOWED_PORTS`, and respect `WEBSSH_JUMP_ALLOWED_CIDRS`).
> - `WEBSSH_REDACT_SECRETS` defaults to **`true`** (scrubs SNMP communities, enable secrets, PSKs, and Bearer tokens from transcripts, `.cast` recordings, and snapshots).
> - `WEBSSH_SHARED_SNAPSHOTS` defaults to **`false`** (diagnostic snapshots are private to their author and admins unless explicitly shared).
> - `deploy/librenms-webssh-proxy.service` now specifies a dedicated unprivileged user (`librenms-webssh`) separate from `librenms`.

### Security & Governance Fixes
- **Bulk Runner Command Guardrails:** `WebSshBulkController::run()` and `startJob()` now enforce `WebSshPolicy::commandPolicyFor()` / `evaluateCommand()` (failing closed on invalid policies).
- **Fail-Closed & Cross-Engine Command Guardrails:** `WebSshPolicy::commandPolicyFor()` uses a `~` delimiter (fixing RouterOS `^/(interface|ip)` rules), rejects PCRE-only inline modifiers like `(?i)`, and fails closed (`invalid: true`) on both Laravel and proxy sides. `filterPolicyInput()` now drops `?` (preventing Cisco inline-help buffer desync) and blocks lines over 1,024 chars instead of forwarding unbuffered characters. Guardrails are explicitly documented as **accident prevention** (use device-side TACACS+/RBAC for authoritative enforcement).
- **Unified `WebSshPolicy::allows()` Enforcement:** Wired `WebSshPolicy::allows()` across `WebSshTab`, `WebSshDeviceController`, `WebSshBulkController`, `WebSshWorkspaceController`, `WebSshShareController`, `WebSshAuditController`, `WebSshPreferencesController`, and `TargetResolver::isPortAllowed()` so every ability override in `WEBSSH_ABILITY_ROLES` is enforced server-side.
- **Working `WEBSSH_STRICT_HOSTKEY=true`:** `HostKeyStore::verify()` and `proxy/src/ssh-bridge.js` now honor `strictHostKey` across target, jump, and bulk connections — unknown host keys are rejected before sending credentials and queued as `pending` for admin approval.
- **Sensitive-Device Approval Hardening:** Bound `ChangeApprovalStore` approvals to the exact `reason` string (preventing reuse across change tickets), enforced `WEBSSH_REQUIRE_SECOND_PERSON` in Bulk Runner, and blocked Ad-hoc Quick Connect targets that match a sensitive LibreNMS device.
- **Host-Key Approval TOCTOU Protection:** `/internal/hostkeys/approve`, `WebSshHostKeyController::approve()`, and the Host Keys UI now require and verify the exact pending `fingerprint` (returning HTTP `409 Conflict` if it changed since page load).
- **SSRF, Crash, CSV Injection, Privilege Separation & Secret Redaction:** Hard-blocked loopback/link-local/metadata IPs and arbitrary ports on personal jump hosts (including ticket-time DNS rebinding checks); wrapped `new URL()` in `proxy/src/server.js` HTTP handler so malformed URLs like `GET //` return `400` instead of crashing; added CSV formula-injection neutralization (`WebSshAuditController::csvSafe()`); separated systemd proxy service user (`librenms-webssh`); added default secret redaction (`redactSecrets()`) and private-by-default diagnostic snapshots.

### Bug Fixes & Repository Basics
- **Bulk Shell-Mode Accuracy:** `runViaShell()` now detects mid-command disconnects (`ok: false, status: 'disconnected'`), common CLI errors (`% Invalid input`, `Syntax error`, etc. → `ok: false, status: 'error'`), and reports `exit_code: null, status: 'unknown'` (with an `OK (shell)` badge) instead of fake `exit_code: 0`.
- **Workspace Danger-Guard Cancel:** Cancelling a dangerous command prompt in Workspace now sends `\x03` (Ctrl-C) to clear the remote line (matching the Device tab).
- **DB Audit Fallback:** `AuditLogReader::recent()` falls back to `audit.jsonl` when the migrated `webssh_audit_events` table is empty (and `README.md` now documents `WEBSSH_LARAVEL_INGEST_URL`).
- **KeyVault Rotation & OpenSSH Parsing:** `KeyVault::retrievePlaintext()` falls back to `WEBSSH_SECRET_PREVIOUS` during secret rotation; `KeyVault::inspectKey()` parses OpenSSH `openssh-key-v1` binary headers to accurately detect passphrase encryption and compute the true `SHA256:` public-key fingerprint.
- **Global Bulk Concurrency Cap:** `createBulkJobManager()` enforces a shared global semaphore across all concurrent bulk jobs.
- **Bulk Snapshot Label Limit:** Truncated bulk snapshot labels to 80 chars matching `SnapshotStore::save()`.
- **Clean Proxy Test Teardown & Repo Files:** Added `LICENSE` (MIT) and `SECURITY.md`, and ensured proxy test servers close idle keep-alive sockets immediately.

## v0.23.0

- **Approval & Break-Glass Frontend Flows (Closes #18):**
  - Device tab and Network Workspace now handle HTTP `202 { approval_required, approval_id, message }` explicitly with a persistent banner, per-session `approval_id` storage, and **Retry with approval** button (never throwing `"HTTP 202"` error).
  - Both views display the `sensitive_device` 422 `reason_pattern` hint next to the Reason field, expose an optional Break-Glass checkbox + justification input when `canBreakGlass` is allowed, and pass `approval_id`, `break_glass`, and `break_glass_reason` to `ticket()`.
  - Added optional `Reason / Ticket` input to the Bulk Command Runner UI for `bulk.sensitive` runs.
  - Duplicate pending requests for the same user and device are reused server-side (`ChangeApprovalStore::createRequest()`).
- **Bulk Job Polling & Incremental DOM Patching (Closes #22):**
  - Replaced overlapping `setInterval` polls with chained `setTimeout` guarded by captured `myJobId === activeJobId`.
  - Transient network/5xx errors retry with exponential backoff (1–8 s); polling stops only on `403`/`404`.
  - Rows patch incrementally by `device_id`, preserving open/closed `<details>`, `<pre>` scroll position, and `✓ Saved` labels.
- **CI Static Analysis & Stricter Inline JS Linting (Closes #23):**
  - Added `phpstan/phpstan` (`^2.0`) to `composer.json` `require-dev` and `eslint` (`^9.17.0`) to `proxy/package.json` `devDependencies` (lockfile updated).
  - Wired `npx eslint src test` and `vendor/bin/phpstan analyse --no-progress` into `.github/workflows/ci.yml`.
  - Hardened `scripts/lint-inline-js.mjs` to fail on any unescaped `{{` or `{!!` inside `<script>` (except `@{{`), neutralize Blade directives (`@php`, `@if`/`@else`/`@endif`, etc.), and run ESLint checks on extracted inline scripts.
- **Minor Fixes from v0.21.0 Review (Closes #24):**
  - `ChangeApprovalStore`: `flock()` across entire read-modify-write, configurable single-use approval consumption (`WEBSSH_APPROVAL_SINGLE_USE=true`), and `~`-delimited regex validation.
  - Added confirmation prompts on Approve and Deny buttons in `/plugin/webssh/approvals`.
  - Audit replay player: added sequence guard + null `term` check against rapid switches/modal close, and `requestAnimationFrame` throttling on scrub input.
  - `DeviceContext`: uses `url(...)` for `alerts_url` so subdirectory LibreNMS installs work cleanly.
  - Wired all `webssh-core.js` exports (`readFileAsBase64`, `joinRemotePath`, `attachWatchStream`, `dispatchWsMessage`) in `device/tabs/webssh.blade.php` — zero dead exports.

## v0.22.0

> **Security default change (Issue #19):** `WEBSSH_ALLOW_BREAK_GLASS` now defaults to **`false`**. Enable explicitly alongside `WEBSSH_BREAK_GLASS_ROLES` (default: `admin`) if needed.

- **Prevent Brokered Credential Exfiltration via Jump Host (Closes #17):**
  - Added `broker` ability to `WebSshPolicy` (default: `admin`), checked before `CredentialBroker::resolve()`.
  - Blocked personal (`user:*`) jump hosts with brokered credentials on both Laravel and proxy sides; proxy never reuses brokered target credentials for any jump host (`sameAsTarget` forced `false` whenever `ticket.brokered` / `ticket.cred_ref` is set).
  - Signed `broker_username` and `jump.scope` claims into tickets so client-supplied usernames cannot override broker-returned accounts.
- **Sensitive-Group Enforcement Across Bulk, Break-Glass & Notes Ack (Closes #19):**
  - Enforced `ChangeApprovalStore::isSensitiveDevice()` in both `WebSshBulkController::run()` and `startJob()`, gated by new `bulk.sensitive` ability (default: `admin`) and reason-pattern check.
  - Defaulted `WEBSSH_ALLOW_BREAK_GLASS=false`, added `break_glass` ability / `WEBSSH_BREAK_GLASS_ROLES`, and added `ChangeApprovalStore::notifyBreakGlass()` (critical log + optional `WEBSSH_BREAK_GLASS_NOTIFY_EMAIL`).
  - Enforced `notes_ack` server-side in `WebSshDeviceController::ticket()` when `WEBSSH_REQUIRE_NOTES_ACK=true` and wired `notes_ack` from Device tab and Workspace views.
- **Proxy Command Policy Line-Editing Hardening (Closes #20):**
  - Added `filterPolicyInput()` in `proxy/src/ssh-bridge.js` dropping escape sequences (arrows, Home/End, Delete, F-keys) and editing control chars (Tab, Ctrl-A/D/K/W, etc.) while preserving CR/LF/BS/Ctrl-C/Ctrl-U, warning once when dropped, and handling CRLF cleanly.
  - Applied owner command policy to RW collaborator input as well.
  - Forced `sftp=false` in ticket abilities (in both `WebSshPolicy` and `proxy/src/ticket.js`) whenever a command policy applies.
- **Multi-Key Host-Key Pre-Seed & Proxy Jump-Scoped Scan (Closes #21):**
  - Extended `HostKeyStore` to store and accept multiple pinned fingerprints per `host:port:scope` (`fingerprints` array alongside primary `fingerprint`).
  - Added `scanHostKeys()` and `POST /internal/hostkeys/scan` in the proxy (probes `ed25519`, `ecdsa`, `rsa` directly or through a jump host).
  - Validated `scope` strictly against `JumpHostStore` IDs in `WebSshHostKeyController::scan()`, updated the Host Keys pre-seed form with a jump-host `<select>`, and added `ssh-keyscan -t ed25519,ecdsa,rsa` fallback parsing all returned fingerprints via `HostKeyDbStore::fingerprintsFromKeyscanOutput()`.

## v0.21.0

- **Pluggable Credential Brokering (Closes #10):**
  - Added `src/Contracts/CredentialProvider.php` and `src/Services/CredentialBroker.php` supporting `none`, `librenms` (`WEBSSH_CREDENTIAL_MAP`), `vault` (HashiCorp Vault KV v2), and `http` (generic CyberArk/Passbolt/PAM endpoint).
  - Secrets are resolved strictly server-side, sealed with the `jti`-bound AES-256-GCM envelope (`sealed_password` / `sealed_key`), unsealed by `proxy/src/ssh-bridge.js`, and audited only by reference (`cred_ref`).
- **Sensitive Group Change Approval & Break-Glass Mode (Closes #11):**
  - Added `src/Services/ChangeApprovalStore.php` (atomic JSON store, zero migration required), configurable via `WEBSSH_SENSITIVE_GROUPS`, `WEBSSH_SENSITIVE_REASON_PATTERN`, `WEBSSH_REQUIRE_SECOND_PERSON`, `WEBSSH_ALLOW_BREAK_GLASS`, and `WEBSSH_APPROVAL_TTL_MINUTES`.
  - Enforced in `WebSshDeviceController::ticket()` with second-person verification (`approver_uid !== requester_uid`), prominent `[BREAK-GLASS]` Eventlog & ticket flagging, and Admin Approvals UI at `/plugin/webssh/approvals`.

## v0.20.0

- **Database-Backed Audit Store (Closes #8):**
  - Added optional migration `2026_12_20_000001_create_webssh_audit_events_table.php`, `WebSshAuditEvent` model, and `AuditDbStore` (deterministic `event_hash` dedup, SQL filtering/search, automatic JSONL fallback when unmigrated).
  - Added internal token-authenticated ingest endpoint `POST /plugin/webssh/internal/audit-ingest` and optional proxy forwarder (`WEBSSH_LARAVEL_INGEST_URL`) keeping `audit.jsonl` as fallback.
  - Added idempotent Artisan importer command `php artisan webssh:import-audit`.
- **Central Host-Key Store & Admin Approval UI (Closes #9):**
  - Added optional migration `2026_12_20_000002_create_webssh_host_keys_table.php`, `WebSshHostKey` model, and `HostKeyDbStore` syncing cleanly with proxy `known_hosts.json`.
  - Proxy now records changed host keys as `pending` (with `pending_fingerprint`, `previous_fingerprint`, and audit `history`) instead of silently discarding them in strict mode.
  - Added `/internal/hostkeys`, `/approve`, `/reject`, and `/seed` proxy APIs plus the Admin UI at `/plugin/webssh/host-keys` (pending change review, global Approve/Reject, and validated `ssh-keyscan` pre-seed).

## v0.19.0

- **Background Bulk Command Jobs (Closes #3):**
  - Added proxy-side async job manager (`proxy/src/bulk-jobs.js`) with bounded concurrency (`WEBSSH_BULK_CONCURRENCY`), cancel support, 4-hour result retention (max 100 jobs), and per-device `bulk_exec` audit logging — works with zero Laravel queue worker setup.
  - Added `POST /plugin/webssh/bulk/jobs`, `GET /plugin/webssh/bulk/jobs/{jobId}`, `POST /plugin/webssh/bulk/jobs/{jobId}/cancel`, and `POST /plugin/webssh/bulk/jobs/{jobId}/snapshot` in `WebSshBulkController`.
  - Updated Bulk Runner UI to stream per-device results via polling, show live `completed/total` progress, offer a **Cancel** button, and save any successful output straight into **Snapshots** for Before/After comparison.
- **Shared Frontend Core Module (Closes #5):**
  - Added `resources/assets/webssh-core.js` (allowlisted in `WebSshAssetController`) centralizing base64 SFTP file saving/reading, remote path joining, typed WebSocket message dispatch, and Watch-stream attachment across `device/tabs/webssh`, `workspace/index`, and `audit/index`.
- **Static Analysis Configs & Inline JS Linting (Closes #6):**
  - Added `phpstan.neon.dist` + `tests/phpstan-bootstrap.php` (level 5 config with LibreNMS stubs), `proxy/eslint.config.js`, and `scripts/lint-inline-js.mjs` (extracts and syntax-checks all inline Blade `<script>` blocks in CI).

## v0.18.0

- **Central `WebSshPolicy` & Capability Claims (Issue #7):**
  - Added `src/Services/WebSshPolicy.php` defining all 12 explicit abilities (`connect`, `connect.port_override`, `bulk`, `broadcast`, `adhoc`, `sftp`, `watch`, `kill`, `share.ro`, `share.rw`, `trust_hostkey`, `templates.manage`), configurable via optional `WEBSSH_ABILITY_ROLES` JSON while preserving all existing `WEBSSH_*` flags.
  - Embedded signed capability claims (`abilities`) inside SSH tickets and enforced `sftp=false` directly inside `proxy/src/ssh-bridge.js`.
  - Added a read-only **My effective permissions** matrix card on **WebSSH — My Settings**.
- **Proxy-Side Command Policy per Role (Issue #12):**
  - Added optional `WEBSSH_COMMAND_POLICIES` JSON (allow/deny regex rules per role), validated server-side and signed into SSH tickets (`cmd_policy`).
  - Proxy evaluates submitted command lines on Enter (`\r`/`\n`), clears blocked lines with Ctrl-U (`\x15`), prints a red warning, increments `webssh_blocked_commands_total` on `/metrics`, and logs `event: 'command_blocked'` in `audit.jsonl` (filterable under **Blocked commands** in Session History).
  - *Documented limitation:* line-buffered filtering cannot stop interactive tab-completion, arrow-key edits, or multi-line pastes; authoritative command authorization remains device-side TACACS+/RBAC.
- **Timed Asciicast v2 Session Recording & Replay (Issue #13):**
  - Proxy records timed `.cast` files (asciicast v2 format) alongside ANSI-stripped `.log` transcripts under the same size cap and `WEBSSH_AUDIT_RETENTION_DAYS` pruning.
  - Added `AuditLogReader::readCast()`, `GET /plugin/webssh/history/{session}/cast` (`webssh.cast`), and an xterm-based **Session Replay** modal on the Session History page (Play/Pause, Restart, 0.5×–8× speed, scrub bar).
- **CI Syntax Checks (Issue #6 partial):**
  - Added `node --check` verification across `proxy/src/*.js` and `proxy/test/*.js` in `.github/workflows/ci.yml`.

## v0.17.0

> **Breaking changes (safer defaults — Issue #16):**
> - `WEBSSH_ALLOW_LEGACY_CRYPTO` now defaults to **`false`**. Enable legacy algorithms per OS with `WEBSSH_LEGACY_OS=aos6,routeros`, per device via `WEBSSH_DEVICE_MAP`, or globally with `WEBSSH_ALLOW_LEGACY_CRYPTO=true`.
> - Read-Write session sharing (`WEBSSH_ALLOW_SHARE_RW`) now defaults to **`false`**. Share links default to Read-Only unless `WEBSSH_ALLOW_SHARE_RW=true` is set.
> - Proxy ticket verification now **requires** the explicit `typ` claim (`ssh`, `watch`, `collab`) — upgrade the plugin and restart `librenms-webssh-proxy` together.

- **Secret Separation, Rotation & Mandatory `typ` (Issue #2):**
  - Added optional `WEBSSH_INTERNAL_TOKEN` for `/internal/*` and `/metrics` (accepts `X-WebSSH-Internal-Token` or `X-WebSSH-Secret`, falling back to `WEBSSH_SECRET` when unset).
  - Added `WEBSSH_SECRET_PREVIOUS` grace-period verification in both `TicketSigner::verify()` and `proxy/src/ticket.js`.
  - Made `typ` mandatory on WebSocket proxy verification.
- **Startup-Bounded Replay Protection & Rate Limits (Issue #4):**
  - Proxy rejects tickets with `iat` earlier than proxy startup time (blocking post-restart replay within the 30 s TTL window).
  - Added `throttle:60,1` on `webssh.active_sessions.watch` and `throttle:30,1` on `webssh.keys.store`.
- **Protocol Schema & Bidirectional Contract Test (Issue #5):**
  - Added `proxy/src/protocol.js` as the single source of truth for `SERVER_TO_CLIENT` and `CLIENT_TO_SERVER` WebSocket message types, enforced bidirectionally against `proxy/src/*` and all Blade views in `proxy/test/proxy.test.js`.
- **Prometheus `/metrics` Endpoint (Issue #14):**
  - Added `GET /metrics` (authenticated via internal token) exposing `webssh_active_sessions`, `webssh_bulk_active`, `webssh_sessions_total`, `webssh_auth_failures_total`, `webssh_bulk_total`, `webssh_hostkey_changes_total`, `webssh_collab_joins_total`, and `webssh_connect_latency_ms` histogram.
- **Pre-Connection Device Notes & Open Alerts Banner (Issue #15):**
  - Added schema-guarded `DeviceContext::forDevice()` displaying LibreNMS device notes and open alert counts/severity (linked to the Alerts tab) above both the Device tab and Workspace login forms, with optional `WEBSSH_REQUIRE_NOTES_ACK=true` acknowledgment gating.

## v0.16.0

- **Complete Audit Trail & Event Filtering (S4):**
  - Proxy now writes `event: 'session_start'` immediately on SSH `ready` (so active sessions are preserved across proxy crashes/restarts), tags session completions with `event: 'session_end'`, and logs `sftp_download` / `sftp_upload` records (path, byte size, ok/error).
  - Updated `AuditLogReader`, `WebSshAuditController`, and `audit/index.blade.php` with an **Event type** filter (`Sessions`, `Session starts`, `Bulk commands`, `SFTP transfers`, `Collaboration events`, `Host key replacements`, `All events`), expanded search (command/path/event), and CSV export support for event types.
  - Added `deploy/logrotate-webssh` snippet for bounded `audit.jsonl` rotation.
- **Key Vault Separation & Explicit Ticket Types (S5):**
  - Added optional `WEBSSH_VAULT_KEY` in `config/webssh.php` and `KeyVault::vaultSecret()` (falling back to `WEBSSH_SECRET` for seamless upgrades and decrypting legacy blobs). Caught decrypt failures gracefully in device, workspace, and bulk controllers (HTTP 422 with actionable message instead of HTTP 500).
  - Added explicit `typ` claims (`ssh`, `watch`, `collab`, `share_invite`) in `TicketSigner` and verified them strictly in both `TicketSigner::verify()` and `proxy/src/ticket.js` (blocking `share_invite` tokens from direct WebSocket use).
- **Bulk Timeout Hardening & Route Rate Limiting (R1 & Low):**
  - Added configurable `WEBSSH_BULK_CONCURRENCY` (default `10`, clamped 1–20) and `WEBSSH_BULK_TIMEOUT` (default `15` s, clamped 5–30) so 25-device runs stay comfortably below 60 s PHP-FPM/Nginx timeouts, passing matching `timeoutMs` to `/internal/exec`.
  - Added `throttle:60,1` middleware on ticket/adhoc/join-ticket routes and `throttle:15,1` on bulk-run and share-invite routes.
- **Shared Frontend Helper Refactor (`resources/assets/webssh-common.js`):**
  - Extracted canonical `THEME_PALETTES`, `DANGER_RE`, `resolveThemes`, `escHtml`, `cssEsc`, `fmtDuration`, `buildWsUrl`, `execCopy`, `copyText`, `clearInputs`, and `downloadBlob` into a versioned asset allowlisted in `WebSshAssetController.php` and loaded across all 5 views (`device/tabs/webssh`, `workspace/index`, `audit/index`, `bulk/index`, `share/join`).

## v0.15.1

- **Shipped Bugfixes (F1, F2):**
  - **F1:** Fixed Workspace quick-command `{{var}}` substitution (`cmd.split('@{{' + v + '}}')`) so Blade no longer compiles it into PHP echo inside `<script>`. Added compiled-Blade `<script>` echo regression check in `tests/blade-compile.php`.
  - **F2:** Fixed Workspace SFTP response handlers to listen for `sftp_file` (`filename`) and `sftp_uploaded` (`path`, `size`) matching the proxy protocol. Added WS protocol-contract test in `proxy/test/proxy.test.js`.
- **Security & Policy Hardening (S1, S2, S3 & Low):**
  - **S1:** Restricted device SSH port overrides in `WebSshDeviceController::ticket()` via `TargetResolver::isPortAllowed()` (`WEBSSH_ALLOWED_PORTS`, device's configured port, or admin).
  - **S2:** Gated Bulk Command Runner with `AccessGuard::canBulk()` (`WEBSSH_ALLOW_BULK` / `WEBSSH_BULK_ROLES`, inheriting `WEBSSH_BROADCAST_ROLES`), and added per-device `bulk_exec` audit records (full command + `stdout_sha256` / `stderr_sha256`) in `audit.jsonl`.
  - **S3:** Required server-side admin ticket claim (`allow_trust_new_hostkey`) to replace a changed pinned host key even when `WEBSSH_STRICT_HOSTKEY=false`, and logged `hostkey_replaced` audit events for target and jump hosts.
  - Added `Gate::allows('view', $device)` check on `/active-sessions?device_id=N`, scoped Bulk `DeviceGroup` IDs for non-admins, gated ad-hoc share invites with `AdhocPolicyStore::canUser()`, prevented bulk `keyboard-interactive` from answering OTP/MFA prompts with passwords, added IPv4-mapped IPv6 loopback/metadata unwrapping and IPv6 AAAA DNS resolution in `AdhocPolicyStore`, and moved Eventlog logging after saved-key validation (`WebSSH ticket issued`).
- **Reliability, Frontend & Deployment (R2–R5 & Low):**
  - Guarded WebSocket `open`/`message`/`error`/`close` handlers against reconnect races, cleared private key textareas and passwords on send & error, unified danger-command regex (added to Workspace typed input, playbooks, and Device tab Paste button), added plain-HTTP `execCommand('copy')` fallback for copy-on-select and share links, bounded `s.log`, paused polling when tabs are hidden, guarded Watch modal fetch races, escaped `querySelector` IDs with `CSS.escape`, unified theme palettes, delayed `URL.revokeObjectURL`, added `access_log off;` to nginx snippet, hardened systemd unit, linted `scripts/` in CI, and synced `proxy/package.json` version.

## v0.15.0

- **Admin-Configurable Ad-hoc Quick Connect (`AdhocPolicyStore`, `settings/index.blade.php`, `workspace/index.blade.php`):**
  - New **Admin-only policy card** in **Overview → Plugins → WebSSH — My Settings** to enable/disable **Ad-hoc Quick Connect** on demand (disabled by default) and configure **Allowed target CIDRs**, **Allowed TCP ports**, **Allowed LibreNMS roles**, and **Require Reason / Ticket**.
  - When enabled for an authorized user, a **`+ Quick Connect`** button appears in the Network SSH Workspace Device Explorer to open SSH tabs to non-LibreNMS devices (Day-0 switches, staging/OOB gear) with full KeyVault, Jump Host, SFTP, Diagnostics Timeline, and host-key verification support.
  - Always hard-blocks loopback (`127.0.0.0/8`, `::1`) and link-local/metadata (`169.254.0.0/16`, `fe80::/10`), pins DNS resolution server-side before minting the HMAC ticket, and tags ad-hoc sessions with `ad_hoc: true` in `audit.jsonl`.

## v0.14.0

- **Historical Diagnostic Comparison (`SnapshotStore`, `WebSshWorkspaceController`, `workspace/index.blade.php`):**
  - Save persistent, ANSI-stripped diagnostic snapshots per device on the server (`storage/app/webssh-snapshots`, configurable via `WEBSSH_SNAPSHOTS_DIR`) with custom labels and tags (`before`, `after`, `baseline`, `incident`, `recovery`, `other`) — ideal for firmware upgrades, SFP swaps, VLAN changes, and incident/recovery comparisons.
  - Opening **Diff** in the Network SSH Workspace automatically loads all saved historical snapshots for open devices alongside live terminals, displays `+N / -M` diff line counts, supports timestamp & counter normalization, exports diff reports (`.txt`), and lets authors/admins delete old snapshots.
  - Atomic temp+rename writes, strict 16-hex ID validation (zero path traversal), 256 KB per-snapshot cap, and automatic 50-snapshot per-device retention pruning.

## v0.13.4

- **Explicit OS Registry & Distinct Vendor Playbook Profiles (`TroubleshootingPlaybooks.php`, `CommandSnippets.php`, `UserPreferences.php`):**
  - Fixed prefix-matching bug where Aruba `aoscx` matched Alcatel `aos8`! Replaced broad prefix checks with an explicit `OS_REGISTRY` shared with the Workspace frontend.
  - Added distinct troubleshooting playbook profiles for **Aruba AOS-CX (`aoscx`)**, **Cisco NX-OS (`nxos`)**, **Cisco IOS-XR (`iosxr`)**, and **Arista EOS (`eos`)** alongside `ios`, `aos6`, `aos8`, `procurve`, `junos`, `routeros`, and `linux`.
  - Added an 18-OS regression test matrix verifying every LibreNMS OS slug resolves to its intended profile.
- **Broadcast Input Operational Guardrails (`AccessGuard.php`, `config/webssh.php`, `workspace/index.blade.php`):**
  - Persistent amber **Broadcast Active** banner showing exact target count, participating device hostnames, and a 1-click **Stop broadcast** button.
  - Persistent amber border + `BROADCAST` badge on every participating pane.
  - Automatic broadcast pause whenever the connected target set changes (tab connected, disconnected, or closed).
  - Separate Broadcast permission controls via `WEBSSH_ALLOW_BROADCAST` and `WEBSSH_BROADCAST_ROLES`.

## v0.13.3

- **Stable Workspace Layout When Switching Panes (`workspace/index.blade.php`):**
  - Move **LLDP / CDP Neighbors** into a collapsible folder below **Favorites** and **Recent Devices** so switching active panes never shifts the left sidebar.
  - Keep the Connect bar height stable in **Split** and **2×2 Grid** modes until all visible panes are connected (showing `Connect <hostname>` / `Connected`), and use a compact `🔒 Verified` hover badge so the terminal toolbar stays on a single row with zero vertical jumping.

## v0.13.2

- **Workspace Full-Pane Drag Outline & Resizable Splitters:**
  - Dragging a terminal pane header now shows the **entire terminal pane** as the drag preview (`setDragImage(paneEl, ...)`) with an active drag outline on the source pane and dashed amber drop-target highlight on the destination pane.
  - Added draggable **column & row resize splitters** in **Split** and **2×2 Grid** modes (`20%–80%`, double-click to reset to `50/50`) that live-refit all xterm.js terminals as you drag.

## v0.13.1

- **Drag-and-Drop Terminal Pane Rearrangement (Workspace Split & 2×2 Grid):**
  - Drag any terminal pane's header bar directly onto another pane to swap/move windows across slots (left ↔ right, top-left ↔ bottom-right, etc.) with a dashed drop-target indicator.
  - Uses CSS Grid `order` so reordering tabs or panes never detaches xterm.js DOM nodes or interrupts live SSH output/scrollback.

## v0.13.0

- **NOC Troubleshooting Suite (Network SSH Workspace):**
  - **Vendor-Aware Troubleshooting Playbooks (`TroubleshootingPlaybooks`):** One-click read-only playbooks (*Port, NAC / 802.1X, LACP, Spanning Tree, Optical / SFP, VLANs & MAC table, Device health, LLDP / CDP neighbors*) with separate verified command sets for **Cisco IOS**, **Alcatel AOS 6**, **Alcatel AOS 8**, **Juniper Junos**, **HP ProCurve / Aruba**, **MikroTik RouterOS**, and **Linux**.
  - **Live LLDP / CDP Neighbors Sidebar:** Queries LibreNMS's native `links` topology table (`/plugin/webssh/workspace/device/{device}/neighbors`) for the active tab's device — click any neighboring switch to open it directly in a new Workspace tab.
  - **Troubleshooting Snapshots & Side-by-Side Diff:** Capture output snapshots (e.g. *Before* / *After*) from any open tab and compare any two snapshots or live tabs side by side with optional timestamp & counter normalization.
  - **Port Context Deep-Linking:** Open `/plugin/webssh/workspace?device=<id>&port=<ifName>` to jump directly to a device tab with `{{port}}` prefilled for Port and NAC playbooks.

## v0.12.1

- **Collaborative Session Security & Audit Hardening (`proxy/src/ssh-bridge.js`, `TicketSigner.php`, `WebSshShareController.php`):**
  - Re-verify `collaborators.has(ws)` inside the RW message handler to eliminate any revocation race condition.
  - Cancel all pending join requests on `collab_revoke_all` and invalidate previously generated share invite links (`invite_iat <= shareRevokedBefore`).
  - Record dedicated audit events (`collab_request`, `collab_approved`, `collab_denied`, `collab_revoked`, `collab_left`, `collab_timeout`) in `audit.jsonl` and tag collaborator RW commands in session transcripts (`[collab:<user>]`).
- **Host-Key & Proxy Hardening (`proxy/src/ssh-bridge.js`, `proxy/src/server.js`):**
  - Always block **changed** (previously trusted) host keys unless explicitly approved, and always block corrupted `known_hosts.json` even when first-time TOFU is allowed.
  - Require `WEBSSH_ALLOWED_ORIGIN` at standalone proxy startup unless `WEBSSH_ALLOW_UNRESTRICTED_ORIGIN=true` is explicitly set for dev.
  - Restrict Bulk `auto` mode post-exec `--More--` shell fallback strictly to read-only commands (`isReadOnlyCommand`) so mutating commands can never be executed twice.
  - Enforce configurable concurrency & sharing caps (`WEBSSH_MAX_SESSIONS_PER_USER=8`, `WEBSSH_MAX_TOTAL_SESSIONS=100`, `WEBSSH_MAX_COLLABS_PER_SESSION=4`, `WEBSSH_MAX_PENDING_COLLABS=5`, `WEBSSH_MAX_CONCURRENT_BULK=20`).

## v0.12.0

- **Collaborative Session Sharing (Explicit Owner Consent & Instant Revoke):**
  - Session owners can click **Share** in the Network SSH Workspace to mint a time-limited (30-minute) HMAC-signed invite link (`/plugin/webssh/join/{token}`) in **Read-Only** or **Read-Write** mode.
  - Joining requires LibreNMS authentication, WebSSH access, and LibreNMS device view permission (`Gate::allows('view', $device)`), **plus explicit live owner approval** via an **Approve / Deny** consent banner in the owner's terminal.
  - Live `👥` collaborator badge with one-click **Revoke sharing** to immediately disconnect all collaborators at any time.

## v0.11.0

- **Terminal UX Pack (Network SSH Workspace & Settings):**
  - **Multi-line paste safety confirmation:** Prompts with line count and preview before pasting >5 lines or >500 chars (plus Danger Guard check), both via the Paste button and direct terminal paste.
  - **Live SSH latency indicator (`ms`):** Color-coded RTT pill measured from WebSocket `ping`/`pong` round-trips.
  - **Download selected output & timestamped logs:** Downloads only highlighted text when a selection is active (`-selection.log`), or full log with optional `[HH:MM:SS]` timestamps.
  - **Custom tab names & color tags:** Double-click any Workspace tab to assign a custom label and color accent.
  - **Search across all open terminals:** Click **Search all tabs** in the `Ctrl+F` bar to scan all open sessions and jump directly to matching tabs.
  - **Searchable command history (`Ctrl+Shift+H`):** Filter and re-run previous commands with one click.
  - **Terminal output bookmarks:** Drop named markers at any scroll position and jump back instantly.
  - **Configurable bell notifications:** Choose *Off*, *Visual tab flash*, or *Visual + subtle beep* in **My Settings**.

## v0.10.0

- **Auto-Pagination Management (`SessionInitProfiles` & Proxy):**
  - Safe, ephemeral per-OS pagination-disable profiles for Cisco IOS/IOS-XE/NX-OS/EOS (`terminal length 0`), Juniper Junos (`set cli screen-length 0`), Aruba AOS-CX / HP ProCurve (`no page`), Huawei VRP (`screen-length 0 temporary`), Alcatel AOS 7/8 (`session cli-paging disable`), with `.env` override via `WEBSSH_OS_INIT_COMMANDS` and zero config-mutating commands (FortiGate/Linux left untouched).
  - Opt-in **Auto-disable pagination** preference in **My Settings** for interactive terminals.
  - **Bulk Runner Interactive Shell Mode (`auto` / `shell` / `exec`):** Automatically falls back to interactive PTY shell when a switch refuses SSH `exec` or pauses on `--More--`, runs the OS init command, auto-advances `--More--` / `---(more)---` / `-> More <-` / `Press any key` prompts, and strips pager artifacts.
- **Enhanced SSH Diagnostics Timeline:**
  - Step-by-step connection diagnostic timeline (LibreNMS authorization, WebSocket handshake, DNS resolution, Jump tunnel, TCP port check, SSH algorithm negotiation, Authentication, PTY shell ready, Auto-pagination) with millisecond timings and actionable **Possible cause** hints on failure.

## v0.9.1

- **Proxy Hardening (`proxy/src/ssh-bridge.js`, `proxy/src/server.js`):**
  - **Primary WebSocket backpressure & slow-watcher eviction:** Pause/resume the SSH PTY stream when the client WebSocket `bufferedAmount` exceeds 1 MB, and automatically disconnect watchers that stay backed up.
  - **Keyboard-interactive OTP/MFA prompt forwarding:** Only auto-submit the password for a single standard password prompt; forward OTP, MFA, password-expiry, and multi-prompt challenges to the browser (`kbd_interactive` / `kbd_interactive_response`).
  - **Operator-activity idle timeout & max session cap:** Stop resetting the idle timer on remote terminal output (chatty switch logs can no longer keep unattended sessions open indefinitely); add optional `WEBSSH_MAX_SESSION_SECONDS` hard session cap.
- **Bulk Runner & Device Search Scaling:**
  - Use LibreNMS `Device::hasAccess($user)` SQL scoping before `limit()` in `WebSshBulkController` and `WebSshDeviceController::searchDevices()`.
  - Fetch Device Group members dynamically server-side (`/plugin/webssh/workspace/group/{id}`) when selecting a group in Bulk Runner so devices beyond the initial 400 are always included.
- **Workspace Protocol Fix:** Align `workspace/index.blade.php` WebSocket message types (`ready`, `connected`, `output`, `input`, `hostkey`, `closed`, `jumpAuth`) with the proxy protocol.

## v0.9.0

- **Global Network SSH Workspace (`Overview → Plugins → WebSSH — Workspace`, `/plugin/webssh/workspace`):**
  - **Persistent, collapsible Device Explorer sidebar:** Live server-side search by **hostname, IP, location, or OS**, plus **★ Favorites** (pin/unpin per user), **Recent devices** (auto-tracked when opening SSH sessions), and **Device Groups** as expandable folders (lazy-loaded on click for large inventories).
  - **Multi-Terminal Layouts & Controls:** Switch between **Single**, **Split** (2-column), and **2×2 Grid** (up to 4 visible panes), drag-and-drop terminal tabs to reorder, toggle **Broadcast input**, **Disconnect all** / **Close all**, **Fullscreen**, and pop out any session into a separate browser window (`↗`).
  - **Named Workspaces:** Save, restore, and delete named workspace layouts (tabs + `single` / `split` / `grid` mode) per user in LibreNMS `users_prefs`. Restoring a workspace opens the tabs and layout **without** automatically reconnecting or storing credentials.
  - **Configurable Terminal Limit:** Set `WEBSSH_WORKSPACE_MAX_TABS` in `.env` (default `8`, clamped `2–16`).

## v0.8.20

- **Security & Stability Hardening (Proxy):**
  - `hostkeys.js`: Atomic temp+rename writes for `known_hosts.json`, fail-closed detection on corrupted/unreadable files (never silently resets trust), 24-hour `last_seen` debounce to avoid synchronous disk rewrites on every login, and jump-host scoped keys (`jump|host:port`) to prevent overlapping RFC1918 IP collisions.
  - `ssh-bridge.js` & `ticket.js`: Add host key verification to **jump hosts** and **Bulk `/internal/exec`** connections; enforce server-side admin-only `allow_trust_new_hostkey` ticket claim in strict mode (`WEBSSH_STRICT_HOSTKEY=true`).
  - `ssh-bridge.js`: Use `StringDecoder('utf8')` for split multibyte UTF-8 safety, add watcher `bufferedAmount` backpressure guard, abort SFTP downloads exceeding 10 MB instead of silently truncating, guard SFTP upload `error`/`close` against double responses, and report accurate `ok` / `exit_code` / `truncated` status in `/internal/exec`.
  - `audit.js` & `server.js`: Attach `error` handlers to transcript write streams (prevents unhandled crashes on disk-full), run periodic 6-hour transcript retention pruning, wrap `/internal/exec` in `try/catch`, and warn at startup if `WEBSSH_ALLOWED_ORIGIN` is unset.
- **Bulk Runner Hardening (`WebSshBulkController.php` & `bulk/index.blade.php`):**
  - Execute bulk commands in **bounded parallel batches of 5** (`Http::pool`) instead of sequentially.
  - Add live server-side device search in Bulk Runner so installations with 3,000–10,000+ devices are not limited to the initial 400 devices.
  - Exclude `disabled = 1` devices in `run()`, show `Truncated` badge when output hits 256 KB, and write LibreNMS Eventlog entries **after** execution with the actual outcome (`succeeded` / `failed`).

## v0.8.19

- Add `ssh-dss` (DSA) host key format plus `aes192-cbc`, `hmac-md5`, `hmac-sha1-96`, and `hmac-md5-96` to **Legacy switch crypto** in `proxy/src/ssh-bridge.js` to fix `SSH error: Handshake failed: no matching host key format` on very old network switches.

## v0.8.18

- Polish **My settings** UI on both the device tab and standalone **WebSSH — My Settings** page: right-align `Action` table headers, show `Saved key` badge and `Auto-jump subnets` column in the device tab's jump hosts table, align the Quick Commands row on one clean baseline, update the terminal preferences subtitle, and add a shortcut to **Full settings (Backup, Templates & iTerm2 import)**.

## v0.8.17

- Keep the terminal header bar on a single compact row: show compact `⇄ via <Name>` and `🔒 Verified` badges (with full jump `host:port` and `SHA256:...` fingerprint on hover) and hide the duplicate IP when hostname equals IP.
- Prevent browser password managers from autofilling the `+ Search device…` input box.

## v0.8.16

- Display a live `⇄ via <jump host>` badge directly inside the terminal header bar whenever a session is connected through a jump server (visible in both normal and Fullscreen mode, tracked per terminal tab).

## v0.8.15

- Add **Edit** support for saved personal jump hosts in both **Overview → Plugins → WebSSH — My Settings** and the device tab's **My settings** pane (click **Edit** to populate the form and update in place without deleting).

## v0.8.14

- Add a prominent inline **Reconnect** banner inside the terminal shell whenever a session disconnects or times out (includes an inline password input for password auth so you can reconnect directly even in **Fullscreen** mode, and 1-click reconnect when using a Saved SSH Key).

## v0.8.13

- Fix `SSH error: Keepalive timeout` on MikroTik RouterOS and other network switches that ignore OpenSSH `keepalive@openssh.com` global requests by setting `ssh2` `keepaliveInterval` to `0` by default (opt-in via `WEBSSH_SSH_KEEPALIVE_MS` in `/etc/librenms-webssh-proxy.env`). Sessions remain cleanly governed by the 25s WebSocket heartbeat and `WEBSSH_IDLE_TIMEOUT` (60 min default).

## v0.8.12

- Increase default idle session timeout from 15 minutes (`900s`) to **60 minutes (`3600s`)**.

## v0.8.11

- Fix premature disconnects on network switches and behind reverse proxies/Cloudflare:
  - Send a WebSocket `{ type: 'ping' }` keepalive every 25 seconds from the browser (keeps Nginx / Cloudflare / firewall WebSocket connections alive without resetting the configured `WEBSSH_IDLE_TIMEOUT`).
  - Relax `ssh2` keepalive thresholds (`keepaliveInterval: 30000`, `keepaliveCountMax: 20`) so switches that ignore OpenSSH `keepalive@openssh.com` requests (e.g., RouterOS, OmniSwitch) are no longer dropped after 45 seconds.

## v0.8.10

- Automatically remember the last-used SSH username per device per user in LibreNMS `users_prefs` (`webssh.device_usernames`, up to 200 most-recent devices; never stores passwords), prefilling it automatically on future visits (and when opening another device via **+ Search device…**) so you only need to enter the password.

## v0.8.9

- Fix SFTP **Files** drawer overlapping behind terminal panes in fullscreen / split-screen mode (`flex-shrink: 0; position: relative; z-index: 20` on `.wssh-sftp-drawer`, `min-height: 0` on `.wssh-term-viewport`, and refit terminals on drawer toggle).

## v0.8.8

- Fix Split-Screen layout jump & resize flicker when switching focus between a connected left pane and a disconnected right pane (keeps viewport height steady in split mode, keeps the connect bar visible until all visible panes are connected, and avoids redundant `FitAddon` resizes when focusing an already-visible pane).

## v0.8.7

- Replace the static **+ Open device…** dropdown with a fast server-backed **+ Search device…** live search box (searches `hostname`, `sysName`, `display`, and `os` across thousands of devices with instant results and Enter-to-open).

## v0.8.6

- Raise default terminal scrollback from `5,000` to `20,000` lines and add a per-user **Scrollback (lines)** setting (`1,000`–`50,000`, applied live to open terminal tabs and included in Settings Backups & Shared Team Templates).

## v0.8.5

- Add **Split-Screen Terminal (Side-by-Side)** toggle (**Split** button next to **+ New tab**): view two terminal tabs side-by-side (50/50 grid, auto-creating a second tab if only one is open, clicking either pane focuses it, works in fullscreen and across different devices via **+ Open device…**).

## v0.8.4

- Notify the connected SSH user in real time whenever someone attaches to or leaves their session in read-only Watch mode (shows a live amber `👁 Watched by: <user>` badge in the terminal header bar + toast notification, automatically cleared when the watcher disconnects).

## v0.8.3

- Fix bottom terminal line clipping in the **Live Read-Only Watch** modal on both the device SSH tab and Session History page (move padding to an outer wrapper so `FitAddon` measures the exact inner terminal height, refit after modal layout, and auto-scroll to the bottom on new output).

## v0.8.2

- Fix `DeviceGroup` eager-load query in **WebSSH — Bulk Runner** (`devices.device_id` qualified column name to prevent MySQL `Column 'device_id' in field list is ambiguous` error on `device_group_device` join).

## v0.8.1

- Show a live **Active SSH session on this device** banner right on the device's **SSH** tab whenever another user is connected to that device (excludes your own tab's sessions, auto-refreshes every 10s), with a one-click **Watch live (Read-only)** monitor modal for admins.

## v0.8.0

- **Multi-Device Terminal Tabs + Broadcast Input:** Open *different* LibreNMS devices in adjacent tabs (`+ Open device…`) inside the same terminal window, with an optional **Broadcast input** toggle to send keystrokes to all connected tabs simultaneously.
- **Bulk Command Runner (`Overview → Plugins → WebSSH — Bulk Runner`):** Select devices by LibreNMS Device Group or filter, authenticate once (Password / Saved SSH Key / Private Key + optional Jump Host), run a command across up to 25 devices via proxy `/internal/exec`, view collapsible outputs, and export results to `.txt`.
- **Live Read-Only Session Shadowing (Admin Watch):** Admins can click **Watch** on any active session in **WebSSH — Session History** to observe the live terminal stream read-only in an xterm.js modal.
- **Custom iTerm2 Theme Importer:** Upload any exported iTerm2 `.json` profile under **My settings → My terminal preferences** to convert and activate its full 16-color palette (also included in Settings Backups and Shared Team Templates).
- **Dangerous Command Safety Guard:** Prompts for confirmation before sending destructive commands (`reload`, `reboot`, `shutdown`, `write erase`, `rm -rf`, `/system reset-configuration`, etc.); toggleable per user in **My settings**.
- **Audit CSV Export + Transcript Retention Policy:** One-click **Export CSV** on **WebSSH — Session History**, plus automatic cleanup of transcripts older than `WEBSSH_AUDIT_RETENTION_DAYS`.

## v0.7.0

- **LibreNMS Eventlog integration + Session reason/ticket tag:** Optional **Reason / Ticket** input in the connect bar (e.g. `CHG-1245`) signed into the ticket, logged in LibreNMS's native device **Eventlog** (`WEBSSH_EVENTLOG_ENABLED=true`), recorded in `audit.jsonl` and transcripts, and searchable in Session History.
- **SSH Host Key Fingerprint Verification (TOFU):** `proxy/src/hostkeys.js` stores SHA-256 host key fingerprints in `<WEBSSH_AUDIT_DIR>/known_hosts.json`, displays a subtle fingerprint badge on verified/TOFU connections, and alerts loudly if a host key changes (with a **Trust new key & reconnect** button, or hard-block via `WEBSSH_STRICT_HOSTKEY=true`).
- **Jump Host default Saved SSH Key + Auto-Jump Subnets (CIDR):** Link a saved encrypted SSH key directly to a jump host and configure CIDR subnets (e.g. `10.50.0.0/16`) so devices in those subnets automatically pre-select the right bastion and key.
- **Live Active Sessions panel + Admin Force-Disconnect:** Real-time **Active SSH Sessions** panel at the top of **WebSSH — Session History** (auto-refreshing every 5s) with an admin **Disconnect** button backed by authenticated internal proxy endpoints (`/internal/sessions` & `/internal/sessions/:id/kill`).
- **Parameterized & Multi-line Quick Commands:** Custom Quick Commands now support multi-line sequences (up to 10 lines) and `{{variable}}` placeholders (prompts for values before sending).
- **Multi-tab terminals + Quick Reconnect:** Open up to 4 concurrent SSH terminal tabs on the same device (`+ New tab`), plus a one-click **Reconnect** button after disconnect/timeout.
- **SFTP File Transfer Drawer:** Browse directories, download files, and upload files (up to 10 MB) over the active SSH/ProxyJump connection via the **Files** button in the terminal bar.

## v0.6.1

- Add **iTerm2 Dark** terminal color theme (`iterm2-dark`) with full 16-color ANSI palette (`#15191f` background, `#dcdcdc` foreground, `#00c200` green, `#2744c7` blue, `#c7c400` yellow, `#58e790` bright green, `#b3d7ff` selection).

## v0.6.0

- Add **Settings Backup & Import (JSON)** under **Overview → Plugins → WebSSH — My Settings**: export your terminal preferences, per-OS SSH username rules, custom quick commands, and jump host definitions as a `.json` file, and import with **Merge** or **Replace** (private SSH keys and passwords are never exported).
- Add **Shared Team Templates** (`SettingsTemplates`, stored in `storage/app/webssh-templates.json` or `WEBSSH_TEMPLATES_FILE`): admins can save their current WebSSH settings as named shared templates, and any WebSSH user can apply a template in one click (**Apply (Merge)** or **Replace**).

## v0.5.3

- Add **Overview → Plugins → WebSSH — My Settings** (`GET /plugin/webssh/settings`) as a standalone page to manage terminal preferences, per-OS SSH usernames, custom quick commands, saved encrypted SSH keys, and personal jump hosts without opening a device first.
- Add quick cross-links between **WebSSH — Session History** and **WebSSH — My Settings**.

## v0.5.2

- Add **SSH username by device OS** rules under **My settings** (`UserPreferences::resolveUsernameForDevice()`): choose either **Use my LibreNMS username** (ideal for RADIUS/LDAP-authenticated switches) or a **Custom username** (e.g., `root` for Linux) per registered LibreNMS device OS or OS family.
- Support optional per-device `"username"` override in `WEBSSH_DEVICE_MAP` (including `"@librenms"` to force the logged-in LibreNMS username).

## v0.5.1

- Populate the **My custom quick commands → Applies to OS** dropdown dynamically with every distinct device OS registered in your LibreNMS instance (using LibreNMS OS display names, pre-selecting the current device's OS), alongside the **All devices** and **OS families** options.
- Support exact matching against any LibreNMS OS slug (e.g., `fortigate`, `aos8`, `iosxe`, `procurve`, `edgeos`, `unifi`, `synology`) in addition to family-group matching, and only add newly created commands to the live Quick Commands dropdown when they match the current device's OS.

## v0.5.0

- Add full **Jump Server (`ProxyJump`)** 2-hop SSH tunneling support via `ssh2` `forwardOut`:
  - Admin-configured shared jump hosts via `WEBSSH_JUMP_HOSTS` (and optional per-device default `"jump"` key in `WEBSSH_DEVICE_MAP`).
  - Per-user personal jump hosts managed under **My settings → My jump hosts (bastions)** (stored in LibreNMS `users_prefs`; disable with `WEBSSH_ALLOW_USER_JUMP_HOSTS=false`).
  - Jump host selector in the terminal connect bar with **Reuse target credentials for jump host** (default) or separate jump credentials (password, saved encrypted SSH key, or pasted private key).
  - Server-side ticket binding (`jump` claim signed in HMAC-SHA256 ticket) and `jump_host` recorded in audit logs, transcripts, and session history tables (`via <jump_host>`).

## v0.4.0

- Add optional per-user encrypted SSH private key storage (`KeyVault`, stored in LibreNMS `users_prefs` using AES-256-GCM bound to the owning user ID via AAD; configurable via `WEBSSH_ALLOW_SAVED_KEYS=true|false`).
- Add **Saved SSH Key** auth mode in the terminal connect bar, a **Save encrypted key to my account** option when pasting a key, and a **My saved SSH keys** manager under **My settings**.
- Never return stored private keys to the browser in plaintext—when connecting with a saved key, Laravel seals the key into a single-use AES-256-GCM envelope bound to the ticket's `jti` (`KeyVault::sealForProxy`), which `librenms-webssh-proxy` unseals over WSS (`unsealKey`). Passphrases are never stored.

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
