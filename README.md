# LibreNMS WebSSH

A native LibreNMS device-tab SSH & SFTP terminal plugin (`xterm.js`) paired with a lightweight Node.js WebSocket-to-SSH bridge (`proxy/`).

![LibreNMS WebSSH Terminal](docs/screenshots/webssh-terminal.jpg)

![Native LibreNMS SSH Device Tab](docs/screenshots/device-tab.jpg)

## Main Features

### Native Terminal & NOC Workflow
- **Global Network SSH Workspace (`Overview → Plugins → WebSSH — Workspace`):** Dedicated full-screen NOC SSH console with a collapsible **Device Explorer** sidebar (**★ Favorites**, **Recent devices**, live search by **IP / hostname / location / OS**, and lazy-loaded **Device Groups** as folders), **Single / Split / 2×2 Grid** layouts, drag-and-drop tab reordering, configurable max terminal count (`WEBSSH_WORKSPACE_MAX_TABS`, default `8`), **Disconnect all / Close all**, pop-out to separate browser windows, and **Named Workspaces** that restore tabs & layout *without* auto-reconnecting.
- **Native LibreNMS Device Tab (`SSH`):** Sits right alongside `Overview`, `Ports`, `Akvorado`, and `Notes`—matches LibreNMS light and dark mode with zero iframe chrome and zero external CDNs (`xterm.js` + Fit & Search addons are bundled locally).
- **Multi-Device Tabs, Split-Screen & Broadcast Input:** Open up to 4 concurrent terminal tabs, search and open *different* LibreNMS devices in adjacent tabs via **`+ Search device…`** (fast server-backed search across thousands of devices), switch to side-by-side **Split** view, and optionally toggle **Broadcast input** to type the same command into all connected panes simultaneously.
- **SFTP File Transfer (`Files`):** Browse remote directories, download files, and upload files (up to 10 MB) over the active SSH or `ProxyJump` tunnel directly from the terminal bar.
- **Bulk Command Runner (`Overview → Plugins → WebSSH — Bulk Runner`):** Select devices by LibreNMS **Device Group** or filter, authenticate once, run diagnostic commands across up to 25 devices with first-device canary auth-lockout protection and strict host-key verification by default, inspect collapsible outputs, and export results to `.txt`.
- **Full-Featured Terminal UX:** Edge-to-edge **Fullscreen** mode, `Ctrl+F` in-terminal search, **Copy-on-select** + one-click **Paste**, live session timer, compact single-row terminal bar (with `⇄ via <Jump>` and `🔒 Verified` hover badges), inline **Reconnect** banner (1-click for Saved SSH Keys, inline password prompt even in Fullscreen), 60-minute default idle timeout with 25-second WebSocket heartbeat, configurable **Scrollback** (default `20,000` lines, up to `50,000`), and **Dangerous Command Safety Guard** (confirmation prompt before `reload`, `reboot`, `write erase`, `rm -rf`, etc.).

### Authentication, Keys & Jump Servers
- **Single Login & RBAC:** Inherits LibreNMS local, LDAP, or RADIUS authentication, restricts access to admins by default (`WEBSSH_ALLOWED_ROLES` / `WEBSSH_ALLOWED_USERS`), and remembers your last-used SSH username per device (never stores passwords).
- **Per-OS Username Rules:** Configure per-OS SSH usernames (e.g., use your LibreNMS/RADIUS username on switches and `root` on Linux servers) across all registered LibreNMS device OSes.
- **Encrypted SSH Key Vault (`KeyVault`):** Optional per-user AES-256-GCM encrypted SSH private key storage bound to the owning LibreNMS account (`users_prefs`). Stored keys are never returned to the browser in plaintext—Laravel seals them into a single-use `jti`-bound envelope for the proxy; passphrases are never stored.
- **Jump Servers (`ProxyJump`):** 2-hop SSH tunneling (`forwardOut`) using shared admin bastions (`WEBSSH_JUMP_HOSTS`) or editable personal jump hosts under **My settings**, with linked **Default Saved SSH Keys**, **Auto-Jump Subnets (CIDR)** (e.g. `10.50.0.0/16`), reuse-or-separate jump credentials, and a live **`⇄ via <Jump>`** badge in the terminal bar.
- **Built for Network Gear:** Supports password, keyboard-interactive (RADIUS/TACACS+/PAM), pasted & saved SSH keys, and opt-in legacy SSH algorithms (`diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1`, `ssh-rsa`, `ssh-dss`, `aes128/192/256-cbc`, `3des-cbc`, `hmac-sha1`, `hmac-md5`) for older switches (MikroTik RouterOS, Alcatel-Lucent OmniSwitch, Cisco IOS/NX-OS, Juniper Junos, HP ProCurve, FortiGate, Linux, etc.), with switch-safe keepalive defaults (no `Keepalive timeout` drops on RouterOS/OmniSwitch).

### Personalization & Team Templates
- **Per-User Settings (`Overview → Plugins → WebSSH — My Settings`):** Terminal color themes (*Tokyo Night*, *iTerm2 Dark*, *Classic Black*, *Solarized Dark*, *Light*), font size, scrollback, copy-on-select, and safety guard stored server-side in LibreNMS `users_prefs`.
- **Custom iTerm2 Theme Importer:** Upload any exported iTerm2 `.json` profile to import its full 16-color ANSI palette as your custom terminal theme.
- **Settings Backup, Import & Shared Team Templates:** Export/import settings as JSON (secrets excluded) and let admins publish one-click **Shared Team Templates** for the whole NOC team.

### Security, Auditing & Live Monitoring
- **Server-Side Target Binding:** The browser never chooses the target IP or jump host. Laravel resolves the device's IP (or `WEBSSH_DEVICE_MAP` override) and mints a 30-second, single-use HMAC-SHA256 signed ticket (`jti` replay cache).
- **SSH Host Key Verification (TOFU):** Stores SHA-256 host key fingerprints in `known_hosts.json`, shows a verified fingerprint badge in the terminal bar, and warns loudly (or blocks with `WEBSSH_STRICT_HOSTKEY=true`) if a device's host key ever changes.
- **Live Active Sessions, Admin Force-Disconnect & Read-Only Watch:**
  - Opening a device's **SSH** tab shows a live banner if another engineer is currently connected to that device.
  - Admins can **Watch live (Read-only)** or **Disconnect** any active session from the device banner or **Overview → Plugins → WebSSH — Session History**—and the connected user sees a live **`👁 Watched by: <user>`** badge whenever someone is watching.
- **Audit Log, Eventlog, Transcripts & CSV Export:** Logs session starts into LibreNMS's native device **Eventlog** (with optional **Reason / Ticket** tags like `CHG-1245`), records append-only JSONL audit logs + ANSI-stripped transcripts with inline search modal and best-effort secret redaction (`WEBSSH_REDACT_SECRETS=true`, pattern-based—restrict transcript access for sensitive devices), supports **Export CSV**, and automatically prunes old transcripts via `WEBSSH_AUDIT_RETENTION_DAYS`.

## Security Model

- Read-only LibreNMS users cannot see the tab or mint tickets (`WEBSSH_ALLOWED_ROLES=admin` by default).
- Tickets expire in 30 seconds and are single-use (`jti` replay cache).
- Credentials are never placed in URLs, never stored in the LibreNMS database, and are cleared from the browser form immediately after sending over WSS.
- The proxy binds to `127.0.0.1:8765` and checks the WebSocket `Origin` header.

## Installation

### 1. Install the LibreNMS Composer plugin
Run as the `librenms` user from `/opt/librenms` (`"no-api": true` uses plain git over HTTPS so you don't hit GitHub's 60 calls/hr unauthenticated API limit):

```bash
composer config --global repositories.librenms-webssh '{"type":"vcs","url":"https://github.com/paulierco/librenms-webssh.git","no-api":true}'
./lnms plugin:add community/librenms-webssh 0.29.0 && php artisan config:clear && php artisan view:clear && php artisan route:clear
```

Enable **webssh** in LibreNMS **Plugins → Plugin Admin**.

### 2. Generate a shared secret & configure LibreNMS `.env`
Generate a 32-byte hex secret:

```bash
openssl rand -hex 32
```

Add to `/opt/librenms/.env`:

```dotenv
WEBSSH_SECRET=<paste-generated-secret>
WEBSSH_ALLOWED_ROLES=admin
# Optional:
# WEBSSH_VAULT_KEY=<separate-32+-char-key-for-saved-ssh-keys>
# WEBSSH_INTERNAL_TOKEN=<separate-32+-char-token-for-internal-api-and-metrics>
# WEBSSH_SECRET_PREVIOUS=<previous-hmac-secret-during-rotation>
#   Before removing WEBSSH_SECRET_PREVIOUS after rotating secrets, run:
#     php artisan webssh:rekey-vault
#   to re-encrypt all saved user SSH keys onto the current vault secret.
# WEBSSH_ALLOWED_USERS=netops,paul
# WEBSSH_DEFAULT_PORT=22
# WEBSSH_ALLOWED_PORTS=22
# WEBSSH_BULK_ROLES=admin
# WEBSSH_BULK_CONCURRENCY=10
# WEBSSH_BULK_TIMEOUT=15
# WEBSSH_ALLOW_LEGACY_CRYPTO=false
# WEBSSH_LEGACY_OS=aos6,routeros
# WEBSSH_ALLOW_SHARE_RW=false
# WEBSSH_REQUIRE_NOTES_ACK=false
# WEBSSH_ABILITY_ROLES='{"sftp":"admin,netops","share.ro":"admin"}'
# WEBSSH_ALLOW_BREAK_GLASS=false
# WEBSSH_BREAK_GLASS_ROLES=admin
# WEBSSH_BREAK_GLASS_NOTIFY_EMAIL=netops-leads@example.com
# WEBSSH_APPROVAL_SINGLE_USE=true
# WEBSSH_COMMAND_POLICIES='{"readonly":{"allow":"^(show|display|get|ping|traceroute|/(interface|ip|system)(\\s+[a-z0-9-]+)*\\s+print)\\b"},"operator":{"deny":"\\b(reload|reboot|wr(?:i(?:te?)?)?\\s+er(?:a(?:se?)?)?|conf(?:i(?:g(?:u(?:re?)?)?)?)?\\s+t(?:erm(?:inal)?)?)\\b"}}'
# Note: proxy command policies are an accident-prevention guardrail (NOT a security boundary).
# They fail closed on invalid regexes, block command chaining (;/&&/||/$()/`), disable SFTP,
# and block escape/line-editing/`?` keys. Under `allow` policies, redirection/substitution
# characters (`>`, `[`, `]`, `{`, `}`)—including RouterOS comparisons using `>`—are blocked
# and pipes are limited to safe read-only output filters (include/exclude/begin/section/count/
# match/except/grep/egrep/head/tail/wc/no-more and standard abbreviations). Always enforce
# authoritative command authorization via device-side TACACS+/RBAC.
# WEBSSH_ALLOW_SAVED_KEYS=true
# WEBSSH_ALLOW_USER_JUMP_HOSTS=false
# WEBSSH_JUMP_ALLOWED_CIDRS=10.10.0.0/16
# WEBSSH_REDACT_SECRETS=true   # best-effort line-buffered secret scrubbing for transcripts & snapshots
# WEBSSH_SHARED_SNAPSHOTS=false
# WEBSSH_JUMP_HOSTS='{"dc1":{"name":"DC1 Bastion","host":"10.0.0.1","port":22,"username":"netops"}}'
# WEBSSH_EVENTLOG_ENABLED=true
# WEBSSH_IDLE_TIMEOUT=3600
# WEBSSH_WORKSPACE_MAX_TABS=8
# WEBSSH_AUDIT_DIR=/var/log/librenms-webssh
```

Clear Laravel caches:

```bash
php artisan config:clear
php artisan view:clear
php artisan route:clear
```

### 3. Install Node.js 22 LTS & start the WebSocket-to-SSH proxy (`systemd`)
If `node` / `npm` is not installed yet (or is older than Node 20), install Node.js 22 LTS:

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
node -v && npm -v && which node
```

*(Verify `which node` outputs `/usr/bin/node`, matching `ExecStart` in `deploy/librenms-webssh-proxy.service`.)*

Install the proxy into a **root-owned directory** (e.g. `/opt/librenms-webssh-proxy`) rather than running directly out of `/opt/librenms/vendor` (which the `librenms` user can normally modify before the next proxy restart), and install its 2 runtime Node.js dependencies (`ws` + `ssh2`):

```bash
sudo mkdir -p /opt/librenms-webssh-proxy
sudo rsync -a --delete /opt/librenms/vendor/community/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
cd /opt/librenms-webssh-proxy
sudo npm ci --omit=dev
sudo chown -R root:root /opt/librenms-webssh-proxy
sudo chmod -R a+rX,go-w /opt/librenms-webssh-proxy
```

Create a dedicated unprivileged proxy user (`librenms-webssh`) so the proxy runs with separate permissions from the `librenms` web application. Combined with the root-owned `/opt/librenms-webssh-proxy` code directory above, this protects the proxy code and `/var/log/librenms-webssh` (audit logs, transcripts, and `known_hosts.json`) from tampering by a compromised web application. *(Note: PHP still holds `WEBSSH_SECRET` in `/opt/librenms/.env` to sign tickets, so process/code separation protects proxy code and audit logs rather than hiding that shared secret.)* Then create `/etc/librenms-webssh-proxy.env` (`chmod 600`, owned by `librenms-webssh:librenms-webssh`):

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin librenms-webssh
sudo usermod -aG librenms-webssh librenms
```

```dotenv
WEBSSH_SECRET=<same-secret-as-librenms-env>
WEBSSH_BIND=127.0.0.1
WEBSSH_PORT=8765
WEBSSH_WS_PATH=/plugin/webssh/ws
WEBSSH_ALLOWED_ORIGIN=https://your-librenms.example.com
WEBSSH_AUDIT_DIR=/var/log/librenms-webssh
WEBSSH_RECORD_TRANSCRIPTS=true
WEBSSH_REDACT_SECRETS=true
WEBSSH_IDLE_TIMEOUT=3600
# Optional:
# WEBSSH_INTERNAL_TOKEN=<same-internal-token-as-librenms-env>
# WEBSSH_AUDIT_RETENTION_DAYS=90
# WEBSSH_STRICT_HOSTKEY=true
# WEBSSH_SSH_KEEPALIVE_MS=0
# Optional DB audit ingestion (required when using `php artisan migrate --force` for DB-backed history):
# WEBSSH_LARAVEL_INGEST_URL=http://127.0.0.1/plugin/webssh/internal/audit-ingest
```

Create the audit directory and enable the systemd unit:

```bash
sudo mkdir -p /var/log/librenms-webssh
sudo chown librenms-webssh:librenms-webssh /var/log/librenms-webssh
sudo chmod 750 /var/log/librenms-webssh

sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/logrotate-webssh /etc/logrotate.d/librenms-webssh
sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/librenms-webssh-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-webssh-proxy
```

### Upgrading
After running `./lnms plugin:add community/librenms-webssh 0.29.0 && php artisan config:clear && php artisan view:clear && php artisan route:clear` as `librenms`, refresh the root-owned proxy copy and restart the service:

```bash
sudo rsync -a --delete /opt/librenms/vendor/community/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
cd /opt/librenms-webssh-proxy && sudo npm ci --omit=dev
sudo chown -R root:root /opt/librenms-webssh-proxy && sudo chmod -R a+rX,go-w /opt/librenms-webssh-proxy
sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/librenms-webssh-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl restart librenms-webssh-proxy
```

#### Upgrading from 0.23 or earlier
Releases `0.24.0`+ run `librenms-webssh-proxy` under the dedicated `librenms-webssh` user instead of `librenms`, and `0.29.0`+ run from the root-owned `/opt/librenms-webssh-proxy` directory. If your existing install has `/var/log/librenms-webssh` or `known_hosts.json` owned by `librenms:librenms`, the proxy may fail to read or update `known_hosts.json` and refuse all connections. Follow these steps when upgrading:

```bash
# 1. Stop the existing proxy service
sudo systemctl stop librenms-webssh-proxy

# 2. Create the dedicated service user/group and allow PHP (librenms) read access via group membership
sudo useradd --system --no-create-home --shell /usr/sbin/nologin librenms-webssh
sudo usermod -aG librenms-webssh librenms

# 3. Install a root-owned copy of the proxy outside /opt/librenms/vendor
sudo mkdir -p /opt/librenms-webssh-proxy
sudo rsync -a --delete /opt/librenms/vendor/community/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
cd /opt/librenms-webssh-proxy && sudo npm ci --omit=dev
sudo chown -R root:root /opt/librenms-webssh-proxy && sudo chmod -R a+rX,go-w /opt/librenms-webssh-proxy

# 4. Transfer ownership of audit logs, transcripts, and known_hosts.json
sudo chown -R librenms-webssh:librenms-webssh /var/log/librenms-webssh
sudo chmod 750 /var/log/librenms-webssh

# 5. Fix ownership and permissions of the proxy environment file
sudo chown librenms-webssh:librenms-webssh /etc/librenms-webssh-proxy.env
sudo chmod 600 /etc/librenms-webssh-proxy.env

# 6. Install the updated systemd unit and logrotate config, reload, and start the proxy
sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/librenms-webssh-proxy.service /etc/systemd/system/
sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/logrotate-webssh /etc/logrotate.d/librenms-webssh
sudo systemctl daemon-reload
sudo systemctl start librenms-webssh-proxy

# 7. Restart PHP-FPM so the librenms user picks up the new librenms-webssh group membership
sudo systemctl restart php8.2-fpm   # adjust PHP version (e.g. php8.3-fpm / php8.4-fpm) as installed
```

*(If you also rotate `WEBSSH_SECRET` using `WEBSSH_SECRET_PREVIOUS`, run `php artisan webssh:rekey-vault` from `/opt/librenms` before removing `WEBSSH_SECRET_PREVIOUS` so all saved user SSH keys are re-encrypted with the current key.)*

### 4. Add the WebSocket proxy location to Nginx (or Apache)
Place the `location = /plugin/webssh/ws` block inside your active LibreNMS `server { ... }` block (if using HTTPS/Certbot, put it in the `listen 443 ssl` block, not the port-80 redirect block). See `deploy/nginx-snippet.conf` (or `deploy/apache-snippet.conf`):

```nginx
location = /plugin/webssh/ws {
    proxy_pass http://127.0.0.1:8765;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_set_header Origin $http_origin;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_read_timeout 3600s;
    proxy_send_timeout 3600s;
}
```

Reload Nginx (`sudo nginx -t && sudo systemctl reload nginx`) and open any device's **SSH** tab!

## Troubleshooting

### GitHub API rate limit during `./lnms plugin:add`
If Composer asks for a GitHub token with `GitHub API limit (60 calls/hr) is exhausted`, configure your public `vcs` repositories with `"no-api": true` (see Step 1), or save a public read-only GitHub fine-grained token once via:

```bash
composer config --global github-oauth.github.com <YOUR_READONLY_TOKEN>
```

### `WebSocket connection failed` in the browser
Run this 3-line check on the LibreNMS host (replace the URL with your LibreNMS URL):

```bash
sudo systemctl status librenms-webssh-proxy --no-pager -l | head -n 15
curl -s http://127.0.0.1:8765/healthz && echo
curl -i -N -H "Connection: Upgrade" -H "Upgrade: websocket" -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" -H "Origin: https://your-librenms.example.com" "https://your-librenms.example.com/plugin/webssh/ws?ticket=test" 2>&1 | head -n 15
```

- **`403 Forbidden`:** `WEBSSH_ALLOWED_ORIGIN` in `/etc/librenms-webssh-proxy.env` does not match the exact scheme + hostname in your browser (e.g. `https://librenms.example.com`, no trailing slash). Fix it and run `sudo systemctl restart librenms-webssh-proxy`.
- **`404 Not Found`:** The `location = /plugin/webssh/ws` block is missing from the active HTTPS Nginx `server {}` block, or Nginx was not reloaded.
- **`502 Bad Gateway`:** `librenms-webssh-proxy` is not running (`sudo journalctl -u librenms-webssh-proxy -n 30`).
- **`401 Unauthorized`:** Expected for `ticket=test`—means Nginx, Origin check, and proxy are all working! If real clicks still fail with `401`, verify `WEBSSH_SECRET` matches identically in `/opt/librenms/.env` and `/etc/librenms-webssh-proxy.env`, then run `php artisan config:clear`.

## Running Tests

```bash
find src config routes tests -name '*.php' -exec php -l {} +
php -d zend.assertions=1 -d assert.exception=1 tests/unit.php
php -d zend.assertions=1 -d assert.exception=1 tests/blade-compile.php
npm --prefix proxy test
```
