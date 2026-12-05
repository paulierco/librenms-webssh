# LibreNMS WebSSH

A native LibreNMS device-tab SSH terminal plugin (`xterm.js`) paired with a lightweight WebSocket-to-SSH bridge (`proxy/`).

## Features

- **Native LibreNMS Device Tab (`SSH`):** Sits right alongside `Overview`, `Ports`, `Akvorado`, and `Notes`—matches LibreNMS light and dark mode, with zero iframe chrome and zero external CDNs (`xterm.js` is bundled locally).
- **Single Login (Local or LDAP/AD):** Inherits your LibreNMS authentication, restricts access to admins by default (`WEBSSH_ALLOWED_ROLES` / `WEBSSH_ALLOWED_USERS`), and prefills your LibreNMS/LDAP username.
- **Server-Side Target Binding:** The browser never chooses the target IP. Laravel resolves the device's management IP (or `WEBSSH_DEVICE_MAP` override) and mints a 30-second, single-use HMAC-SHA256 signed ticket.
- **Built for Network Gear:** Supports password, keyboard-interactive (RADIUS/TACACS+/PAM), per-session and AES-256-GCM saved SSH private keys, **Jump Servers (`ProxyJump`)** (shared admin bastions or per-user saved jump hosts), and opt-in legacy SSH KEX/ciphers for older switches (MikroTik RouterOS, Alcatel-Lucent OmniSwitch, Cisco IOS/NX-OS, Junos, Linux).
- **OS-Aware Quick Commands:** One-click read-only diagnostic snippets tailored to the device's LibreNMS OS.
- **Audit Log & Sanitized Transcripts:** Records who connected, which device, duration, and optional ANSI-stripped session logs—browsable per device and from **Plugins → WebSSH — Session History**.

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
./lnms plugin:add community/librenms-webssh 0.8.10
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
# WEBSSH_ALLOWED_USERS=netops,paul
# WEBSSH_DEFAULT_PORT=22
# WEBSSH_ALLOW_LEGACY_CRYPTO=true
# WEBSSH_ALLOW_SAVED_KEYS=true
# WEBSSH_ALLOW_USER_JUMP_HOSTS=true
# WEBSSH_JUMP_HOSTS='{"dc1":{"name":"DC1 Bastion","host":"10.0.0.1","port":22,"username":"netops"}}'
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

Install the 2 runtime Node.js dependencies (`ws` + `ssh2`) as the `librenms` user:

```bash
cd /opt/librenms/vendor/community/librenms-webssh/proxy
npm ci --omit=dev
```

Create `/etc/librenms-webssh-proxy.env` (`chmod 600`, owned by `librenms:librenms`):

```dotenv
WEBSSH_SECRET=<same-secret-as-librenms-env>
WEBSSH_BIND=127.0.0.1
WEBSSH_PORT=8765
WEBSSH_WS_PATH=/plugin/webssh/ws
WEBSSH_ALLOWED_ORIGIN=https://your-librenms.example.com
WEBSSH_AUDIT_DIR=/var/log/librenms-webssh
WEBSSH_RECORD_TRANSCRIPTS=true
WEBSSH_IDLE_TIMEOUT=900
```

Create the audit directory and enable the systemd unit:

```bash
sudo mkdir -p /var/log/librenms-webssh
sudo chown librenms:librenms /var/log/librenms-webssh
sudo chmod 750 /var/log/librenms-webssh

sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/librenms-webssh-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-webssh-proxy
```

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
