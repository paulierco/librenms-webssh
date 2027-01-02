# Installation and upgrades

- [New installation](#new-installation)
- [Upgrade](#upgrade)
- [Upgrade from 0.30 or earlier](#upgrade-from-030-or-earlier)
- [Upgrade from 0.28 or earlier](#upgrade-from-028-or-earlier)

The commands are for Debian and Ubuntu, with LibreNMS in `/opt/librenms`. Docker installs have not been tested. Replace `https://librenms.example.com` with the address you use in your browser.

## New installation

### 1. Add the plugin

As the `librenms` user, from `/opt/librenms`:

```bash
./scripts/composer_wrapper.php config --global repositories.librenms-webssh '{"type":"vcs","url":"https://github.com/paulierco/librenms-webssh.git","no-api":true}'
./lnms plugin:add paulierco/librenms-webssh 0.37.0
```

The plugin is normally enabled right away. To check, open **Overview → Plugins → Plugin Admin** in LibreNMS and make sure **webssh** is enabled.

### 2. Create the shared secret

The plugin and the proxy must use the same secret. Generate one:

```bash
openssl rand -hex 32
```

Add it to `/opt/librenms/.env`:

```dotenv
WEBSSH_SECRET=paste-the-secret-here
```

Then, as `librenms` from `/opt/librenms`:

```bash
php artisan config:clear && php artisan view:clear && php artisan route:clear
```

### 3. Install the proxy

The remaining commands need root or `sudo`.

Install Node.js if `node -v` shows nothing or a version below 22:

```bash
curl -fsSL https://deb.nodesource.com/setup_24.x | sudo -E bash -
sudo apt install -y nodejs rsync
```

Create a separate user for the proxy, and let LibreNMS read its logs:

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin librenms-webssh
sudo usermod -aG librenms-webssh librenms
sudo install -d -o librenms-webssh -g librenms-webssh -m 750 /var/log/librenms-webssh
```

Copy the proxy to a folder that only root can change:

```bash
sudo mkdir -p /opt/librenms-webssh-proxy
sudo rsync -a --delete /opt/librenms/vendor/paulierco/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
cd /opt/librenms-webssh-proxy && sudo npm ci --omit=dev
sudo chown -R root:root /opt/librenms-webssh-proxy
sudo chmod -R a+rX,go-w /opt/librenms-webssh-proxy
```

### 4. Configure the proxy

Create `/etc/librenms-webssh-proxy.env`:

```dotenv
WEBSSH_SECRET=paste-the-same-secret-here
WEBSSH_ALLOWED_ORIGIN=https://librenms.example.com
```

`WEBSSH_ALLOWED_ORIGIN` must match the address in your browser exactly, without a slash at the end.

Protect the file, then start the service:

```bash
sudo chown root:root /etc/librenms-webssh-proxy.env
sudo chmod 600 /etc/librenms-webssh-proxy.env

cd /opt/librenms/vendor/paulierco/librenms-webssh/deploy
sudo cp librenms-webssh-proxy.service /etc/systemd/system/
sudo cp logrotate-webssh /etc/logrotate.d/librenms-webssh
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-webssh-proxy
```

Restart PHP-FPM so LibreNMS can read the logs. First find the name of the service, because it depends on your PHP version:

```bash
systemctl list-units --type=service 'php*fpm*'
```

Then restart it, for example:

```bash
sudo systemctl restart php8.5-fpm
```

### 5. Configure the web server

#### Set up HTTPS first

The LibreNMS install guide only sets up HTTP. If you already open LibreNMS with `https://`, skip to the next part.

If your server has a public domain name, the easiest way is a free certificate from [Let's Encrypt](https://certbot.eff.org/). For a test server, you can create a self-signed one. Your browser will warn you about it:

```bash
sudo openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
  -keyout /etc/ssl/private/librenms.key -out /etc/ssl/certs/librenms.crt \
  -subj "/CN=librenms.example.com" -addext "subjectAltName=DNS:librenms.example.com"
```

If you use an IP address instead of a name, write `IP:192.0.2.10` in place of `DNS:librenms.example.com`.

Then add these lines to the LibreNMS `server` block, below `listen 80;`:

```nginx
listen 443 ssl;
ssl_certificate     /etc/ssl/certs/librenms.crt;
ssl_certificate_key /etc/ssl/private/librenms.key;
```

From now on, open LibreNMS with `https://`. If the address differs from `WEBSSH_ALLOWED_ORIGIN`, correct it in `/etc/librenms-webssh-proxy.env` and restart the proxy.

#### Forward the WebSocket

**Nginx:** add this inside the LibreNMS `server` block that handles HTTPS (`listen 443`):

```nginx
location = /plugin/webssh/ws {
    access_log off;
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

```bash
sudo nginx -t && sudo systemctl reload nginx
```

**Apache:** use [`deploy/apache-snippet.conf`](../deploy/apache-snippet.conf) instead.

### 6. Check that it works

```bash
curl -s http://127.0.0.1:8765/healthz
```

You should see `"ok":true`. Now open a device in LibreNMS, select the **SSH** tab and connect. If it fails, see [Troubleshooting](TROUBLESHOOTING.md).

## Upgrade

Coming from 0.30 or earlier? The package has a new name, so use [the section below](#upgrade-from-030-or-earlier) instead.

The plugin and the proxy must be the same version, so always update both. Restarting the proxy ends active sessions.

First check that the proxy's user exists:

```bash
id librenms-webssh
```

If it says `no such user`, stop and follow [Upgrade from 0.28 or earlier](#upgrade-from-028-or-earlier) instead. Without this user the proxy can't start.

**1.** As `librenms`, from `/opt/librenms`:

```bash
./lnms plugin:add paulierco/librenms-webssh 0.37.0
php artisan config:clear && php artisan view:clear && php artisan route:clear
```

**2.** Database migration:

LibreNMS runs `lnms migrate --force` automatically during its daily update, which creates the audit table and adds the new `event_id` column and index. You can also run it right away as `librenms` from `/opt/librenms`:

```bash
php artisan migrate --force
```

Session History works with or without this table and always reads from both the database and the log files. To store new sessions in the database (and import older ones), see [Keep history in the database](CONFIGURATION.md#keep-history-in-the-database). To delete old database rows, set `WEBSSH_AUDIT_DB_RETENTION_DAYS` (default `0`, keep forever) and run `php artisan webssh:prune-audit --dry-run` before scheduling it.

**3.** Update the proxy. Use an account that can run `sudo`, not the `librenms` user:

```bash
sudo rsync -a --delete /opt/librenms/vendor/paulierco/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
cd /opt/librenms-webssh-proxy && sudo npm ci --omit=dev
sudo chown -R root:root /opt/librenms-webssh-proxy
sudo chmod -R a+rX,go-w /opt/librenms-webssh-proxy
sudo cp /opt/librenms/vendor/paulierco/librenms-webssh/deploy/librenms-webssh-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl restart librenms-webssh-proxy
```

**4.** Check that the new version is running:

```bash
sleep 3; curl -s http://127.0.0.1:8765/healthz
```

You should see `"ok":true` and the new version number. If not, see [Troubleshooting](TROUBLESHOOTING.md).

## Upgrade from 0.30 or earlier

In 0.31 the package was renamed from `community/librenms-webssh` to `paulierco/librenms-webssh`. **Switch as soon as you can.** The old name can no longer be installed, so LibreNMS updates may fail until you do.

Coming from 0.28 or earlier? Read [the next section](#upgrade-from-028-or-earlier) first.

**1.** As `librenms`, from `/opt/librenms`, remove the old package and add the new one:

```bash
./lnms plugin:remove community/librenms-webssh
./lnms plugin:add paulierco/librenms-webssh 0.37.0
php artisan config:clear && php artisan view:clear && php artisan route:clear
```

Don't open **Plugin Admin** between the first two commands, because LibreNMS then forgets whether the plugin was enabled. If the SSH tab is missing afterwards, enable **webssh** there again.

**2.** Update the proxy with steps 2 and 3 of [Upgrade](#upgrade).

Your settings, saved keys, host keys and session history are kept.

## Upgrade from 0.28 or earlier

Since 0.29 the proxy runs from `/opt/librenms-webssh-proxy`. Since 0.24 it also runs as its own user. If you skip these steps, the proxy may refuse every connection because it cannot read its old files.

1. Stop the proxy: `sudo systemctl stop librenms-webssh-proxy`
2. Update the plugin, using step 1 of [Upgrade from 0.30 or earlier](#upgrade-from-030-or-earlier).
3. Follow [step 3](#3-install-the-proxy) of the new installation. If the user already exists, ignore that message.
4. Give the existing logs and host keys to the new user:

   ```bash
   sudo chown -R librenms-webssh:librenms-webssh /var/log/librenms-webssh
   ```

5. Keep your existing `/etc/librenms-webssh-proxy.env`, and run the commands that follow it in [step 4](#4-configure-the-proxy).
6. Start the new version: `sudo systemctl restart librenms-webssh-proxy`

Two defaults also changed in 0.24:

- Personal jump hosts are off. To allow them, see [Jump hosts](CONFIGURATION.md#jump-hosts).
- Snapshots are visible only to their author and admins. To share them, see [Recording and history](CONFIGURATION.md#recording-and-history).
