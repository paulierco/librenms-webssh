# Installation and upgrades

- [New installation](#new-installation)
- [Upgrade](#upgrade)
- [Upgrade from 0.28 or earlier](#upgrade-from-028-or-earlier)

The commands are for Debian and Ubuntu, with LibreNMS in `/opt/librenms`. Replace `https://librenms.example.com` with the address you use in your browser.

## New installation

### 1. Add the plugin

As the `librenms` user, from `/opt/librenms`:

```bash
composer config --global repositories.librenms-webssh '{"type":"vcs","url":"https://github.com/paulierco/librenms-webssh.git","no-api":true}'
./lnms plugin:add community/librenms-webssh 0.30.3
```

In LibreNMS, go to **Overview → Plugins → Plugin Admin** and enable **webssh**.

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

Install Node.js if `node -v` shows nothing or a version below 20:

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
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
sudo rsync -a --delete /opt/librenms/vendor/community/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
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

cd /opt/librenms/vendor/community/librenms-webssh/deploy
sudo cp librenms-webssh-proxy.service /etc/systemd/system/
sudo cp logrotate-webssh /etc/logrotate.d/librenms-webssh
sudo systemctl daemon-reload
sudo systemctl enable --now librenms-webssh-proxy
```

Restart PHP-FPM so LibreNMS can read the logs. Use your PHP version:

```bash
sudo systemctl restart php8.3-fpm
```

### 5. Configure the web server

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

Coming from 0.28 or earlier? Use [the section below](#upgrade-from-028-or-earlier) instead.

The plugin and the proxy must be the same version, so always update both. Restarting the proxy ends active sessions.

First check that the proxy's user exists:

```bash
id librenms-webssh
```

If it says `no such user`, stop and follow [Upgrade from 0.28 or earlier](#upgrade-from-028-or-earlier) instead. Without this user the proxy can't start.

**1.** As `librenms`, from `/opt/librenms`:

```bash
./lnms plugin:add community/librenms-webssh 0.30.3
php artisan config:clear && php artisan view:clear && php artisan route:clear
```

**2.** As root or with `sudo`:

```bash
sudo rsync -a --delete /opt/librenms/vendor/community/librenms-webssh/proxy/ /opt/librenms-webssh-proxy/
cd /opt/librenms-webssh-proxy && sudo npm ci --omit=dev
sudo chown -R root:root /opt/librenms-webssh-proxy
sudo chmod -R a+rX,go-w /opt/librenms-webssh-proxy
sudo cp /opt/librenms/vendor/community/librenms-webssh/deploy/librenms-webssh-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl restart librenms-webssh-proxy
```

**3.** Check that the new version is running:

```bash
sleep 3; curl -s http://127.0.0.1:8765/healthz
```

You should see `"ok":true` and the new version number. If not, see [Troubleshooting](TROUBLESHOOTING.md).

## Upgrade from 0.28 or earlier

Since 0.29 the proxy runs from `/opt/librenms-webssh-proxy`. Since 0.24 it also runs as its own user. If you skip these steps, the proxy may refuse every connection because it cannot read its old files.

1. Stop the proxy: `sudo systemctl stop librenms-webssh-proxy`
2. Update the plugin, using step 1 of [Upgrade](#upgrade).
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
