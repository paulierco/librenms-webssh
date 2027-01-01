# Troubleshooting

Start with these two commands on the LibreNMS server:

```bash
curl -s http://127.0.0.1:8765/healthz
sudo journalctl -u librenms-webssh-proxy -n 30 --no-pager
```

If the first one doesn't show `"ok":true`, the proxy isn't running and the log will say why:

| Log message | What to do |
|---|---|
| `Failed to determine user credentials` or `status=217/USER` | The user `librenms-webssh` doesn't exist. Follow [Upgrade from 0.28 or earlier](INSTALL.md#upgrade-from-028-or-earlier). |
| `Cannot find module` or `Cannot find package` | Run step 3 of [Upgrade](INSTALL.md#upgrade) again. |
| `EADDRINUSE` | Another program uses port 8765. Often it's an old copy of the proxy. |

## The SSH tab is missing

- The plugin is not enabled in **Overview → Plugins → Plugin Admin**.
- `WEBSSH_SECRET` is missing from `/opt/librenms/.env` or shorter than 32 characters.
- Your account isn't allowed. Only admins have access [by default](CONFIGURATION.md#who-can-use-it).
- The configuration is cached. Run `php artisan config:clear` as `librenms`.

## The connection fails

The SSH tab and the Workspace tell you whether the proxy is running. If it is running, test the whole path.

Use your own address in both places:

```bash
curl -i -N --http1.1 --max-time 5 \
  -H "Connection: Upgrade" -H "Upgrade: websocket" \
  -H "Sec-WebSocket-Version: 13" -H "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" \
  -H "Origin: https://librenms.example.com" \
  "https://librenms.example.com/plugin/webssh/ws?ticket=test"
```

| Result | Meaning | What to do |
|---|---|---|
| `401` | The web server and proxy work. The test ticket is meant to fail. | If real connections also fail, `WEBSSH_SECRET` differs between the two files, or the server clock is wrong. |
| `403` | The address isn't allowed. | Make `WEBSSH_ALLOWED_ORIGIN` match your browser address exactly, then restart the proxy. |
| `404` | The web server doesn't know the path. | Add the `location` block to the HTTPS `server` block and reload Nginx. |
| `502` | The proxy isn't running. | Check its log. |

## The device refuses the connection

| Message | What to do |
|---|---|
| Legacy algorithms, or "no matching key exchange" | [Allow legacy algorithms](CONFIGURATION.md#older-devices) for that device type. |
| Host key changed | Check that the device was really replaced or reset. An admin can then approve the key on the **Host keys** page. |
| Unknown host key | [Strict host keys](CONFIGURATION.md#host-keys) are on. An admin must approve the key first. |
| Host key database is unreadable | Run `sudo chown -R librenms-webssh:librenms-webssh /var/log/librenms-webssh`, then restart the proxy. |

## Bulk Runner

- **"Untrusted SSH host key":** connect to the device once from its SSH tab, or have an admin approve the key.
- **"Aborted remaining devices":** the login failed, so the job stopped to avoid locking your account.
- **"Timed out":** the device didn't finish in time. Increase `WEBSSH_BULK_TIMEOUT` (30 seconds at most). The command may still have run, so check the device before you retry.
- **"Output cut off":** the output was larger than 256 KB. Use a more specific command, or open the device directly.

## "The plugin is version X, but the proxy is version Y"

The proxy is a separate program, so it has to be updated too. Run step 3 of [Upgrade](INSTALL.md#upgrade) with `sudo`, from your own administrator account.

"Operation not permitted" or "Permission denied" during that step means that you ran the commands without `sudo`. Nothing was changed, so just run them again with `sudo`.

## Session history is empty

- LibreNMS can't read the logs. Check that `id librenms` lists the `librenms-webssh` group, then restart PHP-FPM.
- `WEBSSH_AUDIT_DIR` differs between the two configuration files.

## Composer asks for a GitHub token

Run the first command from the [installation guide](INSTALL.md#1-add-the-plugin) again. Its `"no-api": true` setting avoids the GitHub limit.

## "Could not be resolved to an installable set of packages"

If the message names `community/librenms-webssh`, your server still uses the old package name. Follow [Upgrade from 0.30 or earlier](INSTALL.md#upgrade-from-030-or-earlier).
