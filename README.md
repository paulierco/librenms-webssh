# LibreNMS WebSSH

Open an SSH session to any LibreNMS device from your browser, using your LibreNMS login and permissions.

> **Beta.** It works and gets regular updates, but few people have used it so far. Try it on a test server first. Bug reports and security feedback are welcome.

![SSH terminal on a device page, with demo data](docs/screenshots/device-tab.png)

## What you get

| | |
|---|---|
| **Device tab** | An SSH terminal on every device page, with up to 4 tabs and split view |
| **Workspace** | A full-screen console for several devices, with search, favourites, saved layouts and a 2×2 grid |
| **Bulk Runner** | Run one command on up to 25 devices and export the results |
| **File transfer** | Browse, upload and download files over SFTP (up to 10 MB each) |
| **Jump hosts and SSH keys** | Reach devices through a bastion, and save encrypted SSH keys per user |
| **Session history** | See who connected where and when, replay sessions, and watch or disconnect live ones |
| **Access control** | Admin-only by default, with optional rules per role and approvals for sensitive devices |

It works with devices that accept SSH password, keyboard-interactive or key login. Older switches that need legacy algorithms are supported, but you have to [enable that](docs/CONFIGURATION.md#older-devices).

![The Workspace with two devices side by side, with demo data](docs/screenshots/workspace.png)

### Tested devices

| Device | Version |
|---|---|
| MikroTik RB5009 | RouterOS 7.23 |

Other devices with a normal SSH server should work too. If you try one, please [tell us how it went](https://github.com/paulierco/librenms-webssh/issues).

## How it works

```
Browser  ──WebSocket──►  Nginx / Apache  ──►  WebSSH proxy (Node.js)  ──SSH──►  Device
   │                                                 ▲
   └── asks LibreNMS for permission ── signed, single-use ticket
```

There are two parts: a LibreNMS plugin, and a small proxy service that runs on the same server. LibreNMS checks your permissions and decides which address to connect to. The proxy only accepts connections that LibreNMS has approved.

## Requirements

- LibreNMS 26.x with PHP 8.2 or newer
- Node.js 20 or newer (22 LTS recommended)
- Nginx or Apache, with HTTPS
- Root access to the LibreNMS server

The guide covers normal installs on Debian and Ubuntu. **Docker installs of LibreNMS have not been tested**, and there are no instructions for them yet.

## Install

Add the plugin as the `librenms` user, from `/opt/librenms`:

```bash
composer config --global repositories.librenms-webssh '{"type":"vcs","url":"https://github.com/paulierco/librenms-webssh.git","no-api":true}'
./lnms plugin:add paulierco/librenms-webssh 0.31.0
php artisan config:clear && php artisan view:clear && php artisan route:clear
```

Then set up the proxy service by following the **[installation guide](docs/INSTALL.md)**. The plugin stays hidden until this is done.

## Where to find it

- **One device:** open the device and select the **SSH** tab.
- **Everything else:** go to **Overview → Plugins** and choose Workspace, Bulk Runner, Session History or My Settings.
- **Host keys and approvals:** admins can open these from Session History.

## Before you use it in production

- **Sessions are recorded by default.** Transcripts contain what appears on screen. Common secrets are removed, but not reliably. You can [turn recording off](docs/CONFIGURATION.md#recording-and-history).
- **New host keys are trusted on first connection.** Turn on [strict host keys](docs/CONFIGURATION.md#host-keys) to require admin approval.
- **Command rules only help prevent mistakes.** Set real limits on the devices, with TACACS+, RADIUS or local roles.
- **No independent security audit yet.** This plugin can open SSH sessions to your network, so review it before you rely on it.

See [SECURITY.md](SECURITY.md) for details and for how to report a vulnerability.

## How it's built

Much of the code was written with AI assistants (Claude and Gemini) and directed by the maintainer. Every change runs through automated tests on PHP 8.2 to 8.4 and Node.js 20 and 22. The full history, including the bugs found and fixed, is public.

## Documentation

- [Installation and upgrades](docs/INSTALL.md)
- [Configuration](docs/CONFIGURATION.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
