# LibreNMS WebSSH

Open an SSH session to any LibreNMS device from your browser, using your LibreNMS login and permissions.

> **Beta.** It works and gets regular updates, but few people have used it so far. Try it on a test server first. Bug reports and security feedback are welcome.

![An SSH session on a device page, with demo data](docs/screenshots/device-tab.png)

## What you get

| | |
|---|---|
| **[Device tab](docs/USER_GUIDE.md#connect-to-a-device)** | An SSH terminal on every device page, with up to 4 tabs and split view |
| **[Workspace](docs/USER_GUIDE.md#workspace)** | Up to 8 devices in tabs, 1, 2 or 4 on screen, with favourites, saved workspaces and quick open |
| **[Bulk Runner](docs/USER_GUIDE.md#bulk-runner)** | One command on up to 25 devices. Equal answers are grouped, and differences are highlighted |
| **[Session history](docs/USER_GUIDE.md#session-history)** | Who connected, when, and what happened. Replay sessions, and watch or disconnect live ones |
| **[Files](docs/USER_GUIDE.md#files)** | Browse, upload and download over SFTP, up to 10 MB per file |
| **[Troubleshooting tools](docs/USER_GUIDE.md#playbooks-and-snapshots)** | Ready-made `show` commands per device type, and before-and-after comparisons |
| **[Sharing](docs/USER_GUIDE.md#share-a-session)** | Let a colleague follow your session, after you accept the request |
| **Login options** | Passwords, one-time codes, encrypted saved SSH keys, jump hosts, or [stored credentials](docs/CONFIGURATION.md#ssh-keys-and-stored-credentials) |
| **[Access control](docs/CONFIGURATION.md#who-can-use-it)** | Admin-only by default, with optional rules per role, command rules, and [approvals](docs/USER_GUIDE.md#approvals) for sensitive devices |

It works in light and dark mode, and on a phone.

It should work with any device that accepts an SSH password, keyboard-interactive or key login. Older switches that need legacy algorithms are supported, but you have to [enable that](docs/CONFIGURATION.md#older-devices). If a device gives you trouble, please [open an issue](https://github.com/paulierco/librenms-webssh/issues).

## Screenshots

All of them show demo data. The [user guide](docs/USER_GUIDE.md) has more.

**Workspace:** two devices side by side.

![The Workspace with two devices side by side](docs/screenshots/workspace.png)

**Bulk Runner:** see at once which switch is different.

![Bulk Runner results, grouped by answer](docs/screenshots/bulk-runner.png)

**Session history:** everything that happened in one session.

![Session history with the details of one session](docs/screenshots/history.png)

## How it works

```
Browser  ──WebSocket──►  Nginx / Apache  ──►  WebSSH proxy (Node.js)  ──SSH──►  Device
   │                                                 ▲
   └── asks LibreNMS for permission ── signed, single-use ticket
```

There are two parts: a LibreNMS plugin, and a small proxy service that runs on the same server. LibreNMS checks your permissions and decides which address to connect to. The proxy only accepts connections that LibreNMS has approved.

## Requirements

- LibreNMS 26.x or newer, with PHP 8.2 or newer
- Node.js 22 or newer (24 LTS recommended)
- Nginx or Apache, with HTTPS
- Root access to the LibreNMS server

The guide covers normal installs on Debian and Ubuntu. **Docker installs of LibreNMS have not been tested**, and there are no instructions for them yet.

## Install

Add the plugin as the `librenms` user, from `/opt/librenms`:

```bash
./scripts/composer_wrapper.php config --global repositories.librenms-webssh '{"type":"vcs","url":"https://github.com/paulierco/librenms-webssh.git","no-api":true}'
./lnms plugin:add paulierco/librenms-webssh 0.36.0
php artisan config:clear && php artisan view:clear && php artisan route:clear
```

Then set up the proxy service by following the **[installation guide](docs/INSTALL.md)**. The plugin stays hidden until this is done.

## Where to find it

- **One device:** open the device and select the **SSH** tab.
- **Everything else:** go to **Overview → Plugins** and open Workspace, Bulk Runner, Session History or My Settings. A menu on each page leads to the others.

The [user guide](docs/USER_GUIDE.md) explains every page.

## Before you use it in production

- **Sessions are recorded by default.** Transcripts contain what appears on screen. Common secrets are removed, but not reliably. You can [turn recording off](docs/CONFIGURATION.md#recording-and-history), and choose [whether secrets are hidden](docs/CONFIGURATION.md#hide-secrets-in-recordings-and-snapshots).
- **New host keys are trusted on first connection.** Turn on [strict host keys](docs/CONFIGURATION.md#host-keys) to require admin approval.
- **Command rules only help prevent mistakes.** Set real limits on the devices, with TACACS+, RADIUS or local roles.
- **No independent security audit yet.** This plugin can open SSH sessions to your network, so review it before you rely on it.

See [SECURITY.md](SECURITY.md) for details and for how to report a vulnerability.

## How it's built

Much of the code was written with AI assistants (Claude and Gemini) and directed by the maintainer. Every change runs through automated tests on PHP 8.2 to 8.5 and Node.js 22 and 24, against a real MariaDB database, and in a real browser. The full history, including the bugs found and fixed, is public.

## Documentation

- [User guide](docs/USER_GUIDE.md)
- [Installation and upgrades](docs/INSTALL.md)
- [Configuration](docs/CONFIGURATION.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE)
