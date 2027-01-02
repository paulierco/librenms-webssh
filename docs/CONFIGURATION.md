# Configuration

You only need `WEBSSH_SECRET` and `WEBSSH_ALLOWED_ORIGIN` to start. Everything on this page is optional. To learn how to use the pages, see the [user guide](USER_GUIDE.md).

- [Where settings go](#where-settings-go)
- [Who can use it](#who-can-use-it)
- [Connecting to devices](#connecting-to-devices)
- [Older devices](#older-devices)
- [Host keys](#host-keys)
- [Jump hosts](#jump-hosts)
- [SSH keys and stored credentials](#ssh-keys-and-stored-credentials)
- [Recording and history](#recording-and-history)
- [Sensitive devices and approvals](#sensitive-devices-and-approvals)
- [Command rules](#command-rules)
- [Bulk Runner](#bulk-runner)
- [Quick Connect](#quick-connect)
- [Session limits](#session-limits)
- [Changing the secret](#changing-the-secret)
- [Advanced settings](#advanced-settings)

## Where settings go

There are two files:

| | File | After a change |
|---|---|---|
| **LibreNMS** | `/opt/librenms/.env` | As `librenms`: `php artisan config:clear` |
| **Proxy** | `/etc/librenms-webssh-proxy.env` | `sudo systemctl restart librenms-webssh-proxy` (ends active sessions) |

The tables below show which file each setting belongs in. **Both** means the value must be the same in both files.

Put JSON values on one line, inside single quotes.

## Who can use it

Only LibreNMS admins have access by default. Users also need LibreNMS permission to view the device.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_ALLOWED_ROLES` | LibreNMS | `admin` | Roles that can use WebSSH, separated by commas |
| `WEBSSH_ALLOWED_USERS` | LibreNMS | none | Extra usernames that can use WebSSH |
| `WEBSSH_ALLOWED_CLIENT_CIDRS` | LibreNMS | any | Comma-separated IPv4/IPv6 addresses or CIDRs allowed to start SSH connections, bulk jobs, watch, join tickets, or host-key scans. Non-string values (such as `false`) and malformed entries fail closed. Read-only UI pages remain reachable so admins can review history and revoke grants. Behind a reverse proxy, configure Laravel's trusted proxies so the client IP is accurate. |
| `WEBSSH_ABILITY_ROLES` | LibreNMS | none | Change who can use a single feature |

This example lets the `netops` role connect, but keeps file transfer and Bulk Runner for admins:

```dotenv
WEBSSH_ALLOWED_ROLES=admin,netops
WEBSSH_ABILITY_ROLES='{"sftp":"admin","bulk":"admin"}'
```

Use `"none"` to turn a feature off for everyone. If the JSON is invalid, all access is denied. **Settings → Permissions** shows what applies to you.

| Feature | Name | Default |
|---|---|---|
| Connect to devices | `connect` | Everyone allowed above |
| File transfer | `sftp` | Everyone allowed above |
| Bulk Runner | `bulk` | Everyone allowed above |
| Type into several terminals at once | `broadcast` | Everyone allowed above |
| Share a session, view only | `share.ro` | Everyone allowed above |
| Share a session, with typing | `share.rw` | Off. Also needs `WEBSSH_ALLOW_SHARE_RW=true` in LibreNMS |
| Connect to devices not in LibreNMS | `adhoc` | Off. See [Quick Connect](#quick-connect) |
| Use any SSH port | `connect.port_override` | Admins |
| Watch live sessions | `watch` | Admins |
| Disconnect sessions | `kill` | Admins |
| Approve host keys | `trust_hostkey` | Admins |
| Use Bulk Runner on sensitive devices | `bulk.sensitive` | Admins |
| Manage shared settings templates | `templates.manage` | Admins |
| Use stored device credentials | `broker` | Admins |
| Skip an approval in an emergency | `break_glass` | Off. See [approvals](#sensitive-devices-and-approvals) |

`WEBSSH_ALLOW_BULK=false` and `WEBSSH_ALLOW_BROADCAST=false` turn those features off completely, whatever the roles say.

## Connecting to devices

WebSSH connects to the device's IP address in LibreNMS, on port 22.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_DEFAULT_PORT` | LibreNMS | `22` | SSH port for all devices |
| `WEBSSH_ALLOWED_PORTS` | LibreNMS | `22` | Other ports that non-admins may choose, separated by commas |
| `WEBSSH_DEVICE_MAP` | LibreNMS | none | Different settings for individual devices |
| `WEBSSH_REQUIRE_NOTES_ACK` | LibreNMS | `false` | Make users confirm the device notes before connecting |

Use the device ID or hostname in the device map. Every field is optional:

```dotenv
WEBSSH_DEVICE_MAP='{"123":{"host":"10.0.0.5","port":2222,"username":"netops"},"sw1.example.net":{"jump":"dc1"}}'
```

## Older devices

Some older switches only support SSH algorithms that are no longer considered secure. Allow them only for the device types that need them:

```dotenv
WEBSSH_LEGACY_OS=aos6,procurve
```

Use the LibreNMS OS names, separated by commas. For a single device, set `"legacy":true` in `WEBSSH_DEVICE_MAP`. `WEBSSH_ALLOW_LEGACY_CRYPTO=true` allows them for every device, so avoid it if you can. All of these go in the LibreNMS file.

## Host keys

A host key proves that you're talking to the right device. By default, WebSSH trusts a key the first time it sees it and refuses the connection if it changes later. Bulk Runner never trusts new keys unless an admin selects that option for the job.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_STRICT_HOSTKEY` | Proxy | `false` | Refuse new keys until an admin approves them |

Admins approve, reject or scan keys on the **Host keys** page.

## Jump hosts

Use a jump host when LibreNMS can't reach a device directly.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_JUMP_HOSTS` | LibreNMS | none | Jump hosts available to everyone |
| `WEBSSH_ALLOW_USER_JUMP_HOSTS` | LibreNMS | `false` | Let users add their own in Settings |
| `WEBSSH_JUMP_ALLOWED_CIDRS` | LibreNMS | any | Networks allowed for users' own jump hosts |

```dotenv
WEBSSH_JUMP_HOSTS='{"dc1":{"name":"DC1 bastion","host":"10.0.0.1","port":22,"username":"netops","auto_subnets":"10.50.0.0/16"}}'
```

With `auto_subnets`, the jump host is selected automatically for devices in those networks.

## SSH keys and stored credentials

Users can save SSH private keys in **Settings → SSH keys**. The keys are encrypted and are never sent back to the browser in readable form. Passwords and key passphrases are not saved.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_ALLOW_SAVED_KEYS` | LibreNMS | `true` | Let users save SSH keys |
| `WEBSSH_VAULT_KEY` | LibreNMS | uses `WEBSSH_SECRET` | Separate encryption key for saved SSH keys, at least 32 characters |

WebSSH can also log in with credentials that users never see. Choose a source with `WEBSSH_CREDENTIAL_PROVIDER`, in the LibreNMS file:

| Value | Source | Settings |
|---|---|---|
| `none` | Off (default) | |
| `librenms` | The LibreNMS `.env` file | `WEBSSH_CREDENTIAL_MAP` |
| `vault` | HashiCorp Vault, KV version 2 | `WEBSSH_VAULT_ADDR`, `WEBSSH_VAULT_TOKEN`, `WEBSSH_VAULT_MOUNT` (`secret`), `WEBSSH_VAULT_PREFIX` (`librenms/webssh`) |
| `http` | Your own web service | `WEBSSH_BROKER_URL`, `WEBSSH_BROKER_TOKEN` |

Each entry can contain `username`, `password` and `private_key`.

- **`librenms`:** entries are matched by device ID, then OS, then `*` for everything else. The passwords are stored in plain text in `.env`:

  ```dotenv
  WEBSSH_CREDENTIAL_MAP='{"123":{"username":"admin","password":"example"},"os:routeros":{"username":"netops","password":"example"}}'
  ```

- **`vault`:** the entry name is the device hostname, under the mount and prefix above.
- **`http`:** WebSSH sends a JSON `POST` with `device_id`, `hostname`, `os` and `user`, and expects the entry back as JSON.

## Recording and history

Every session is logged. The screen output is also recorded by default, so it can be read or replayed later.

Recordings can contain confidential data. WebSSH removes common passwords and SNMP communities, but it can't find all of them.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_RECORD_TRANSCRIPTS` | Proxy | `true` | Record screen output |
| `WEBSSH_RECORD_COMMANDS` | Proxy | `false` | Opt-in searchable `command_submitted` audit events (always redacted, skips secret prompts; edited/shared lines marked approximate) |
| `WEBSSH_AUDIT_RETENTION_DAYS` | Proxy | `0` (keep forever) | Delete recordings after this many days |
| `WEBSSH_REDACT_SECRETS` | Both | `true` | Remove common secrets from recordings and snapshots (fallback when the admin switch has never been saved) |
| `WEBSSH_REDACTION_POLICY_FILE` | LibreNMS | `storage/app/webssh-redaction-policy.json` | Where the admin "Hide secrets in recordings and snapshots" setting is stored |
| `WEBSSH_AUDIT_DIR` | Both | `/var/log/librenms-webssh` | Where logs, recordings and host keys are stored |
| `WEBSSH_AUDIT_ENABLED` | LibreNMS | `true` | Show Session History in LibreNMS |
| `WEBSSH_EVENTLOG_ENABLED` | LibreNMS | `true` | Add connections to the device's LibreNMS event log |
| `WEBSSH_SHARED_SNAPSHOTS` | LibreNMS | `false` | Let everyone who can view a device see its saved snapshots |

### Hide secrets in recordings and snapshots

Admins can turn this on or off from **Settings → Recording and privacy** without restarting the proxy.

- **On by default.** Known passwords, SNMP communities and keys are replaced with `[REDACTED]` before they are saved in recordings and snapshots.
- **The live terminal always shows everything.** This setting only affects saved files.
- **Existing recordings do not change.** Changing the switch applies only to new sessions and new snapshots. Sessions that are already open keep the setting they started with.
- **Order of priority:** the saved setting in Settings wins. If nothing has been saved yet, `WEBSSH_REDACT_SECRETS` is used. If the saved file cannot be read or is damaged, secrets stay hidden and an error is logged.
- **Audit trail:** every change is recorded in Session History with who changed it, when, and the old and new values. Recordings saved while hiding is off are marked as **Not redacted**.
- **Warnings:** while it is off, admins see a warning on the Settings page and at the top of Session History.

### Keep history in the database

Session History always works with or without the database. LibreNMS creates the table automatically during its daily update, and History combines both the database and the log files.

1. To have the proxy save new sessions into the database, add this to the proxy file (using your LibreNMS address) and restart the proxy:

   ```dotenv
   WEBSSH_LARAVEL_INGEST_URL=https://librenms.example.com/plugin/webssh/internal/audit-ingest
   ```

   Without this setting, new sessions are saved only to the log files (approval events are still saved to the database when the table exists).

2. To add older records from `audit.jsonl` into the database, run as `librenms` from `/opt/librenms`:

   ```bash
   php artisan migrate --force
   php artisan webssh:import-audit
   ```

3. To delete old database rows automatically, set `WEBSSH_AUDIT_DB_RETENTION_DAYS` (default `0`, keep forever) and run `php artisan webssh:prune-audit --dry-run` before scheduling it without `--dry-run`.

## Sensitive devices and approvals

You can require a change number, or a second person's approval, for the devices in certain LibreNMS device groups. All of these settings go in the LibreNMS file.

| Setting | Default | Purpose |
|---|---|---|
| `WEBSSH_SENSITIVE_GROUPS` | none | Device group names or IDs, separated by commas |
| `WEBSSH_SENSITIVE_REASON_PATTERN` | `^CHG-\d+` | Format of the reason users must enter |
| `WEBSSH_REQUIRE_SECOND_PERSON` | `false` | Require approval from another admin |
| `WEBSSH_APPROVAL_TTL_MINUTES` | `15` | How long a request is valid (1 to 120) |
| `WEBSSH_APPROVAL_SINGLE_USE` | `true` | Allow one connection per approval |
| `WEBSSH_ALLOW_BREAK_GLASS` | `false` | Allow connecting without approval in an emergency |
| `WEBSSH_BREAK_GLASS_ROLES` | `admin` | Who can do that |
| `WEBSSH_BREAK_GLASS_NOTIFY_EMAIL` | none | Addresses to notify when it happens |

If you rename a group in LibreNMS, update this setting too. Otherwise its devices are no longer protected. Using group IDs avoids the problem.

### Scheduled access grants

Admins can pre-approve time-boxed maintenance access on the **Approvals** page (`/plugin/webssh/approvals`) without waiting for a live request:

- Bound to an existing LibreNMS user (who must still have permission to view the device), a specific device, a reason matching `WEBSSH_SENSITIVE_REASON_PATTERN`, and a UTC start/end window (maximum 30 days).
- Multi-use by default for the duration of the window (can be set to single-use). Active and scheduled grants are retained across pruning and can be revoked immediately from the Approvals page.
- Second-person rules still apply when `WEBSSH_REQUIRE_SECOND_PERSON=true` (admins cannot grant access to themselves).
- Interactive sessions only; no anonymous shareable links are generated. All grants, uses, and revocations are recorded in Session History.

## Command rules

You can allow or block commands for each role with regular expressions.

> These rules help prevent mistakes. They are not a security boundary, because users can find ways around them. Set real limits on the devices, with TACACS+, RADIUS or local roles.

```dotenv
WEBSSH_COMMAND_POLICIES='{"readonly":{"allow":"^(show|display|get|ping|traceroute|/(interface|ip|system)(\\s+[a-z0-9-]+)*\\s+print)\\b"},"operator":{"deny":"\\b(reload|reboot|wr(?:i(?:te?)?)?\\s+er(?:a(?:se?)?)?|conf(?:i(?:g(?:u(?:re?)?)?)?)?\\s+t(?:erm(?:inal)?)?)\\b"}}'
```

In this example, `readonly` users can only run commands that display information. `operator` users can run anything except the listed commands.

This setting goes in the LibreNMS file. When a rule applies to a user:

- File transfer, Tab completion and the arrow keys are turned off, and `?` is ignored.
- Commands can't be combined with `;`, `&`, `||` or similar.
- With an `allow` rule, output can only be piped to simple filters such as `include` or `grep`. The characters `>`, `[`, `]`, `{` and `}` are blocked.
- If the rule is invalid, the connection is refused.

Admins are not affected unless you add an `admin` rule.

## Bulk Runner

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_ALLOW_BULK` | LibreNMS | `true` | Turn Bulk Runner on or off |
| `WEBSSH_BULK_CONCURRENCY` | LibreNMS | `10` | Devices contacted at the same time per job (1 to 20) |
| `WEBSSH_BULK_TIMEOUT` | LibreNMS | `15` | Seconds allowed per device (5 to 30) |
| `WEBSSH_MAX_CONCURRENT_BULK` | Proxy | `20` | Devices contacted at the same time across all jobs |

Devices are tried one at a time until a login works, then the rest run together. If a login fails first, the job stops so that a wrong password doesn't lock your account.

A job can have up to 25 devices, and keeps up to 256 KB of output per device.

## Quick Connect

Quick Connect opens SSH sessions to addresses that are not in LibreNMS. It is off by default. Admins turn it on in **Settings → Quick Connect**, where they must also choose the allowed networks. The settings below, in the LibreNMS file, are only used until the form is saved for the first time.

| Setting | Default | Purpose |
|---|---|---|
| `WEBSSH_ALLOW_ADHOC` | `false` | Turn Quick Connect on |
| `WEBSSH_ADHOC_ALLOWED_CIDRS` | none | Allowed networks (required) |
| `WEBSSH_ADHOC_ALLOWED_PORTS` | `22` | Allowed ports |
| `WEBSSH_ADHOC_ROLES` | `admin` | Allowed roles |

## Session limits

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_IDLE_TIMEOUT` | Both | `3600` | Disconnect after this many seconds without activity |
| `WEBSSH_MAX_SESSION_SECONDS` | Proxy | `0` (no limit) | Longest session allowed |
| `WEBSSH_MAX_SESSIONS_PER_USER` | Proxy | `8` | Open sessions per user |
| `WEBSSH_MAX_TOTAL_SESSIONS` | Proxy | `100` | Open sessions in total |
| `WEBSSH_AUTH_COOLDOWN_MAX_FAILURES` | Proxy | `3` | Failed SSH logins (per LibreNMS user + SSH username) before pausing logins; `0` disables |
| `WEBSSH_AUTH_COOLDOWN_WINDOW_SECONDS` | Proxy | `600` | Window in seconds for counting failed SSH logins |
| `WEBSSH_AUTH_COOLDOWN_SECONDS` | Proxy | `300` | Cooldown pause length in seconds after reaching the failure threshold; `0` disables |
| `WEBSSH_WORKSPACE_MAX_TABS` | LibreNMS | `8` | Tabs in the Workspace (2 to 16) |

## Changing the secret

1. Generate a new secret with `openssl rand -hex 32`.
2. In **both** files, move the old value to `WEBSSH_SECRET_PREVIOUS` and put the new one in `WEBSSH_SECRET`.
3. Clear the LibreNMS configuration cache and restart the proxy.
4. Re-encrypt saved SSH keys. As `librenms`, from `/opt/librenms`:

   ```bash
   php artisan webssh:rekey-vault
   ```

5. If it reports 0 failed, remove `WEBSSH_SECRET_PREVIOUS` from both files and repeat step 3.

## Advanced settings

Most installations never need these.

| Setting | File | Default | Purpose |
|---|---|---|---|
| `WEBSSH_INTERNAL_TOKEN` | Both | uses `WEBSSH_SECRET` | Separate token for traffic between LibreNMS and the proxy, at least 32 characters |
| `WEBSSH_WS_PATH` | Both | `/plugin/webssh/ws` | WebSocket path. Change it in the web server too |
| `WEBSSH_BIND` | Proxy | `127.0.0.1` | Address the proxy listens on |
| `WEBSSH_PORT` | Proxy | `8765` | Port the proxy listens on |
| `WEBSSH_PROXY_INTERNAL_URL` | LibreNMS | `http://127.0.0.1:8765` | How LibreNMS reaches the proxy |
| `WEBSSH_TICKET_TTL` | LibreNMS | `30` | Seconds a connection ticket is valid (10 to 120) |
| `WEBSSH_DEVICE_TAB` | LibreNMS | `true` | Show the SSH tab on device pages |
| `WEBSSH_SSH_KEEPALIVE_MS` | Proxy | `0` (off) | SSH keepalive interval. Some switches disconnect when it is on |
| `WEBSSH_OS_INIT_COMMANDS` | LibreNMS | built in | Commands that turn off paging, per OS |
| `WEBSSH_BROADCAST_ROLES`, `WEBSSH_BULK_ROLES` | LibreNMS | none | Older way to limit these features. Use `WEBSSH_ABILITY_ROLES` instead |
| `WEBSSH_MAX_COLLABS_PER_SESSION` | Proxy | `4` | People who can join a shared session |
| `WEBSSH_MAX_PENDING_COLLABS` | Proxy | `5` | Join requests that can wait at once |
| `WEBSSH_APPROVALS_FILE`, `WEBSSH_TEMPLATES_FILE`, `WEBSSH_SNAPSHOTS_DIR`, `WEBSSH_ADHOC_POLICY_FILE` | LibreNMS | in `storage/app` | Where LibreNMS keeps this data |

The proxy also provides Prometheus metrics at `http://127.0.0.1:8765/metrics`. Send the internal token, or `WEBSSH_SECRET` if you haven't set one, in the `X-WebSSH-Internal-Token` header.
