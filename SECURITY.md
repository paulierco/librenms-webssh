# Security

## Report a vulnerability

Please don't open a public issue. Use **Security → Report a vulnerability** on the [GitHub repository](https://github.com/paulierco/librenms-webssh), and include the version, the steps to reproduce and the impact. You'll get a reply within 72 hours.

Only the latest release receives security fixes. Older releases have known security problems, so please keep up to date.

## What protects a connection

- **Permissions:** LibreNMS checks access before every connection. Only admins are allowed by default.
- **Fixed target:** for LibreNMS devices, LibreNMS chooses the address, not the browser.
- **Signed tickets:** each connection needs a signed ticket that works once and expires after 30 seconds.
- **Host keys:** a connection is refused if the device's key has changed.
- **Credentials:** passwords and key passphrases are not stored. Saved SSH keys are encrypted with AES-256-GCM.
- **Separate service:** the proxy listens only on the local machine, under its own user, from a folder that LibreNMS can't change.

## What it does not protect against

- **A compromised LibreNMS server or admin account.** LibreNMS holds the shared secret, so an attacker who controls it can open connections. The separate proxy user protects the logs and the proxy code, not the secret.
- **A fake device on the first connection.** New host keys are trusted unless strict host keys are on.
- **Users who want to get around command rules.** The rules and the warning before dangerous commands only help prevent mistakes.
- **Secrets in recordings.** Common secrets are removed, but some will be missed.

## Recommended for production

1. Use HTTPS.
2. Set [`WEBSSH_STRICT_HOSTKEY=true`](docs/CONFIGURATION.md#host-keys) and approve device keys in advance.
3. Limit commands on the devices, with TACACS+, RADIUS or local roles.
4. Set separate values for [`WEBSSH_VAULT_KEY`](docs/CONFIGURATION.md#ssh-keys-and-stored-credentials) and [`WEBSSH_INTERNAL_TOKEN`](docs/CONFIGURATION.md#advanced-settings).
5. Decide whether you need recordings, and [how long to keep them](docs/CONFIGURATION.md#recording-and-history).
6. Give each engineer their own device account, so device logs show who did what.
