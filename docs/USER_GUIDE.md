# User guide

What each page does and how to use it. The screenshots show demo data. If you don't see a page or a button, your account probably isn't allowed to use it. **Settings → Permissions** shows what applies to you.

- [Find your way around](#find-your-way-around)
- [Connect to a device](#connect-to-a-device)
- [The terminal](#the-terminal)
- [Workspace](#workspace)
- [Type in several terminals at once](#type-in-several-terminals-at-once)
- [Files](#files)
- [Playbooks and snapshots](#playbooks-and-snapshots)
- [Share a session](#share-a-session)
- [Bulk Runner](#bulk-runner)
- [Session history](#session-history)
- [Approvals](#approvals)
- [Host keys](#host-keys)
- [Settings](#settings)
- [Keyboard shortcuts](#keyboard-shortcuts)

## Find your way around

- **One device:** open the device in LibreNMS and select the **SSH** tab.
- **Everything else:** go to **Overview → Plugins** and open any WebSSH page. The menu at the top of the page then takes you to the others:

| Page | What it's for |
|---|---|
| Workspace | Work on several devices at once |
| Bulk Runner | Run one command on many devices |
| History | See past sessions, replay them, and follow live ones |
| Approvals | Approve or deny access to sensitive devices (admins) |
| Host keys | Check and approve the identity of devices (admins) |
| Settings | Your preferences, keys and jump hosts, and the settings for everyone (admins) |

## Connect to a device

![The sign-in card on a device page](screenshots/sign-in.png)

1. Choose **Password**, **Saved key** or **Paste key**.
2. Check the username. WebSSH suggests one from your [settings](#settings).
3. Enter the password or key, and select **Connect**.

Open **Port, jump host and reason** to change the port, go through a jump host, add a ticket number or allow older encryption. It opens by itself when something in it needs your attention.

- **One-time codes:** if the device asks for one, the prompt appears in the same place.
- **Open alerts and device notes** are shown above the sign-in card. You may have to confirm the notes first.
- **New device:** WebSSH remembers its host key. If the key changes later, the connection is refused until someone with permission accepts the new key. See [Host keys](#host-keys).

Your password is used for this session only and is never saved. When a session ends, the last output stays on the screen, with the reason and a **Reconnect** button above it.

## The terminal

![An SSH session on a device page](screenshots/device-tab.png)

Each device page has up to 4 terminal tabs. **Split** shows two of them side by side, and **Search device** opens another device in a new tab. With two or more connected tabs, **Broadcast input** sends what you type to all of them.

Above the terminal you can search the output, paste, change the text size, transfer [files](#files), clear the screen, download the output and switch to full screen.

**Help against mistakes:** WebSSH asks before it sends a command that looks dangerous, such as `reload` or `write erase`, before it pastes text that contains one, and before it pastes more than 5 lines. You can turn off the warnings about dangerous commands in your settings. WebSSH can't recognise every dangerous command.

**Long output:** for many device types, WebSSH turns off paging (`--More--`) when you connect. It only affects your session.

## Workspace

![Two devices side by side in the Workspace](screenshots/workspace.png)

Open up to 8 devices in tabs, and show 1, 2 or 4 of them at once.

**On the left:** search, favourites, recent devices, device groups and the LLDP neighbours of the current device. Use the star to add a favourite.

**Saved workspaces:** select **Save open tabs as a workspace** to open the same devices again later. You still have to log in to each one.

**Tabs:** drag to change the order. Double-click to rename a tab and change its colour. The **⋯** menu disconnects or closes all of them.

**More** contains the rest: files, sharing, snapshots, command history, bookmarks, paste, text size, log timestamps, clear, download, and links to the device.

- **Command history** lists the commands you typed. **Selecting one runs it on the active device.**
- **Bookmark line** marks a place in the output so you can jump back to it.
- **Find** searches one terminal, or all open tabs.

### Quick open

![Quick open](screenshots/quick-open.png)

Press **Ctrl+K**, or select **Quick open**, to switch to a terminal, open a device or saved workspace, or go to another page. When the cursor is in a terminal, Ctrl+K goes to the device instead, because many shells use it.

### Install as a desktop app (PWA)

Select **App window** in the Workspace header (opens `/plugin/webssh/app` in a new tab without closing active terminals) to view the Workspace without LibreNMS's outer navigation bar. Over HTTPS (or `localhost`), supported browsers let you install that page to your Dock, Start Menu or launcher — the exact install button varies by browser and operating system (for example, the install icon in the address bar or **Menu → Install page as app** in Chrome, Edge or Brave).

Sessions still use your normal LibreNMS login and proxy security checks, with no service worker or offline caching. Only connections that go through the WebSSH proxy with auditing enabled appear in Session history; independent SSH sessions straight to a device or through a standalone jump host bypass WebSSH history.

### Quick Connect

Opens a session to an address that isn't in LibreNMS. Admins must [turn it on](CONFIGURATION.md#quick-connect) and choose the allowed networks.

## Type in several terminals at once

![Typing in three switches at once, while the disconnected router gets nothing](screenshots/broadcast.png)

Select **Type in all visible terminals** at the bottom of the Workspace. Every terminal that receives your input has an orange border and the label **Receiving input**. Hidden tabs and disconnected devices get nothing.

If the visible or connected terminals change, this turns itself off. Check the borders before you type something that changes the configuration.

## Files

**Files** opens a file browser for devices that support SFTP. You can open folders, and upload and download files of up to 10 MB. Every transfer is logged. It is not available to users who have [command rules](CONFIGURATION.md#command-rules).

## Playbooks and snapshots

Available in the Workspace.

**Playbooks** run a few `show`-type commands for a common problem: ports, 802.1X, link aggregation, spanning tree, transceivers, VLANs, device health and neighbours. The commands depend on the device type. There are sets for Cisco IOS, NX-OS and IOS XR, Arista EOS, Alcatel-Lucent OmniSwitch, Aruba AOS-CX, HP ProCurve, Junos, MikroTik RouterOS and Linux.

**Snapshot** saves the current output. Take one before and one after a change, then use **More → Compare snapshots** to see what is different, and export the comparison if you need it. You can also save a result from the Bulk Runner as a snapshot. Snapshots are visible to you and to admins, unless an admin has chosen to [share them](CONFIGURATION.md#recording-and-history).

## Share a session

Available in the Workspace.

**More → Share session** creates a link that works for 30 minutes. Your colleague needs a LibreNMS account with access to the device, and you must accept each request to join. By default they can only watch. You can end sharing at any time.

## Bulk Runner

![Bulk Runner results grouped by answer](screenshots/bulk-runner.png)

Run one command on up to 25 devices.

1. Select devices, or choose a device group.
2. Enter your login and the command.
3. Select **Run on selected devices**. WebSSH tries one device first. If the login fails, the job stops so that a wrong password doesn't lock your account.

**Reading the results:** devices with identical output are in one group. For a different answer, red lines are what the largest group shows, and blue lines are what this device shows. **Show exact output** shows everything unchanged. Output over 256 KB is cut off and kept in its own group.

**Retry:** only devices that never received the command are selected. If a device did receive it, for example when it timed out later, WebSSH tells you that the command may already have changed something, and leaves the choice to you.

**Cancel** stops devices that are still waiting. Commands that have already started may still finish.

New devices are refused, because nobody is there to check the host key. Connect to them once first, or ask an admin.

## Session history

![Session history with the details of one session](screenshots/history.png)

Every session is listed with the device, user, duration and how it ended. You see your own sessions, and admins see all of them. Times are in your time zone. Hover over one to see UTC.

Select a session to see what happened in it: approval, login, file transfers, blocked commands, who watched, and how it ended. From there you can:

- **Replay** it like a video. Long pauses are skipped, and you can search the text.
- **Read** or **Download** the output.
- Copy the address from your browser to send a colleague a link. They can only open it if they are allowed to see the session.

Use the filters to find other events, such as Bulk commands, file transfers, host keys and blocked commands. **Export CSV** saves the filtered list. Dates in the filters are in UTC.

**Active SSH Sessions** are at the top. Admins can watch a session as it happens, or disconnect it. Watching is recorded too.

## Approvals

An admin can mark device groups as [sensitive](CONFIGURATION.md#sensitive-devices-and-approvals). To connect to one of these devices, you must enter a reason, such as a change number. You may also need another admin's approval:

1. Enter the reason and connect. WebSSH creates a request.
2. An admin opens **Approvals** and approves or denies it. Nobody can approve their own request.
3. Select **Retry with approval**.

If your organisation allows emergency access, you can connect without approval. This is logged, and admins can be notified by email.

## Host keys

A host key proves that you're talking to the right device. On the **Host keys** page, admins can:

- see which keys are trusted, who approved them and when they were last used
- approve or reject a key that is new or has changed
- scan a device and trust its key before anyone connects

If a key has changed, find out why before you accept it. It's normal after a replacement or a factory reset. Otherwise, someone could be between you and the device.

## Settings

![The settings page](screenshots/settings.png)

**My settings** follow your LibreNMS account to every browser:

| Section | What you can do |
|---|---|
| Terminal | Default username, colours (including iTerm2 themes), text size, scrollback, copy on select, bell, warnings before dangerous commands |
| Usernames | A different SSH username for each type of device |
| SSH keys | Save up to 10 private keys. They are encrypted, and passphrases are never saved |
| Jump hosts | Add your own, if an admin [allows it](CONFIGURATION.md#jump-hosts) |
| Backup and templates | Export and import your settings, or apply a template shared by an admin. Keys and passwords are never included |
| Permissions | What you are allowed to do |

**For everyone** is only visible to admins:

| Section | What you can do |
|---|---|
| Recording and privacy | Choose whether passwords and SNMP communities are [hidden in recordings](CONFIGURATION.md#hide-secrets-in-recordings-and-snapshots) |
| Quick Connect | Allow connections to addresses outside LibreNMS |
| System status | Check that the plugin and proxy run the same version, and see which features are on |

## Keyboard shortcuts

These work in the Workspace:

| Keys | What it does |
|---|---|
| Ctrl+K | Quick open, when the cursor is not in a terminal |
| Ctrl+F | Find in the terminal |
| Ctrl+Shift+H | Command history |
| Esc | Close a menu or quick open |
| ↑ ↓ and Enter | Move and select in menus and quick open |
