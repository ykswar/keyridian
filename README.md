# Keyridian

Privileged access management: a vault for admin accounts, approval before use, recorded SSH and RDP sessions, automatic password rotation and a tamper-evident audit log.

**Status: early version.** It has automated tests but no independent security review. Do not store production passwords in it yet.

## What works

| Menu | |
|---|---|
| Dashboard | Live sessions with a live view, approvals, rotation status, latest audit entries |
| Requests | Ask for time-limited access, approve or deny (up to three approvers, never your own request), revoke |
| Records | Watch, lock and end live SSH and RDP sessions, replay encrypted recordings, list of the commands typed |
| Assets | Onboard servers, group them in enclaves (server groups) and archetypes (platforms), check whether they answer, confirm SSH host keys and RDP certificates |
| Credentials | Encrypted vault for passwords and SSH keys, rotation for Linux, PostgreSQL and local Windows accounts |
| Policies | Approvals, longest access, tickets, rotation schedule, who may ask, and command rules, for Linux and Windows, that block a command or program, suspend or end the session |
| Violation Center | Only the commands that a command rule stopped, and the Windows programs it closed: who, where, which rule and what happened, with replay, unlock and CSV export |
| Users & Roles | People, built-in and custom roles, two-step sign-in (TOTP) |
| Healthcheck | Real checks of every connection between modules, with 24 hours of history |
| Reporting | Searchable audit log, tamper check, command log, user matrix (who may ask for what), CSV export, usage and rotation reports |
| Configuration | Sign-in rules, session limits, recording retention |

## What does not work yet

- Rotation of Active Directory accounts.
- Rotation of SSH keys, network devices and databases other than PostgreSQL.
- Directory sign-in (LDAP, Active Directory, SSO).
- Notifications by email or chat.
- Changing the master key, and running more than one copy of the app.

## Run it

See [deploy/README.md](deploy/README.md). To try it on a laptop: `deploy/install.sh localhost --demo`

## How secrets are protected

- Each secret is encrypted with its own AES-256-GCM key, and that key with the master key. The master key is never in the database.
- The browser never receives a password during a session. It only sees one through an approved "see the password" request, if the policy allows that.
- Keyridian signs in only to servers whose host key someone confirmed.
- Rotation saves the new password before it changes the server, and replaces the old one only after a sign-in with the new one worked.
- Audit entries are chained with a keyed hash. Changing or removing an old entry shows in Reporting. Removing the newest entries straight from the database does not, so ship the app's log output to another system as well: every entry is also written there.

Recordings contain what the server printed. A secret that a command prints is in the recording.

## Command log and command rules

Keyridian writes down every line that is run in an SSH session, before the server gets it. It reads the line from the keys and from a copy of the screen, so history (arrow up, Ctrl-R) and tab completion count too. Input that the server does not show, such as a password prompt, is logged as `(hidden input)`. A password that someone types as part of a command (`mysql -psecret`) is visible: the command log is stored without encryption, so that it can be searched.

A command rule sees through `sudo`, `env`, pipes, `$(...)`, `bash -c "..."` and full paths. It cannot see what a script, an alias, a shell variable, `!` history expansion, encoded text or a program such as Python runs. It stops mistakes and leaves evidence; it does not stop someone who sets out to get around it. For that, restrict the account on the server (for example in sudoers). Lines typed in a full-screen editor are checked as well, because `tmux` looks the same from outside, so writing the word `reboot` on a line of its own in `vim` sets off a rule for it.

Removing old recordings (Configuration) keeps the command log.

## RDP sessions

RDP runs through [guacd](https://guacamole.apache.org/), a separate container that only the app can reach. The server has to offer NLA or TLS; the old RDP encryption is refused, because it does not prove which server answers. An administrator confirms the certificate once, like an SSH host key. Windows makes a new one about every six months, and then it has to be confirmed again. Clipboard, files, printers and sound are off.

The automated tests use xrdp (TLS), and Windows Server 2022 and 2025 (NLA).

## Password rotation on Windows

Passwords of local Windows accounts change over SSH, with the OpenSSH server that Microsoft ships with Windows Server 2019 and newer. Sessions keep using RDP. For each server:

1. Download [server/guard/keyridian-rotation.ps1](server/guard/keyridian-rotation.ps1) under Assets, **Rotation setup**, and run it as administrator: `powershell -ExecutionPolicy Bypass -File .\keyridian-rotation.ps1 -KeyridianAddress <IP of Keyridian>`. It installs the SSH server if needed and opens port 22 for that address only.
2. Turn on rotation for the asset, and confirm the SSH key that the script printed.
3. Make one local administrator the manager account under Credentials. It sets the passwords of the other accounts. Without a manager, each account changes its own password, and has to be allowed to sign in over SSH (on Windows Server 2025: the group OpenSSH Users, see `-Account` in the script).

As everywhere, the old password stays in the vault until a check with the new one worked. Good to know:

- A Windows service, scheduled task or program that signs in with a rotated account stops working until it gets the new password. Leave such accounts on a policy without rotation.
- When a manager sets a password, Windows drops what that account encrypted for itself, such as EFS files and saved passwords.
- Turning rotation on starts the schedule from that moment. Nothing changes right away.
- Domain accounts (`DOMAIN\name`) do not rotate, and a domain controller is refused, because it has no local accounts.

## Rules on Windows

RDP carries only a picture, so Keyridian cannot see from outside which program someone opens. For that, a small script runs on the Windows server: Windows Guard ([server/guard/keyridian-guard.ps1](server/guard/keyridian-guard.ps1)). Download it under Assets, and run it once on each server as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File .\keyridian-guard.ps1 -Install     # -Uninstall takes it away
```

It starts at every sign-in, and talks to Keyridian through the RDP connection itself, so no port opens and no password is stored. A rule can look for a program (`regedit`, `mmc *services.msc`), for text in its command line or for text in a window title. Control Panel is recognised in every language as `control`. What a rule forbids is closed, and shows in Violation Center; the programs people open are listed next to the recording.

What it does not do:

- It closes a window right after it opens, usually within one or two seconds. It does not prevent the opening.
- A program that starts and ends within about half a second can be missed, and commands typed inside PowerShell or Command Prompt are not seen. Forbid those programs if that matters.
- Someone with administrator rights on the server can tamper with it, and a renamed program has another name. A session where the guard stops answering is ended, once the guard was seen on that server.
- For a hard limit, also use Windows itself: Group Policy ("Prohibit access to Control Panel and PC settings") or AppLocker.

## Development

Needs Node.js 22.18 or newer and PostgreSQL.

```sh
npm install
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/keyridian
export KEYRIDIAN_MASTER_KEY=$(openssl rand -base64 32) KEYRIDIAN_SETUP_TOKEN=development-token
export KEYRIDIAN_PUBLIC_URL=http://localhost:5173
npm run dev:server   # and in a second terminal: npm run dev:web
```

Tests run against a real PostgreSQL and a real SSH server. `server/test/targets.sh` sets up the SSH side: it creates Linux accounts, so run it as root on a disposable machine. Then `npm test`. For the RDP tests, also run `server/test/rdp-target.sh`, start guacd 1.6 and set `TEST_GUACD=4822`.
