# Keyridian

Privileged access management: a vault for admin accounts, approval before use, recorded SSH sessions, automatic password rotation and a tamper-evident audit log.

**Status: early version.** It has automated tests but no independent security review. Do not store production passwords in it yet.

## What works

| Menu | |
|---|---|
| Dashboard | Live sessions with a live view, approvals, rotation status, latest audit entries |
| Requests | Ask for time-limited access, approve or deny (up to three approvers, never your own request), revoke |
| Records | Watch, lock and end live SSH sessions, replay encrypted recordings |
| Assets | Onboard servers, check whether they answer, confirm SSH host keys |
| Credentials | Encrypted vault for passwords and SSH keys, rotation for Linux and PostgreSQL |
| Policies | Approvals, longest access, tickets, rotation schedule, who may ask |
| Users & Roles | People, built-in and custom roles, two-step sign-in (TOTP) |
| Healthcheck | Real checks of every connection between modules, with 24 hours of history |
| Reporting | Searchable audit log, tamper check, CSV export, usage and rotation reports |
| Configuration | Sign-in rules, session limits, recording retention |

## What does not work yet

- RDP sessions and Windows password rotation. Windows assets can be listed, checked and their passwords stored.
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

Recordings contain what the server printed, not what was typed. A secret that a command prints is in the recording.

## Development

Needs Node.js 22.18 or newer and PostgreSQL.

```sh
npm install
export DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/keyridian
export KEYRIDIAN_MASTER_KEY=$(openssl rand -base64 32) KEYRIDIAN_SETUP_TOKEN=development-token
export KEYRIDIAN_PUBLIC_URL=http://localhost:5173
npm run dev:server   # and in a second terminal: npm run dev:web
```

Tests run against a real PostgreSQL and a real SSH server. `server/test/targets.sh` sets up the SSH side: it creates Linux accounts, so run it as root on a disposable machine. Then `npm test`.
