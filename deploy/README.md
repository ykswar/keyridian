# Deploying Keyridian

You need one Linux server (2 CPUs, 4 GB of memory) with Docker and the compose plugin, that can reach the servers you want to manage. Ports 80 and 443 have to be free.

```sh
git clone https://github.com/ykswar/keyridian.git && cd keyridian
deploy/install.sh pam.example.com
```

The script creates `.env` with fresh secrets, starts everything, and prints the address and the setup token. Open the address, enter the token and create the first administrator.

To try it on a laptop, run `deploy/install.sh localhost --demo`. This adds a practice SSH server and a practice web application:

| Onboard asset | |
|---|---|
| Name, address, port | `demo-server`, `demo-server`, `22` |
| Account to use | `appadmin` / `App-demo-1` |
| Manager account | `manager` / `Manager-demo-1` |

| Onboard asset | |
|---|---|
| Archetype, sign-in page | Web application, `https://demo-web:8443/` |
| Account to use | `webadmin` / `Web-demo-1` |

## Web applications

They open in Chromium on this server, 300 to 500 MB of memory per session. With 4 GB, count on about five at once, and set `KEYRIDIAN_BROWSER_MAX=5` in `.env`.

If Healthcheck says that Chromium cannot start its sandbox, the server does not allow user namespaces. Check `sysctl user.max_user_namespaces` (0 means off), and on Ubuntu 24.04 or newer also `sysctl kernel.apparmor_restrict_unprivileged_userns`. Chromium without its sandbox is possible with `KEYRIDIAN_BROWSER_SANDBOX: 'off'` for `browser` in `compose.yaml`. Then a page that breaks out of Chromium can read the other browser sessions, so only do that for applications you trust.

## Certificate

`KEYRIDIAN_TLS` in `.env` sets where the certificate comes from. Run `docker compose up -d` after a change.

- `internal`: self-signed. Browsers show a warning until you trust the root certificate from `docker compose cp web:/data/caddy/pki/authorities/local/root.crt .`
- An email address: Let's Encrypt. The host name has to be reachable from the internet.
- `/certs/cert.pem /certs/key.pem`: your own files, placed in `deploy/certs`.

## Backup

Back up three things. The first two are useless without the third, so keep it somewhere else.

1. Database: `docker compose exec -T db pg_dump -U keyridian -Fc keyridian > keyridian.dump`
2. Recordings: the `keyridian_data` volume
3. `KEYRIDIAN_MASTER_KEY` from `.env`

## Update

```sh
docker compose exec -T db pg_dump -U keyridian -Fc keyridian > ~/keyridian-$(date +%F).dump   # a copy, in case
git pull && docker compose up -d --build --wait
```

This ends open sessions. Assets, accounts, people, recordings and settings are kept.
