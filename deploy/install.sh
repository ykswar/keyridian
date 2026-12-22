#!/usr/bin/env bash
# Creates .env with fresh secrets and starts Keyridian.
#   deploy/install.sh pam.example.com          this address, self-signed certificate
#   deploy/install.sh localhost --demo         on a laptop, with a practice SSH server
set -euo pipefail
cd "$(dirname "$0")/.."

host="${1:-}"
[ -n "$host" ] || { echo "Usage: deploy/install.sh <host name or IP address> [--demo]" >&2; exit 1; }
[[ "$host" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "Give only the host name or IP address, without https:// or a port." >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is needed to create the secrets." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || { echo "Docker with the compose plugin is needed: https://docs.docker.com/engine/install/" >&2; exit 1; }

if [ -f .env ]; then
  echo "Using the existing .env. Its address and secrets stay as they are."
else
  (
    umask 077
    cat >.env <<ENV
KEYRIDIAN_HOST=$host
KEYRIDIAN_TLS=internal
# Encrypts every stored password. Without it the vault cannot be opened. Keep a copy somewhere safe, apart from the backups.
KEYRIDIAN_MASTER_KEY=$(openssl rand -base64 32)
KEYRIDIAN_DB_PASSWORD=$(openssl rand -hex 24)
# Needed once, to create the first administrator.
KEYRIDIAN_SETUP_TOKEN=$(openssl rand -hex 16)
ENV
  )
fi

profile=()
[ "${2:-}" = "--demo" ] && profile=(--profile demo)
docker compose ${profile[@]+"${profile[@]}"} up -d --build --wait

echo
echo "Keyridian runs at https://$(sed -n 's/^KEYRIDIAN_HOST=//p' .env)"
echo "Setup token: $(sed -n 's/^KEYRIDIAN_SETUP_TOKEN=//p' .env)"
echo "Copy KEYRIDIAN_MASTER_KEY from .env to a safe place now."
