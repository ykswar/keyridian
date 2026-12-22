#!/usr/bin/env bash
# Checks a fresh `deploy/install.sh localhost --demo`. It creates an administrator, so use it on throwaway installs only.
set -euo pipefail
cd "$(dirname "$0")/.."
jar=$(mktemp)
trap 'rm -f "$jar"' EXIT
call() { curl -fsSk -b "$jar" -c "$jar" -H 'x-keyridian: 1' -X "$1" "https://localhost/api$2" ${3:+-H 'content-type: application/json' -d "$3"}; }
token=$(sed -n 's/^KEYRIDIAN_SETUP_TOKEN=//p' .env)

call POST /auth/setup "{\"token\":\"$token\",\"username\":\"smoke\",\"name\":\"Smoke test\",\"password\":\"$(openssl rand -hex 16)\"}" >/dev/null
linux=$(call GET /archetypes | jq -r '.[] | select(.name == "Linux").id')
asset=$(call POST /assets "{\"name\":\"demo-server\",\"archetypeId\":\"$linux\",\"address\":\"demo-server\",\"port\":22}" | jq -r .id)
key=$(call GET /assets | jq -r '.[0].seenHostKey')
call POST "/assets/$asset/confirm-host-key" "{\"fingerprint\":\"$key\"}" >/dev/null
policy=$(call GET /policies | jq -r '.[] | select(.name == "Standard").id')
add() { call POST /credentials "{\"assetId\":\"$asset\",\"username\":\"$1\",\"kind\":\"password\",\"secret\":\"$2\",\"policyId\":\"$policy\",\"isManager\":$3}" | jq -r .id; }

account=$(add appadmin App-demo-1 false)
echo "appadmin changes its own password:"
call POST "/credentials/$account/rotate" | tee /dev/stderr | jq -e .ok >/dev/null
add manager Manager-demo-1 true >/dev/null
echo "manager changes it again:"
call POST "/credentials/$account/rotate" | tee /dev/stderr | jq -e .ok >/dev/null
call POST /health/run | jq -r '.[] | "\(.id): \(.status) \(.detail)"'
docker compose exec -T app node -e "require('net').connect(4822, 'guacd').on('connect', () => process.exit(0)).on('error', () => process.exit(1))"
echo "The desktop gateway answers."
curl -fsSk https://localhost/ | grep -q '<div id="root">'
echo "Smoke test passed."
