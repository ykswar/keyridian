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
docker compose exec -T app sh -c 'mkdir -m 700 /exchange/smoke && echo up >/exchange/smoke/up'
docker compose exec -T guacd sh -c 'umask 077; grep -q up /exchange/smoke/up && echo down >/exchange/smoke/down'
docker compose exec -T app sh -c 'grep -q down /exchange/smoke/down && rm -r /exchange/smoke'
echo "The app and the desktop gateway share the folder for files."

web=$(call GET /archetypes | jq -r '.[] | select(.name == "Web application").id')
shop=$(call POST /assets "{\"name\":\"demo-web\",\"archetypeId\":\"$web\",\"webUrl\":\"https://demo-web:8443/\"}" | jq -r .id)
key=$(call GET /assets | jq -r '.[] | select(.name == "demo-web").seenHostKey')
call POST "/assets/$shop/confirm-host-key" "{\"fingerprint\":\"$key\"}" >/dev/null
roles=$(call GET /roles | jq -c '[.roles[] | select(.name == "Administrator").id]')
open=$(call POST /policies "{\"name\":\"Smoke\",\"approvalsRequired\":0,\"maxMinutes\":30,\"ticketRequired\":false,\"allowReveal\":false,\"rotationDays\":null,\"rotateAfterUse\":false,\"passwordLength\":24,\"requesterRoles\":$roles}" | jq -r .id)
account=$(call POST /credentials "{\"assetId\":\"$shop\",\"username\":\"webadmin\",\"kind\":\"password\",\"secret\":\"Web-demo-1\",\"policyId\":\"$open\"}" | jq -r .id)
request=$(call POST /requests "{\"credentialId\":\"$account\",\"mode\":\"session\",\"reason\":\"Smoke test\",\"minutes\":5}" | jq -r .id)
echo "A session on the web application:"
docker compose exec -T -e COOKIE="$(awk '!/^# / && NF >= 7 { printf "%s=%s; ", $6, $7 }' "$jar")" -e REQUEST="$request" app node -e '
  const socket = new WebSocket(`ws://127.0.0.1:8080/api/terminal?request=${process.env.REQUEST}`, { headers: { cookie: process.env.COOKIE, origin: process.env.KEYRIDIAN_PUBLIC_URL } });
  const done = (code, text) => (console.log(text), process.exit(code));
  socket.onmessage = ({ data }) => { const m = JSON.parse(data); if (m.t === "login") done(m.state === "ok" ? 0 : 1, `sign-in: ${m.state}`); if (m.t === "end") done(1, m.reason); };
  socket.onerror = (e) => done(1, `no connection: ${e.message}`);
  setTimeout(() => done(1, "no answer"), 60000);'
sleep 1
call GET /commands | jq -r '.[].command'
call GET /commands | jq -e 'map(.command) | index("GET https://demo-web:8443/people")' >/dev/null
call POST /health/run | jq -e '.[] | select(.id == "records-assets").status == "ok"' >/dev/null
curl -fsSk https://localhost/ | grep -q '<div id="root">'
echo "Smoke test passed."
