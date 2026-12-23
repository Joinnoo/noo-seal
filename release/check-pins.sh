#!/bin/sh
# noo-seal's pins (api/pins.go) against what Noo's server (api.joinnoo.com) serves: GET /v1/private/params, a public request with no session
# that names nobody. Read-only. As the apps' pins were checked (deploy/ovh/PRIVATE-KEYS.md step 6), run it before a
# real-use release and after the deploy that turns private circles on.
#   tools/noo-seal/release/check-pins.sh [server]      (default https://api.joinnoo.com)
# Exit 0: all four keys match. 1: a key differs, or noo-seal leaves one empty. 2: the server doesn't serve them yet.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
server=${1:-https://api.joinnoo.com}
body=$(mktemp); trap 'rm -f "$body"' EXIT
code=$(curl -sS -m 20 -o "$body" -w '%{http_code}' -H 'Noo-Protocol: 13' "$server/v1/private/params" || echo 000)
if [ "$code" != 200 ]; then
  echo "$server doesn't serve its private-circle keys yet (GET /v1/private/params: $code): check again after the deploy"
  exit 2
fi
python3 -I - "$here/api/pins.go" "$body" <<'PY'
import base64, json, re, sys
go, served = open(sys.argv[1]).read(), json.load(open(sys.argv[2]))
ok = True
for field, key in [("Server", "server_public"), ("Endorse", "endorse_public"), ("Join", "join_public"), ("JoinAgents", "join_agents_public")]:
    pin = re.search(r'\b' + field + r':\s*"([^"]*)"', go).group(1)
    got = served.get(key) or ""
    if not pin:
        print(f"!! {key}: noo-seal pins nothing; the server serves {got or 'nothing'}"); ok = False
    elif base64.b64decode(pin) != base64.b64decode(got):
        print(f"!! {key}: noo-seal pins another key than the server's"); ok = False
    else:
        print(f"ok {key}")
sys.exit(0 if ok else 1)
PY
