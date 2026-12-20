#!/usr/bin/env bash
# Run the real vault-gate binary against the real acme-dns server (the official joohoi/acme-dns
# image) and a local Pebble (ghcr.io/letsencrypt/pebble), on an internal Docker network with no
# route out, and get a certificate for gate.example.test and *.gate.example.test through the
# dns-01 challenge:
#   - vault-gate registers with acme-dns, stores the account (mode 0600) and prints the CNAME to
#     add; it keeps waiting while the CNAME is missing and does not ask the CA to check;
#   - once the CNAME is served (by packaging/acme-dns-stub-dns.py, which plays the zone and the
#     resolver Pebble asks) Pebble validates both names through acme-dns, which holds the two
#     values (the name and its wildcard share one challenge name), and issues the certificate;
#   - no acme-dns credential reaches vault-gate's log, and a rejected credential (401) is
#     reported without it.
# vault-gate runs in the acme-dns container's network namespace: it accepts a plain http://
# acme-dns URL only on the loopback address. Writes only to a temporary directory.
#
#   cargo build -p vault-gate
#   packaging/test-acme-dns.sh [vault-gate binary]
#
# Needs docker, openssl, python3 and the images debian:trixie and python:3.14-alpine (pulled if
# missing), joohoi/acme-dns and ghcr.io/letsencrypt/pebble.
set -euo pipefail

BIN=$(realpath "${1:-target/debug/vault-gate}")
[ -x "$BIN" ] || { echo "no binary at $BIN (see the header of this script)" >&2; exit 2; }
for t in docker openssl python3; do command -v "$t" >/dev/null || { echo "$t is needed" >&2; exit 2; }; done
HERE=$(cd "$(dirname "$0")" && pwd)
T=$(mktemp -d)
N=vgacme-$$
SUB=10.211.77
fails=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fails=$((fails + 1)); }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
cleanup() {
  docker rm -f $N-gate $N-acmedns $N-stub $N-pebble >/dev/null 2>&1 || true
  docker network rm $N >/dev/null 2>&1 || true
  # vault-gate ran as root in its container: hand its files back before removing them.
  docker run --rm -v "$T:/t" debian:trixie chown -R "$(id -u):$(id -g)" /t >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT
mkdir -p "$T"/{acmedns,state,conf,pebble}
chmod 777 "$T/acmedns"

cat >"$T/acmedns/config.cfg" <<CFG
[general]
listen = "0.0.0.0:53"
protocol = "both"
domain = "auth.example.test"
nsname = "ns.auth.example.test"
nsadmin = "admin.example.test"
records = [
    "auth.example.test. NS ns.auth.example.test.",
    "ns.auth.example.test. A $SUB.20",
]
debug = false
[database]
engine = "sqlite"
connection = "/var/lib/acme-dns/acme-dns.db"
[api]
ip = "0.0.0.0"
port = "80"
tls = "none"
corsorigins = ["*"]
use_header = false
disable_registration = false
[logconfig]
loglevel = "info"
logtype = "stdout"
logformat = "text"
CFG

cat >"$T/conf/config.toml" <<CFG
[paths]
state_dir = "/state"
config_dir = "/conf"
[server]
listen = ["0.0.0.0:8443"]
public_url = "https://gate.example.test:8443"
[tls]
source = "acme"
[tls.acme]
directory = "https://pebble:14000/dir"
ca_bundle = "/conf/pebble.minica.pem"
challenge = "dns-01"
domains = ["gate.example.test", "*.gate.example.test"]
email = "alice@example.test"
[dns]
provider = "acme-dns"
options = { server = "http://127.0.0.1" }
[secrets]
backend = "file"
file = "/conf/secrets.toml"
[clients]
localhost_open = false
token = true
CFG
: >"$T/conf/secrets.toml"; chmod 600 "$T/conf/secrets.toml" "$T/conf/config.toml"

docker network create --internal --subnet $SUB.0/24 $N >/dev/null
docker create --name $N-pebble --network $N --ip $SUB.10 -e PEBBLE_VA_NOSLEEP=1 \
  --dns $SUB.53 ghcr.io/letsencrypt/pebble:latest -config /test/config/pebble-config.json -dnsserver $SUB.53:53 >/dev/null
docker cp $N-pebble:/test/certs/pebble.minica.pem "$T/conf/pebble.minica.pem"
docker start $N-pebble >/dev/null
docker run -d --name $N-stub --network $N --ip $SUB.53 -v "$HERE/acme-dns-stub-dns.py:/stub.py:ro" -v "$T/state:/state:ro" \
  python:3.14-alpine python /stub.py $SUB.53 $SUB.20 $SUB.10 /state >/dev/null
docker run -d --name $N-acmedns --network $N --ip $SUB.20 --dns $SUB.53 --add-host pebble:$SUB.10 \
  -v "$T/acmedns/config.cfg:/etc/acme-dns/config.cfg:ro" -v "$T/acmedns:/var/lib/acme-dns" joohoi/acme-dns:latest >/dev/null

# The service's files are root's and private: read them through a throwaway container.
statefile() { docker run --rm -v "$T/state:/state:ro" debian:trixie cat "/state/$1"; }
waitfor() { # seconds, description, command...
  local n=$1 what=$2; shift 2
  for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done
  echo "timed out waiting for $what" >&2
  grep -i "panic\|error\|fatal" <<<"$(docker logs $N-acmedns 2>&1)" | head -6 >&2 || true
  docker logs $N-gate 2>&1 | sed 's/\(password\|key\)[^ ]*/\1.../I' | tail -15 >&2 || true
  return 1
}
acmedns_up() { grep -q "Listening HTTP" <<<"$(docker logs $N-acmedns 2>&1)"; }
waitfor 30 "acme-dns" acmedns_up
ok "acme-dns (official image) is listening"

start_gate() {
  docker rm -f $N-gate >/dev/null 2>&1 || true
  docker run -d --name $N-gate --network container:$N-acmedns -v "$BIN:/usr/bin/vault-gate:ro" \
    -v "$T/state:/state" -v "$T/conf:/conf:ro" debian:trixie vault-gate --config /conf/config.toml serve >/dev/null
}
rm -f "$T/state/cname-ok"
start_gate
reg() { docker run --rm -v "$T/state:/state:ro" debian:trixie test -s /state/acme-dns.json; }
waitfor 60 "the acme-dns registration" reg
mode=$(docker run --rm -v "$T/state:/state:ro" debian:trixie stat -c %a /state/acme-dns.json)
check "acme-dns.json is mode 600 ($mode)" [ "$mode" = 600 ]
sleep 8
check "no certificate while the CNAME is missing" bash -c '! docker run --rm -v "$1/state:/state:ro" debian:trixie test -e /state/tls/acme.pem' _ "$T"
logs=$(docker logs $N-gate 2>&1)
check "vault-gate prints the CNAME to add" grep -q "_acme-challenge.gate.example.test. CNAME .*\.auth\.example\.test\." <<<"$logs"
check "it is still waiting for it (no failure logged)" bash -c '! grep -qi "error\|failed" <<<"$1"' _ "$logs"
touch "$T/state/cname-ok"
pem() { docker run --rm -v "$T/state:/state:ro" debian:trixie test -s /state/tls/acme.pem; }
waitfor 180 "the certificate" pem || docker logs $N-gate 2>&1 | tail -20
check "Pebble issued a certificate through acme-dns" pem
if pem; then
  statefile tls/acme.pem >"$T/cert.pem"
  san=$(openssl x509 -in "$T/cert.pem" -noout -ext subjectAltName 2>/dev/null | tr -d ' \n')
  check "it covers the name and its wildcard ($san)" bash -c '[[ "$1" == *"DNS:gate.example.test"* && "$1" == *"DNS:*.gate.example.test"* ]]' _ "$san"
  check "its issuer is Pebble" bash -c 'openssl x509 -in "$1" -noout -issuer | grep -qi pebble' _ "$T/cert.pem"
fi
# acme-dns holds both values (it keeps the two newest per subdomain).
statefile acme-dns.json >"$T/regs.json"
sub=$(python3 -I - "$T/regs.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))["gate.example.test"]["fulldomain"])
PY
)
count=$(python3 -I - "$sub" "$SUB.20" <<'PY'
import socket, struct, sys
name, ip = sys.argv[1], sys.argv[2]
q = struct.pack(">HHHHHH", 7, 0, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\0" + struct.pack(">HH", 16, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, (ip, 53))
print(struct.unpack(">H", s.recv(4096)[6:8])[0])
PY
)
check "acme-dns serves two TXT values at $sub ($count)" [ "$count" = 2 ]
logs=$(docker logs $N-gate 2>&1)
secrets=$(python3 -I - "$T/regs.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))["gate.example.test"]
print(r["password"]); print(r["username"])
PY
)
leak=0; while read -r s; do [ -n "$s" ] && grep -qF "$s" <<<"$logs" && leak=1; done <<<"$secrets"
check "no acme-dns credential is in vault-gate's log" [ "$leak" = 0 ]
regs=$(docker logs $N-acmedns 2>&1 | grep -c "register" || true)

# A rejected credential: corrupt the stored password, drop the certificate, restart.
docker rm -f $N-gate >/dev/null
docker run --rm -v "$T/state:/state" debian:trixie sh -c 'rm -rf /state/tls && sed -i "s/\"password\": \"[^\"]*\"/\"password\": \"wrong-password-value\"/" /state/acme-dns.json'
start_gate
rejected() { grep -q "401\|nauthorized" <<<"$(docker logs $N-gate 2>&1)"; }
waitfor 90 "the rejection" rejected || true
logs=$(docker logs $N-gate 2>&1)
check "a rejected acme-dns credential is reported (401)" rejected
check "the password is not in the report" bash -c '! grep -q "wrong-password-value" <<<"$1"' _ "$logs"
check "nothing registered again" bash -c '[ "$(docker logs '$N'-acmedns 2>&1 | grep -c "register")" = "$1" ]' _ "$regs"

echo "$fails check(s) failed"
[ "$fails" = 0 ]
