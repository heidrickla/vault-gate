#!/usr/bin/env bash
# Run the real vault-gate binary against a real ACME server (Pebble, the Let's Encrypt project's
# test CA) and a real authoritative DNS server (BIND 9, with RFC 2136 updates signed by TSIG), in
# throwaway containers, and check the tls and dns pieces at strict:
#   - a certificate issued with dns-01 through the rfc2136 provider, the challenge record removed
#     afterwards, the certificate served and chained to Pebble's root;
#   - `vault-gate tighten tls` (the CAA pin): the CAA records written name Pebble's CA identity and
#     vault-gate's account URI and the dns-01 method, doctor reports tls strict, a changed or
#     deleted pin is put back, and a stand-in for a CA's CAA check (RFC 8659, RFC 8657) shows the
#     records admit vault-gate's account and no other account, method or wildcard;
#   - another ACME account, and another directory (a second Pebble), replace the CAA records in
#     one update transaction (read back from BIND's journal) and the served certificate follows;
#   - `vault-gate tighten dns` (the DNS pin), from no provider to the pin: an approval goes
#     through, then after the zone's A record, its CAA records, an alias target or vault-gate's own
#     CAA pin changes, or the nameserver is down, the approval is refused and doctor reports it,
#     until the pin is taken again; a rejection still goes through;
#   - an rfc2136 provider with a wrong TSIG key, a wrong key name, a key of another algorithm, an
#     unreadable secret and an unreachable server;
#   - a CA whose certificates last less than renew_days (step-ca's one day, say).
# Pebble does not check CAA, so a CA refusing to issue because of the records is not shown (the
# script shows that Pebble issues for a name whose CAA forbids it); the stand-in check above only
# reads the records back the way RFC 8659 says a CA should.
#
#   cargo build -p vault-gate
#   packaging/test-tls-strict.sh [vault-gate binary]
#
# The binary must run in debian:trixie (the default debug build does). Needs docker, python3 and
# jq, and pulls ghcr.io/letsencrypt/pebble, internetsystemsconsortium/bind9 and debian:trixie
# (with curl, openssl, jq and dig added, and a stand-in for systemd-run: build it first with
# `docker build -t vgtls-runner:local packaging/tls-strict-runner`). The containers are on a
# private network of their own; nothing listens on the host and nothing outside the containers
# is written except a temporary directory (TMPDIR).
set -euo pipefail

BIN=$(realpath "${1:-target/debug/vault-gate}")
[ -x "$BIN" ] || { echo "no binary at $BIN (see the header of this script)" >&2; exit 2; }
for t in docker python3 jq; do command -v "$t" >/dev/null || { echo "$t is needed" >&2; exit 2; }; done

PEBBLE_IMAGE=ghcr.io/letsencrypt/pebble:latest
BIND_IMAGE=internetsystemsconsortium/bind9:9.20
RUNNER_IMAGE=vgtls-runner:local
N=vgtls-$$
W=$(mktemp -d)
chmod 700 "$W"
fails=0
cleanup() {
  # KEEP=1 leaves the containers and the temporary directory for looking at what a check found.
  [ -z "${KEEP:-}" ] || { echo "kept: containers $N-*, directory $W"; return; }
  docker rm -f "$N-gate" "$N-pebble3" "$N-pebble2" "$N-pebble" "$N-bind" >/dev/null 2>&1 || true
  docker network rm "$N" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
# check <name>, with the condition on stdin (a quoted heredoc, so nothing in it expands early).
check() { local cond; cond=$(cat); if (eval "$cond"); then ok "$1"; else bad "$1"; printf '     the step said: %.600s\n' "$out"; fi; }
# Set by the steps below and read by the checks' conditions (a check's condition is evaluated
# later, where shellcheck cannot see the read).
export out FIRST_ACCOUNT SECOND_CAA OLD_ACCOUNT FIRST_SERIAL ACCT1 ACCT2 n1 n2

# Everything of vault-gate's runs inside one container, so that its resolver is BIND and its
# path to Pebble and to the zone is the private network's.
g() { docker exec -i "$N-gate" "$@"; }
gsh() { docker exec -i "$N-gate" sh -c "$1"; }
# Stop the vault-gate whose pid is in the file $1 (inside the container) and wait until it is gone.
stop_pidfile() { docker exec -i "$N-gate" sh -c 'p=$(cat "$1"); kill "$p"; while kill -0 "$p" 2>/dev/null; do sleep 0.2; done' sh "$1"; }
vg() { docker exec -i -e VAULT_GATE_CONFIG="${CONF:-/w/config.toml}" "$N-gate" vault-gate "$@"; }
bind() { docker exec -i "$N-bind" "$@"; }
dig_at() { bind dig +norecurse +noall +answer -p 53 @127.0.0.1 "$@"; }
admin() { # nsupdate as the person who runs the zone: the update lines on stdin
  { echo "server 127.0.0.1"; echo "zone vg.test"; cat; echo "send"; } | bind nsupdate -k /tmp/key-admin.conf
}
doctor() { vg doctor 2>&1 || true; } # exits 1 while any piece is open
doctor_line() { doctor | grep -a "^$1 " || true; }
account_url() { g jq -r .account_url "${1:-/w/state}/tls/acme-account.json"; }
# A field of the issuance record that acme.pem carries after its key.
issuance() { gsh "sed -n '/BEGIN VAULT-GATE ACME ISSUANCE/,/END VAULT-GATE ACME ISSUANCE/p' /w/state/tls/acme.pem | grep -v -e ----- | base64 -d | jq -r '$1'"; }

# ---- the private network, BIND and Pebble
docker network create "$N" >/dev/null
SUBNET=$(docker network inspect "$N" -f '{{(index .IPAM.Config 0).Subnet}}')
BINDIP=$(python3 -c 'import ipaddress,sys;print(ipaddress.ip_network(sys.argv[1])[2])' "$SUBNET")

mkdir "$W/bind"
for spec in vault-gate:hmac-sha256 admin:hmac-sha256 vg-sha512:hmac-sha512; do
  docker run --rm --entrypoint tsig-keygen "$BIND_IMAGE" -a "${spec#*:}" "${spec%%:*}" >"$W/bind/key-${spec%%:*}.conf"
  # The secret alone, one base64 line (never printed).
  sed -n 's/.*secret "\(.*\)";.*/\1/p' "$W/bind/key-${spec%%:*}.conf" >"$W/bind/secret-${spec%%:*}"
done
# A secret of the right shape that the zone does not know.
python3 - "$W" <<'PY'
import base64, os, sys
open(sys.argv[1] + "/bind/secret-wrong", "w").write(base64.b64encode(os.urandom(32)).decode() + "\n")
PY
cat "$W"/bind/key-vault-gate.conf "$W"/bind/key-admin.conf "$W"/bind/key-vg-sha512.conf >"$W/bind/keys.conf"
cat >"$W/bind/named.conf" <<'EOF'
options {
  directory "/var/lib/bind";
  listen-on { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  allow-transfer { none; };
  dnssec-validation no;
  version none;
};
include "/etc/bind/keys.conf";
// The top-level domain, so the CAA search that climbs to it (as a CA's does) finds a real zone
// there, as it would on the public DNS.
zone "test" {
  type primary;
  file "/etc/bind/test.zone";
};
zone "vg.test" {
  type primary;
  file "/var/lib/bind/vg.test.zone";
  // vault-gate's key may write the challenge record and the CAA records of the approval host
  // and nothing else (the least a deployment gives it, as docs/TLS-AND-DNS.md shows); the
  // admin key plays the person who changes the zone.
  update-policy {
    grant vault-gate name _acme-challenge.gate.vg.test. TXT;
    grant vault-gate name gate.vg.test. CAA;
    grant vg-sha512 name _acme-challenge.gate.vg.test. TXT;
    grant admin zonesub ANY;
  };
};
EOF
cat >"$W/bind/vg.test.zone" <<EOF
\$TTL 60
@   IN SOA ns1.vg.test. hostmaster.vg.test. 1 3600 600 86400 60
@   IN NS  ns1.vg.test.
ns1 IN A   $BINDIP
gate IN A  192.0.2.10
approve IN CNAME t1.vg.test.
t1 IN A    192.0.2.21
t2 IN A    192.0.2.22
EOF
cat >"$W/bind/test.zone" <<EOF
\$TTL 60
@      IN SOA ns1.vg.test. hostmaster.vg.test. 1 3600 600 86400 60
@      IN NS  ns1.vg.test.
vg     IN NS  ns1.vg.test.
ns1.vg IN A   $BINDIP
EOF
# named drops to its own account; the zone file is copied in as that account at start.
docker run -d --name "$N-bind" --network "$N" --ip "$BINDIP" --user root --entrypoint sh \
  -v "$W/bind/named.conf:/etc/bind/named.conf:ro" -v "$W/bind/keys.conf:/etc/bind/keys.conf:ro" \
  -v "$W/bind/test.zone:/etc/bind/test.zone:ro" -v "$W/bind/vg.test.zone:/seed.zone:ro" "$BIND_IMAGE" -c \
  'cp /seed.zone /var/lib/bind/vg.test.zone && chown bind:bind /var/lib/bind/vg.test.zone && exec /usr/sbin/named -u bind -g -c /etc/bind/named.conf' >/dev/null
docker cp "$W/bind/key-admin.conf" "$N-bind:/tmp/key-admin.conf"
docker cp "$W/bind/key-vault-gate.conf" "$N-bind:/tmp/key-vault-gate.conf"

# Pebble. Its own configuration lists a 90 day and a 6 day profile and picks the 6 day one when
# an order names none; the default profile alone gives the 90 day certificates Let's Encrypt
# issues. Two more directories share the first one's network namespace, so the same name,
# pebble, reaches all three (their certificate names it): a second CA on 14100, and a CA on
# 14200 that issues one-day certificates, as step-ca does by default.
pebble_config() { # listen port, management port, first challenge port, certificate lifetime in seconds
  cat <<EOF
{"pebble": {"listenAddress": "0.0.0.0:$1", "managementListenAddress": "0.0.0.0:$2",
  "certificate": "test/certs/localhost/cert.pem", "privateKey": "test/certs/localhost/key.pem",
  "httpPort": $3, "tlsPort": $(($3 + 1)), "ocspResponderURL": "", "externalAccountBindingRequired": false,
  "domainBlocklist": ["blocked-domain.example"], "retryAfter": {"authz": 3, "order": 5},
  "keyAlgorithm": "ecdsa", "profiles": {"default": {"description": "default", "validityPeriod": $4}}}}
EOF
}
pebble_config 14000 15000 5002 7776000 >"$W/pebble1.json"
pebble_config 14100 15100 5102 7776000 >"$W/pebble2.json"
pebble_config 14200 15200 5202 86400 >"$W/pebble3.json"
docker run -d --name "$N-pebble" --network "$N" --network-alias pebble -e PEBBLE_VA_NOSLEEP=1 \
  -e PEBBLE_WFE_NONCEREJECT=0 -v "$W/pebble1.json:/pebble1.json:ro" "$PEBBLE_IMAGE" \
  -config /pebble1.json -dnsserver "$BINDIP:53" -strict >/dev/null
for i in 2 3; do
  docker run -d --name "$N-pebble$i" --network "container:$N-pebble" -e PEBBLE_VA_NOSLEEP=1 \
    -e PEBBLE_WFE_NONCEREJECT=0 -v "$W/pebble$i.json:/pebble$i.json:ro" "$PEBBLE_IMAGE" \
    -config "/pebble$i.json" -dnsserver "$BINDIP:53" -strict >/dev/null
done
# Pebble's certificate is signed by the minica root in its image (which has no shell: copy it
# out of a created container).
c=$(docker create "$PEBBLE_IMAGE")
docker cp "$c:/test/certs/pebble.minica.pem" "$W/minica.pem"
docker rm "$c" >/dev/null

# The container vault-gate runs in: its resolver is BIND. --init reaps the stopped servers.
docker run -d --init --name "$N-gate" --network "$N" --dns "$BINDIP" -v "$BIN:/usr/local/bin/vault-gate:ro" \
  "$RUNNER_IMAGE" sleep infinity >/dev/null
gsh 'mkdir -p /w/state /w/etc && chmod 700 /w'
docker cp "$W/minica.pem" "$N-gate:/w/minica.pem"
docker cp "$W/bind/secret-vault-gate" "$N-gate:/w/tsig"
docker cp "$W/bind/secret-wrong" "$N-gate:/w/tsig-wrong"
docker cp "$W/bind/secret-vg-sha512" "$N-gate:/w/tsig-sha512"
for p in 14000 14100 14200; do
  g curl -s --cacert /w/minica.pem --retry 30 --retry-delay 1 --retry-connrefused --retry-all-errors \
    -o /dev/null "https://pebble:$p/dir"
done
echo "network $N, BIND at $BINDIP"

gsh 'cat >/w/flow.sh' <<'EOF'
# File a request, and decide it as alice by a click, over HTTPS to the served certificate (or,
# with PLAIN set, plain HTTP).
API=${API:-https://gate.vg.test:8443}
C="curl -s --max-time 90 --cacert ${ROOT:-/w/root1.pem} --resolve gate.vg.test:8443:127.0.0.1"
[ -z "${PLAIN:-}" ] || C="curl -s --max-time 90 -H X-Forwarded-For:127.0.0.1"
file_request() {
  $C -H 'Content-Type: application/json' -d '{"operation":"secret.get","args":{"item":"tsig"},"reason":"test"}' "$API/api/v1/requests" | jq -r .id
}
decide() { # request id, approve or reject: prints the finish answer, or the refusal at begin
  b=$($C -H 'Content-Type: application/json' -d "{\"approver\":\"alice\",\"method\":\"click\",\"action\":\"$2\"}" "$API/r/$1/begin")
  n=$(echo "$b" | jq -r '.nonce // empty')
  [ -n "$n" ] || { echo "$b"; return; }
  $C -H 'Content-Type: application/json' -d "{\"nonce\":\"$n\",\"proof\":{\"approver\":\"alice\"}}" "$API/r/$1/finish"
}
state_of() { $C "$API/api/v1/requests/$1" | jq -r .state; }
EOF
req() { g sh -c ". /w/flow.sh; file_request"; }
decide() { g sh -c ". /w/flow.sh; decide $1 $2"; }
state_of() { g sh -c ". /w/flow.sh; state_of $1"; }
areq() { g sh -c "API=http://127.0.0.1:8480 PLAIN=1; . /w/flow.sh; file_request"; }
adecide() { g sh -c "API=http://127.0.0.1:8480 PLAIN=1; . /w/flow.sh; decide $1 $2"; }

# ---- vault-gate's configuration: ACME from the first Pebble by dns-01, the zone through rfc2136
gsh 'cat >/w/secrets.toml && chmod 600 /w/secrets.toml' <<EOF
[item."tsig"]
password = "$(cat "$W/bind/secret-vault-gate")"
EOF
gsh 'cat >/w/config.toml' <<'EOF'
[paths]
state_dir = "/w/state"
config_dir = "/w/etc"
[server]
listen = ["127.0.0.1:8443"]
public_url = "https://gate.vg.test:8443"
allowed_sources = ["127.0.0.0/8"]
[tls]
source = "acme"
[tls.acme]
directory = "https://pebble:14000/dir"
ca_bundle = "/w/minica.pem"
challenge = "dns-01"
email = "admin@example.com"
domains = ["gate.vg.test"]
[secrets]
backend = "file"
file = "/w/secrets.toml"
[clients]
localhost_open = true
[dns]
provider = "rfc2136"
credentials = { item = "tsig", field = "password" }
options = { server = "ns1.vg.test:53", key_name = "vault-gate", zone = "vg.test" }
EOF
gsh 'chmod 750 /w/state'

start_serve() { # the config is /w/config.toml; the log is /w/serve.log
  gsh ': >/w/serve.log'
  docker exec -d -e VAULT_GATE_CONFIG=/w/config.toml "$N-gate" sh -c 'echo $$ >/w/serve.pid; exec vault-gate serve >>/w/serve.log 2>&1'
  g curl -sk --retry 40 --retry-delay 1 --retry-connrefused --retry-all-errors -o /dev/null https://127.0.0.1:8443/healthz
}
stop_serve() { stop_pidfile /w/serve.pid; }
slog() { gsh "tr -d '\\000' </w/serve.log"; }
wait_log() { # grep pattern, how many lines, seconds at most
  local _
  for _ in $(seq 1 "$3"); do
    [ "$(gsh "grep -ac -e '$1' /w/serve.log || true")" -ge "$2" ] && return 0
    sleep 1
  done
  return 1
}
served() { # the certificate served on 8443 as PEM, for the host name
  gsh 'echo | openssl s_client -connect 127.0.0.1:8443 -servername gate.vg.test 2>/dev/null | openssl x509'
}
served_serial() { served | g openssl x509 -noout -serial; }
verifies_with() { # a root file: does the served chain verify to it for gate.vg.test
  gsh "(sleep 2) | openssl s_client -connect 127.0.0.1:8443 -servername gate.vg.test -CAfile $1 -verify_hostname gate.vg.test -verify_return_error 2>&1" >"$W/verify.txt" || true
  grep -aq "Verify return code: 0 (ok)" "$W/verify.txt"
}

# The stand-in for a CA's CAA check: RFC 8659 and RFC 8657 as a CA applies them to the records
# of one name. Arguments: CA identity, account URI, validation method, 1 for a wildcard name.
# Reads the records as dig prints them; exit 0 when the CA may issue, 1 when it must refuse.
CAA_PY='
import re, sys
ident, acct, method, wild = sys.argv[1:5]
recs = []
for line in sys.stdin:
    m = re.search(r"\sCAA\s+(\d+)\s+(\S+)\s+\"(.*)\"\s*$", line)
    if m:
        recs.append((m.group(2).lower(), m.group(3)))
tag = "issuewild" if wild == "1" and any(t == "issuewild" for t, _ in recs) else "issue"
rel = [v for t, v in recs if t == tag]
if not rel:
    sys.exit(0)
for v in rel:
    parts = [p.strip() for p in v.split(";")]
    params = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
    if parts[0] != ident:
        continue
    if "accounturi" in params and params["accounturi"] != acct:
        continue
    if "validationmethods" in params and method not in params["validationmethods"].split(","):
        continue
    sys.exit(0)
sys.exit(1)
'
caa_sorted() { dig_at CAA gate.vg.test | sort; }
caa_permits() { dig_at CAA gate.vg.test | python3 -c "$CAA_PY" "$@"; }
# Did one journal transaction of the zone both delete a CAA record naming the old account and
# add one naming the new? The journal is BIND's own record of what each update did.
JOURNAL_PY='
import sys
old, new = sys.argv[1:3]
txns, cur = [], None
for line in sys.stdin:
    p = line.split()
    if len(p) > 3 and p[0] == "del" and "SOA" in p:
        cur = []
        txns.append(cur)
    if cur is not None:
        cur.append(line)
hit = any(
    any(l.startswith("del") and "CAA" in l.split() and old in l for l in t)
    and any(l.startswith("add") and "CAA" in l.split() and new in l for l in t)
    for t in txns
)
sys.exit(0 if hit else 1)
'
journal() { bind named-journalprint /var/lib/bind/vg.test.zone.jnl; }
caa_swap_was_one_update() { journal | python3 -c "$JOURNAL_PY" "$1" "$2"; }

# ---- the zone and its key, before vault-gate uses them
out=$(printf 'server 127.0.0.1\nzone vg.test\nupdate add gate.vg.test. 60 A 192.0.2.77\nsend\n' | bind nsupdate -k /tmp/key-vault-gate.conf 2>&1 || true)
check "BIND refuses vault-gate's key an A record (the key may write only the challenge and CAA records)" <<'COND'
echo "$out" | grep -aqi "refused\|failed" && [ -z "$(dig_at A gate.vg.test | grep 192.0.2.77)" ]
COND
out=$(printf 'server 127.0.0.1\nzone vg.test\nupdate add gate.vg.test. 60 A 192.0.2.77\nsend\n' | bind nsupdate 2>&1 || true)
check "BIND refuses an unsigned update" <<'COND'
echo "$out" | grep -aqi "refused\|failed" && [ -z "$(dig_at A gate.vg.test | grep 192.0.2.77)" ]
COND
check "the zone serves its NS, and the container's resolver finds it through BIND" <<'COND'
[ "$(g dig +short NS vg.test)" = "ns1.vg.test." ] && [ "$(g dig +short A ns1.vg.test)" = "$BINDIP" ]
COND

# ---- an rfc2136 provider that cannot update: each failure has to be named
# One run of the server per variant, with a state directory of its own: the first ACME step that
# needs the zone is the challenge record, and its error is logged.
variant() { # name, key name, secret file in the container, server
  local d=/w/v-$1
  gsh "mkdir -m 700 $d $d/state && sed -e 's|/w/state|$d/state|' -e 's|key_name = \"vault-gate\"|key_name = \"$2\"|' -e 's|ns1.vg.test:53|$4|' -e 's|/w/secrets.toml|$d/secrets.toml|' /w/config.toml >$d/config.toml && printf '[item.\"tsig\"]\npassword = \"%s\"\n' \"\$(cat $3)\" >$d/secrets.toml && chmod 600 $d/secrets.toml"
  gsh "VAULT_GATE_CONFIG=$d/config.toml timeout 15 vault-gate serve 2>&1 | tr -d '\\000'" || true
}
secrets_in() { # does the text in $out hold any secret of the zone
  grep -aqF -f "$W/bind/secret-vault-gate" -f "$W/bind/secret-wrong" -f "$W/bind/secret-vg-sha512" -f "$W/bind/secret-admin" <<<"$out"
}
out=$(variant wrongsecret vault-gate /w/tsig-wrong ns1.vg.test:53)
check "a wrong TSIG secret: the log says the server rejected the signature of the key (BADSIG), naming the key" <<'COND'
echo "$out" | grep -a "tls:" | grep -aq "rfc2136: update of vg.test NOTAUTH: .*rejected the signature of TSIG key vault-gate (BADSIG): the key's secret differs"
COND
check "that error does not call the reply's signature bad (the old message, which blamed the wrong thing)" <<'COND'
! echo "$out" | grep -aq "does not verify"
COND
check "no secret is in the output" <<'COND'
! secrets_in
COND
out=$(variant wrongname nokey /w/tsig ns1.vg.test:53)
check "a wrong TSIG key name: the log says the server does not know a key of that name (BADKEY) and where to look" <<'COND'
echo "$out" | grep -a "tls:" | grep -aq "NOTAUTH: .*does not know a TSIG key named nokey (BADKEY): check dns.options.key_name"
COND
check "no secret is in the output either" <<'COND'
! secrets_in
COND
out=$(variant algorithm vg-sha512 /w/tsig-sha512 ns1.vg.test:53)
echo "$out" | grep -a "tls:.*rfc2136" | sed 's/^/     a sha512 key signed with sha256: /' || true
check "a key the server holds with another algorithm (hmac-sha512): the error names the key and the server's answer" <<'COND'
echo "$out" | grep -a "tls:" | grep -aq "rfc2136: update of vg.test NOTAUTH: .*vg-sha512"
COND
out=$(variant noserver vault-gate /w/tsig ns1.vg.test:5353)
echo "$out" | grep -a "tls:.*rfc2136" | sed 's/^/     unreachable server: /' || true
check "an unreachable server: the log names the server" <<'COND'
echo "$out" | grep -a "tls:" | grep -aq "ns1.vg.test:5353\|172\.[0-9.]*:5353"
COND
printf 'not base64!!\n' >"$W/notb64"
docker cp "$W/notb64" "$N-gate:/w/notb64"
out=$(variant notbase64 vault-gate /w/notb64 ns1.vg.test:53)
check "a credential that is not base64: the message says the credential must be the TSIG key's base64 secret" <<'COND'
echo "$out" | grep -aq "must be the TSIG key's base64 secret"
COND
printf 'c2hvcnQ=\n' >"$W/shortkey"
docker cp "$W/shortkey" "$N-gate:/w/shortkey"
out=$(variant shortkey vault-gate /w/shortkey ns1.vg.test:53)
check "a TSIG key shorter than 16 bytes is refused with that reason" <<'COND'
echo "$out" | grep -aq "shorter than 16 bytes"
COND
check "none of those runs left a challenge record in the zone" <<'COND'
[ -z "$(dig_at TXT _acme-challenge.gate.vg.test)" ]
COND

# ---- basic: ACME by dns-01 through rfc2136
g curl -s --cacert /w/minica.pem https://pebble:15000/roots/0 -o /w/root1.pem
g curl -s --cacert /w/minica.pem https://pebble:15100/roots/0 -o /w/root2.pem
d=$(doctor)
check "doctor: tls is basic and dns is basic before anything is issued" <<'COND'
echo "$d" | grep -aq "^tls  *basic  *ACME from https://pebble:14000/dir by dns-01" && echo "$d" | grep -aq "^dns  *basic  *provider rfc2136"
COND
start_serve
check "until the CA answers vault-gate serves a placeholder certificate" <<'COND'
served | g openssl x509 -noout -subject | grep -aq "vault-gate placeholder"
COND
check "the first certificate arrives" <<'COND'
wait_log "tls: new certificate from https://pebble:14000/dir for gate.vg.test" 1 90
COND
check "the served certificate is for gate.vg.test and Pebble's intermediate issued it" <<'COND'
c=$(served); echo "$c" | g openssl x509 -noout -issuer | grep -aq "Pebble Intermediate CA" && echo "$c" | g openssl x509 -noout -ext subjectAltName | grep -aq "DNS:gate.vg.test"
COND
check "the served chain verifies to Pebble's root for gate.vg.test" <<'COND'
verifies_with /w/root1.pem
COND
check "the served leaf is the certificate in acme.pem" <<'COND'
[ "$(gsh "openssl x509 -in /w/state/tls/acme.pem -noout -serial")" = "$(served_serial)" ]
COND
check "the approval API answers over that certificate (curl verifies it against Pebble's root)" <<'COND'
[ "$(g curl -s -o /dev/null -w '%{http_code}' --cacert /w/root1.pem --resolve gate.vg.test:8443:127.0.0.1 https://gate.vg.test:8443/healthz)" = 200 ]
COND
check "the challenge record is gone from the zone after the order" <<'COND'
[ -z "$(dig_at TXT _acme-challenge.gate.vg.test)" ]
COND
check "BIND's journal shows the record added and then deleted" <<'COND'
j=$(journal); echo "$j" | grep -a "^add _acme-challenge.gate.vg.test" | grep -aq TXT && echo "$j" | grep -a "^del _acme-challenge.gate.vg.test" | grep -aq TXT
COND
check "Pebble validated the name with dns-01 (its log)" <<'COND'
docker logs "$N-pebble" 2>&1 | grep -aq "authz .* set VALID by completed challenge"
COND
check "the issuance record in acme.pem names the directory and the account that acme-account.json holds" <<'COND'
[ "$(issuance .account_url)" = "$(account_url)" ] && [ "$(issuance .directory)" = "https://pebble:14000/dir" ]
COND
check "the tls directory is 0700 and the account and certificate 0600" <<'COND'
[ "$(gsh 'stat -c %a /w/state/tls')" = 700 ] && [ "$(gsh 'stat -c %a /w/state/tls/acme-account.json /w/state/tls/acme.pem | sort -u')" = 600 ]
COND
check "no CAA record is in the zone before the pin is turned on" <<'COND'
[ -z "$(dig_at CAA gate.vg.test)" ]
COND
out=$(slog)
check "the log holds no secret" <<'COND'
! secrets_in
COND
FIRST_ACCOUNT=$(account_url)
FIRST_SERIAL=$(served_serial)

# Pebble does not check CAA: show it, so nothing here is read as a CA refusing an order. With a
# CAA record that forbids Pebble's CA and no pin, a start that orders anew still gets a certificate.
admin <<'EOF'
update add gate.vg.test. 60 CAA 0 issue "no-ca.example"
EOF
check "the stand-in reads that record as forbidding Pebble's CA (a CA that checked CAA would refuse)" <<'COND'
! caa_permits pebble.letsencrypt.org "$FIRST_ACCOUNT" dns-01 0
COND
stop_serve
gsh 'mv /w/state/tls/acme.pem /w/acme.moved'
start_serve
check "Pebble issues for the name all the same (it ignores CAA), which is why a CA's refusal is not shown here" <<'COND'
wait_log "tls: new certificate from https://pebble:14000/dir for gate.vg.test" 1 90 && [ "$(served_serial)" != "$FIRST_SERIAL" ]
COND
admin <<'EOF'
update delete gate.vg.test. CAA
EOF
FIRST_SERIAL=$(served_serial)

# ---- tighten tls: the CAA pin
stop_serve
out=$(printf '1\ny\n' | vg tighten tls 2>&1 || true)
check "tighten tls offers the CAA pin as the one choice and says it is done" <<'COND'
echo "$out" | grep -aq "tls is basic; to reach strict:" && echo "$out" | grep -aq "Pin a CAA record to this ACME account" && echo "$out" | grep -aq "Done. vault-gate doctor shows the new level"
COND
check "its diff turns caa_pin on and changes nothing else" <<'COND'
[ "$(echo "$out" | grep -a "^[-+][^-+]" | sort | tr '\n' '|')" = '+caa_pin = true|-caa_pin = false|' ]
COND
check "doctor reports tls strict" <<'COND'
doctor_line tls | grep -aq "^tls  *strict  *ACME from https://pebble:14000/dir by dns-01"
COND
check "tighten changed no record by itself (the service writes the pin when it starts)" <<'COND'
[ -z "$(dig_at CAA gate.vg.test)" ]
COND
start_serve
check "after the start the pin is set on the name" <<'COND'
wait_log "tls: CAA pin set on gate.vg.test\|tls: CAA pin restored on gate.vg.test" 1 60
COND
check "vault-gate did not order another certificate for it (the pin alone)" <<'COND'
[ "$(slog | grep -ac 'tls: new certificate')" = 0 ] && [ "$(served_serial)" = "$FIRST_SERIAL" ]
COND
SECOND_CAA=$(caa_sorted)
check "the zone holds two CAA records on the name" <<'COND'
[ "$(echo "$SECOND_CAA" | grep -c .)" = 2 ]
COND
check "the issue record names Pebble's CA identity (from the directory's meta), vault-gate's account and dns-01" <<'COND'
want="pebble.letsencrypt.org; accounturi=$(account_url); validationmethods=dns-01"
echo "$SECOND_CAA" | grep -aqF "issue \"$want\"" && [ "$(g curl -s --cacert /w/minica.pem https://pebble:14000/dir | jq -r '.meta.caaIdentities|join(",")')" = pebble.letsencrypt.org ]
COND
check "the issuewild record forbids wildcards" <<'COND'
echo "$SECOND_CAA" | grep -aqF 'issuewild ";"'
COND
check "the account named is at Pebble's directory" <<'COND'
account_url | grep -aq "^https://pebble:14000/my-account/"
COND
check "stand-in CA check: Pebble with vault-gate's account by dns-01 may issue" <<'COND'
caa_permits pebble.letsencrypt.org "$(account_url)" dns-01 0
COND
check "stand-in CA check: another account at Pebble is refused" <<'COND'
! caa_permits pebble.letsencrypt.org https://pebble:14000/my-account/0000000000000000 dns-01 0
COND
check "stand-in CA check: another CA is refused" <<'COND'
! caa_permits letsencrypt.org "$(account_url)" dns-01 0
COND
check "stand-in CA check: http-01 and tls-alpn-01 by the right account are refused" <<'COND'
! caa_permits pebble.letsencrypt.org "$(account_url)" http-01 0 && ! caa_permits pebble.letsencrypt.org "$(account_url)" tls-alpn-01 0
COND
check "stand-in CA check: a wildcard is refused" <<'COND'
! caa_permits pebble.letsencrypt.org "$(account_url)" dns-01 1
COND
check "doctor still reports tls strict, and no error or warning about the certificate" <<'COND'
d=$(doctor); echo "$d" | grep -aq "^tls  *strict" && ! echo "$d" | grep -a "^error tls\|^warn  tls"
COND
out=$(printf '1\n' | vg tighten tls 2>&1 || true)
check "tighten tls again says tls is already strict" <<'COND'
echo "$out" | grep -aq "tls is already strict"
COND

# A changed or deleted pin is put back (at the next start; the running check is once a day).
stop_serve
admin <<'EOF'
update delete gate.vg.test. CAA
update add gate.vg.test. 60 CAA 0 issue "evil.example"
EOF
check "someone else's CAA record would let another CA issue (stand-in: Pebble's CA refused, theirs permitted)" <<'COND'
! caa_permits pebble.letsencrypt.org "$(account_url)" dns-01 0 && caa_permits evil.example x dns-01 0
COND
start_serve
check "vault-gate puts the pin back and says so" <<'COND'
wait_log "tls: CAA pin restored on gate.vg.test" 1 60 && [ "$(caa_sorted)" = "$SECOND_CAA" ]
COND
stop_serve
admin <<'EOF'
update delete gate.vg.test. CAA
EOF
start_serve
check "a pin that was deleted is set again" <<'COND'
wait_log "tls: CAA pin restored on gate.vg.test" 1 60 && [ "$(caa_sorted)" = "$SECOND_CAA" ]
COND

# A provider that cannot write CAA records cannot keep the pin.
gsh "sed -e 's|^provider = .*|provider = \"manual\"|' -e '/^credentials/d' -e '/^options/d' /w/config.toml >/w/config-manual.toml"
out=$(CONF=/w/config-manual.toml vg doctor 2>&1 || true)
check "caa_pin with the manual provider is refused, naming the providers that can" <<'COND'
echo "$out" | grep -aqi "caa" && echo "$out" | grep -aq "rfc2136"
COND

# ---- another account at the same directory: the CAA pin moves to it
OLD_ACCOUNT=$(account_url)
stop_serve
gsh 'mv /w/state/tls/acme-account.json /w/acme-account.first'
start_serve
check "a new account is created at the same directory and the pin set on it before the order" <<'COND'
wait_log "tls: ACME account https://pebble:14000/my-account/.* created at https://pebble:14000/dir" 1 60 && wait_log "tls: CAA pin set on gate.vg.test" 1 60 && wait_log "tls: new certificate from" 1 90
COND
NEW_ACCOUNT=$(account_url)
check "the new account is a different one at the same directory" <<'COND'
[ "$NEW_ACCOUNT" != "$OLD_ACCOUNT" ] && echo "$NEW_ACCOUNT" | grep -aq "^https://pebble:14000/my-account/"
COND
check "the CAA records name the new account and not the old" <<'COND'
dig_at CAA gate.vg.test | grep -aqF "accounturi=$NEW_ACCOUNT;" && ! dig_at CAA gate.vg.test | grep -aqF "$OLD_ACCOUNT"
COND
check "stand-in CA check: the new account may issue, the old one is now refused" <<'COND'
caa_permits pebble.letsencrypt.org "$NEW_ACCOUNT" dns-01 0 && ! caa_permits pebble.letsencrypt.org "$OLD_ACCOUNT" dns-01 0
COND
check "the swap was one update in BIND's journal (the old record deleted and the new added in one transaction), so the name was never without a CAA record" <<'COND'
caa_swap_was_one_update "$OLD_ACCOUNT" "$NEW_ACCOUNT"
COND
check "the served certificate followed: a new serial, still verifying to Pebble's root, the one in acme.pem" <<'COND'
[ "$(served_serial)" != "$FIRST_SERIAL" ] && verifies_with /w/root1.pem && [ "$(served_serial)" = "$(gsh 'openssl x509 -in /w/state/tls/acme.pem -noout -serial')" ]
COND
check "the issuance record names the new account" <<'COND'
[ "$(issuance .account_url)" = "$NEW_ACCOUNT" ]
COND
check "doctor still reports tls strict" <<'COND'
doctor_line tls | grep -aq "^tls  *strict"
COND
FIRST_SERIAL=$(served_serial)

# ---- another directory: a second Pebble, with its own CA
sed_dir() { gsh "sed -i 's|^directory = .*|directory = \"$1\"|' /w/config.toml"; }
stop_serve
sed_dir https://pebble:14100/dir
ACCT1=$NEW_ACCOUNT
start_serve
check "the log says the directory changed and the old account was kept" <<'COND'
wait_log "tls: the ACME directory changed; keeping the old account" 1 60
COND
check "the old directory's certificate is not served once the directory changed: the placeholder is, and the log says so" <<'COND'
wait_log "tls: not serving the stored ACME certificate (.*issued from https://pebble:14000/dir, not https://pebble:14100/dir); serving a placeholder until a new one is ordered" 1 60
COND
check "a new account is created at the second directory and the pin set on it" <<'COND'
wait_log "tls: ACME account https://pebble:14100/my-account/.* created at https://pebble:14100/dir" 1 60 && wait_log "tls: CAA pin set on gate.vg.test" 1 60 && wait_log "tls: new certificate from https://pebble:14100/dir" 1 90
COND
ACCT2=$(account_url)
check "the CAA records name the second directory's account, and only it" <<'COND'
dig_at CAA gate.vg.test | grep -aqF "accounturi=$ACCT2;" && [ "$(dig_at CAA gate.vg.test | grep -c issue)" = 2 ]
COND
check "stand-in CA check: the account at the second directory may issue, the first directory's account is refused" <<'COND'
echo "$ACCT2" | grep -aq "^https://pebble:14100/my-account/" && caa_permits pebble.letsencrypt.org "$ACCT2" dns-01 0 && ! caa_permits pebble.letsencrypt.org "$ACCT1" dns-01 0
COND
check "the swap was one update in BIND's journal" <<'COND'
caa_swap_was_one_update "$ACCT1" "$ACCT2"
COND
check "the served certificate is the second CA's: it verifies to the second root and not to the first" <<'COND'
verifies_with /w/root2.pem && ! verifies_with /w/root1.pem && [ "$(served_serial)" != "$FIRST_SERIAL" ]
COND
check "the first directory's account file is kept beside the new one" <<'COND'
[ "$(gsh 'ls /w/state/tls | grep -c "^acme-account.json.old-"')" = 1 ]
COND
check "the issuance record names the second directory" <<'COND'
[ "$(issuance .directory)" = "https://pebble:14100/dir" ]
COND
check "doctor shows the second directory and tls strict" <<'COND'
doctor_line tls | grep -aq "^tls  *strict  *ACME from https://pebble:14100/dir by dns-01"
COND
# and back: the first directory gets another new account, never the old one
stop_serve
sed_dir https://pebble:14000/dir
start_serve
check "back at the first directory a new account is made (the old ones stay set aside) and the pin follows" <<'COND'
wait_log "tls: ACME account https://pebble:14000/my-account/.* created at https://pebble:14000/dir" 1 60 && wait_log "tls: new certificate from https://pebble:14000/dir" 1 90 && [ "$(account_url)" != "$ACCT1" ] && dig_at CAA gate.vg.test | grep -aqF "accounturi=$(account_url);" && verifies_with /w/root1.pem
COND
check "two old account files are now kept" <<'COND'
[ "$(gsh 'ls /w/state/tls | grep -c "^acme-account.json.old-"')" = 2 ]
COND

# ---- tighten dns, from no provider to the pin, on the same zone and server
stop_serve
# (dns-01 and the CAA pin need a provider, so the copy without one asks for http-01 and no pin;
# only the [dns] tables go: the tables after them, [secrets] among them, stay as they are)
gsh "awk '/^\[/{skip = /^\[dns[].]/} !skip' /w/config.toml | sed -e 's|^challenge = .*|challenge = \"http-01\"|' -e 's|^caa_pin = .*|caa_pin = false|' >/w/config-nodns.toml"
out=$(printf '1\n9\ntsig\npassword\nns1.vg.test:53\nvault-gate\nvg.test\ny\n' | CONF=/w/config-nodns.toml vg tighten dns 2>&1 || true)
check "tighten dns from no provider asks for the provider, the vault item and the options, and writes them" <<'COND'
echo "$out" | grep -aq "dns is open; to reach basic:" && echo "$out" | grep -aq "+provider = \"rfc2136\"" && echo "$out" | grep -aq "Done. vault-gate doctor shows the new level"
COND
check "the written provider block names the server, the key and the zone" <<'COND'
gsh "grep -a 'server = \|key_name = \|zone = ' /w/config-nodns.toml" | grep -aq 'ns1.vg.test:53' && gsh "grep -a 'key_name = \"vault-gate\"' /w/config-nodns.toml" >/dev/null && gsh "grep -a 'zone = \"vg.test\"' /w/config-nodns.toml" >/dev/null
COND
check "doctor then reports dns basic" <<'COND'
CONF=/w/config-nodns.toml doctor_line dns | grep -aq "^dns  *basic  *provider rfc2136"
COND

# The approver, then the pin on the real configuration.
vg approvers add alice >/dev/null
start_serve
out=$(printf '1\ny\n' | vg tighten dns 2>&1 || true)
check "tighten dns from basic offers the pin, writes dns.pin = true and says it took the pin" <<'COND'
echo "$out" | grep -aq "dns is basic; to reach strict:" && echo "$out" | grep -aq "+pin = true" && echo "$out" | grep -aq "Pinned the A, AAAA and CAA records of 1 name(s), and what their nameservers serve, in /w/state/dns-pin.json" && echo "$out" | grep -aq "Done. vault-gate doctor shows the new level"
COND
check "doctor reports dns strict, records pinned" <<'COND'
doctor_line dns | grep -aq "^dns  *strict  *provider rfc2136, records pinned"
COND
check "the pin file is 0600 and holds the A and CAA records both from the zone and as served" <<'COND'
[ "$(gsh 'stat -c %a /w/state/dns-pin.json')" = 600 ] && g jq -e '.records["gate.vg.test"] | (.A==["192.0.2.10"]) and (.["served A"]==["192.0.2.10"]) and (.CAA|length==2) and (.["served CAA"]|length==2)' /w/state/dns-pin.json >/dev/null
COND
stop_serve
start_serve
check "a restart with the pin on changes no CAA record and leaves doctor with no dns error" <<'COND'
[ "$(slog | grep -ac 'CAA pin restored')" = 0 ] && [ "$(doctor | grep -ac '^error dns')" = 0 ]
COND
ID=$(req)
out=$(decide "$ID" approve)
check "with the pin holding an approval by click goes through and the request completes" <<'COND'
echo "$out" | jq -e '.state=="approved"' >/dev/null && [ "$(state_of "$ID")" = done ]
COND

# The A record changes.
admin <<'EOF'
update delete gate.vg.test. A
update add gate.vg.test. 60 A 192.0.2.99
EOF
ID=$(req)
out=$(decide "$ID" approve)
check "after the A record changes an approval is refused, saying which record and the way out" <<'COND'
echo "$out" | jq -r .error.message | grep -aq "approvals are refused while the DNS pin does not hold: .*gate.vg.test A: pinned \[192.0.2.10\], now \[192.0.2.99\].*vault-gate tighten dns"
COND
check "the request is still pending (nothing was released)" <<'COND'
[ "$(state_of "$ID")" = pending ]
COND
d=$(doctor)
check "doctor reports the changed record as an error and names the fix" <<'COND'
echo "$d" | grep -aq "^error dns: a pinned DNS record changed: gate.vg.test A: pinned \[192.0.2.10\], now \[192.0.2.99\]" && echo "$d" | grep -a -A1 "^error dns: a pinned DNS record changed: gate.vg.test A" | grep -aq "vault-gate tighten dns to pin again"
COND
check "doctor reports the record as the nameservers serve it too" <<'COND'
echo "$d" | grep -aq "^error dns: a pinned DNS record changed: gate.vg.test served A: pinned"
COND
out=$(decide "$ID" reject)
check "a rejection still goes through while the pin does not hold" <<'COND'
echo "$out" | jq -e '.state=="rejected"' >/dev/null
COND
# The record is put back by whoever changed it: the pin holds again with no action here.
admin <<'EOF'
update delete gate.vg.test. A
update add gate.vg.test. 60 A 192.0.2.10
EOF
ID=$(req)
out=$(decide "$ID" approve)
check "with the record back the approval goes through again, with no new pin" <<'COND'
echo "$out" | jq -e '.state=="approved"' >/dev/null
COND

# A CAA record added by someone else (not vault-gate's own pin).
admin <<'EOF'
update add gate.vg.test. 60 CAA 0 issue "evil.example"
EOF
ID=$(req)
out=$(decide "$ID" approve)
check "a CAA record added by someone else refuses the approval (the CAA set a CA would apply is pinned)" <<'COND'
echo "$out" | jq -r .error.message | grep -aq "DNS pin does not hold: .*gate.vg.test CAA: pinned .*evil.example"
COND
admin <<'EOF'
update delete gate.vg.test. CAA 0 issue "evil.example"
EOF
out=$(decide "$ID" approve)
check "with their record removed the same request is approved" <<'COND'
echo "$out" | jq -e '.state=="approved"' >/dev/null
COND

# The nameserver cannot be asked: nothing is released.
docker pause "$N-bind" >/dev/null
ID=$(req)
out=$(decide "$ID" approve)
docker unpause "$N-bind" >/dev/null
check "with the nameserver not answering the approval is refused, not released" <<'COND'
echo "$out" | jq -r .error.message | grep -aq "approvals are refused while the DNS pin does not hold" && [ "$(state_of "$ID")" = pending ]
COND
out=$(decide "$ID" approve)
check "when the nameserver answers again the same request is approved" <<'COND'
echo "$out" | jq -e '.state=="approved"' >/dev/null
COND

# vault-gate's own CAA pin changes when it moves to another account: the DNS pin holds that
# record too, so the move needs a person to take the pin again.
stop_serve
gsh 'mv /w/state/tls/acme-account.json /w/acme-account.second'
start_serve
wait_log "tls: new certificate from" 1 90 || true
ID=$(req)
out=$(decide "$ID" approve)
check "after vault-gate moved its own CAA pin to a new account the approval is refused until the pin is taken again" <<'COND'
echo "$out" | jq -r .error.message | grep -aq "DNS pin does not hold: .*gate.vg.test CAA: pinned"
COND
out=$(printf 'y\n' | vg tighten dns 2>&1 || true)
check "tighten dns on a strict piece says so and offers to take the pin again from the records as they are" <<'COND'
echo "$out" | grep -aq "dns is strict: every approval is checked against the DNS pin" && echo "$out" | grep -aq "Take the DNS pin again" && echo "$out" | grep -aq "Pinned the A, AAAA and CAA records of 1 name(s)"
COND
out=$(decide "$ID" approve)
check "after the pin is taken again the pending request is approved and doctor has no dns error" <<'COND'
echo "$out" | jq -e '.state=="approved"' >/dev/null && [ "$(doctor | grep -ac '^error dns')" = 0 ]
COND
stop_serve

# ---- the pin on a host that is an alias: the target moving is a change
# A separate instance behind a proxy (plain HTTP on loopback), approval host approve.vg.test,
# a CNAME to t1.vg.test in the zone.
gsh 'mkdir -p /w/a/state && chmod 750 /w/a/state && cat >/w/a/config.toml' <<'EOF'
[paths]
state_dir = "/w/a/state"
config_dir = "/w/a"
[server]
listen = ["127.0.0.1:8480"]
public_url = "https://approve.vg.test"
allowed_sources = ["127.0.0.0/8"]
trusted_proxy = "127.0.0.1"
[tls]
source = "proxy"
[secrets]
backend = "file"
file = "/w/secrets.toml"
[clients]
localhost_open = true
[dns]
provider = "rfc2136"
credentials = { item = "tsig", field = "password" }
options = { server = "ns1.vg.test:53", key_name = "vault-gate", zone = "vg.test" }
EOF
CONF=/w/a/config.toml vg approvers add alice >/dev/null
out=$(printf '1\ny\n' | CONF=/w/a/config.toml vg tighten dns 2>&1 || true)
check "tighten dns pins an alias host (approve.vg.test, a CNAME to t1.vg.test)" <<'COND'
echo "$out" | grep -aq "Done. vault-gate doctor shows the new level" && g jq -e '.records["approve.vg.test"]["served CNAME (A)"]==["t1.vg.test"] and .records["approve.vg.test"]["served CNAME (AAAA)"]==["t1.vg.test"] and (.records["approve.vg.test"]["served A"]==["192.0.2.21"])' /w/a/state/dns-pin.json >/dev/null
COND
docker exec -d -e VAULT_GATE_CONFIG=/w/a/config.toml "$N-gate" sh -c 'echo $$ >/w/a/serve.pid; exec vault-gate serve >/w/a/serve.log 2>&1'
g curl -s --retry 40 --retry-delay 1 --retry-connrefused --retry-all-errors -o /dev/null http://127.0.0.1:8480/healthz
ID=$(areq)
out=$(adecide "$ID" approve)
check "the alias host's approval goes through while its records hold" <<'COND'
echo "$out" | jq -e '.state=="approved"' >/dev/null
COND
admin <<'EOF'
update delete t1.vg.test. A
update add t1.vg.test. 60 A 192.0.2.88
EOF
ID=$(areq)
out=$(adecide "$ID" approve)
check "when the alias target's address changes (a record that is not the host's own) the approval is refused" <<'COND'
echo "$out" | jq -r .error.message | grep -aq "DNS pin does not hold: .*approve.vg.test served A: pinned \[192.0.2.21\], now \[192.0.2.88\]"
COND
admin <<'EOF'
update delete t1.vg.test. A
update add t1.vg.test. 60 A 192.0.2.21
update delete approve.vg.test. CNAME
update add approve.vg.test. 60 CNAME t2.vg.test.
EOF
ID=$(areq)
out=$(adecide "$ID" approve)
check "when the alias is pointed at another target the approval is refused" <<'COND'
echo "$out" | jq -r .error.message | grep -aq "DNS pin does not hold: .*approve.vg.test served CNAME (A): pinned \[t1.vg.test\], now \[t2.vg.test\]"
COND
stop_pidfile /w/a/serve.pid

# ---- a CA whose certificates last a day: renew_days is 30
gsh 'mkdir -m 700 /w/c3 /w/c3/state && sed -e "s|/w/state|/w/c3/state|" -e "s|8443\"\]|8445\"]|" -e "s|pebble:14000|pebble:14200|" /w/config.toml >/w/c3/config.toml'
serve3() {
  gsh ': >/w/c3/serve.log'
  docker exec -d -e VAULT_GATE_CONFIG=/w/c3/config.toml "$N-gate" sh -c 'echo $$ >/w/c3/serve.pid; exec vault-gate serve >>/w/c3/serve.log 2>&1'
  g curl -sk --retry 40 --retry-delay 1 --retry-connrefused --retry-all-errors -o /dev/null https://127.0.0.1:8445/healthz
}
stop3() { stop_pidfile /w/c3/serve.pid; }
issued3() { docker logs "$N-pebble3" 2>&1 | grep -c "Issued certificate serial" || true; }
serve3
for _ in $(seq 1 60); do [ "$(gsh "grep -ac 'tls: new certificate' /w/c3/serve.log || true")" -ge 1 ] && break; sleep 1; done
n1=$(issued3)
stop3
serve3
for _ in $(seq 1 20); do [ "$(gsh "grep -ac 'tls: new certificate' /w/c3/serve.log || true")" -ge 1 ] && break; sleep 1; done
sleep 8
n2=$(issued3)
stop3
check "a CA that issues one-day certificates: the first start orders exactly one certificate" <<'COND'
[ "$n1" = 1 ]
COND
check "a restart with that certificate valid for most of its day orders no second one (not 'fewer than 30 days left' for a one-day certificate)" <<'COND'
[ "$n2" = "$n1" ]
COND

echo
if [ "$fails" = 0 ]; then echo "all checks passed"; else echo "$fails check(s) failed"; exit 1; fi
