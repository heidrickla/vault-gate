#!/bin/sh
# Runs as root in a throwaway VM (see test-compose-vm.sh) with Docker and Docker Compose from the
# Debian archive; do not run it on a real host. It loads the vault-gate image from the tar named as
# the first argument, writes a throwaway CA and a certificate for vault.example.com, starts
# Vaultwarden (with TLS, as the Bitwarden CLI needs) and vault-gate from deploy/docker-compose.yml
# (the directory named as the second argument holds docker-compose.yml, config.docker.toml and
# vaultwarden-register.py), creates the vault account and one item in it, enrolls a password
# approver and a client with the compose file's vault-gate-admin service, files a secret.get, and
# approves it with a wrong and then the right password. It needs python3-cryptography, openssl and curl.
set -eu
tar_="${1:?usage: $0 <image tar> <directory with the deploy files>}"
src="${2:?usage: $0 <image tar> <directory with the deploy files>}"
step() { echo "== $*"; }
ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
# retry <tries> <command...>: run the command until it succeeds, two seconds apart.
retry() {
    n="$1"
    shift
    while ! "$@"; do
        n=$((n - 1))
        [ "$n" -gt 0 ] || return 1
        sleep 2
    done
}
[ "$(id -u)" = 0 ] || die "run as root"
img="$(docker load -i "$tar_" | sed -n 's/^Loaded image: //p' | tail -1)"
[ -n "$img" ] || die "no image loaded"
arch="$(docker image inspect "$img" --format '{{.Architecture}}')"
ok "loaded $img ($arch) on $(uname -m)"
[ "$(docker run --rm "$img" --version | cut -d' ' -f1)" = vault-gate ] || die "the image does not run"
docker run --rm --entrypoint bw "$img" --version >/dev/null 2>&1 || die "bw does not run in the image"
ok "vault-gate and bw run in the image"

step "compose project"
dk=/root/vg-compose
rm -rf $dk && mkdir -p $dk/certs $dk/vault-gate/etc
cp "$src/docker-compose.yml" "$src/vaultwarden-register.py" $dk/
cp "$src/config.docker.toml" $dk/vault-gate/etc/config.toml
cd $dk
umask 022
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=test vault CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout certs/ca.key -out certs/ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=vault.example.com" -keyout certs/vw.key -out certs/vw.csr 2>/dev/null
printf 'subjectAltName=DNS:vault.example.com\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > certs/ext.cnf
openssl x509 -req -in certs/vw.csr -CA certs/ca.crt -CAkey certs/ca.key -CAcreateserial -days 2 -extfile certs/ext.cnf -out certs/vw.crt 2>/dev/null
cp certs/ca.crt vault-gate/etc/vault-ca.crt
sed -i 's|^account = .*|account = "gate@example.com"\nca_file = "/etc/vault-gate/vault-ca.crt"|' vault-gate/etc/config.toml
chown root:10001 vault-gate/etc/config.toml && chmod 640 vault-gate/etc/config.toml
umask 077
head -c 24 /dev/urandom | base64 | tr -d '/+=\n' > master.pw
cp master.pw vault-gate/unlock && chown 10001:10001 vault-gate/unlock && chmod 600 vault-gate/unlock
# The image is already loaded: no build, and Vaultwarden answers https on the compose network as
# vault.example.com, the name the certificate and the config use.
cat > compose.override.yml <<X
services:
  vaultwarden:
    environment:
      SIGNUPS_ALLOWED: "\${SIGNUPS:-false}"
      ROCKET_PORT: "443"
      ROCKET_TLS: '{certs="/certs/vw.crt",key="/certs/vw.key"}'
    volumes:
      - ./certs:/certs:ro
    networks:
      default:
        aliases:
          - vault.example.com
  vault-gate:
    build: !reset null
    image: $img
    pull_policy: never
  vault-gate-admin:
    image: $img
X
compose() { docker compose -f docker-compose.yml -f compose.override.yml "$@"; }
compose config >/dev/null || die "the compose file does not parse"
ok "compose project written"

step "Vaultwarden, its account and one item"
SIGNUPS=true compose up -d vaultwarden >/dev/null 2>&1
# Vaultwarden's address changes with each start, and it takes a while to answer.
register() {
    vwip="$(docker inspect "$(compose ps -q vaultwarden)" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
    sed -i '/ vault.example.com$/d' /etc/hosts
    echo "$vwip vault.example.com" >> /etc/hosts
    python3 vaultwarden-register.py https://vault.example.com gate@example.com master.pw certs/ca.crt >reg.log 2>&1
}
retry 15 register || { tail -3 reg.log; die "could not register the account"; }
ok "account gate@example.com registered on Vaultwarden $(compose exec -T vaultwarden /vaultwarden --version 2>/dev/null | head -1)"
cat > bwscript.sh <<'X'
set -eu
export BITWARDENCLI_APPDATA_DIR=/tmp/bw NODE_EXTRA_CA_CERTS=/etc/vault-gate/vault-ca.crt
bw config server https://vault.example.com >/dev/null
export BW_SESSION="$(bw login gate@example.com --passwordenv BW_PW --raw)"
node -e 'console.log(JSON.stringify({type:1,name:"github",notes:null,favorite:false,fields:[{name:"token",value:"a-throwaway-container-secret",type:0}],login:{username:"alice",password:"unused-password",totp:null,uris:[]}}))' | bw encode | bw create item >/dev/null
bw sync >/dev/null
bw logout >/dev/null
X
compose run --rm --no-deps -T -e BW_PW="$(cat master.pw)" --entrypoint sh vault-gate -c "$(cat bwscript.sh)" >bw.log 2>&1 || { tail -3 bw.log; die "bw could not create the item"; }
ok "item github created with bw from the image"
# Vaultwarden again, now with sign-ups off as the compose file has them.
compose up -d >/dev/null 2>&1
ok "stack started: $(compose ps --format '{{.Service}} {{.State}}' | tr '\n' ' ')"

step "enroll an approver and a client with vault-gate-admin"
printf '%s\n%s\n' 'a-throwaway-approver-password' 'a-throwaway-approver-password' | script -qec "docker compose -f docker-compose.yml -f compose.override.yml run --rm vault-gate-admin auth add password --approver alice" /dev/null >/dev/null 2>&1 || die "auth add failed"
compose run --rm -T vault-gate-admin policy set default --methods password >/dev/null 2>&1 || die "policy set failed (is /etc/vault-gate writable for the admin service?)"
compose run --rm -T vault-gate-admin clients add ci 2>&1 | grep -o 'vgt_[0-9a-f]*' > tok || die "clients add failed"
[ "$(wc -c < tok)" -gt 60 ] || die "no token"
compose restart vault-gate >/dev/null 2>&1
compose exec -T vault-gate ls -ld /var/lib/vault-gate | grep -q 'vault-gate vault-gate' || die "state not owned by the service account"
ok "approver alice (password), policy default is password, client ci"

step "file and approve a secret.get through the container"
ca="ca-gate.crt"
healthz() { curl -sk https://localhost:8443/healthz | grep -q '^ok'; }
retry 10 healthz || die "the container does not answer /healthz"
curl -sk https://localhost:8443/ca.crt > "$ca"
tok="$(cat tok)"; u=https://localhost:8443; j='Content-Type: application/json'
field() { python3 -c "import sys,json;print(json.load(sys.stdin)[sys.argv[1]])" "$1"; }
r="$(curl -s --cacert "$ca" -H "Authorization: Bearer $tok" -H "$j" -d '{"operation":"secret.get","args":{"item":"github","field":"token"},"reason":"container test"}' "$u/api/v1/requests")"
id="$(printf '%s' "$r" | field id)"
[ "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" -H "$j" -d '{"operation":"secret.get","args":{"item":"github"}}' "$u/api/v1/requests")" = 401 ] || die "a request without a token was accepted"
nonce="$(curl -s --cacert "$ca" -H "$j" -d '{"approver":"alice","method":"password","action":"approve"}' "$u/r/$id/begin" | field nonce)"
bad="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" -H "$j" -d "{\"nonce\":\"$nonce\",\"proof\":{\"password\":\"a wrong password\"}}" "$u/r/$id/finish")"
[ "$bad" != 200 ] || die "a wrong password approved the request"
nonce="$(curl -s --cacert "$ca" -H "$j" -d '{"approver":"alice","method":"password","action":"approve"}' "$u/r/$id/begin" | field nonce)"
code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" -H "$j" -d "{\"nonce\":\"$nonce\",\"proof\":{\"password\":\"a-throwaway-approver-password\"}}" "$u/r/$id/finish")"
[ "$code" = 200 ] || die "the right password was refused ($code)"
res="$(curl -s --cacert "$ca" -H "Authorization: Bearer $tok" -H "$j" -d '{"wait":60}' "$u/api/v1/requests/$id/result")"
[ "$(printf '%s' "$res" | field state)" = "done" ] || die "request not done"
printf '%s' "$res" | grep -q a-throwaway-container-secret || die "the result lacks the secret from Vaultwarden"
ok "no token refused (401), wrong password refused ($bad), right password approved, the secret came from Vaultwarden through bw"

step doctor
compose exec -T vault-gate vault-gate doctor | head -12
compose exec -T vault-gate vault-gate doctor | grep -q '^approver-auth *basic' || die "doctor does not show approver-auth at basic"
ok "doctor runs in the container"

step "clean up"
compose down -v >/dev/null 2>&1
rm -f tok
echo "ALL PASSED"
