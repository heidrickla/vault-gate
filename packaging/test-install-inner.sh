#!/bin/sh
# Runs inside the container started by test-install.sh, or as root in a throwaway VM (see
# test-vm.sh); do not run it on a real host.
set -eu
step() { echo "== $*"; }
ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }

if command -v apk >/dev/null 2>&1; then
    apk add --no-cache curl openssl python3 coreutils >/dev/null 2>&1
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null && apt-get install -y -qq curl openssl python3 ca-certificates >/dev/null 2>&1
fi
# install.sh needs systemctl to exist; setup is only planned here (--dry-run), never applied. A
# container has none, so a stub stands in; a VM with systemd keeps its own.
command -v systemctl >/dev/null 2>&1 || { printf '#!/bin/sh\nexit 0\n' > /usr/bin/systemctl && chmod 755 /usr/bin/systemctl; }
# The asset for this CPU: install.sh picks it by uname -m.
case "$(uname -m)" in
    x86_64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) die "no release asset for $(uname -m)" ;;
esac
asset="vault-gate-$arch-unknown-linux-musl.tar.gz"

step "a throwaway CA and a certificate for github.com"
mkdir -p /tls && cd /tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=test CA" -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=github.com" \
    -keyout srv.key -out srv.csr 2>/dev/null
printf 'subjectAltName=DNS:github.com\n' > ext.cnf
openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile ext.cnf -out srv.crt 2>/dev/null
export CURL_CA_BUNDLE=/tls/ca.crt

step "serve the assets as a release"
mkdir -p /srv/heidrickla/vault-gate/releases/latest/download /srv/heidrickla/vault-gate/releases/download/v0.1.0
cp /dist/vault-gate-*.tar.gz /dist/vault-gate-*.sha256 /srv/heidrickla/vault-gate/releases/latest/download/
cp /dist/vault-gate-*.tar.gz /dist/vault-gate-*.sha256 /srv/heidrickla/vault-gate/releases/download/v0.1.0/
cat > /srv.py <<'EOF2'
import http.server, ssl, functools
h = functools.partial(http.server.SimpleHTTPRequestHandler, directory="/srv")
s = http.server.ThreadingHTTPServer(("127.0.0.1", 443), h)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.minimum_version = ssl.TLSVersion.TLSv1_2
c.load_cert_chain("/tls/srv.crt", "/tls/srv.key")
s.socket = c.wrap_socket(s.socket, server_side=True)
s.serve_forever()
EOF2
python3 /srv.py >/tmp/srv.log 2>&1 &
srvpid=$!
trap 'kill $srvpid 2>/dev/null || true' EXIT
for i in 1 2 3 4 5 6 7 8 9 10; do
    curl -fsS -o /dev/null https://github.com/heidrickla/vault-gate/releases/latest/download/$asset.sha256 2>/dev/null && break
    [ "$i" -lt 10 ] || die "the local release server does not answer"
    python3 -c "import time; time.sleep(0.3)"
done
ok "https://github.com resolves to the local server and its certificate verifies"

want="$(cut -d' ' -f1 /dist/$asset.sha256)"
set -- --non-interactive --dry-run --host gate.example.com --tls own-ca --vault file --approver alice --approver-method click

step "install.sh, latest release"
sh /install.sh "$@" > /tmp/run1.log 2>&1 || { cat /tmp/run1.log; die "install.sh failed"; }
head -6 /tmp/run1.log
grep -q "^SHA-256: $want\$" /tmp/run1.log || die "the printed SHA-256 is not the asset's"
grep -q "^The plan" /tmp/run1.log || die "setup did not run"
[ "$(stat -c '%a %U:%G' /usr/local/bin/vault-gate)" = "755 root:root" ] || die "binary owner or mode"
/usr/local/bin/vault-gate --version
ok "downloaded, checksum verified, installed, setup ran its plan"

step "install.sh, a named release, another prefix"
rm -f /usr/local/bin/vault-gate
VAULT_GATE_VERSION=v0.1.0 PREFIX=/opt/vg sh /install.sh "$@" > /tmp/run2.log 2>&1 || { cat /tmp/run2.log; die "install.sh failed"; }
grep -q "Downloading $asset (v0.1.0)" /tmp/run2.log || die "version not used"
[ -x /opt/vg/bin/vault-gate ] || die "prefix not used"
ok "VAULT_GATE_VERSION and PREFIX"

step "a tampered asset is refused"
rm -rf /opt/vg
f=/srv/heidrickla/vault-gate/releases/latest/download/$asset
printf 'x' >> "$f"
if sh /install.sh "$@" > /tmp/run3.log 2>&1; then cat /tmp/run3.log; die "install.sh accepted a tampered asset"; fi
grep -q "the SHA-256 does not match" /tmp/run3.log || { cat /tmp/run3.log; die "no mismatch message"; }
[ -e /usr/local/bin/vault-gate ] && die "a tampered binary was installed"
ok "tampered asset: refused, nothing installed"

step "a missing checksum file is refused"
cp /dist/$asset "$f"
rm /srv/heidrickla/vault-gate/releases/latest/download/$asset.sha256
if sh /install.sh "$@" > /tmp/run4.log 2>&1; then die "install.sh went on without a checksum"; fi
grep -q "cannot download" /tmp/run4.log || { cat /tmp/run4.log; die "no download error"; }
[ -e /usr/local/bin/vault-gate ] && die "installed without a checksum"
ok "no checksum file: refused"
echo "ALL PASSED"
