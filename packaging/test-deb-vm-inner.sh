#!/bin/sh
# Runs as root in a throwaway VM with real systemd and the package's architecture (for example the
# arm64 Debian cloud image, see docs/development.md); do not run it on a real host. It installs the
# .deb named as the first argument, sets vault-gate up with the file backend and a password
# approver, files a request and approves it, makes the audit log append-only and checks that,
# then removes and purges the package. It needs curl, python3 and sudo (the package pulls sudo in).
# A phase as the second argument runs only that part, so the VM can be rebooted between them:
# `up` (install, setup, approve, tighten, upgrade over the same version), `after-reboot` (the service is back, the log is still
# append-only, a second request is approved), `down` (remove and purge). Without a phase it runs
# up, after-reboot and down in one go.
set -eu
deb="${1:?usage: $0 <vault-gate .deb> [up|after-reboot|down]}"
phase="${2:-all}"
export DEBIAN_FRONTEND=noninteractive
step() { echo "== $*"; }
ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
# retry <tries> <command...>: run the command until it succeeds, one second apart.
retry() {
    n="$1"
    shift
    while ! "$@"; do
        n=$((n - 1))
        [ "$n" -gt 0 ] || return 1
        sleep 1
    done
}
[ "$(id -u)" = 0 ] || die "run as root"
[ -d /run/systemd/system ] || die "no systemd: this test needs a VM, not a container"

ca=/etc/vault-gate/ca.crt
u=https://localhost:8443
j='Content-Type: application/json'
audit=/var/lib/vault-gate/audit.log
approver_pw='a-throwaway-approver-password'
item_value='a-throwaway-secret-value'
field() { python3 -c "import sys,json;print(json.load(sys.stdin)[sys.argv[1]])" "$1"; }

healthz() { [ "$(curl -s --cacert "$ca" "$u/healthz")" = ok ]; }
wait_healthz() { retry 10 healthz || die "/healthz does not answer"; }

# File a secret.get, try a wrong password, then the right one, and read the result.
approve_one() {
    id="$(curl -s --cacert "$ca" -H "$j" -d '{"operation":"secret.get","args":{"item":"github","field":"token"},"reason":"vm test"}' "$u/api/v1/requests" | field id)"
    [ "$(curl -s --cacert "$ca" "$u/api/v1/requests/$id" | field state)" = pending ] || die "request not pending"
    nonce="$(curl -s --cacert "$ca" -H "$j" -d '{"approver":"alice","method":"password","action":"approve"}' "$u/r/$id/begin" | field nonce)"
    bad="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" -H "$j" -d "{\"nonce\":\"$nonce\",\"proof\":{\"password\":\"a wrong password\"}}" "$u/r/$id/finish")"
    [ "$bad" != 200 ] || die "a wrong password approved the request"
    nonce="$(curl -s --cacert "$ca" -H "$j" -d '{"approver":"alice","method":"password","action":"approve"}' "$u/r/$id/begin" | field nonce)"
    code="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$ca" -H "$j" -d "{\"nonce\":\"$nonce\",\"proof\":{\"password\":\"$approver_pw\"}}" "$u/r/$id/finish")"
    [ "$code" = 200 ] || die "the right password was refused ($code)"
    res="$(curl -s --cacert "$ca" -H "$j" -d '{"wait":20}' "$u/api/v1/requests/$id/result")"
    [ "$(printf '%s' "$res" | field state)" = "done" ] || die "request not done"
    printf '%s' "$res" | grep -q "$item_value" || die "the approved result lacks the secret"
    grep -q "$item_value" "$audit" && die "the audit log holds the secret"
    ok "wrong password refused ($bad), right password approved, the secret came back once and is not in the audit log"
}

phase_up() {
    step install
    apt-get install -y -qq "$deb" >/tmp/install.log 2>&1 || { cat /tmp/install.log; die "apt install failed"; }
    [ "$(dpkg --print-architecture)" = "$(dpkg-deb -f "$deb" Architecture)" ] || die "the package is for another architecture"
    vault-gate --version
    ok "installed the $(dpkg-deb -f "$deb" Architecture) package on $(uname -m)"

    step setup
    umask 077
    printf '%s' "$approver_pw" > /root/approver.pw
    # Setup refuses a secrets file the service cannot read, so it goes under /etc/vault-gate; setup
    # creates it empty, owned by the service account, and the test items are written into it.
    vault-gate setup --non-interactive --host localhost --port 8443 --tls own-ca --vault file \
        --secrets-file /etc/vault-gate/secrets.toml --approver alice --approver-method password \
        --approver-password-file /root/approver.pw --root-runs off >/tmp/setup.log 2>&1 \
        || { sed -e 's/vgt_[0-9a-f]*/<token>/' /tmp/setup.log | tail -20; die "setup failed"; }
    printf '[item."github"]\nfields = { token = "%s" }\n' "$item_value" > /etc/vault-gate/secrets.toml
    systemctl restart vault-gate
    wait_healthz
    systemctl is-active --quiet vault-gate || die "service not active"
    systemctl is-enabled --quiet vault-gate || die "service not enabled"
    ok "setup ran, /healthz answers, service active and enabled"

    step "file and approve a secret.get"
    approve_one

    step "tighten audit"
    printf '1\ny\n' | vault-gate tighten audit >/tmp/tighten.log 2>&1 || { tail -5 /tmp/tighten.log; die "tighten failed"; }
    check_append_only
    ok "append-only: overwrite, delete and truncate refused, doctor shows basic"

    step "upgrade over the same version"
    pid="$(systemctl show -p MainPID --value vault-gate)"
    apt-get install -y -qq --reinstall "$deb" >/dev/null 2>&1 || die "reinstall failed"
    systemctl is-active --quiet vault-gate || die "a running service was not running after the upgrade"
    [ "$(systemctl show -p MainPID --value vault-gate)" != "$pid" ] || die "a running service was not restarted by the upgrade"
    [ -f /etc/vault-gate/config.toml ] && [ -s "$audit" ] || die "the upgrade touched config or state"
    lsattr "$audit" | cut -c1-20 | grep -q a || die "the upgrade lifted append-only"
    wait_healthz
    systemctl stop vault-gate
    apt-get install -y -qq --reinstall "$deb" >/dev/null 2>&1 || die "reinstall failed"
    systemctl is-active --quiet vault-gate && die "the upgrade started a stopped service"
    systemctl start vault-gate
    wait_healthz
    ok "upgrade restarts a running service only; config, state, append-only kept"
}

check_append_only() {
    lsattr "$audit" | cut -c1-20 | grep -q a || die "audit.log is not append-only"
    before="$(wc -l < "$audit")"
    ( echo x > "$audit" ) 2>/dev/null && die "audit.log was overwritten"
    rm -f "$audit" 2>/dev/null || true
    [ -f "$audit" ] || die "audit.log was deleted"
    truncate -s 0 "$audit" 2>/dev/null && die "audit.log was truncated"
    [ "$(wc -l < "$audit")" = "$before" ] || die "audit.log changed"
    vault-gate doctor | grep -q '^audit *basic' || die "doctor does not show audit at basic"
}

phase_after_reboot() {
    step "after a reboot"
    systemctl is-enabled --quiet vault-gate || die "service not enabled"
    systemctl is-active --quiet vault-gate || die "service did not come back"
    wait_healthz
    check_append_only
    approve_one
    lines="$(wc -l < "$audit")"
    ok "the service came back by itself, the log is still append-only and takes entries ($lines lines)"
}

phase_down() {
    step "remove and purge"
    apt-get remove -y -qq vault-gate >/dev/null 2>&1 || die "remove failed"
    [ -e /usr/bin/vault-gate ] && die "binary left"
    systemctl is-active --quiet vault-gate && die "service still running"
    [ -f /etc/vault-gate/config.toml ] && [ -f "$audit" ] || die "remove deleted config or state"
    apt-get purge -y -qq vault-gate >/dev/null 2>&1 || die "purge failed"
    [ -e /etc/vault-gate ] && die "purge left /etc/vault-gate"
    [ -e /var/lib/vault-gate ] && die "purge left /var/lib/vault-gate (an append-only log?)"
    getent passwd vault-gate >/dev/null && die "purge left the account"
    rm -f /root/approver.pw
    ok "remove kept config and state, purge deleted them and the account"
}

case "$phase" in
    up) phase_up ;;
    after-reboot) phase_after_reboot ;;
    down) phase_down ;;
    all) phase_up; phase_after_reboot; phase_down ;;
    *) die "unknown phase $phase" ;;
esac
echo "ALL PASSED ($phase)"
