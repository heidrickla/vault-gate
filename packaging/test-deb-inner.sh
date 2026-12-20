#!/bin/sh
# Runs inside the container started by test-deb.sh; do not run it on a real host.
set -eu
export DEBIAN_FRONTEND=noninteractive
step() { echo "== $*"; }
ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }
# Container images drop /usr/share/doc from packages; a real host keeps it.
rm -f /etc/dpkg/dpkg.cfg.d/excludes
apt-get update -qq >/dev/null
# A container has no systemd; the stubs stand in so the scripts' systemd branches run. They sit in
# /usr/sbin, which apt and dpkg search before /usr/bin, where the real systemctl and chattr are.
mkdir -p /run/systemd/system
cat > /usr/sbin/systemctl <<'EOF2'
#!/bin/sh
echo "systemctl $*" >> /tmp/systemctl.log
[ "$1" = is-active ] && [ -f /tmp/unit-active ] && exit 0
[ "$1" = is-active ] && exit 3
exit 0
EOF2
cat > /usr/sbin/chattr <<'EOF2'
#!/bin/sh
echo "chattr $*" >> /tmp/chattr.log
EOF2
chmod 755 /usr/sbin/systemctl /usr/sbin/chattr
: > /tmp/systemctl.log
: > /tmp/chattr.log

step install
# The dependencies first, so the stubs' logs hold only what vault-gate's own scripts did.
apt-get install -y -qq sudo systemd >/dev/null 2>&1
: > /tmp/systemctl.log
apt-get install -y -qq /pkg/vault-gate.deb >/tmp/install.log 2>&1 || { cat /tmp/install.log; die "apt install failed"; }
cat /tmp/install.log | grep -i "vault-gate is installed" || die "no first-install hint"
dpkg -s vault-gate | sed -n '/^Depends/p;/^Version/p'
for f in /usr/bin/vault-gate /usr/lib/systemd/system/vault-gate.service /usr/share/doc/vault-gate/SETUP.md \
         /usr/share/doc/vault-gate/copyright /usr/share/vault-gate/examples/caddy/Caddyfile \
         /usr/share/vault-gate/examples/nginx/vault-gate.conf /usr/share/vault-gate/examples/traefik/vault-gate.yml; do
    [ -f "$f" ] || die "missing $f"
done
[ "$(stat -c %a /usr/bin/vault-gate)" = 755 ] || die "binary mode"
ok "files landed"
vault-gate --version
vault-gate --help | head -5
set +e
vault-gate doctor >/tmp/doctor.out 2>&1
rc=$?
set -e
head -12 /tmp/doctor.out
[ "$rc" -le 1 ] || die "doctor exited $rc"
ok "doctor exit status $rc"
getent passwd vault-gate >/dev/null && die "the package created the account"
[ -e /etc/vault-gate ] && die "the package created /etc/vault-gate"
[ -e /var/lib/vault-gate ] && die "the package created /var/lib/vault-gate"
ok "no account, no config, no state from the package"
grep -q 'enable\|start' /tmp/systemctl.log && die "the package enabled or started the service"
ok "service neither enabled nor started"

step simulate setup
useradd --system --user-group --home-dir /var/lib/vault-gate --no-create-home --shell /usr/sbin/nologin vault-gate
mkdir -p /etc/vault-gate /var/lib/vault-gate /etc/systemd/system/vault-gate.service.d /etc/sudoers.d
echo 'secret' > /etc/vault-gate/unlock
echo 'x' > /etc/vault-gate/config.toml
echo '{}' > /var/lib/vault-gate/audit.log
echo '{}' > /var/lib/vault-gate/audit.log.head
echo '[Service]' > /etc/systemd/system/vault-gate.service.d/unlock.conf
echo 'vault-gate ALL=(root) NOPASSWD: /usr/local/sbin/vault-gate-root' > /etc/sudoers.d/vault-gate
mkdir -p /usr/local/sbin && ln -s /usr/bin/vault-gate /usr/local/sbin/vault-gate-root
: > /tmp/systemctl.log

step "upgrade while running, by reinstall"
touch /tmp/unit-active
apt-get install -y -qq --reinstall /pkg/vault-gate.deb >/dev/null 2>&1 || die "reinstall failed"
grep -q "restart vault-gate.service" /tmp/systemctl.log || { cat /tmp/systemctl.log; die "a running service was not restarted"; }
grep -q 'enable' /tmp/systemctl.log && die "reinstall enabled the service"
[ -f /etc/vault-gate/unlock ] && [ -f /var/lib/vault-gate/audit.log ] || die "reinstall touched config or state"
rm /tmp/unit-active
: > /tmp/systemctl.log
apt-get install -y -qq --reinstall /pkg/vault-gate.deb >/dev/null 2>&1
grep -q 'restart' /tmp/systemctl.log && die "a stopped service was restarted"
ok "upgrade restarts a running service only, config and state kept"

step remove
apt-get remove -y -qq vault-gate >/dev/null 2>&1 || die "remove failed"
[ -e /usr/bin/vault-gate ] && die "binary left"
[ -e /usr/lib/systemd/system/vault-gate.service ] && die "unit left"
[ -e /etc/sudoers.d/vault-gate ] && die "sudo rule left"
[ -L /usr/local/sbin/vault-gate-root ] && die "root helper link left"
grep -q 'stop vault-gate.service' /tmp/systemctl.log || die "service not stopped"
grep -q 'disable vault-gate.service' /tmp/systemctl.log || die "service not disabled"
for p in /etc/vault-gate/unlock /etc/vault-gate/config.toml /var/lib/vault-gate/audit.log \
         /etc/systemd/system/vault-gate.service.d/unlock.conf; do
    [ -f "$p" ] || die "remove deleted $p"
done
getent passwd vault-gate >/dev/null || die "remove deleted the account"
ok "remove keeps /etc/vault-gate, /var/lib/vault-gate, drop-ins and the account"

step "reinstall after remove, then purge"
apt-get install -y -qq /pkg/vault-gate.deb >/tmp/install2.log 2>&1 || die "reinstall failed"
grep -q "vault-gate is installed" /tmp/install2.log && die "hint shown although configured"
[ -f /etc/vault-gate/unlock ] || die "config lost"
: > /tmp/chattr.log
apt-get purge -y -qq vault-gate >/dev/null 2>&1 || die "purge failed"
[ -e /etc/vault-gate ] && die "purge left /etc/vault-gate"
[ -e /var/lib/vault-gate ] && die "purge left /var/lib/vault-gate"
[ -e /etc/systemd/system/vault-gate.service.d ] && die "purge left the drop-ins"
getent passwd vault-gate >/dev/null && die "purge left the account"
getent group vault-gate >/dev/null && die "purge left the group"
grep -q 'chattr -a /var/lib/vault-gate/audit.log$' /tmp/chattr.log || die "purge did not lift append-only"
grep -q 'chattr -a /var/lib/vault-gate/audit.log.head$' /tmp/chattr.log || die "purge did not lift append-only from the head"
dpkg -l vault-gate 2>/dev/null | grep -q '^ii\|^rc' && die "dpkg still lists the package"
ok "purge deleted config, state, drop-ins, account and group"

step purge on a host where setup never ran
apt-get install -y -qq /pkg/vault-gate.deb >/dev/null 2>&1
apt-get purge -y -qq vault-gate >/dev/null 2>&1 || die "purge without setup failed"
ok "purge without setup"
echo "ALL PASSED"
