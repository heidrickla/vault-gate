#!/bin/sh
# Runs inside the container started by test-arch.sh; do not run it on a real host.
set -eu
step() { echo "== $*"; }
ok() { echo "ok: $*"; }
die() { echo "FAIL: $*" >&2; exit 1; }

step "build dependencies"
pacman -Syu --noconfirm --needed base-devel cargo namcap >/dev/null 2>&1
useradd -m builder
install -d -o builder -g builder /home/builder/pkg
cp /pkg/* /home/builder/pkg/
chown -R builder:builder /home/builder/pkg

step "makepkg as a non-root user"
su builder -c 'cd /home/builder/pkg && makepkg --noconfirm 2>&1' > /tmp/makepkg.log || { tail -40 /tmp/makepkg.log; die "makepkg failed"; }
grep -E "test result|Finished|Packaging|Creating" /tmp/makepkg.log | tail -12
pkg="$(ls /home/builder/pkg/vault-gate-[0-9]*.pkg.tar.zst)"
[ "$(echo "$pkg" | wc -l)" -eq 1 ] || die "expected one package, got: $pkg"
echo "built $(basename "$pkg")"

step "namcap"
namcap /home/builder/pkg/PKGBUILD || true
namcap "$pkg" || true

step "install"
# The container image leaves /usr/share/doc out of packages; a real host keeps it.
sed -i "/^NoExtract/d" /etc/pacman.conf
pacman -U --noconfirm "$pkg" 2>&1 | tail -4
for f in /usr/bin/vault-gate /usr/lib/systemd/system/vault-gate.service /usr/share/doc/vault-gate/SETUP.md \
         /usr/share/licenses/vault-gate/LICENSE /usr/share/vault-gate/examples/caddy/Caddyfile \
         /usr/share/vault-gate/examples/nginx/vault-gate.conf /usr/share/vault-gate/examples/traefik/vault-gate.yml; do
    [ -f "$f" ] || die "missing $f"
done
ok "files landed"
vault-gate --version
vault-gate --help | head -4
set +e
vault-gate doctor >/tmp/doctor.out 2>&1
rc=$?
set -e
head -4 /tmp/doctor.out
[ "$rc" -le 1 ] || die "doctor exited $rc"
[ -e /var/lib/vault-gate ] && die "doctor created /var/lib/vault-gate"
ok "doctor exit status $rc, created nothing"
getent passwd vault-gate >/dev/null && die "the package created the account"

step "remove"
useradd --system --user-group --home-dir /var/lib/vault-gate --no-create-home --shell /usr/bin/nologin vault-gate
mkdir -p /etc/vault-gate /var/lib/vault-gate /etc/sudoers.d /usr/local/sbin
echo x > /etc/vault-gate/config.toml
echo '{}' > /var/lib/vault-gate/audit.log
echo 'rule' > /etc/sudoers.d/vault-gate
ln -s /usr/bin/vault-gate /usr/local/sbin/vault-gate-root
pacman -R --noconfirm vault-gate 2>&1 | tail -4
[ -e /usr/bin/vault-gate ] && die "binary left"
[ -e /usr/lib/systemd/system/vault-gate.service ] && die "unit left"
[ -e /etc/sudoers.d/vault-gate ] && die "sudo rule left"
[ -L /usr/local/sbin/vault-gate-root ] && die "helper link left"
[ -f /etc/vault-gate/config.toml ] && [ -f /var/lib/vault-gate/audit.log ] || die "remove deleted config or state"
getent passwd vault-gate >/dev/null || die "remove deleted the account"
ok "remove keeps /etc/vault-gate, /var/lib/vault-gate and the account"
echo "ALL PASSED"
