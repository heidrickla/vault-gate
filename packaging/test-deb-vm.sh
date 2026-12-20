#!/bin/sh
# Install an arm64 .deb in a throwaway Debian arm64 VM under real systemd (qemu TCG emulation, no
# root and no KVM needed), run packaging/test-deb-vm-inner.sh in it, reboot, and check that the
# service comes back. From the repository root:
#   packaging/test-deb-vm.sh <deb> <debian-13-genericcloud-arm64.qcow2> <work directory> [dist directory]
# With a dist directory (from packaging/release.sh) it also runs deploy/install.sh unchanged in the
# VM against the aarch64 tarball, the way test-install.sh does in a container. What the host needs,
# and QEMU_ROOT, SSH_PORT and MEM, are described in vm-boot.sh.
set -eu
[ $# -eq 3 ] || [ $# -eq 4 ] || { echo "usage: $0 <deb> <base image> <work directory> [dist directory]" >&2; exit 2; }
deb="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$3"
work="$(cd "$3" && pwd)"
trap 'kill "$(cat "$work/qemu.pid" 2>/dev/null)" 2>/dev/null || true' EXIT
echo "== boot"
"$here/vm-boot.sh" "$2" "$work"
vm() { "$here/vm-ssh.sh" "$work" "$@"; }
"$here/vm-scp.sh" "$work" . "$deb" "$here/test-deb-vm-inner.sh"
inner="sudo sh -eu /home/tester/test-deb-vm-inner.sh /home/tester/$(basename "$deb")"
vm "$inner up"
echo "== reboot"
vm 'sudo systemctl reboot' || true
sleep 20
n=0
until vm true 2>/dev/null; do
    n=$((n + 1))
    [ "$n" -lt 90 ] || { echo "FAIL: the VM did not come back (see $work/console.log)" >&2; exit 1; }
    sleep 5
done
vm "$inner after-reboot"
vm "$inner down"
if [ $# -eq 4 ]; then
    echo "== install.sh against the aarch64 tarball"
    dist="$(cd "$4" && pwd)"
    "$here/vm-scp.sh" "$work" dist "$dist"/vault-gate-*.tar.gz "$dist"/vault-gate-*.sha256 "$dist/install.sh"
    "$here/vm-scp.sh" "$work" . "$here/test-install-inner.sh"
    # test-install-inner.sh serves /dist as github.com's release downloads: github.com resolves to
    # the VM itself for the run, and everything it leaves behind is removed.
    vm 'sudo rm -rf /dist && sudo cp -r /home/tester/dist /dist && sudo cp /dist/install.sh /install.sh && echo "127.0.0.1 github.com" | sudo tee -a /etc/hosts >/dev/null'
    rc=0
    vm 'sudo sh -eu /home/tester/test-install-inner.sh' || rc=$?
    vm 'sudo sed -i "/ github.com$/d" /etc/hosts; sudo rm -rf /dist /install.sh /srv /tls /opt/vg /usr/local/bin/vault-gate'
    [ "$rc" = 0 ] || { echo "FAIL: install.sh test failed" >&2; exit 1; }
fi
vm 'sudo systemctl poweroff' || true
echo "DONE"
