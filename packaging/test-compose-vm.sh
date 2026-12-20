#!/bin/sh
# Run deploy/docker-compose.yml with the arm64 image and a real Vaultwarden in a throwaway Debian
# arm64 VM (qemu TCG emulation, no root and no KVM needed), with Docker and Docker Compose from the
# Debian archive. The image is built without emulation, then saved and loaded in the VM:
#   docker buildx build --platform linux/arm64 -f deploy/Dockerfile -t vault-gate:arm64 --load .
#   docker save --platform linux/arm64 -o vault-gate-arm64.tar vault-gate:arm64
#   packaging/test-compose-vm.sh vault-gate-arm64.tar <debian-13-genericcloud-arm64.qcow2> <work directory>
# The VM needs the Internet for Docker Hub (the Vaultwarden image) and the Debian archive. What the
# host needs, and QEMU_ROOT, SSH_PORT and MEM, are described in vm-boot.sh.
set -eu
[ $# -eq 3 ] || { echo "usage: $0 <image tar> <base image> <work directory>" >&2; exit 2; }
tarfile="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
here="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$3"
work="$(cd "$3" && pwd)"
trap 'kill "$(cat "$work/qemu.pid" 2>/dev/null)" 2>/dev/null || true' EXIT
echo "== boot"
MEM="${MEM:-4096}" "$here/vm-boot.sh" "$2" "$work"
vm() { "$here/vm-ssh.sh" "$work" "$@"; }
echo "== install Docker from the Debian archive"
vm 'sudo apt-get update -qq >/dev/null 2>&1; sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq docker.io docker-compose python3-cryptography >/tmp/apt.log 2>&1 && docker --version && docker compose version'
"$here/vm-scp.sh" "$work" . "$tarfile" "$here/test-compose-vm-inner.sh"
"$here/vm-scp.sh" "$work" deploy "$here/../deploy/docker-compose.yml" "$here/../deploy/config.docker.toml" "$here/vaultwarden-register.py"
vm "sudo sh -eu /home/tester/test-compose-vm-inner.sh /home/tester/$(basename "$tarfile") /home/tester/deploy"
vm 'sudo systemctl poweroff' || true
echo "DONE"
