#!/bin/sh
# Boot a throwaway Debian arm64 VM under qemu's TCG emulation (no root and no KVM needed) and wait
# until ssh answers:
#   packaging/vm-boot.sh <debian-13-genericcloud-arm64.qcow2> <work directory>
# The VM has a throwaway ssh key made in the work directory, and listens for ssh on 127.0.0.1 only,
# on $SSH_PORT (2222). The base image is never written to: the VM's disk is an overlay in the work
# directory. MEM (MiB, 3072) sets its memory. The work directory then holds qemu.pid (stop the VM
# with kill, or with poweroff over ssh), port and key; vm-ssh.sh and vm-scp.sh use them. Needs
# qemu-system-aarch64, the AArch64 UEFI firmware (qemu-efi-aarch64), genisoimage, qemu-img, ssh and
# ssh-keygen. If QEMU_ROOT names a directory where those packages were unpacked with `dpkg-deb -x`
# (no install), its qemu-system-aarch64, libraries and firmware are used.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <base image> <work directory>" >&2; exit 2; }
base="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
mkdir -p "$2"
work="$(cd "$2" && pwd)"
port="${SSH_PORT:-2222}"
q="${QEMU_ROOT:-}"
qemu="${q:+$q/usr/bin/}qemu-system-aarch64"
code="${q:-}/usr/share/AAVMF/AAVMF_CODE.fd"
vars_src="${q:-}/usr/share/AAVMF/AAVMF_VARS.fd"
[ -z "$q" ] || export LD_LIBRARY_PATH="$q/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
[ -f "$code" ] || { echo "no UEFI firmware at $code (install qemu-efi-aarch64 or set QEMU_ROOT)" >&2; exit 1; }
for t in genisoimage qemu-img ssh ssh-keygen; do command -v "$t" >/dev/null || { echo "$t is missing" >&2; exit 1; }; done

rm -f "$work/key" "$work/key.pub" "$work/known_hosts" "$work/disk.qcow2"
ssh-keygen -q -t ed25519 -N '' -C throwaway -f "$work/key"
mkdir -p "$work/seed"
printf '#cloud-config\nusers:\n  - name: tester\n    sudo: ALL=(ALL) NOPASSWD:ALL\n    shell: /bin/bash\n    ssh_authorized_keys:\n      - %s\nssh_pwauth: false\n' "$(cat "$work/key.pub")" > "$work/seed/user-data"
printf 'instance-id: vg-%s\nlocal-hostname: vgarm\n' "$$" > "$work/seed/meta-data"
genisoimage -quiet -output "$work/seed.iso" -volid cidata -joliet -rock "$work/seed/user-data" "$work/seed/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$work/disk.qcow2" 10G
cp "$vars_src" "$work/vars.fd"
: > "$work/console.log"
echo "$port" > "$work/port"

# The qemu option for an unpacked QEMU_ROOT is built as the positional parameters.
set --
[ -z "$q" ] || set -- -L "$q/usr/share/qemu" -L /usr/share/qemu
setsid "$qemu" -machine virt -cpu cortex-a72 -accel tcg,thread=multi -smp 4 -m "${MEM:-3072}" "$@" \
    -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$work/vars.fd" \
    -drive if=virtio,format=qcow2,file="$work/disk.qcow2" -drive if=virtio,format=raw,media=cdrom,readonly=on,file="$work/seed.iso" \
    -netdev user,id=n0,hostfwd=tcp:127.0.0.1:"$port"-:22 -device virtio-net-pci,netdev=n0 \
    -display none -serial file:"$work/console.log" -monitor none >"$work/qemu.out" 2>&1 &
echo $! > "$work/qemu.pid"
here="$(cd "$(dirname "$0")" && pwd)"
n=0
until "$here/vm-ssh.sh" "$work" true 2>/dev/null; do
    n=$((n + 1))
    if [ "$n" -ge 90 ]; then
        echo "FAIL: the VM does not answer ssh (see $work/console.log)" >&2
        kill "$(cat "$work/qemu.pid")" 2>/dev/null || true
        exit 1
    fi
    sleep 5
done
"$here/vm-ssh.sh" "$work" "echo \"\$(. /etc/os-release; echo \"\$PRETTY_NAME\") \$(uname -m), systemd: \$(systemctl is-system-running)\""
