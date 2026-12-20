#!/bin/sh
# Runs a real, unprivileged sshd on loopback with the authorized_keys line that
# `vault-gate clients add --transport ssh` prints, for the invoking user (whose shell must run
# `sh -c`), and checks that the forced command reaches the server's Unix socket naming the
# client. The binary is copied to, and the configuration kept in, directories whose names hold a
# space, so the line has to carry both paths quoted. `clients add` runs under `unshare -r`, which
# looks like root and changes nothing on the host.
# Usage: test-sshd.sh <vault-gate binary> <short scratch directory>
set -eu
case "$1" in /*) ;; *) echo "the binary needs an absolute path" >&2; exit 2 ;; esac
dir="$2"
die() { echo "FAIL: $*" >&2; exit 1; }
unshare -r true || die "unshare -r does not work here"
mkdir -p "$dir/state" "$dir/my etc" "$dir/my bin"
chmod 700 "$dir"
cp "$1" "$dir/my bin/vault-gate"
bin="$dir/my bin/vault-gate"
ssh-keygen -q -t ed25519 -N '' -f "$dir/client" -C ci@example.com
ssh-keygen -q -t ed25519 -N '' -f "$dir/hostkey"
cfg="$dir/my etc/config.toml"
printf '[paths]\nconfig_dir = "%s/my etc"\nstate_dir = "%s/state"\n' "$dir" "$dir" > "$cfg"

# The line exactly as `clients add` prints it: no VAULT_GATE_CONFIG reaches the forced command,
# so the configuration it loads is the one the line names.
unshare -r "$bin" --config "$cfg" clients add ci --transport ssh --ssh-key "$dir/client.pub" > "$dir/add.out"
line=$(grep '^  restrict,' "$dir/add.out" | sed 's/^  //')
[ -n "$line" ] || { cat "$dir/add.out"; die "clients add printed no authorized_keys line"; }
id=$(printf '%s\n' "$line" | sed -n 's/.* --id \([0-9a-f]*\)".*/\1/p')
[ -n "$id" ] || die "no registration id in: $line"
printf '%s\n' "$line" > "$dir/authorized_keys"

cat > "$dir/sshd_config" <<EOC
Port 0
ListenAddress 127.0.0.1
HostKey $dir/hostkey
PidFile $dir/sshd.pid
AuthorizedKeysFile $dir/authorized_keys
StrictModes no
UsePAM no
PasswordAuthentication no
KbdInteractiveAuthentication no
EOC
port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
sed -i "s/^Port 0/Port $port/" "$dir/sshd_config"

python3 - "$dir" <<'EOP' &
import os, socket, sys
d = sys.argv[1]
p = d + "/state/api.sock"
s = socket.socket(socket.AF_UNIX)
s.bind(p)
s.listen(1)
open(d + "/listener.ready", "w").close()
c, _ = s.accept()
data = b""
while b"\r\n\r\n" not in data:
    data += c.recv(4096)
open(d + "/request.txt", "wb").write(data)
body = b'{"ok":true}'
c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
c.close()
EOP
lpid=$!
/usr/sbin/sshd -D -e -f "$dir/sshd_config" > "$dir/sshd.log" 2>&1 &
spid=$!
trap 'kill $spid $lpid 2>/dev/null || true' EXIT
i=0
until [ -e "$dir/listener.ready" ] && grep -q "listening on 127.0.0.1 port $port" "$dir/sshd.log"; do
    i=$((i + 1)); [ "$i" -lt 50 ] || { cat "$dir/sshd.log"; die "sshd or the socket did not come up"; }
    python3 -c 'import time;time.sleep(0.2)'
done
ssh -i "$dir/client" -p "$port" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR 127.0.0.1 request secret.get item=example \
    > "$dir/ssh.out" 2>&1 || { cat "$dir/ssh.out" "$dir/sshd.log"; die "ssh failed"; }
[ -s "$dir/request.txt" ] || die "nothing reached the Unix socket"
grep -qi '^x-vault-gate-client: ci' "$dir/request.txt" || die "the request did not name the client"
grep -qi "^x-vault-gate-client-id: $id" "$dir/request.txt" || die "the request did not carry the registration id"
echo "ok: the forced command, with its quoted binary and configuration paths, reached the Unix socket as client ci with its registration id"
echo "ALL PASSED"
