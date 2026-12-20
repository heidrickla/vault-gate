#!/bin/sh
# Copy files into the VM's /home/tester/<directory>:
#   packaging/vm-scp.sh <work directory> <remote directory under /home/tester> <file>...
set -eu
work="$1"
dest="$2"
shift 2
"$(dirname "$0")/vm-ssh.sh" "$work" "mkdir -p '/home/tester/$dest'"
exec scp -q -i "$work/key" -P "$(cat "$work/port")" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$work/known_hosts" \
    -o IdentitiesOnly=yes -o LogLevel=ERROR "$@" "tester@127.0.0.1:/home/tester/$dest/"
