#!/bin/sh
# Run a command in the VM that vm-boot.sh started:  packaging/vm-ssh.sh <work directory> <command>
set -eu
work="$1"
shift
exec ssh -i "$work/key" -p "$(cat "$work/port")" -o StrictHostKeyChecking=no -o UserKnownHostsFile="$work/known_hosts" \
    -o IdentitiesOnly=yes -o ConnectTimeout=10 -o LogLevel=ERROR tester@127.0.0.1 "$@"
