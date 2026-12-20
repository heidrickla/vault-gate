#!/bin/sh
# Prove the .deb in a throwaway container. From the repository root, after `cargo deb`:
#   packaging/test-deb.sh debian:trixie target/debian/vault-gate_<version>_amd64.deb
# Nothing is written outside the container. A stub systemctl and chattr log their calls, so the
# maintainer scripts' systemd branches run in a container with no systemd.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <image> <deb>" >&2; exit 2; }
image="$1"
deb="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
here="$(cd "$(dirname "$0")" && pwd)"
exec docker run --rm -i -v "$deb:/pkg/vault-gate.deb:ro" -v "$here/test-deb-inner.sh:/pkg/inner.sh:ro" "$image" sh -eu /pkg/inner.sh
