#!/bin/sh
# Run deploy/install.sh unchanged against release assets built by packaging/release.sh, in a
# throwaway container, from the repository root:
#   packaging/test-install.sh alpine:latest dist
#   packaging/test-install.sh debian:trixie dist
# The container resolves github.com to a local HTTPS server that serves the assets under the
# paths a GitHub release uses, with a throwaway CA the script trusts through CURL_CA_BUNDLE. So
# install.sh's own https-only download, SHA-256 check and extraction run exactly as they do for
# a user; nothing in install.sh is switched off or redirected.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 <image> <dist directory>" >&2; exit 2; }
image="$1"
dist="$(cd "$2" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
exec docker run --rm -i --add-host github.com:127.0.0.1 \
    -v "$dist:/dist:ro" -v "$(dirname "$here")/deploy/install.sh:/install.sh:ro" \
    -v "$here/test-install-inner.sh:/inner.sh:ro" "$image" sh -eu /inner.sh
