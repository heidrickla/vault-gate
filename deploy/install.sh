#!/bin/sh
# Install vault-gate from a release on a Linux host with systemd: download the binary, verify
# its SHA-256, install it, then run the guided installer. Read this script before you run it.
#
#   sudo sh install.sh                       # then answer the questions
#   sudo sh install.sh --non-interactive ... # setup flags are passed through
#
# VAULT_GATE_VERSION picks a release tag (default: the latest release).
# VAULT_GATE_REPO picks the GitHub repository (owner/name).
# PREFIX picks the install prefix (default /usr/local).
set -eu

REPO="${VAULT_GATE_REPO:-heidrickla/vault-gate}"
VERSION="${VAULT_GATE_VERSION:-latest}"
PREFIX="${PREFIX:-/usr/local}"

fail() {
    echo "install.sh: $*" >&2
    exit 1
}

[ "$(id -u)" -eq 0 ] || fail "run it as root: sudo sh install.sh"
[ "$(uname -s)" = Linux ] || fail "vault-gate runs on Linux"
command -v systemctl >/dev/null 2>&1 || fail "vault-gate's installer needs systemd"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is missing (coreutils)"

case "$(uname -m)" in
    x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
    aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
    *) fail "no release build for $(uname -m); build from source (docs/SETUP.md)" ;;
esac

asset="vault-gate-$target.tar.gz"
if [ "$VERSION" = latest ]; then
    base="https://github.com/$REPO/releases/latest/download"
else
    base="https://github.com/$REPO/releases/download/$VERSION"
fi

if command -v curl >/dev/null 2>&1; then
    fetch() { curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
    fetch() { wget --https-only -q -O "$2" "$1"; }
else
    fail "curl or wget is needed"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM

echo "Downloading $asset ($VERSION) from github.com/$REPO"
fetch "$base/$asset" "$work/$asset" || fail "cannot download $base/$asset"
fetch "$base/$asset.sha256" "$work/$asset.sha256" || fail "cannot download $base/$asset.sha256"

# The checksum file must carry exactly one entry, for this asset's name, and the digest of the
# bytes just downloaded must equal it. Checking whatever files a manifest names would not tie the
# check to the archive that is extracted below.
want="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' "$work/$asset.sha256")"
case "$want" in
    *[!0-9a-fA-F]* | "") fail "the checksum file has no single SHA-256 entry for $asset; download both files again from the same release" ;;
esac
[ "${#want}" -eq 64 ] || fail "the checksum file has no single SHA-256 entry for $asset; download both files again from the same release"
have="$(sha256sum "$work/$asset" | cut -d' ' -f1)"
[ "$have" = "$want" ] || fail "the SHA-256 does not match; download both files again from the same release"
echo "SHA-256: $have"
echo "Compare it with the checksum on the release page before you go on."

mkdir "$work/unpack"
tar -xzf "$work/$asset" -C "$work/unpack" vault-gate 2>/dev/null || fail "the archive has no vault-gate binary"
[ -f "$work/unpack/vault-gate" ] || fail "the archive has no vault-gate binary"
install -D -m 0755 -o root -g root "$work/unpack/vault-gate" "$PREFIX/bin/vault-gate"
echo "Installed $PREFIX/bin/vault-gate ($("$PREFIX/bin/vault-gate" --version))"

# Setup asks questions on the terminal, also when this script came from a pipe. /dev/tty is
# readable by mode even with no terminal (cron, CI, ssh without -t), so try to open it. Setup runs
# as a child, not through exec, so the EXIT trap removes the download directory when it ends and
# its exit status is this script's.
rm -rf "$work"
if [ -t 0 ] || ! ( : </dev/tty ) 2>/dev/null; then
    "$PREFIX/bin/vault-gate" setup "$@"
else
    "$PREFIX/bin/vault-gate" setup "$@" </dev/tty
fi
