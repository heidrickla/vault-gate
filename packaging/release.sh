#!/bin/sh
# Build the release assets in dist/ (or the directory given as the first argument):
#
#   vault-gate-x86_64-unknown-linux-musl.tar.gz   (+ .sha256)
#   vault-gate-aarch64-unknown-linux-musl.tar.gz  (+ .sha256)
#   install.sh
#   vault-gate_<version>-1_amd64.deb              (with --deb)
#   vault-gate_<version>-1_arm64.deb              (with --deb)
#
# Each tarball holds one file, `vault-gate`, at its top level, and each .sha256 file holds one
# line, "<hash>  <tarball name>", the form `sha256sum --check` reads in deploy/install.sh. The
# musl builds are static, so they run on any Linux of that CPU. Needs cargo-zigbuild and zig
# (https://github.com/rust-cross/cargo-zigbuild) and the rustup targets; `--deb` also needs
# cargo-deb. The amd64 .deb holds the glibc build; the arm64 one holds the static aarch64 musl
# build, so it needs no arm64 toolchain or libraries on the build host. Run it from anywhere; it works in the repository root.
#
#   packaging/release.sh [--deb] [outdir]
#   TARGETS="x86_64-unknown-linux-musl" packaging/release.sh   # only one target
set -eu

deb=no
if [ "${1:-}" = --deb ]; then
    deb=yes
    shift
fi
cd "$(dirname "$0")/.."
root="$(pwd)"
out="${1:-dist}"
case "$out" in /*) ;; *) out="$root/$out" ;; esac
targets="${TARGETS:-x86_64-unknown-linux-musl aarch64-unknown-linux-musl}"

fail() {
    echo "release.sh: $*" >&2
    exit 1
}

command -v cargo-zigbuild >/dev/null 2>&1 || fail "cargo-zigbuild is missing: cargo install --locked cargo-zigbuild"
command -v zig >/dev/null 2>&1 || fail "zig is missing (cargo-zigbuild links with it)"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is missing (coreutils)"
installed="$(rustup target list --installed 2>/dev/null || true)"
for t in $targets; do
    printf '%s\n' "$installed" | grep -qx "$t" || fail "missing rust target: rustup target add $t"
done

mkdir -p "$out"
for t in $targets; do
    echo "Building $t"
    # zig's clang refuses the AVX-512 intrinsics in the vendored OpenSSL (the webauthn library's
    # dependency) unless evex512 is on.
    case "$t" in
        x86_64-*) export CFLAGS_x86_64_unknown_linux_musl="${CFLAGS_x86_64_unknown_linux_musl:--mevex512}" ;;
    esac
    cargo zigbuild --release --locked -p vault-gate --target "$t"
    asset="vault-gate-$t.tar.gz"
    stage="$(mktemp -d)"
    install -m 0755 "target/$t/release/vault-gate" "$stage/vault-gate"
    # Same bytes for the same binary: fixed owner, order and time.
    tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$stage" -cf - vault-gate \
        | gzip -n -9 > "$out/$asset"
    rm -rf "$stage"
    ( cd "$out" && sha256sum "$asset" > "$asset.sha256" )
    echo "  $out/$asset ($(cut -d' ' -f1 "$out/$asset.sha256"))"
done

install -m 0644 deploy/install.sh "$out/install.sh"

if [ "$deb" = yes ]; then
    command -v cargo-deb >/dev/null 2>&1 || fail "cargo-deb is missing: cargo install --locked cargo-deb"
    # The amd64 package holds a glibc build, so it is not the musl binary.
    cargo build --release --locked -p vault-gate
    cargo deb -p vault-gate --no-build --locked --output "$out"
    # The arm64 package holds the static aarch64 musl binary built above (--no-strip: the release
    # profile has stripped it already, and the host's strip cannot read an aarch64 file).
    case " $targets " in
        *" aarch64-unknown-linux-musl "*)
            cargo deb -p vault-gate --no-build --no-strip --locked --target aarch64-unknown-linux-musl --output "$out"
            ;;
        *) echo "no aarch64 target built, so no arm64 .deb" ;;
    esac
fi
ls -l "$out"
