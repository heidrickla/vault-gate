#!/bin/sh
# Prove packaging/arch/PKGBUILD in a throwaway archlinux container, from the repository root:
#   packaging/test-arch.sh
# It builds a source tarball of the working tree (tracked and new files, not target/), runs
# makepkg as a non-root user, installs the package with pacman -U, runs the binary, runs namcap,
# and removes the package, checking what stays. Nothing is written outside the container except
# the tarball in a temporary directory that is removed on exit.
set -eu
cd "$(dirname "$0")/.."
ver="$(sed -n 's/^pkgver=//p' packaging/arch/PKGBUILD)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
git ls-files -co --exclude-standard -z \
    | tar --null -T - --transform "s,^,vault-gate-$ver/," -czf "$work/vault-gate-$ver.tar.gz"
cp packaging/arch/PKGBUILD packaging/arch/vault-gate.install "$work/"
cp packaging/test-arch-inner.sh "$work/inner.sh"
docker run --rm -i --cpus 8 -v "$work:/pkg:ro" archlinux:latest sh -eu /pkg/inner.sh
