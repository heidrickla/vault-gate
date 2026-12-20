#!/bin/sh
# Runs deploy/install.sh as an ordinary user against mocked downloads: a fake root id, systemctl,
# curl and install on PATH, and a fixture release directory. Checks that the digest is bound to the
# downloaded archive, that nothing is installed on a mismatch, and that the download directory is
# removed whether setup succeeds or fails. Usage: test-install-mock.sh <install.sh> <scratch dir>
set -eu
script="$1"
root="$2"
die() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }

mkdir -p "$root/bin" "$root/rel" "$root/tmp" "$root/pkg"
cat > "$root/bin/id" <<'EOS'
#!/bin/sh
echo 0
EOS
printf '#!/bin/sh\nexit 0\n' > "$root/bin/systemctl"
cat > "$root/bin/curl" <<'EOS'
#!/bin/sh
# curl [options] -o <dest> <url>: serve <url's file name> from $FIXTURE.
dest=""
while [ $# -gt 1 ]; do
    case "$1" in -o) dest="$2"; shift ;; esac
    shift
done
name="${1##*/}"
[ -f "$FIXTURE/$name" ] || exit 22
cp "$FIXTURE/$name" "$dest"
EOS
cat > "$root/bin/install" <<'EOS'
#!/bin/sh
# Drop -o/-g and their values (the test user is not root) and run the real install.
skip=0
for a do
    shift
    if [ "$skip" = 1 ]; then
        skip=0
        continue
    fi
    case "$a" in -o | -g) skip=1 ;; *) set -- "$@" "$a" ;; esac
done
exec /usr/bin/install "$@"
EOS
chmod 755 "$root/bin/"*

case "$(uname -m)" in
    x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
    aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
    *) echo "skip: no release target for $(uname -m)"; exit 0 ;;
esac
asset="vault-gate-$target.tar.gz"

cat > "$root/pkg/vault-gate" <<'EOS'
#!/bin/sh
case "$1" in
    --version) echo "vault-gate 0.0.0-test" ;;
    setup) exit "${FAKE_SETUP_RC:-0}" ;;
esac
EOS
chmod 755 "$root/pkg/vault-gate"
( cd "$root/pkg" && tar -czf "$root/rel/$asset" vault-gate )
good="$(sha256sum "$root/rel/$asset" | cut -d' ' -f1)"
other="$(printf 'other' | sha256sum | cut -d' ' -f1)"

run() { # run <name>; the exit status is the script's
    FIXTURE="$root/rel" TMPDIR="$root/tmp" PATH="$root/bin:$PATH" PREFIX="$root/prefix" \
        sh "$script" --non-interactive > "$root/out.log" 2>&1 < /dev/null
}
reset() { rm -rf "$root/prefix"; printf '%s  %s\n' "$good" "$asset" > "$root/rel/$asset.sha256"; }
left() { [ -z "$(ls -A "$root/tmp")" ] || die "the download directory was left behind: $1"; }

reset
run || { cat "$root/out.log"; die "a matching release failed"; }
[ -x "$root/prefix/bin/vault-gate" ] || die "the binary was not installed"
left "success"
ok "matching release installed, download directory removed"

reset
printf '%s  vault-gate-other.tar.gz\n' "$good" > "$root/rel/$asset.sha256"
if run; then die "a checksum file naming another asset was accepted"; fi
[ ! -e "$root/prefix/bin/vault-gate" ] || die "installed after a checksum naming another asset"
left "wrong name"
ok "checksum entry for another file name refused"

reset
printf '%s  %s\n%s  %s\n' "$good" "$asset" "$other" "$asset" > "$root/rel/$asset.sha256"
if run; then die "two entries for the asset were accepted"; fi
[ ! -e "$root/prefix/bin/vault-gate" ] || die "installed with an ambiguous checksum file"
ok "ambiguous checksum file refused"

reset
printf '%s  %s\n' "$other" "$asset" > "$root/rel/$asset.sha256"
if run; then die "a wrong digest was accepted"; fi
grep -q "does not match" "$root/out.log" || die "no mismatch message"
[ ! -e "$root/prefix/bin/vault-gate" ] || die "installed with a wrong digest"
left "mismatch"
ok "wrong digest refused"

reset
: > "$root/rel/$asset.sha256"
if run; then die "an empty checksum file was accepted"; fi
[ ! -e "$root/prefix/bin/vault-gate" ] || die "installed with an empty checksum file"
ok "empty checksum file refused"

reset
rc=0
FAKE_SETUP_RC=7 run || rc=$?
[ "$rc" -eq 7 ] || die "setup's exit status 7 came out as $rc"
left "setup failure"
ok "failed setup: status passed through, download directory removed"
echo "ALL PASSED"
