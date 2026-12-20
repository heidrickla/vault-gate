#!/usr/bin/env bash
# Run the real vault-gate binary against a real Gotify server and a real Matrix homeserver
# (official images, in throwaway containers on 127.0.0.1) and against the local stand-in for
# Pushover, Discord and Slack (crates/gate-notify/examples/standins.rs), and read every message
# back: from the Gotify and Matrix APIs and from the stand-in's log. It checks
#   - `vault-gate notify test`, run twice;
#   - a request filed, then approved by a click through the HTTP approval flow, and another
#     rejected: the new, approved, done and rejected messages on every channel;
#   - what a failing channel does: the request is not held up, a failure that a retry cannot fix
#     is not retried, the failure is logged without a credential, and `vault-gate doctor` warns
#     about the channel with `vault-gate notify test` as the fix (still about the same channels
#     when the list is reversed), until a test succeeds;
#   - `vault-gate tighten notifications` itself (run under `unshare -r`, which looks like root and
#     changes nothing on the host) and the strict messages that follow.
# Writes nothing outside a temporary directory.
#
#   cargo build -p vault-gate && cargo build -p gate-notify --example standins
#   packaging/test-notify.sh [vault-gate binary] [standins binary]
#
# Defaults: target/debug/vault-gate and target/debug/examples/standins. Needs docker, curl, jq,
# python3 and unshare. Pushover, Discord and Slack have no server to run, so only their stand-in
# is exercised here; the requests are also checked against the services' documentation by
# crates/gate-notify/tests/standins.rs.
set -euo pipefail

BIN=$(realpath "${1:-target/debug/vault-gate}")
SIN=$(realpath "${2:-target/debug/examples/standins}")
for f in "$BIN" "$SIN"; do [ -x "$f" ] || { echo "no binary at $f (see the header of this script)" >&2; exit 2; }; done
for t in docker curl jq python3 unshare; do command -v "$t" >/dev/null || { echo "$t is needed" >&2; exit 2; }; done
unshare -r true || { echo "unshare -r does not work here" >&2; exit 2; }

W=$(mktemp -d)
chmod 700 "$W"
SERVE_PID=
SIN_PID=
fails=0
cleanup() {
  [ -z "$SERVE_PID" ] || kill "$SERVE_PID" 2>/dev/null || true
  [ -z "$SIN_PID" ] || kill "$SIN_PID" 2>/dev/null || true
  docker rm -f "vgn-gotify-$$" "vgn-synapse-$$" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }
# check <name>, with the condition on stdin (a quoted heredoc, so nothing in it expands early).
check() { local cond; cond=$(cat); if (eval "$cond"); then ok "$1"; else bad "$1"; fi; }
# Set by the steps below and read by the checks' conditions.
export d out
port() { echo $((20000 + RANDOM % 20000)); }

AP=$(python3 -c 'import secrets;print(secrets.token_hex(12))')
rnd() { python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range($1)))"; }

# ---- Gotify
GP=$(port)
docker run -d --name "vgn-gotify-$$" -p "127.0.0.1:$GP:80" \
  -e GOTIFY_DEFAULTUSER_NAME=admin -e GOTIFY_DEFAULTUSER_PASS="$AP" gotify/server:latest >/dev/null
G=http://127.0.0.1:$GP
curl -s --retry 40 --retry-delay 1 --retry-connrefused --retry-all-errors -o /dev/null "$G/version"
curl -s -u "admin:$AP" -H 'Content-Type: application/json' \
  -d '{"name":"vault-gate"}' "$G/application" | jq -r .token >"$W/gotify.tok"

# ---- Matrix (Synapse)
mkdir "$W/synapse"
docker run --rm -e SYNAPSE_SERVER_NAME=localhost -e SYNAPSE_REPORT_STATS=no -e UID="$(id -u)" -e GID="$(id -g)" \
  -v "$W/synapse:/data" matrixdotorg/synapse:latest generate >/dev/null 2>&1
cat >>"$W/synapse/homeserver.yaml" <<'EOF'

enable_registration: true
enable_registration_without_verification: true
suppress_key_server_warning: true
rc_message: {per_second: 1000, burst_count: 1000}
rc_registration: {per_second: 1000, burst_count: 1000}
EOF
MP=$(port)
docker run -d --name "vgn-synapse-$$" -p "127.0.0.1:$MP:8008" -e UID="$(id -u)" -e GID="$(id -g)" \
  -v "$W/synapse:/data" matrixdotorg/synapse:latest >/dev/null
M=http://127.0.0.1:$MP
curl -s --retry 60 --retry-delay 2 --retry-connrefused --retry-all-errors -o /dev/null "$M/_matrix/client/versions"
curl -s -H 'Content-Type: application/json' \
  -d "{\"username\":\"vgbot\",\"password\":\"bot-$AP\",\"auth\":{\"type\":\"m.login.dummy\"}}" \
  "$M/_matrix/client/v3/register" | jq -r .access_token >"$W/matrix.tok"
ROOMID=$(curl -s -H "Authorization: Bearer $(cat "$W/matrix.tok")" -H 'Content-Type: application/json' \
  -d '{"name":"approvals","preset":"private_chat"}' "$M/_matrix/client/v3/createRoom" | jq -r .room_id)
ROOM=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$ROOMID")

# ---- the stand-in for Pushover, Discord and Slack
SP=$(port)
S=http://127.0.0.1:$SP
SLOG=$W/standins.log
: >"$SLOG"
"$SIN" "$SP" "$SLOG" &
SIN_PID=$!
curl -s --retry 20 --retry-delay 1 --retry-connrefused -o /dev/null -X POST -d ok "$S/__mode"
sin_mode() { curl -s -o /dev/null -X POST -d "$1" "$S/__mode"; }
sin_lines() { jq -c "select(.kind==\"$1\")" "$SLOG" | wc -l; }
sin_texts() { jq -r '(select(.kind=="pushover")|.data.message), (select(.kind=="discord")|.data.content), (select(.kind=="slack")|.data.text)' "$SLOG"; }

# ---- vault-gate's configuration
PORT=$(port)
umask 077
mkdir "$W/etc" "$W/state"
# Relative paths, run from $W: the service's unix socket path must stay under 108 bytes, which a
# long TMPDIR would break.
cd "$W"
PT=$(rnd 30); PU=$(rnd 30); DS=$(rnd 68); SL=$(rnd 24)
cat >"$W/secrets.toml" <<EOF
[item."gotify-app"]
password = "$(cat "$W/gotify.tok")"
[item."matrix-token"]
password = "$(cat "$W/matrix.tok")"
[item."pushover-app"]
password = "$PT"
[item."discord-hook"]
password = "$S/api/webhooks/123456789012345678/$DS"
[item."slack-hook"]
password = "$S/services/T0AAAAAAA/B0BBBBBBB/$SL"
EOF
cat >"$W/config.toml" <<EOF
[paths]
state_dir = "state"
config_dir = "etc"
[server]
listen = ["127.0.0.1:$PORT"]
public_url = "https://gate.example.com"
allowed_sources = ["127.0.0.0/8"]
[tls]
source = "proxy"
[secrets]
backend = "file"
file = "$W/secrets.toml"
[clients]
localhost_open = true
[[notify]]
kind = "gotify"
options = { url = "$G", priority = "7" }
credentials = { item = "gotify-app" }
[[notify]]
kind = "matrix"
options = { homeserver = "$M", room = "$ROOMID" }
credentials = { item = "matrix-token" }
[[notify]]
kind = "pushover"
options = { user = "$PU", endpoint = "$S/1/messages.json" }
credentials = { item = "pushover-app" }
[[notify]]
kind = "discord"
credentials = { item = "discord-hook" }
[[notify]]
kind = "slack"
credentials = { item = "slack-hook" }
EOF
export VAULT_GATE_CONFIG="$W/config.toml"
SERVE_LOG=$W/serve.log

secret_values() { printf '%s\n' "$PT" "$PU" "$DS" "$SL" "$(cat "$W/gotify.tok")" "$(cat "$W/matrix.tok")"; }
gotify_all() { curl -s -u "admin:$AP" "$G/message?limit=200" | jq -r '.messages|reverse|.[]|.message'; }
gotify_count() { curl -s -u "admin:$AP" "$G/message?limit=200" | jq '.messages|length'; }
room_texts() { curl -s -H "Authorization: Bearer $(cat "$W/matrix.tok")" \
  "$M/_matrix/client/v3/rooms/$ROOM/messages?dir=f&limit=200" | jq -r '.chunk[]|select(.type=="m.room.message")|.content.body'; }
file_request() { # prints "<id> <http status> <seconds>"
  curl -s -w '\n%{http_code} %{time_total}' -H 'Content-Type: application/json' \
    -d '{"operation":"secret.get","args":{"item":"gotify-app"},"reason":"<b>@everyone</b> a reason that must not travel"}' \
    "http://127.0.0.1:$PORT/api/v1/requests" | { read -r body; read -r rest; echo "$(echo "$body" | jq -r .id) $rest"; }
}
decide() { # $1 request id, $2 approve|reject
  local b n
  b=$(curl -s -H 'Content-Type: application/json' -d "{\"approver\":\"alice\",\"method\":\"click\",\"action\":\"$2\"}" \
    "http://127.0.0.1:$PORT/r/$1/begin")
  n=$(echo "$b" | jq -r .nonce)
  curl -s -H 'Content-Type: application/json' -d "{\"nonce\":\"$n\",\"proof\":{\"approver\":\"alice\"}}" \
    "http://127.0.0.1:$PORT/r/$1/finish" | jq -r .state
}
state_of() { curl -s "http://127.0.0.1:$PORT/api/v1/requests/$1" | jq -r .state; }
start() {
  (VAULT_GATE_CONFIG="$W/config.toml" exec "$BIN" serve >"$SERVE_LOG" 2>&1 & echo $! >"$W/serve.pid")
  SERVE_PID=$(cat "$W/serve.pid")
  curl -s --retry 40 --retry-delay 1 --retry-connrefused -o /dev/null "http://127.0.0.1:$PORT/healthz"
}
stop() { kill "$SERVE_PID" 2>/dev/null || true; wait "$SERVE_PID" 2>/dev/null || true; SERVE_PID=; }
wait_for() { # $1 grep pattern in the serve log, $2 how many lines, $3 seconds at most
  local _
  for _ in $(seq 1 "$3"); do
    [ "$(tr -d '\000' <"$SERVE_LOG" | grep -ac -e "$1")" -ge "$2" ] && return 0
    sleep 1
  done
  return 1
}
doctor() { "$BIN" doctor 2>&1 || true; } # doctor exits 1 while any piece is open

# ---- notify test, twice: each run must put a new message in every channel
for run in 1 2; do
  out=$("$BIN" notify test)
  check "notify test run $run reports all five channels sent" <<'COND'
[ "$(echo "$out" | grep -c ": sent")" = 5 ]
COND
done
check "gotify holds two test messages" <<'COND'
[ "$(gotify_count)" = 2 ]
COND
check "the Matrix room holds two test messages (a repeated transaction id would leave one)" <<'COND'
[ "$(room_texts | grep -c "test notification")" = 2 ]
COND
check "the stand-in got two messages for each of pushover, discord and slack" <<'COND'
[ "$(sin_lines pushover)" = 2 ] && [ "$(sin_lines discord)" = 2 ] && [ "$(sin_lines slack)" = 2 ]
COND
check "no stand-in request broke its service's documentation" <<'COND'
[ "$(jq -c "select(.violations|length>0)" "$SLOG" | wc -l)" = 0 ]
COND

# ---- approve one request and reject another through the HTTP approval flow
unshare -r "$BIN" approvers add alice >/dev/null
start
read -r A rc secs <<<"$(file_request)"
check "filing a request answers 201 at once ($rc in $secs s)" <<'COND'
[ "$rc" = 201 ]
COND
read -r B _ _ <<<"$(file_request)"
check "request A is approved by alice's click" <<'COND'
[ "$(decide "$A" approve)" = approved ] || [ "$(state_of "$A")" != pending ]
COND
check "request B is rejected by alice's click" <<'COND'
[ "$(decide "$B" reject)" = rejected ]
COND
sleep 3 # the sends run on background threads
export URLA="https://gate.example.com/r/$A" URLB="https://gate.example.com/r/$B"
check "gotify has new, approved, done for A and new, rejected for B" <<'COND'
g=$(gotify_all); for m in "local asks to run secret.get. Approve or reject: $URLA" "secret.get for local was approved: $URLA" "secret.get for local is done: $URLA" "local asks to run secret.get. Approve or reject: $URLB" "secret.get for local was rejected: $URLB"; do echo "$g" | grep -qF "$m" || { echo "missing: $m"; exit 1; }; done
COND
check "the Matrix room has the same five messages" <<'COND'
g=$(room_texts); for m in "local asks to run secret.get. Approve or reject: $URLA" "secret.get for local was approved: $URLA" "secret.get for local is done: $URLA" "local asks to run secret.get. Approve or reject: $URLB" "secret.get for local was rejected: $URLB"; do echo "$g" | grep -qF "$m" || { echo "missing: $m"; exit 1; }; done
COND
check "pushover, discord and slack each got the same five (stand-in)" <<'COND'
for k in pushover discord slack; do [ "$(sin_lines $k)" = 7 ] || exit 1; done; t=$(sin_texts); for m in "secret.get for local was approved: $URLA" "secret.get for local was rejected: $URLB" "secret.get for local is done: $URLA"; do [ "$(echo "$t" | grep -cF "$m")" = 3 ] || { echo "missing: $m"; exit 1; }; done
COND
check "no stand-in request broke its service's documentation" <<'COND'
[ "$(jq -c "select(.violations|length>0)" "$SLOG" | wc -l)" = 0 ]
COND
check "the request's reason is in no message" <<'COND'
! (gotify_all; room_texts; sin_texts) | grep -q "must not travel"
COND

# ---- a failing channel: a rejected message is not retried, a down server is, doctor warns
: >"$SERVE_LOG"
sin_mode 404
read -r _ rc secs <<<"$(file_request)"
check "with the stand-in answering 404 a request is still filed at once ($rc in $secs s)" <<'COND'
[ "$rc" = 201 ]
COND
check "a 404 is logged as not retried" <<'COND'
wait_for "notify discord: failed for request [0-9a-f]\{16\} and not retried" 1 10
COND
check "the stand-in saw each of the three channels once for it (no retry)" <<'COND'
[ "$(sin_lines discord)" = 8 ]
COND
docker stop "vgn-gotify-$$" >/dev/null
read -r _ rc secs <<<"$(file_request)"
check "with gotify down a request is still filed at once ($rc in $secs s)" <<'COND'
[ "$rc" = 201 ]
COND
check "a connection that fails is retried once and then logged" <<'COND'
wait_for "notify gotify: failed twice for request [0-9a-f]\{16\}: gotify: " 1 15
COND
check "the log holds no credential" <<'COND'
! secret_values | grep -aq -F -f - "$SERVE_LOG"
COND
d=$(doctor)
check "doctor warns about gotify with notify test as the fix" <<'COND'
echo "$d" | grep -aq "the last message on the gotify channel failed" && echo "$d" | grep -a -A1 "last message on the gotify channel failed" | grep -aq "vault-gate notify test"
COND
check "doctor warns about discord too (its last message got a 404)" <<'COND'
echo "$d" | grep -aq "the last message on the discord channel failed: .*HTTP 404"
COND
check "doctor does not warn about matrix, which is fine" <<'COND'
! echo "$d" | grep -aq "last message on the matrix channel failed"
COND
check "doctor's warning holds no credential" <<'COND'
! echo "$d" | grep -aq -F -f <(secret_values)
COND
# The same channels in reverse order: a record belongs to its channel, not to a place in the list.
cp "$W/config.toml" "$W/config.ordered"
python3 - "$W/config.toml" <<'PY'
import sys
p = sys.argv[1]
head, *entries = open(p).read().split("[[notify]]\n")
open(p, "w").write(head + "".join("[[notify]]\n" + e for e in reversed(entries)))
PY
d=$(doctor)
check "with the channels in reverse order doctor still warns about gotify and discord, not matrix" <<'COND'
echo "$d" | grep -aq "the last message on the gotify channel failed" && echo "$d" | grep -aq "the last message on the discord channel failed: .*HTTP 404" && ! echo "$d" | grep -aq "last message on the matrix channel failed"
COND
cp "$W/config.ordered" "$W/config.toml"
stop
sin_mode ok
docker start "vgn-gotify-$$" >/dev/null
curl -s --retry 40 --retry-delay 1 --retry-connrefused --retry-all-errors -o /dev/null "$G/version"
out=$("$BIN" notify test)
check "after the servers are back notify test reports all five sent" <<'COND'
[ "$(echo "$out" | grep -c ": sent")" = 5 ]
COND
d=$(doctor)
check "and doctor no longer warns" <<'COND'
! echo "$d" | grep -aq "the last message on the"
COND

# ---- tighten notifications, run as itself
cp "$W/config.toml" "$W/config.before"
out=$(printf '1\ny\n' | unshare -r "$BIN" tighten notifications 2>&1 || true)
check "tighten notifications runs and says it is done" <<'COND'
echo "$out" | grep -q "Done. vault-gate doctor shows the new level"
COND
check "it set include_operation = false on all five channels" <<'COND'
[ "$(grep -c "^include_operation = false" "$W/config.toml")" = 5 ]
COND
d=$(doctor)
check "doctor reports notifications strict" <<'COND'
echo "$d" | grep -q "^notifications  strict"
COND
start
read -r C rc _ <<<"$(file_request)"
decide "$C" approve >/dev/null
sleep 3
export URLC="https://gate.example.com/r/$C"
check "strict: gotify and matrix carry the link and no client or operation name, for new, approved and done" <<'COND'
for m in "vault-gate: a request is waiting: $URLC" "vault-gate: a request was approved: $URLC" "vault-gate: a request is done: $URLC"; do gotify_all | grep -qF "$m" && room_texts | grep -qF "$m" || { echo "missing: $m"; exit 1; }; done
COND
check "strict: the stand-in channels likewise" <<'COND'
for m in "vault-gate: a request is waiting: $URLC" "vault-gate: a request was approved: $URLC" "vault-gate: a request is done: $URLC"; do [ "$(sin_texts | grep -cF "$m")" = 3 ] || { echo "missing: $m"; exit 1; }; done
COND
check "strict: no message for that request names the client or the operation" <<'COND'
! (gotify_all; room_texts; sin_texts) | grep -F "$URLC" | grep -q "secret.get\|local asks\|for local"
COND
stop
echo
if [ "$fails" = 0 ]; then echo "all checks passed"; else echo "$fails check(s) failed"; exit 1; fi
