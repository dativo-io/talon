#!/usr/bin/env bash
# Host and process safety of live.sh, in temporary directories (no network, no provider, no Talon).
#   bash experiments/n8n-live-fleet/harness/tests/test_live_safety.sh
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; LIVE_SH="$HERE/../live.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/live-safety.XXXXXX")"; fails=0; pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$T"; }
trap cleanup EXIT
expect() { local d="$1"; shift; if "$@"; then echo "PASS $d"; else echo "FAIL $d"; fails=$((fails + 1)); fi; }
L() { env -u LIVE_PROVIDER -u SPEND_AUTHORIZED_USD LIVE_DIR="$1" TALON_BIN=/bin/false LIVE_IP=203.0.113.7 bash "$LIVE_SH" "${@:2}" > "$T/out" 2>&1; }
mark() { mkdir -p "$1"; printf 'talon-n8n-live-experiment test\n' > "$1/.talon-n8n-live-experiment"; }
refused() { ! L "$@"; }                       # the command must fail
alive() { kill -0 "$1" 2>/dev/null; }

D="$T/a-n8n-live"; mkdir -p "$D"; echo keep > "$D/sentinel"
expect "cleanup refuses an unmarked directory" refused "$D" cleanup
expect "  … and its files survive" test -f "$D/sentinel"

R="$T/real-n8n-live"; mark "$R"; ln -s "$R" "$T/link-n8n-live"
expect "cleanup refuses a symbolic link, even to a marked directory" refused "$T/link-n8n-live" cleanup
expect "  … and the target survives" test -d "$R"

H="$T/home-n8n-live"; mark "$H"
home_refused() { HOME="$H" refused "$H" cleanup; }
expect "cleanup refuses the home directory, whatever its name" home_refused

N="$T/new-n8n-live"; L "$N" prepare
expect "a new directory carries the marker" test -f "$N/.talon-n8n-live-experiment"
mode700() { [ "$(stat -c %a "$1")" = 700 ]; }
expect "a new directory is owner-only" mode700 "$N"
expect "prepare refuses an existing unmarked directory" refused "$D" prepare

expect "adopt refuses an unrelated directory" refused "$D" adopt
A="$T/old-n8n-live"; mkdir -p "$A/install" "$A/private"; : > "$A/keys.txt"; : > "$A/install/talon.config.yaml"
expect "adopt marks an earlier harness directory" L "$A" adopt
expect "  … with the marker" test -f "$A/.talon-n8n-live-experiment"

S="$T/stop-n8n-live"; mark "$S"; sleep 300 & other=$!; pids+=("$other"); echo "$other" > "$S/talon.pid"
L "$S" stop
expect "stop leaves an unrelated process alone (pid file names it)" alive "$other"
expect "  … and drops the stale pid file" test ! -f "$S/talon.pid"
( exec -a "$S/bin/caddy" sleep 300 ) & mine=$!; pids+=("$mine"); echo "$mine" > "$S/caddy.pid"; sleep 0.2
L "$S" stop; sleep 0.3
gone() { ! alive "$1"; }
expect "stop signals this experiment's own process" gone "$mine"

paid_refused() { L "$@"; [ $? -eq 3 ]; }
expect "a paid stage refuses without LIVE_PROVIDER/SPEND_AUTHORIZED_USD" paid_refused "$S" smoke
mkdir -p "$S/private" "$S/install"
expect "the drills refuse without authorization (paid background traffic)" paid_refused "$S" incident inject

mkdir -p "$S/import"; echo '{}' > "$S/import/x.cloud.json"; echo '{"pdf-analyzer": ["p1"]}' > "$S/paths.json"
L "$S" set-endpoints https://example.invalid https://example.invalid/chat
expect "set-endpoints closes the import folder" test ! -e "$S/import"
mode600() { [ "$(stat -c %a "$1")" = 600 ]; }
expect "  … and the endpoints file is owner-only" mode600 "$S/endpoints.json"

expect "cleanup removes a marked directory" L "$S" cleanup
expect "  … entirely" test ! -e "$S"

if [ "$fails" -eq 0 ]; then echo "PASS live.sh safety: all checks"; else echo "FAIL live.sh safety: $fails check(s)"; exit 1; fi
