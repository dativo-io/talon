#!/usr/bin/env bash
# Fleet quickstart acceptance against a PACKAGED talon executable (#575): the
# binary an installer or a release archive put on this machine, never one
# built by this script. It runs what a person runs after installing,
#
#   mkdir talon-fleet && cd talon-fleet
#   talon init --pack fleet-quickstart
#   bash ./quickstart.sh
#
# with that binary as the `talon` on PATH, and checks from the outside what
# the generated script cannot check about itself: the files and their modes,
# that the Operations Console is usable (a pairing over HTTP with the printed
# one-time code, the console's page, its data refused without the pairing,
# the three use cases and a verified record read through it), that the
# gateway keeps answering while the console is open, that stopping the script
# stops its processes and keeps the directory, and that a second run passes.
# It reports three times separately: the init, the script's start to its
# verified PASS line, and the script's start to a console that answers.
#
# Usage: scripts/fleet-quickstart-acceptance.sh <talon-binary>
# Exit 0 with "NOT APPLICABLE" when the binary predates the pack.
# Needs bash, curl and perl: what the quickstart itself needs. No Go, no
# Docker, no browser (rendering in a browser is scripts/console-browser-smoke.sh).
# Ports: the quickstart's defaults on 127.0.0.1 (18080, 18081, 8787), or
# TALON_QUICKSTART_PORT / TALON_QUICKSTART_UI_PORT.
set -euo pipefail

BIN="${1:?usage: fleet-quickstart-acceptance.sh <talon-binary>}"
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
[ -x "$BIN" ] || { echo "fleet-quickstart-acceptance: $BIN is not an executable" >&2; exit 2; }
for tool in curl perl; do command -v "$tool" >/dev/null || { echo "fleet-quickstart-acceptance: $tool is required" >&2; exit 2; }; done

now() { perl -MTime::HiRes=time -e 'printf "%.2f\n", time'; }
took() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1fs", b - a }'; }
fail=0
pass() { echo "PASS $*"; }
bad() { echo "FAIL $*"; fail=1; }
check() { if [ "$2" = "$3" ]; then pass "$1"; else bad "$1 (got: $2, want: $3)"; fi; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/talon-fleet-acceptance.XXXXXX")"
qs_pid=""
cleanup() {
  code=$?
  if [ -n "$qs_pid" ] && kill -0 "$qs_pid" 2>/dev/null; then kill -TERM "$qs_pid" 2>/dev/null || true; wait "$qs_pid" 2>/dev/null || true; fi
  if [ "$code" -ne 0 ] && [ -s "$WORK/run.log" ]; then echo "--- quickstart output" >&2; sed -E 's/talon_uc_[0-9a-f]{48}/[key]/g; s/(pairing code: )[A-Z2-9-]+/\1[code]/' "$WORK/run.log" | tail -n 60 >&2; fi
  rm -rf "$WORK"
  exit "$code"
}
trap cleanup EXIT

# A person's shell after installing: talon on PATH, a home of its own, and no
# TALON_* variable except the quickstart's port settings. It is a shell behind
# a proxy: every proxy variable and the home's .curlrc name 127.0.0.1:1, where
# nothing listens (a port below 1024 that no service of a runner or a
# workstation binds). A loopback request of the quickstart or of this script
# that went to a proxy would fail there, and with it the run; that the proxy
# receives nothing is counted in TestE2E_FleetQuickstart_BehindAProxy.
mkdir -p "$WORK/bin" "$WORK/home" "$WORK/talon-fleet"
printf 'proxy = "http://127.0.0.1:1"\n' >"$WORK/home/.curlrc"
export http_proxy="http://127.0.0.1:1" https_proxy="http://127.0.0.1:1" all_proxy="http://127.0.0.1:1"
export HTTP_PROXY="$http_proxy" HTTPS_PROXY="$https_proxy" ALL_PROXY="$all_proxy" no_proxy="" NO_PROXY=""
# Every request of this script goes to a port on 127.0.0.1, directly, as the
# quickstart's own do (-q: no .curlrc; --noproxy: no proxy variable).
curl_local() { curl -q --noproxy '*' "$@"; }
ln -s "$BIN" "$WORK/bin/talon"
for v in $(env | sed -n 's/^\(TALON_[A-Za-z0-9_]*\)=.*/\1/p'); do
  case "$v" in TALON_QUICKSTART_PORT | TALON_QUICKSTART_UI_PORT) ;; *) unset "$v" ;; esac
done
export PATH="$WORK/bin:$PATH" HOME="$WORK/home"
PORT="${TALON_QUICKSTART_PORT:-18080}"
UI="http://127.0.0.1:${TALON_QUICKSTART_UI_PORT:-8787}"
cd "$WORK/talon-fleet"

echo "binary under test: $BIN ($(talon version | sed -n 1p)) on $(uname -s)/$(uname -m)"
# (grep reads the whole list: `grep -q` exits at the first match, talon is then
# killed by SIGPIPE on its next line, and under pipefail the pack looks absent.)
if ! talon init --list-packs 2>/dev/null | grep 'fleet-quickstart' >/dev/null; then
  echo "NOT APPLICABLE fleet quickstart acceptance: this talon has no fleet-quickstart pack"
  exit 0
fi

# ------------------------------------------------------------------- init
t0=$(now)
talon init --pack fleet-quickstart >"$WORK/init.log" 2>&1 || { cat "$WORK/init.log" >&2; bad "talon init --pack fleet-quickstart"; exit 1; }
t_init=$(now)
# shellcheck disable=SC2012 # the mode column of ls is the portable spelling (stat differs between GNU and BSD)
mode() { ls -ld "$1" | cut -c1-10; }
check "init created exactly agents/, pricing/, quickstart.sh, talon.config.yaml and talon.env" "$(find . -mindepth 1 -maxdepth 1 | sed "s|^\./||" | sort | tr "\n" " ")" "agents pricing quickstart.sh talon.config.yaml talon.env "
check "pricing/ holds the price list" "$(ls pricing)" "models.yaml"
check "talon.env is owner-only" "$(mode talon.env)" "-rw-------"
check "talon.config.yaml is owner-only" "$(mode talon.config.yaml)" "-rw-------"
check "quickstart.sh is owner-only and executable" "$(mode quickstart.sh)" "-rwx------"
check "agents/ is owner-only" "$(mode agents)" "drwx------"
if grep -qE '[0-9a-f]{64}' "$WORK/init.log"; then bad "init printed a key"; else pass "init printed no key"; fi
check "a second init changes nothing" "$(talon init --pack fleet-quickstart 2>&1 | grep -c 'everything exists, nothing was changed')" "1"

# ------------------------------------------- the quickstart, with the console
t1=$(now)
TALON_QUICKSTART_NO_BROWSER=1 bash ./quickstart.sh >"$WORK/run.log" 2>&1 &
qs_pid=$!
# wait_for <pattern> <seconds>: the line appears in the script's output while
# the script is still running.
wait_for() {
  local i=0
  until grep -qE "$1" "$WORK/run.log" 2>/dev/null; do
    if ! kill -0 "$qs_pid" 2>/dev/null || [ "$i" -ge $(($2 * 5)) ]; then return 1; fi
    sleep 0.2; i=$((i + 1))
  done
}
wait_for '^(PASS|FAIL) talon quickstart ' 120 || { bad "the quickstart did not reach its verdict"; exit 1; }
t_verified=$(now)
check "the quickstart's own checks passed" "$(grep -c '^PASS talon quickstart in ' "$WORK/run.log")" "1"
check "none of its checks failed" "$(grep -c 'FAIL' "$WORK/run.log" || true)" "0"
check "six evidence records were verified" "$(grep -c 'PASS signature verified: gw_' "$WORK/run.log" || true)" "6"
check "the synthetic provider received the three allowed requests only" "$(wc -l <.quickstart/synthetic.requests | tr -d ' ')" "3"

wait_for 'Talon console pairing code: ' 60 || { bad "talon ui printed no pairing code"; exit 1; }
code="$(sed -n 's/.*Talon console pairing code: \([A-Z2-9-]*\).*/\1/p' "$WORK/run.log" | head -n 1)"
jar="$WORK/cookies"
i=0
until curl_local -fsS -o /dev/null "$UI/healthz" 2>/dev/null; do
  if [ "$i" -ge 100 ]; then bad "the console did not answer on $UI"; exit 1; fi
  sleep 0.2; i=$((i + 1))
done
check "the console serves its page" "$(curl_local -s "$UI/" | grep -ci '<html' | sed 's/^[1-9][0-9]*$/yes/')" "yes"
check "the console's data is refused without a pairing" "$(curl_local -s -o /dev/null -w '%{http_code}' "$UI/console/v1/use-cases")" "401"
# The code goes to curl on stdin, never on a command line.
check "pairing with the printed one-time code" "$(printf '{"code":"%s"}' "$code" | curl_local -s -o /dev/null -w '%{http_code}' -c "$jar" -H 'Content-Type: application/json' --data-binary @- "$UI/console/auth/pair")" "200"
curl_local -s -b "$jar" "$UI/console/v1/use-cases" >"$WORK/use-cases.json"
t_console=$(now)
names="$(grep -oE '"name": ?"[a-z-]+"' "$WORK/use-cases.json" | sed -E 's/.*"([a-z-]+)"$/\1/' | sort -u | tr '\n' ' ')"
check "the paired console shows the three use cases" "$names" "coding-assistant customer-support document-processing "
check "the console shows two requests, one denied, for each" "$(grep -oE '"requests": ?2,' "$WORK/use-cases.json" | grep -c . || true)/$(grep -oE '"denied": ?1,' "$WORK/use-cases.json" | grep -c . || true)" "3/3"
id="$(sed -n 's/.*PASS signature verified: \(gw_[0-9a-f-]*\).*/\1/p' "$WORK/run.log" | head -n 1)"
check "the console verifies a record the CLI verified ($id)" "$(curl_local -s -b "$jar" "$UI/console/v1/evidence/$id" | grep -cE '"state": ?"valid"' || true)" "1"

# The gateway and the synthetic provider keep running next to the console.
status="$(curl_local -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/v1/proxy/openai/v1/chat/completions" -H 'Content-Type: application/json' -K - \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"One more."}]}' <<EOF
header = "Authorization: Bearer $(cat .quickstart/keys/customer-support)"
EOF
)"
check "a request sent while the console is open is answered" "$status" "200"
check "and reached the synthetic provider" "$(wc -l <.quickstart/synthetic.requests | tr -d ' ')" "4"

# ------------------------------------------------------------------ stopping
# (TERM: an interrupt cannot be delivered to a background job of a
# non-interactive shell; Ctrl-C in a terminal is TestE2E_FleetQuickstart_ConsoleParityAndInterrupt.)
kill -TERM "$qs_pid"
rc=0; wait "$qs_pid" || rc=$?
qs_pid=""
check "the stopped script exits with the signal's code" "$rc" "143"
check "it says what it stopped and what it kept" "$(grep -c '^Stopped the processes this script started' "$WORK/run.log")" "1"
listening() { local r=0; curl_local -s -o /dev/null --max-time 2 "http://127.0.0.1:$1/" || r=$?; [ "$r" -ne 7 ]; }
for spec in "$PORT gateway" "${UI##*:} console" "18081 synthetic-provider"; do
  if listening "${spec%% *}"; then bad "the ${spec#* } is still listening on 127.0.0.1:${spec%% *}"; else pass "the ${spec#* } was stopped"; fi
done
if grep -qE 'talon_uc_[0-9a-f]{48}' "$WORK/run.log" .quickstart/serve.log .quickstart/synthetic.log; then bad "a use-case key is in the output or a log"; else pass "no use-case key in the output or the logs"; fi
check "the use-case keys are owner-only files" "$(mode .quickstart/keys/customer-support)" "-rw-------"
check "the installation is kept and readable with the CLI" "$(talon audit list --limit 20 2>/dev/null | grep -c 'gw_' | sed -E 's/^([7-9]|[1-9][0-9]+)$/seven or more/')" "seven or more"

# --------------------------------------------------------------- second run
TALON_QUICKSTART_CONSOLE=0 bash ./quickstart.sh >"$WORK/second.log" 2>&1 || true
check "a second run in the same directory passes" "$(grep -c '^PASS talon quickstart in ' "$WORK/second.log" || true)" "1"
check "and registers nothing twice" "$(grep -c 'registered by an earlier run' "$WORK/second.log" || true)" "3"

echo
echo "Timing: init $(took "$t0" "$t_init"), quickstart start to verified PASS $(took "$t1" "$t_verified"), quickstart start to a paired console that answers $(took "$t1" "$t_console")"
sed -n 's/^Timing: /The quickstart'"'"'s own phases: /p' "$WORK/run.log" | head -n 1
if [ "$fail" -ne 0 ]; then echo "FAIL fleet quickstart acceptance"; exit 1; fi
echo "PASS fleet quickstart acceptance on $(uname -s)/$(uname -m)"
