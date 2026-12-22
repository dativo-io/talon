#!/usr/bin/env bash
# Talon fleet quickstart, written by 'talon init --pack fleet-quickstart'.
#
#   bash ./quickstart.sh
#
# Runs, in this directory, the normal talon commands of an installation and
# prints each one: it registers three example AI use cases under the company
# policy of talon.config.yaml (talon agents add), gives one of them a stricter
# model list in its own file, starts the gateway on 127.0.0.1 (talon serve
# --gateway), sends seven requests with the use cases' own keys, checks what
# reached the provider, verifies the signed evidence (talon audit verify),
# shows the fleet (talon agents), checks the policy one use case runs under
# (talon agents show --effective) and opens the Operations Console (talon ui)
# while the gateway keeps running. Ctrl-C stops what this script started and
# keeps the directory.
#
# The provider is SYNTHETIC: a few lines of Perl started by this script on
# 127.0.0.1. It calls no model, its answer says so, its token counts are fixed
# numbers, and nothing leaves this machine. The costs Talon records for these
# requests are Talon's own estimates for those token counts at list prices;
# nobody is charged anything.
#
# Needs: bash, curl, perl, and talon on PATH. No Docker, no provider key.
# Changes nothing outside this directory.
#
# Environment (all optional):
#   TALON_QUICKSTART_PORT        gateway port on 127.0.0.1 (default 18080)
#   TALON_QUICKSTART_UI_PORT     console port on 127.0.0.1 (default 8787)
#   TALON_QUICKSTART_CONSOLE     0 = stop after the checks, do not open the console
#   TALON_QUICKSTART_NO_BROWSER  1 = start the console without opening a browser
# Every other TALON_* variable of your shell is ignored by this script: the
# installation's keys and paths come from talon.env and talon.config.yaml.
# So are the proxy settings of your shell and of ~/.curlrc: every request
# this script sends goes to a port on 127.0.0.1.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")"
DIR="$(pwd)"
STATE=".quickstart"
MARKER="# Talon fleet quickstart, written by 'talon init --pack fleet-quickstart'."
PORT="${TALON_QUICKSTART_PORT:-18080}"
UI_PORT="${TALON_QUICKSTART_UI_PORT:-8787}"
CONSOLE="${TALON_QUICKSTART_CONSOLE:-1}"
BASE="http://127.0.0.1:${PORT}"
synth_pid="" serve_pid="" ui_pid="" fail=0 started_any=0

if [ -t 1 ]; then B=$'\033[1m' D=$'\033[2m' R=$'\033[0m'; else B="" D="" R=""; fi
say()  { printf '\n%s%s%s\n' "$B" "$*" "$R"; }
show() { printf '  %s$ %s%s\n' "$D" "$*" "$R"; }
die()  { echo "quickstart: $*" >&2; exit 1; }
check() { if [ "$2" = "$3" ]; then echo "  PASS $1"; else echo "  FAIL $1 (got: $2, want: $3)"; fail=1; fi; }
# ran <name> <file> <command...>: runs a command whose result a check uses,
# its standard output in <file>. Its error output is printed; a non-zero exit
# is a FAIL that names the command, and ran returns non-zero.
ran() {
  local what="$1" out="$2" rc=0
  shift 2
  "$@" >"$out" 2>"$STATE/stderr" || rc=$?
  if [ "$rc" -ne 0 ]; then echo "  FAIL $what (exit status $rc):"; fail=1; fi
  sed 's/^/    /' "$STATE/stderr"
  return "$rc"
}
# Seconds with fractions where date(1) has %N (GNU), whole seconds elsewhere.
now()  { if [ "$(date +%N)" != "%N" ] && [ "$(date +%N)" != "N" ]; then date +%s.%N; else date +%s; fi; }
took() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1fs", b - a }'; }
alive() { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }
# owned <pid> <pattern>: the process is running and its command line says it
# is the one this script starts (a recycled process id is not).
owned() { alive "$1" && ps -p "$1" -o command= 2>/dev/null | grep -q -- "$2"; }
stop() {
  alive "$1" || return 0
  kill "$1" 2>/dev/null || true
  local i=0
  while alive "$1" && [ "$i" -lt 50 ]; do sleep 0.2; i=$((i + 1)); done
  if alive "$1"; then kill -9 "$1" 2>/dev/null || true; fi
  wait "$1" 2>/dev/null || true
}
# Every HTTP request of this script goes to a port on 127.0.0.1, directly:
# -q reads no ~/.curlrc and --noproxy '*' uses no proxy variable of the
# caller's shell, so neither can send a request, or a use case's key, anywhere
# else. (-q counts only as curl's first argument.)
curl_local() { curl -q --noproxy '*' "$@"; }
# listening <port>: something accepts connections on 127.0.0.1:<port>
# (curl's exit code 7 is "could not connect").
listening() { local rc=0; curl_local -s -o /dev/null --max-time 2 "http://127.0.0.1:$1/" || rc=$?; [ "$rc" -ne 7 ]; }
# quoted <path>: the path as one shell word, for a command a person pastes.
quoted() { printf '%q' "$1"; }

cleanup() {
  local code=$?
  trap - EXIT INT TERM
  if [ "$started_any" = 1 ]; then
    if [ "$code" -ne 0 ] && [ "$code" -lt 128 ]; then
      for log in serve synthetic; do
        if [ -s "$STATE/$log.log" ]; then echo "--- last lines of $STATE/$log.log" >&2; tail -n 15 "$STATE/$log.log" >&2 || true; fi
      done
    fi
    stop "$ui_pid"; stop "$serve_pid"; stop "$synth_pid"
    rm -f "$STATE/ui.pid" "$STATE/serve.pid" "$STATE/synthetic.pid" "$STATE/run.pid"
    printf '\nStopped the processes this script started (gateway, synthetic provider, console). Nothing else was touched.\n'
    printf 'Kept: %s with its configuration, keys, vault and signed evidence.\n' "$DIR"
    printf '  Run it again:       bash ./quickstart.sh\n'
    if [ -z "$ignored" ]; then
      printf '  Look at it later:   cd %s && talon audit list && talon agents\n' "$(quoted "$DIR")"
    else
      # A talon command typed in the caller's shell reads that shell's TALON_*
      # variables, which name another installation. The parentheses unset them
      # for these commands only.
      printf '  Look at it later:   (cd %s && unset%s && talon audit list && talon agents)\n' "$(quoted "$DIR")" "$ignored"
      printf '                      Your shell sets%s. This script did not use them; a talon command you type\n' "$ignored"
      printf '                      does, so the parentheses unset them for these commands only.\n'
    fi
    printf '  Remove it:          delete what Talon created here: talon.config.yaml, talon.env, quickstart.sh, agents/, pricing/,\n'
    printf '                      .talon/ and .quickstart/. Anything else in this directory is yours: look before\n'
    printf '                      you delete the directory itself.\n'
  fi
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ------------------------------------------------------------ preconditions
for tool in curl perl; do command -v "$tool" >/dev/null 2>&1 || die "$tool is required (this script needs bash, curl and perl)"; done
TALON="$(command -v talon || true)"
[ -n "$TALON" ] || die "talon is not on PATH. Install it, or add its directory to PATH, then run this script again"
talon() { "$TALON" "$@"; }

if [ ! -f talon.config.yaml ] || [ "$(sed -n 1p talon.config.yaml)" != "$MARKER" ]; then
  die "talon.config.yaml in $DIR is not the one 'talon init --pack fleet-quickstart' writes. Run that command in a new, empty directory"
fi
[ -f talon.env ] || die "talon.env is missing in $DIR: run 'talon init --pack fleet-quickstart' here again (it creates only what is missing)"

# The installation's keys and paths come from talon.env and talon.config.yaml,
# never from the caller's shell: a TALON_* variable set there (the keys or the
# data directory of another installation) is not used.
ignored=""
for v in $(env | sed -n 's/^\(TALON_[A-Za-z0-9_]*\)=.*/\1/p'); do
  case "$v" in TALON_QUICKSTART_*) ;; *) unset "$v"; ignored="$ignored $v" ;; esac
done

# This script only ever talks to the synthetic provider: every provider
# address in the configuration must be a port on 127.0.0.1.
urls="$(sed -n 's/^[[:space:]]*base_url:[[:space:]]*"\{0,1\}\([^"#[:space:]]*\).*/\1/p' talon.config.yaml)"
[ -n "$urls" ] || die "talon.config.yaml names no provider base_url"
for u in $urls; do
  printf '%s\n' "$u" | grep -qE '^http://127\.0\.0\.1:[0-9]+$' ||
    die "talon.config.yaml points a provider at $u. This script sends synthetic requests and runs only against the synthetic provider on 127.0.0.1; with a real provider, use the talon commands directly"
done
SYNTH_PORT="$(printf '%s\n' "$urls" | sed -n '1s/.*:\([0-9][0-9]*\)$/\1/p')"

mkdir -p "$STATE/keys"
chmod 700 "$STATE" "$STATE/keys"

# One run at a time; a gateway or provider left by an interrupted run of THIS
# directory is stopped first (its process id was recorded here and its command
# line still says what it is).
p="$(cat "$STATE/run.pid" 2>/dev/null || true)"
if [ "$p" != "$$" ] && owned "$p" "quickstart.sh"; then
  die "this quickstart is already running in another terminal (process $p). Stop it there with Ctrl-C first"
fi
for name in ui serve synthetic; do
  p="$(cat "$STATE/$name.pid" 2>/dev/null || true)"
  case "$name" in ui) pattern=" ui --listen" ;; serve) pattern=" serve --gateway" ;; *) pattern="talon-fleet-quickstart-synthetic" ;; esac
  if owned "$p" "$pattern"; then
    echo "Stopping the $name process an interrupted run left behind (process $p)."
    stop "$p"
  fi
  rm -f "$STATE/$name.pid"
done
for spec in "$SYNTH_PORT|the synthetic provider|change the port of base_url in talon.config.yaml" "$PORT|the gateway|run again with TALON_QUICKSTART_PORT=<a free port>"; do
  port="${spec%%|*}"; rest="${spec#*|}"
  if listening "$port"; then die "port $port on 127.0.0.1 is in use, and ${rest%%|*} needs it. Free it, or ${rest#*|}. Nothing was started"; fi
done
if [ "$CONSOLE" = 1 ] && listening "$UI_PORT"; then
  die "port $UI_PORT on 127.0.0.1 is in use, and the console needs it. Free it, or run again with TALON_QUICKSTART_UI_PORT=<a free port>. Nothing was started"
fi
echo "$$" >"$STATE/run.pid"
started_any=1
started=$(now)

echo "Talon: $(talon version | sed -n 1p) ($TALON)"
echo "Installation: $DIR (configuration talon.config.yaml, keys talon.env, data .talon/)"
if [ -n "$ignored" ]; then echo "Ignored from your shell (this installation has its own keys and paths):$ignored"; fi

# ------------------------------------------------------- synthetic provider
# An OpenAI-compatible endpoint that answers every request with one fixed,
# labeled chat completion and writes one line per request it receives. It
# reads no key and calls nothing.
SYNTH='# talon-fleet-quickstart-synthetic
use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $ENV{QS_SYNTH_PORT}, Listen => 8, ReuseAddr => 1) or die "synthetic provider: $!";
open(my $n, ">>", $ENV{QS_SYNTH_REQUESTS}) or die "synthetic provider: $!";
my $b = q({"id":"chatcmpl-synthetic","object":"chat.completion","created":0,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"SYNTHETIC ANSWER, no model was called: the customer asks for the shipping fee back because the order arrived two days late."},"finish_reason":"stop"}],"usage":{"prompt_tokens":24,"completion_tokens":24,"total_tokens":48}});
while (my $c = $s->accept) {
  my ($len, $l) = (0);
  while (defined($l = <$c>) && $l ne "\r\n") { $len = $1 if $l =~ /^Content-Length:\s*(\d+)/i }
  read($c, my $req, $len) if $len;
  syswrite($n, "request\n");
  print $c "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . length($b) . "\r\nConnection: close\r\n\r\n$b";
  close $c;
}'
: >"$STATE/synthetic.requests"
QS_SYNTH_PORT="$SYNTH_PORT" QS_SYNTH_REQUESTS="$DIR/$STATE/synthetic.requests" perl -e "$SYNTH" >"$STATE/synthetic.log" 2>&1 &
synth_pid=$!
echo "$synth_pid" >"$STATE/synthetic.pid"
i=0
until listening "$SYNTH_PORT"; do
  if ! alive "$synth_pid" || [ "$i" -ge 50 ]; then die "the synthetic provider did not start on 127.0.0.1:${SYNTH_PORT}"; fi
  sleep 0.2; i=$((i + 1))
done
# The readiness probe above was a request too: the count starts here.
: >"$STATE/synthetic.requests"
provider_requests() { wc -l <"$STATE/synthetic.requests" | tr -d ' '; }

say "1. Register three AI use cases under the company policy of talon.config.yaml"
if ! talon secrets list 2>/dev/null | grep 'openai-api-key' >/dev/null; then
  # The provider key Talon would send upstream. The synthetic provider reads
  # none, so this is a placeholder; it comes from stdin, never an argument.
  show "printf '%s' \"<provider key>\" | talon secrets set openai-api-key   (a placeholder here: the synthetic provider reads no key)"
  printf '%s' "synthetic-provider-reads-no-key" | talon secrets set openai-api-key >/dev/null 2>&1 ||
    die "talon secrets set openai-api-key failed; run it yourself to see why: printf '%s' x | talon secrets set openai-api-key"
fi
first_registration=1
register() { # register <name> <owner> <description>
  local name="$1" out key
  if [ -f "agents/$name/agent.talon.yaml" ]; then
    [ -s "$STATE/keys/$name" ] ||
      die "$name is registered but its key was never saved here (a run was interrupted while registering it; a key is shown once). Start again with 'talon init --pack fleet-quickstart' in a new, empty directory"
    echo "  $name: registered by an earlier run (agents/$name/agent.talon.yaml); its key is reused"
    return 0
  fi
  show "talon agents add $name --owner $2 --description \"$3\""
  out="$(talon agents add "$name" --owner "$2" --description "$3" 2>&1)" || { printf '%s\n' "$out" | sed -E 's/talon_uc_[0-9a-f]{48}/[key]/g' >&2; die "talon agents add $name failed"; }
  key="$(printf '%s\n' "$out" | grep -oE 'talon_uc_[0-9a-f]{48}' | tail -n 1 || true)"
  [ -n "$key" ] || { printf '%s\n' "$out" >&2; die "talon agents add $name printed no key"; }
  printf '%s\n' "$key" >"$STATE/keys/$name"
  # The key is shown once by talon; here it goes to an owner-only file, the
  # stand-in for the application's secret store, and is not printed.
  out="$(printf '%s\n' "$out" | sed -E "s|talon_uc_[0-9a-f]{48}|(not printed: saved to $STATE/keys/$name, owner-only, for this script's requests)|")"
  if [ "$first_registration" = 1 ]; then printf '%s\n' "$out" | sed 's/^/    /'; first_registration=0
  else printf '%s\n' "$out" | sed -n '1,5p' | sed 's/^/    /'; echo "    (the rest is the same as above)"; fi
}
register customer-support support-engineering "AI customer support assistant"
register coding-assistant developer-productivity "Coding assistant for engineers"
register document-processing operations "Summarizes inbound documents"

say "2. One use case gets a stricter rule in its own file"
f="agents/document-processing/agent.talon.yaml"
if grep -qE '^  models:' "$f"; then
  echo "  $f already narrows the model list:"
else
  # talon agents add ends the file with the policies block; a rule added to
  # it narrows the company policy for this use case only.
  [ "$(tail -n 1 "$f" | cut -c1-14)" = "  cost_limits:" ] || die "$f does not end with the policies block talon agents add writes; add the rule by hand: policies.models.allowed: [\"gpt-4o-mini\"]"
  printf '  models:\n    allowed: ["gpt-4o-mini"]   # stricter than the company list in talon.config.yaml\n' >>"$f"
  echo "  Appended to $f (the company allows gpt-4o-mini and gpt-4o; this use case only gpt-4o-mini):"
fi
sed -n '/^policies:/,$p' "$f" | sed 's/^/    /'
show "talon validate"
talon validate 2>&1 | sed 's/^/    /' || die "talon validate failed"
registered=$(now)

say "3. Start the gateway on this machine only"
show "talon serve --gateway --host 127.0.0.1 --port $PORT   (in the background; log: $STATE/serve.log)"
"$TALON" serve --gateway --host 127.0.0.1 --port "$PORT" >"$STATE/serve.log" 2>&1 &
serve_pid=$!
echo "$serve_pid" >"$STATE/serve.pid"
i=0
until curl_local -fsS -o /dev/null "$BASE/health" 2>/dev/null; do
  if ! alive "$serve_pid" || [ "$i" -ge 120 ]; then die "talon serve did not become healthy on 127.0.0.1:${PORT}"; fi
  sleep 0.5; i=$((i + 1))
done
check "an administrative request without a credential is refused" "$(curl_local -s -o /dev/null -w '%{http_code}' "$BASE/v1/secrets")" "401"
ready=$(now)

# request <use case | -> <model> <content>: prints "<http status> <error code>".
# The key goes to curl on stdin (a config line), never on its command line.
request() {
  local key="not-a-talon-key"
  if [ "$1" != "-" ]; then key="$(cat "$STATE/keys/$1")"; fi
  curl_local -sS -o "$STATE/body" -w '%{http_code}' -X POST "$BASE/v1/proxy/openai/v1/chat/completions" \
    -H 'Content-Type: application/json' -K - \
    -d "{\"model\":\"$2\",\"messages\":[{\"role\":\"user\",\"content\":\"$3\"}]}" <<EOF
header = "Authorization: Bearer $key"
EOF
  printf ' %s' "$(grep -oE '"code":"[a-z_]+"' "$STATE/body" | head -n 1 | cut -d'"' -f4 || true)"
}
status() { printf '%s' "${1%% *}"; }

say "4. Seven requests through the gateway, each with its use case's own key"
show "curl $BASE/v1/proxy/openai/v1/chat/completions -H \"Authorization: Bearer <the use case's key>\" -d '{\"model\": ..., \"messages\": [...]}'"
echo "  customer-support"
check "a request within the company policy is allowed and forwarded" "$(status "$(request customer-support gpt-4o-mini 'Summarize in one sentence: my order arrived two days late, please refund the shipping fee.')")" "200"
answer="$(grep -oE '"content": ?"[^"]*"' "$STATE/body" | head -n 1 | sed -E 's/^"content": ?"//; s/"$//' || true)"
echo "       the synthetic provider's answer (no model was called): $answer"
check "the answer is the synthetic provider's, labeled as such" "$(printf '%s' "$answer" | cut -c1-16)" "SYNTHETIC ANSWER"
check "the provider received it" "$(provider_requests)" "1"
check "a request carrying an IBAN and an email address is blocked (company policy: pii_action block)" "$(request customer-support gpt-4o-mini 'Refund to IBAN DE89370400440532013000, contact jan.kowalski@example.com')" "400 pii_policy_violation"
check "the provider did not receive it" "$(provider_requests)" "1"
echo "  coding-assistant"
check "a model outside the company list (gpt-5.4-mini) is denied" "$(request coding-assistant gpt-5.4-mini 'Explain a mutex in one sentence.')" "403 model_not_allowed"
check "the provider did not receive it" "$(provider_requests)" "1"
check "gpt-4o, which the company allows, is forwarded" "$(status "$(request coding-assistant gpt-4o 'Explain a mutex in one sentence.')")" "200"
check "the provider received it" "$(provider_requests)" "2"
echo "  document-processing"
check "gpt-4o is denied here: this use case's own file allows gpt-4o-mini only" "$(request document-processing gpt-4o 'Summarize this report in two sentences.')" "403 model_not_allowed"
check "the provider did not receive it" "$(provider_requests)" "2"
check "gpt-4o-mini is forwarded" "$(status "$(request document-processing gpt-4o-mini 'Summarize this report in two sentences.')")" "200"
check "the provider received it" "$(provider_requests)" "3"
echo "  a caller with an unknown key"
check "is refused" "$(status "$(request - gpt-4o-mini 'hello')")" "401"
check "the synthetic provider received three requests in all: the allowed ones" "$(provider_requests)" "3"
demonstrated=$(now)

say "5. Signed evidence of the six decisions, verified"
verified=0
for name in customer-support coding-assistant document-processing; do
  show "talon audit list --agent $name --limit 2"
  ran "talon audit list --agent $name" "$STATE/listing" talon audit list --agent "$name" --limit 2 || continue
  listing="$(cat "$STATE/listing")"
  printf '%s\n' "$listing" | grep -E 'gw_' | sed 's/^/  /' || true
  check "$name: one allowed and one denied decision are recorded" "$(printf '%s\n' "$listing" | grep -c 'POLICY_ALLOWED' || true) allowed, $(printf '%s\n' "$listing" | grep -c 'POLICY_DENIED' || true) denied" "1 allowed, 1 denied"
  for id in $(printf '%s\n' "$listing" | grep -oE 'gw_[0-9a-f-]+' | awk '!seen[$0]++'); do
    show "talon audit verify $id"
    if talon audit verify "$id" >"$STATE/verify.txt" 2>&1 && grep -qiE 'valid|verified' "$STATE/verify.txt" && ! grep -qiE 'invalid|tamper' "$STATE/verify.txt"; then
      echo "  PASS signature verified: $id"; verified=$((verified + 1))
    else
      echo "  FAIL signature not verified: $id"; sed 's/^/    /' "$STATE/verify.txt"; fail=1
    fi
  done
done
check "six evidence records verified" "$verified" "6"
evidenced=$(now)

say "6. The fleet, and the policy one use case runs under"
show "talon agents"
if ran "talon agents" "$STATE/agents.txt" talon agents; then
  sed 's/^/    /' "$STATE/agents.txt"
  echo "  COST is Talon's estimate for the synthetic provider's fixed token counts at list prices: nothing was charged."
fi
show "talon agents show document-processing --effective   (the whole report: every rule, the layer it comes from and why)"
if ran "talon agents show document-processing --effective" "$STATE/effective.txt" talon agents show document-processing --effective; then
  # Two of its rules; all of it when it no longer prints them this way.
  rules="$(awk '/^ +(allowed_models|pii_action) /{print; if ((getline line) > 0) print line}' "$STATE/effective.txt")"
  if [ -n "$rules" ]; then printf '%s\n' "$rules"; else cat "$STATE/effective.txt"; fi | sed 's/^/ /'
fi
# The checks read the same report as JSON: one line, written by talon.
# perl-base has no JSON module, so the line is split at each rule object.
if ! ran "talon agents show document-processing --effective --json" "$STATE/effective.json" talon agents show document-processing --effective --json; then
  : >"$STATE/effective.json"
fi
# rule <name> <field>: a field of one rule of that report, or "(none)".
rule() {
  local v
  v="$(perl -ne 'BEGIN { ($r, $f) = splice(@ARGV, 0, 2) } for (split /(?=\{"rule":)/) { next unless /^\{"rule":"\Q$r\E"/; print $1 if /"\Q$f\E":"([^"]*)"/; last }' "$1" "$2" "$STATE/effective.json")"
  printf '%s' "${v:-(none)}"
}
pii="$(rule pii_action effective)"
if [ "$pii" != "(none)" ]; then pii="$pii from $(rule pii_action winner)"; fi
check "document-processing: pii_action is block, from the company default (organization.defaults)" "$pii" "block from organization.defaults"
check "document-processing: allowed_models is gpt-4o-mini, narrower than the company list" "$(rule allowed_models effective)" "gpt-4o-mini"

echo
echo "Timing: registration $(took "$started" "$registered"), gateway start $(took "$registered" "$ready"), seven requests $(took "$ready" "$demonstrated"), evidence verification $(took "$demonstrated" "$evidenced")"
if [ "$fail" -ne 0 ]; then
  echo "FAIL talon quickstart after $(took "$started" "$evidenced")"
  exit 1
fi
echo "PASS talon quickstart in $(took "$started" "$evidenced"): three use cases under one company policy, a stricter rule of one use case, refusals before any provider, three allowed requests answered by a synthetic provider, six evidence records verified."

if [ "$CONSOLE" != 1 ]; then
  echo "The console was not started (TALON_QUICKSTART_CONSOLE=0). In this directory: talon serve --gateway, then talon ui."
  exit 0
fi

say "7. The Operations Console"
echo "  It reads this installation's evidence read-only, in its own process. The gateway and the synthetic"
echo "  provider keep running: requests you send now appear in it. talon prints a one-time pairing code"
echo "  below; enter it in the browser page. Press Ctrl-C here to stop the console and the gateway."
costs="talon costs --agent document-processing --url $BASE"
if [ -z "$ignored" ]; then costs="cd $(quoted "$DIR") && $costs"; else costs="(cd $(quoted "$DIR") && unset$ignored && $costs)"; fi
echo "  Spend against the caps this gateway enforces, from another terminal: $costs"
ui_flags="--listen 127.0.0.1:${UI_PORT} --log-level warn"
if [ "${TALON_QUICKSTART_NO_BROWSER:-0}" = 1 ]; then ui_flags="$ui_flags --no-browser"; fi
show "talon ui $ui_flags"
# shellcheck disable=SC2086 # ui_flags is a list of flags
"$TALON" ui $ui_flags &
ui_pid=$!
echo "$ui_pid" >"$STATE/ui.pid"
wait "$ui_pid" || true
