#!/usr/bin/env bash
# Provider retention limit, end to end on this machine. No provider key and no
# paid call: two local stand-ins play two workspaces of one provider that
# serve the same models. Everything binds to 127.0.0.1 and is stopped at exit.
#
#   bash examples/provider-retention/demo.sh
#
# Needs go (to build talon and the stand-in), curl and jq. TALON_BINARY uses an
# existing talon in place of a build; ZDR_PORT, STANDARD_PORT and TALON_PORT
# move the three listeners; KEEP_WORK=1 keeps the working directory.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
ZDR_PORT="${ZDR_PORT:-19101}"
STANDARD_PORT="${STANDARD_PORT:-19102}"
TALON_PORT="${TALON_PORT:-18080}"

for tool in go curl jq; do
  command -v "$tool" >/dev/null 2>&1 || { echo "provider-retention demo: $tool is required" >&2; exit 2; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/provider-retention.XXXXXX")"
PIDS=()
cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ -n "${KEEP_WORK:-}" ]; then echo "working directory kept: $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

die() { echo "provider-retention demo: $*" >&2; exit 1; }
rand() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# --- binaries -----------------------------------------------------------------
mkdir -p "$WORK/bin" "$WORK/pricing"
TALON="${TALON_BINARY:-}"
if [ -z "$TALON" ]; then
  (cd "$REPO_ROOT" && go build -o "$WORK/bin/talon" ./cmd/talon)
  TALON="$WORK/bin/talon"
fi
(cd "$REPO_ROOT" && go build -o "$WORK/bin/workspace" ./examples/provider-retention/workspace)

# --- installation: this example's files, with the ports of this run ------------
cp -R "$HERE/agents" "$WORK/agents"
sed -e "s#127.0.0.1:19101#127.0.0.1:${ZDR_PORT}#" -e "s#127.0.0.1:19102#127.0.0.1:${STANDARD_PORT}#" \
  "$HERE/talon.config.yaml" > "$WORK/talon.config.yaml"
# Each entry needs a price under its own name: pricing/models.yaml has both.
cp "$HERE/pricing/models.yaml" "$WORK/pricing/models.yaml"

export TALON_DATA_DIR="$WORK"
TALON_SECRETS_KEY="$(rand 16)"
TALON_SIGNING_KEY="$(rand 32)"
export TALON_SECRETS_KEY TALON_SIGNING_KEY
talon() { (cd "$WORK" && "$TALON" "$@"); }

# Synthetic keys of this run: one per workspace, one per use case.
ZDR_KEY="zdr-$(rand 12)"
STANDARD_KEY="standard-$(rand 12)"
CONTRACT_KEY="talon-contract-$(rand 12)"
MARKETING_KEY="talon-marketing-$(rand 12)"
store() { printf '%s' "$2" | talon secrets set "$1" >/dev/null 2>"$WORK/secrets.err" || { cat "$WORK/secrets.err" >&2; die "could not store $1"; }; }
store anthropic-zdr-key "$ZDR_KEY"
store anthropic-standard-key "$STANDARD_KEY"
store contract-review-key "$CONTRACT_KEY"
store marketing-drafts-key "$MARKETING_KEY"

# --- the two workspaces and the gateway ----------------------------------------
"$WORK/bin/workspace" -name zdr -addr "127.0.0.1:${ZDR_PORT}" -key "$ZDR_KEY" >"$WORK/zdr.log" 2>&1 &
PIDS+=("$!")
"$WORK/bin/workspace" -name standard -addr "127.0.0.1:${STANDARD_PORT}" -key "$STANDARD_KEY" >"$WORK/standard.log" 2>&1 &
PIDS+=("$!")
(cd "$WORK" && exec "$TALON" serve --host 127.0.0.1 --port "$TALON_PORT" --gateway --gateway-config "$WORK/talon.config.yaml") >"$WORK/serve.log" 2>&1 &
PIDS+=("$!")

wait_for() { # <url> <what>
  local _
  for _ in $(seq 1 100); do
    curl -sf -o /dev/null "$1" && return 0
    sleep 0.2
  done
  [ -f "$WORK/serve.log" ] && tail -n 20 "$WORK/serve.log" >&2
  die "$2 did not start"
}
wait_for "http://127.0.0.1:${ZDR_PORT}/__calls" "the zdr workspace"
wait_for "http://127.0.0.1:${STANDARD_PORT}/__calls" "the standard workspace"
wait_for "http://127.0.0.1:${TALON_PORT}/health" "talon serve"

# --- helpers ---------------------------------------------------------------------
calls() { curl -sf "http://127.0.0.1:$1/__calls" | jq -r .calls; }
fault() { curl -sf -X POST "http://127.0.0.1:$1/__fault?status=$2" >/dev/null; }
show_calls() { printf '   workspace calls: zdr %s, standard %s\n' "$(calls "$ZDR_PORT")" "$(calls "$STANDARD_PORT")"; }

# ask <use case> <its key> <entry> <model>: prints one line, sets STATUS and CORRELATION.
ask() {
  local name="$1" key="$2" entry="$3" model="$4" outcome
  STATUS="$(curl -s -o "$WORK/body.json" -D "$WORK/headers.txt" -w '%{http_code}' \
    -X POST "http://127.0.0.1:${TALON_PORT}/v1/proxy/${entry}/v1/messages" \
    -H "x-api-key: ${key}" -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
    -d "{\"model\":\"${model}\",\"max_tokens\":64,\"messages\":[{\"role\":\"user\",\"content\":\"Summarise the notice period clause.\"}]}")"
  CORRELATION="$(tr -d '\r' < "$WORK/headers.txt" | awk 'tolower($1)=="x-talon-session-id:" {sub(/^sess_/, "", $2); print $2}')"
  case "$STATUS" in
    200) outcome="answered by the $(jq -r '.content[0].text' "$WORK/body.json")" ;;
    403) outcome="refused: $(jq -r '.error.type' "$WORK/body.json")" ;;
    *)   outcome="$(jq -r '.error.message // "no answer"' "$WORK/body.json")" ;;
  esac
  printf '   %-16s %-17s via %-18s HTTP %s  %s\n' "$name" "$model" "$entry" "$STATUS" "$outcome"
}
expect() { [ "$STATUS" = "$1" ] || { cat "$WORK/body.json" >&2; die "expected HTTP $1, got $STATUS"; }; }

# request_record <use case> <correlation id>: the id of the request's signed record.
request_record() {
  talon audit list --agent "$1" --json --limit 100 |
    jq -r --arg c "$2" 'first(.[] | select(.correlation_id == $c and .invocation_type == "gateway") | .id)'
}

echo "Provider retention limit: two workspaces of one provider, no provider key, no paid call"
echo
echo "1. Approved model change"
ask contract-review "$CONTRACT_KEY" anthropic-zdr claude-sonnet-5-6; expect 200
ask contract-review "$CONTRACT_KEY" anthropic-zdr claude-opus-5-6; expect 200
ask contract-review "$CONTRACT_KEY" anthropic-standard claude-opus-5-6; expect 403
REFUSED="$(request_record contract-review "$CORRELATION")"
show_calls
echo
echo "2. Prohibited fallback (the zdr workspace answers 503)"
fault "$ZDR_PORT" 503
ask contract-review "$CONTRACT_KEY" anthropic-zdr claude-opus-5-6; expect 503
SKIPPED="$(request_record contract-review "$CORRELATION")"
talon audit show "$SKIPPED" --json |
  jq -r '.record.failover.skipped_candidates[] | "   signed record: \(.provider) skipped (\(.filter)): \(.reason)"'
ask marketing-drafts "$MARKETING_KEY" anthropic-zdr claude-opus-5-6; expect 200
show_calls
echo
echo "3. Restoration (the zdr workspace answers again)"
fault "$ZDR_PORT" 0
ask contract-review "$CONTRACT_KEY" anthropic-zdr claude-opus-5-6; expect 200
show_calls
echo
echo "Signed evidence of the refused request (egress_decision of talon audit show $REFUSED --json):"
talon audit show "$REFUSED" --json | jq -c '.record.egress_decision' | sed 's/^/   /'

valid=0; total=0
for id in $(talon audit list --json --limit 100 | jq -r '.[].id'); do
  total=$((total + 1))
  [ "$(talon audit show "$id" --json | jq -r .verification.state)" = "valid" ] && valid=$((valid + 1))
done
echo "Signed records that verify: $valid of $total"
[ "$valid" = "$total" ] || die "a record did not verify"
