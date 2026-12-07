#!/usr/bin/env bash
# Opt-in live fleet experiment harness (never run by CI). One dedicated Talon
# installation in $LIVE_DIR; it never touches another installation.
#
#   live.sh prepare            verified executable, installation, five use cases, budgets (no paid request)
#   live.sh set-openai-key     read the experiment's OpenAI key from your terminal (hidden) into Talon's vault
#   live.sh up                 start Talon (127.0.0.1), the Console (127.0.0.1:8787) and, with LIVE_FRONT=1, the HTTPS front
#   live.sh status             processes, use-case status, spend against the authorized limit
#   live.sh stop               EMERGENCY STOP: stop Talon (no further dispatch), the Console and the front
#   live.sh cleanup            stop, then delete $LIVE_DIR (keys, data); keeps nothing
#
# Paid stages (smoke, workload, budget, policy, data, fallback, incidents) refuse to run unless
# LIVE_PROVIDER=1 and SPEND_AUTHORIZED_USD (at most 5) are set, and stop before any request that
# would cross the hard limits below.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; EXP="$(dirname "$HERE")"; REPO="$(cd "$EXP/../.." && pwd)"
LIVE_DIR="${LIVE_DIR:-/tmp/claude-1000/n8n-live}"
TALON_BIN="${TALON_BIN:-/tmp/claude-1000/release/v1.18.0/verify/install/talon}"
TALON_SHA=afb046b4156150416df21f57a983a7539e2de0a8a0fa544934024f70f98553e8
TPORT="${TPORT:-18490}"; UI="${UI_LISTEN:-127.0.0.1:8787}"
HARD_USD=3.00; HARD_REQUESTS=800; HARD_TOKENS=1500000
INSTALL="$LIVE_DIR/install"
case "$LIVE_DIR" in /tmp/claude-1000/n8n-live*) ;; *) echo "LIVE_DIR must be under /tmp/claude-1000/n8n-live (a dedicated experiment directory)"; exit 2;; esac
unset TALON_SECRETS_KEY TALON_SIGNING_KEY TALON_ADMIN_KEY TALON_AGENTS_DIR TALON_GATEWAY_CONFIG TALON_DATA_DIR TALON_APPROVER_KEY
talon() { (cd "$INSTALL" && HOME="$LIVE_DIR/home" "$TALON_BIN" "$@"); }
start() { local n="$1"; shift; setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/$n.pid" "$@" > "$LIVE_DIR/$n.log" 2>&1 < /dev/null 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- & sleep 0.3; }
stop_one() { if [ -f "$LIVE_DIR/$1.pid" ]; then kill "$(cat "$LIVE_DIR/$1.pid")" 2>/dev/null || true; rm -f "$LIVE_DIR/$1.pid"; fi; }
code() { curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$@" 2>/dev/null || true; }
UCS="ai-chat-agent:internal-it email-assistant:customer-support pdf-analyzer:finance lead-qualification:sales-operations support-fallback:customer-support"

# The spending gate: authorization present, and Talon's own accounting below every hard limit.
spend_gate() {
  [ "${LIVE_PROVIDER:-}" = 1 ] || { echo "refused: set LIVE_PROVIDER=1 to make paid requests"; exit 3; }
  local auth="${SPEND_AUTHORIZED_USD:-}"
  python3 -c 'import sys; a=float(sys.argv[1]); sys.exit(0 if 0 < a <= 5 else 1)' "${auth:-0}" || { echo "refused: SPEND_AUTHORIZED_USD must be set (0 < amount <= 5)"; exit 3; }
  talon costs --json 2>/dev/null | python3 -c '
import json, sys
c = json.load(sys.stdin); spent = sum(c.get("by_agent_month_eur", c.get("by_agent_eur", {})).values())
hard, auth = float(sys.argv[1]), float(sys.argv[2])
limit = min(hard, auth)
print("spend gate: Talon-estimated %.6f of %.2f (currency as in talon costs)" % (spent, limit))
sys.exit(0 if spent < limit else 4)' "$HARD_USD" "$auth" || { echo "refused: the spending limit is reached"; exit 4; }
  local tokens; tokens="$(talon costs 2>/dev/null | sed -nE 's/.*input ([0-9]+) .* output ([0-9]+).*/\1 \2/p' | awk '{print $1 + $2}')"
  [ "${tokens:-0}" -lt "$HARD_TOKENS" ] || { echo "refused: ${tokens} provider-reported tokens this month (limit $HARD_TOKENS)"; exit 4; }
  local n; n="$(talon audit list --limit 100000 2>/dev/null | grep -c 'gw_' || true)"
  [ "$n" -lt "$HARD_REQUESTS" ] || { echo "refused: $n recorded model requests (limit $HARD_REQUESTS)"; exit 4; }
}

case "${1:-}" in
prepare)
  [ ! -e "$INSTALL" ] || { echo "already prepared ($LIVE_DIR); 'cleanup' first"; exit 1; }
  [ "$(sha256sum "$TALON_BIN" | cut -d' ' -f1)" = "$TALON_SHA" ] || { echo "$TALON_BIN is not the verified v1.18.0 executable"; exit 1; }
  mkdir -p "$INSTALL" "$LIVE_DIR/home"
  (umask 077; printf 'TALON_SECRETS_KEY=%s\nTALON_SIGNING_KEY=%s\nTALON_ADMIN_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > "$INSTALL/talon.env")
  { git -C "$REPO" show v1.18.0:pricing/models.yaml; printf '  local-llama:\n    models: {}\n'; } > "$INSTALL/pricing.yaml"
  (umask 077; : > "$INSTALL/talon.config.yaml"); cat "$EXP/config/talon.config.template.yaml" > "$INSTALL/talon.config.yaml"
  printf '%s' local-model-needs-no-key | talon secrets set local-llama-dummy-key > /dev/null
  (umask 077; : > "$LIVE_DIR/keys.txt")
  for pair in $UCS; do
    uc="${pair%%:*}"; owner="${pair#*:}"
    out="$(talon agents add "$uc" --owner "$owner" --description "n8n live fleet: $uc" 2>&1)"
    k="$(printf '%s\n' "$out" | grep -oE 'talon_uc_[0-9a-f]{48}' | head -n1)"; [ -n "$k" ] || { echo "no key for $uc"; exit 1; }
    printf '%s %s\n' "$uc" "$k" >> "$LIVE_DIR/keys.txt"
    sed -i -e "s|^  cost_limits: {}.*|  cost_limits:\n    daily: 1\n    monthly: 5|" "$INSTALL/agents/$uc/agent.talon.yaml"
  done
  talon validate
  echo "prepared $LIVE_DIR: five use cases (keys in $LIVE_DIR/keys.txt, mode 600); next: live.sh set-openai-key"
  ;;
set-openai-key)
  [ -t 0 ] || { echo "run this in your own terminal: it reads the key without echoing it"; exit 2; }
  read -rsp "OpenAI key of the dedicated experiment project (not shown): " k; echo
  [ -n "$k" ] || { echo "empty"; exit 1; }
  printf '%s' "$k" | talon secrets set openai-api-key > /dev/null; unset k
  echo "stored in Talon's vault as openai-api-key (never printed, never written elsewhere)"
  ;;
up)
  [ -f "$LIVE_DIR/keys.txt" ] || { echo "not prepared"; exit 1; }
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/talon.pid" "$TALON_BIN" serve --port "$TPORT" --gateway --gateway-config talon.config.yaml >> "$LIVE_DIR/talon.log" 2>&1 < /dev/null &)
  for _ in $(seq 1 100); do [ "$(code "http://127.0.0.1:$TPORT/health")" = 200 ] && break; sleep 0.2; done
  [ "$(code "http://127.0.0.1:$TPORT/health")" = 200 ] || { tail -5 "$LIVE_DIR/talon.log"; echo "talon serve did not start"; exit 1; }
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/console.pid" "$TALON_BIN" ui serve --listen "$UI" --store-wait 10s --gateway-config talon.config.yaml >> "$LIVE_DIR/console.log" 2>&1 < /dev/null &)
  sleep 2
  echo "Talon on 127.0.0.1:$TPORT; Console on $UI (pairing code: grep 'pairing code' $LIVE_DIR/console.log; from your laptop: ssh -L 8787:$UI <this host>)"
  ;;
status)
  for p in talon console caddy; do printf '%-8s %s\n' "$p" "$( [ -f "$LIVE_DIR/$p.pid" ] && kill -0 "$(cat "$LIVE_DIR/$p.pid")" 2>/dev/null && echo running || echo stopped)"; done
  for pair in $UCS; do talon agents show "${pair%%:*}" 2>&1 | sed -n '1p;4p'; done
  talon costs 2>&1 | sed -n '1,12p'
  ;;
stop)
  for p in caddy console talon; do stop_one "$p"; done
  echo "stopped: no further model request can be dispatched by this installation. Revoke the experiment key in the OpenAI console if needed."
  ;;
cleanup)
  for p in caddy console talon; do stop_one "$p"; done
  rm -rf "${LIVE_DIR:?}"
  echo "removed $LIVE_DIR"
  ;;
gate)
  spend_gate; echo "gate open"
  ;;
*) sed -n '2,18p' "$0"; exit 2 ;;
esac
