#!/usr/bin/env bash
# Blind operator drills (Phase H). The operator sees only "incident injected at <time>";
# what was done is written to $LIVE_DIR/private/answer-key.jsonl (mode 600) and printed by
# `reveal` after the diagnosis. Background traffic (one execution per minute, round robin)
# makes symptoms visible; recover undoes the injection.
#   incidents.sh inject | reveal | recover
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; LIVE_DIR="${LIVE_DIR:-/tmp/claude-1000/n8n-live}"; P="$LIVE_DIR/private"
L="$HERE/live.sh"; mkdir -p "$P"; chmod 700 "$P"
UCS=(ai-chat-agent email-assistant pdf-analyzer lead-qualification support-fallback)
traffic() { # traffic start [pii-use-case] | stop
  if [ "$1" = start ]; then rm -f "$LIVE_DIR/traffic.stop"; LIVE_PROVIDER=1 setsid nohup bash "$L" traffic-loop "${2:-}" > "$LIVE_DIR/traffic.log" 2>&1 < /dev/null 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
  else touch "$LIVE_DIR/traffic.stop"; fi
}
case "${1:-}" in
inject)
  [ ! -f "$P/current.json" ] || { echo "an incident is active: run 'incident reveal' and 'incident recover' first"; exit 1; }
  [ -f "$P/order" ] || shuf -e I1 I2 I3 I4 I5 I6 I7 > "$P/order"
  id="$(head -n1 "$P/order")"; [ -n "$id" ] || { echo "all seven incidents done"; exit 0; }
  sed -i 1d "$P/order"; uc="${UCS[$((RANDOM % 5))]}"; pii=""
  case "$id" in
    I1) bash "$L" budget-set "$uc" 0.000001 > /dev/null; what="$uc: daily budget lowered below one request (admission denies)"; fix="live.sh budget-set $uc 1" ;;
    I2) pii="$uc"; what="$uc: repeated requests with detected personal data (elevated policy denials)"; fix="none needed beyond stopping the traffic" ;;
    I3) sed -i -e '/^    openai:/,/^      region:/ s|base_url: "https://api.openai.com"|base_url: "http://127.0.0.1:9"|' "$LIVE_DIR/install/talon.config.yaml"; bash "$L" restart-talon > /dev/null; what="the OpenAI provider is unreachable (all OpenAI requests fail at the provider)"; fix="restore base_url https://api.openai.com in talon.config.yaml, live.sh restart-talon" ;;
    I4) bash "$L" block-model gpt-4o-mini > /dev/null; what="talon.config.yaml blocks gpt-4o-mini, but the running Talon was not restarted (configured != active)"; fix="live.sh unblock-model gpt-4o-mini (or restart to activate, if intended)" ;;
    I5) k="talon_uc_$(openssl rand -hex 24)"; printf '%s' "$k" | (cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "${TALON_BIN:-/tmp/claude-1000/release/v1.18.0/verify/install/talon}" secrets set "$uc-talon-key") > /dev/null; bash "$L" restart-talon > /dev/null; what="$uc: its Talon key was replaced in the vault; the n8n credential is now stale (401)"; fix="restore the registered key: live.sh restore-key $uc" ;;
    I6) (cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "${TALON_BIN:-/tmp/claude-1000/release/v1.18.0/verify/install/talon}" agents disable "$uc") > /dev/null 2>&1; what="$uc: disabled with talon agents disable"; fix="talon agents enable $uc" ;;
    I7) (cd "$LIVE_DIR" && kill "$(cat talon.pid)" 2>/dev/null; rm -f talon.pid); what="the Talon gateway process is stopped; the Console still runs"; fix="live.sh restart-talon" ;;
  esac
  traffic start "$pii"
  t="$(date -u +%FT%TZ)"
  printf '{"incident":"%s","use_case":"%s","injected":"%s","what":"%s","recover":"%s"}\n' "$id" "$uc" "$t" "$what" "$fix" | tee -a "$P/answer-key.jsonl" > "$P/current.json"
  chmod 600 "$P"/*
  echo "Incident injected at $t. Investigate from the Console Overview (and the CLI if you need it); note the time when you know the affected use case, the cause, and the evidence. Then: live.sh incident reveal"
  ;;
reveal) [ -f "$P/current.json" ] || { echo "no active incident"; exit 1; }; echo "Answer: $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["incident"], "|", d["what"], "| recover:", d["recover"])' "$P/current.json")" ;;
recover)
  [ -f "$P/current.json" ] || { echo "no active incident"; exit 1; }
  id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["incident"])' "$P/current.json")"; uc="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["use_case"])' "$P/current.json")"
  traffic stop
  case "$id" in
    I1) bash "$L" budget-set "$uc" 1 ;;
    I3) sed -i -e '/^    openai:/,/^      region:/ s|base_url: "http://127.0.0.1:9"|base_url: "https://api.openai.com"|' "$LIVE_DIR/install/talon.config.yaml"; bash "$L" restart-talon ;;
    I4) bash "$L" unblock-model gpt-4o-mini ;;
    I5) bash "$L" restore-key "$uc" ;;
    I6) (cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "${TALON_BIN:-/tmp/claude-1000/release/v1.18.0/verify/install/talon}" agents enable "$uc") ;;
    I7) bash "$L" restart-talon ;;
  esac
  mv "$P/current.json" "$P/done-$id.json"; echo "recovered $id; verify with: live.sh status (and one request per use case: live.sh smoke runs three each, or wait for traffic)"
  ;;
*) sed -n '2,8p' "$0"; exit 2 ;;
esac
