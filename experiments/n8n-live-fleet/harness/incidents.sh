#!/usr/bin/env bash
# Blind operator drills. The operator sees only "incident injected at <time>"; what was done is
# written to $LIVE_DIR/private/answer-key.jsonl (mode 600) and printed by `reveal` after the
# diagnosis. Background traffic (one execution per minute, round robin) makes symptoms visible.
# One command at a time: inject refuses unless every use case is Working; reveal refuses until the
# operator recorded a diagnosis in their own words and DRILL_MIN_SECONDS (default 300: the traffic
# reaches each use case about every five minutes) have passed; recover refuses until the answer was
# revealed. Each injection is a numbered round; a scenario put back with `requeue` is marked repeat.
#   incidents.sh inject [--anyway]
#   incidents.sh mark noticed|use-case|cause|evidence|wrong|action|pages|commands ["what"]   (time since injection is recorded)
#   incidents.sh reveal [--give-up]
#   incidents.sh recover
#   incidents.sh verify                 after recover and a probe: all five Working? (recorded as verified recovery)
#   incidents.sh requeue I1 [I4 …]      put revealed scenarios back, shuffled into the queue (reported as repeats)
#   incidents.sh report                 when every queued round is done: results/incident-drills.json and INCIDENTS.md
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; LIVE_DIR="${LIVE_DIR:-$HOME/talon-n8n-live}"; P="$LIVE_DIR/private"
L="$HERE/live.sh"; RES="$(dirname "$HERE")/results"; mkdir -p "$P"; chmod 700 "$P"
UCS=(ai-chat-agent email-assistant pdf-analyzer lead-qualification support-fallback)
TB="${TALON_BIN:-$LIVE_DIR/bin/talon}"; MIN="${DRILL_MIN_SECONDS:-300}"
since() { python3 -c 'import json,sys,datetime; c=json.load(open(sys.argv[1])); print(int((datetime.datetime.now(datetime.timezone.utc)-datetime.datetime.fromisoformat(c["injected"].replace("Z","+00:00"))).total_seconds()))' "$1"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$1" "$2"; }
has_mark() { [ -f "$P/marks.jsonl" ] && python3 -c '
import json,sys
sys.exit(0 if any(str(m.get("round")) == sys.argv[2] and m["mark"] == sys.argv[3] for m in map(json.loads, open(sys.argv[1]))) else 1)' "$P/marks.jsonl" "$1" "$2"; }
add_mark() { python3 -c '
import json,sys,datetime
c = json.load(open(sys.argv[1])); now = datetime.datetime.now(datetime.timezone.utc)
s = int((now - datetime.datetime.fromisoformat(c["injected"].replace("Z", "+00:00"))).total_seconds())
print(json.dumps({"round": c.get("round"), "incident": c["incident"], "mark": sys.argv[2], "at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "seconds_after_injection": s, "note": sys.argv[3]}))
print("noted %s at +%dm%02ds after injection" % (sys.argv[2], s // 60, s % 60), file=sys.stderr)' "$1" "$2" "${3:-}" >> "$P/marks.jsonl"; chmod 600 "$P/marks.jsonl"; }
statuses() { for u in "${UCS[@]}"; do st="$(cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "$TB" agents show "$u" 2>/dev/null | sed -nE 's/^  Status +//p' | head -n1)"; [ "$st" = Working ] || echo "  $u: ${st:-unknown}"; done; }
traffic() { # traffic start [pii-use-case] | stop
  if [ "$1" = start ]; then rm -f "$LIVE_DIR/traffic.stop"; setsid nohup bash "$L" traffic-loop "${2:-}" > "$LIVE_DIR/traffic.log" 2>&1 < /dev/null 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- &
  else touch "$LIVE_DIR/traffic.stop"; fi
}
case "${1:-}" in
inject)
  # The background traffic is paid: the operator's explicit authorization is required, as for every paid stage.
  [ "${LIVE_PROVIDER:-}" = 1 ] && [ -n "${SPEND_AUTHORIZED_USD:-}" ] || { echo "refused: the drills send paid background traffic; set LIVE_PROVIDER=1 and SPEND_AUTHORIZED_USD first"; exit 3; }
  [ ! -f "$P/current.json" ] || { echo "an incident is active: run 'incident reveal' and 'incident recover' first"; exit 1; }
  if [ "${2:-}" != --anyway ]; then
    bad="$(statuses)"
    [ -z "$bad" ] || { printf 'refused: start each drill from a healthy fleet; not Working:\n%s\nrun: bash %s probe   (one request per use case), then inject again\n' "$bad" "$L"; exit 1; }
  fi
  [ -f "$P/order" ] || shuf -e I1 I2 I3 I4 I5 I6 I7 > "$P/order"
  id="$(head -n1 "$P/order")"; [ -n "$id" ] || { echo "no incident left in the queue; when done: incident report"; exit 0; }
  uc="${UCS[$((RANDOM % 5))]}"; pii=""
  case "$id" in
    I1) bash "$L" budget-set "$uc" 0.000001 > /dev/null; what="$uc: daily budget lowered below one request (admission denies)"; fix="live.sh budget-set $uc 1" ;;
    I2) pii="$uc"; what="$uc: repeated requests with detected personal data (elevated policy denials)"; fix="none needed beyond stopping the traffic" ;;
    I3) sed -i -e '/^    openai:/,/^      region:/ s|base_url: "https://api.openai.com"|base_url: "http://127.0.0.1:9"|' "$LIVE_DIR/install/talon.config.yaml"; bash "$L" restart-talon > /dev/null; what="the OpenAI provider is unreachable (all OpenAI requests fail at the provider)"; fix="restore base_url https://api.openai.com in talon.config.yaml, live.sh restart-talon" ;;
    I4) bash "$L" block-model gpt-4o-mini > /dev/null; what="talon.config.yaml blocks gpt-4o-mini, but the running Talon was not restarted (configured != active)"; fix="live.sh unblock-model gpt-4o-mini (or restart to activate, if intended)" ;;
    I5) k="talon_uc_$(openssl rand -hex 24)"; printf '%s' "$k" | (cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "$TB" secrets set "$uc-talon-key") > /dev/null; bash "$L" restart-talon > /dev/null; what="$uc: its Talon key was replaced in the vault; the n8n credential is now stale (401)"; fix="restore the registered key: live.sh restore-key $uc" ;;
    I6) (cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "$TB" agents disable "$uc") > /dev/null 2>&1; what="$uc: disabled with talon agents disable"; fix="talon agents enable $uc" ;;
    I7) bash "$L" stop-talon > /dev/null; what="the Talon gateway process is stopped; the Console still runs"; fix="live.sh restart-talon" ;;
  esac
  sed -i 1d "$P/order"   # consumed only once the injection itself succeeded
  traffic start "$pii"
  t="$(date -u +%FT%TZ)"; round=$(( $( [ -f "$P/answer-key.jsonl" ] && wc -l < "$P/answer-key.jsonl" || echo 0) + 1 ))
  repeat=false; grep -qx "$id" "$P/repeats" 2>/dev/null && repeat=true
  printf '{"round":%d,"incident":"%s","use_case":"%s","injected":"%s","repeat":%s,"what":"%s","recover":"%s"}\n' "$round" "$id" "$uc" "$t" "$repeat" "$what" "$fix" | tee -a "$P/answer-key.jsonl" > "$P/current.json"
  chmod 600 "$P"/*
  echo "Round $round: incident injected at $t. Investigate from the Console Overview (the CLI is allowed). Record what you learn; the time is taken for you:"
  echo "  bash $L incident mark noticed                     # you see that something is wrong"
  echo "  bash $L incident mark use-case \"<which>\"          # you know which use case(s)"
  echo "  bash $L incident mark cause \"<why>\"               # you know why (required before reveal)"
  echo "  bash $L incident mark evidence \"<where>\"          # the page, record or command that proves it"
  echo "  bash $L incident mark wrong \"<what you thought>\"  # a diagnosis you later found wrong"
  echo "  bash $L incident mark action \"<what you would do>\" # the corrective action"
  echo "  bash $L incident mark pages <number>              # Console pages visited"
  echo "  bash $L incident mark commands \"<cmd; cmd>\"       # CLI commands used"
  echo "Then, on its own and at least $((MIN / 60)) minutes after injection: bash $L incident reveal"
  ;;
mark)
  [ -f "$P/current.json" ] || { echo "no active incident"; exit 1; }
  case "${2:-}" in noticed|use-case|cause|evidence|wrong|action|pages|commands) ;; *) sed -n '10p' "$0"; exit 2 ;; esac
  case "${3:-}" in *"<"*">"*) echo "refused: replace the <...> placeholder with what you actually found"; exit 2 ;; esac
  case "$2" in use-case|cause|wrong|action|commands) [ -n "${3:-}" ] || { echo "refused: say it in your own words"; exit 2; } ;; esac
  case "$2" in pages) [[ "${3:-}" =~ ^[0-9]+$ ]] || { echo "refused: pages takes a number"; exit 2; } ;; esac
  add_mark "$P/current.json" "$2" "${3:-}"
  ;;
reveal)
  [ -f "$P/current.json" ] || { echo "no active incident"; exit 1; }
  round="$(field "$P/current.json" round)"
  if [ "${2:-}" = --give-up ]; then add_mark "$P/current.json" give-up ""
  elif [ "$(since "$P/current.json")" -lt "$MIN" ]; then echo "refused: investigate first; reveal opens $((MIN / 60)) minutes after injection ($(since "$P/current.json") s so far). Record what you find with: incident mark"; exit 1
  elif ! has_mark "$round" cause; then echo "refused: record your diagnosis first:  bash $L incident mark cause \"<what you think happened>\"   (or: incident reveal --give-up)"; exit 1; fi
  touch "$P/revealed-$round"; chmod 600 "$P/revealed-$round"; add_mark "$P/current.json" revealed ""
  echo "Answer (round $round): $(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["incident"], "|", d["what"], "| recover:", d["recover"])' "$P/current.json")"
  echo "Write pages, commands, wrong turns and anything confusing in OPERATOR_NOTES.md section H, then: bash $L incident recover"
  ;;
recover)
  [ -f "$P/current.json" ] || { echo "no active incident"; exit 1; }
  id="$(field "$P/current.json" incident)"; uc="$(field "$P/current.json" use_case)"; round="$(field "$P/current.json" round)"
  [ -f "$P/revealed-$round" ] || { echo "refused: reveal the answer first (bash $L incident reveal), so the investigation is not skipped"; exit 1; }
  traffic stop
  case "$id" in
    I1) bash "$L" budget-set "$uc" 1 ;;
    I3) sed -i -e '/^    openai:/,/^      region:/ s|base_url: "http://127.0.0.1:9"|base_url: "https://api.openai.com"|' "$LIVE_DIR/install/talon.config.yaml"; bash "$L" restart-talon ;;
    I4) bash "$L" unblock-model gpt-4o-mini ;;
    I5) bash "$L" restore-key "$uc" ;;
    I6) (cd "$LIVE_DIR/install" && HOME="$LIVE_DIR/home" "$TB" agents enable "$uc") ;;
    I7) bash "$L" restart-talon ;;
  esac
  cp "$P/current.json" "$P/last.json"; mv "$P/current.json" "$P/done-$round.json"; chmod 600 "$P"/*
  echo "recovered round $round; next: bash $L probe && bash $L incident verify   (all five Working = verified recovery)"
  ;;
verify)
  [ -f "$P/last.json" ] || { echo "nothing recovered yet"; exit 1; }
  bad="$(statuses)"
  if [ -z "$bad" ]; then add_mark "$P/last.json" recovered "all five Working"; echo "verified: all five use cases Working"
  else add_mark "$P/last.json" not-recovered "$(echo "$bad" | tr '\n' ';')"; printf 'not recovered yet:\n%s\n(run bash %s probe, then verify again)\n' "$bad" "$L"; exit 1; fi
  ;;
requeue)
  shift; [ "$#" -gt 0 ] || { echo "usage: incident requeue I1 [I4 …]"; exit 2; }
  for id in "$@"; do case "$id" in I[1-7]) echo "$id" >> "$P/order"; echo "$id" >> "$P/repeats" ;; *) echo "unknown incident $id"; exit 2 ;; esac; done
  shuf "$P/order" -o "$P/order"   # mixed in with the rest: the operator cannot tell which round is a repeat
  chmod 600 "$P"/*; echo "queued again and shuffled into the remaining rounds (reported as repeats): $*"
  ;;
report)
  [ ! -f "$P/current.json" ] || { echo "an incident is active"; exit 1; }
  [ ! -s "$P/order" ] || { echo "refused: $(wc -l < "$P/order") round(s) still queued; the answers stay private until every round is done"; exit 1; }
  python3 "$HERE/incident_report.py" "$P" "$RES"
  ;;
*) sed -n '2,15p' "$0"; exit 2 ;;
esac
