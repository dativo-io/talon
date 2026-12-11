#!/usr/bin/env bash
# Opt-in live fleet experiment harness (never run by CI). One dedicated Talon installation in
# $LIVE_DIR (default ~/talon-n8n-live); it never touches another installation. PLAYBOOK.md is the
# step-by-step guide.
#
#   live.sh install-talon      download and verify the published Talon v1.18.0 into $LIVE_DIR/bin (no paid request)
#   live.sh prepare            installation, five use cases, budgets, n8n import files (no paid request)
#   live.sh set-openai-key     read the experiment's OpenAI key from your terminal (hidden) into Talon's vault
#   live.sh front-prepare      download and verify Caddy; write the HTTPS front (only /v1/proxy/* and the import files)
#   live.sh up                 start Talon and the Console (127.0.0.1) and, with LIVE_FRONT=1, the HTTPS front
#   live.sh imports | pair     n8n Import-from-URL addresses | a fresh Console pairing code
#   live.sh set-endpoints <workspace-url> <chat-url>   record where the n8n Cloud workflows answer
#   live.sh status             processes, use-case status, spend
#   live.sh smoke|probe|expand|workload|latency|budget|budget-admission|policy|data|fallback   paid stages (gated)
#   live.sh evidence-near <use-case> <HH:MM[:SS]> [minutes]   Talon's records around a time (UTC, today), for an n8n execution
#   live.sh report             results/summary.json and results/SUMMARY.md (no request)
#   live.sh ollama-install|ollama-start|ollama-stop    a real local model for the fallback phase (127.0.0.1)
#   live.sh shots <label> <route=name>...              Console screenshots (Playwright)
#   live.sh incident inject|mark|reveal|recover        blind operator drills (answer key in $LIVE_DIR/private)
#   live.sh adopt              mark an experiment directory created by an earlier version of this harness
#   live.sh pdf-secret         an owner-only secret for the PDF workflow's Header Auth
#   live.sh stop               EMERGENCY STOP: Talon (no further dispatch), Console, front, traffic, Ollama
#   live.sh cleanup            stop, then delete $LIVE_DIR (keys, data)
#
# Paid stages refuse to run unless LIVE_PROVIDER=1 and SPEND_AUTHORIZED_USD (at most 5) are set; the driver then
# checks Talon's own accounting before every paid execution (best-effort stop thresholds, not an invoice ceiling).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; EXP="$(dirname "$HERE")"; REPO="$(cd "$EXP/../.." && pwd)"
LIVE_DIR="${LIVE_DIR:-$HOME/talon-n8n-live}"
TALON_BIN="${TALON_BIN:-$LIVE_DIR/bin/talon}"
TALON_SHA=afb046b4156150416df21f57a983a7539e2de0a8a0fa544934024f70f98553e8
TPORT="${TPORT:-18490}"; UI="${UI_LISTEN:-127.0.0.1:8797}"; CADDY_V=2.11.9; OLLAMA_V=v0.40.21; LOCAL_MODEL=llama3.2:1b
IP="${LIVE_IP:-$(hostname -I | awk '{print $1}')}"; LIVE_NAME="${LIVE_NAME:-${IP//./-}.sslip.io}"
HARD_USD=3.00; HARD_REQUESTS=800; HARD_TOKENS=1500000
INSTALL="$LIVE_DIR/install"
# The experiment directory is identified positively: this harness writes a marker file when it creates the
# directory, and every command that starts, stops or deletes anything requires that marker (the name check is
# only a first guard). An existing harness directory from before the marker can be adopted explicitly.
MARK="$LIVE_DIR/.talon-n8n-live-experiment"
case "$(basename "$LIVE_DIR")" in *n8n-live*) ;; *) echo "LIVE_DIR must be a dedicated directory whose name contains n8n-live (got $LIVE_DIR)"; exit 2;; esac
guard_dir() {
  [ ! -L "$LIVE_DIR" ] || { echo "refused: $LIVE_DIR is a symbolic link"; exit 2; }
  local real home repo; real="$(realpath -m "$LIVE_DIR")"; home="$(realpath -m "$HOME")"; repo="$(realpath -m "$REPO")"
  case "$real" in /|/tmp|/home|"$home"|"$repo"|"$repo"/*) echo "refused: $real is not a dedicated experiment directory"; exit 2;; esac
}
ensure_dir() {  # create the directory (owner-only) with its marker, or accept it only when it carries the marker
  guard_dir
  if [ ! -e "$LIVE_DIR" ]; then (umask 077; mkdir -p "$LIVE_DIR" && printf 'talon-n8n-live-experiment %s %s\n' "$(openssl rand -hex 8)" "$(date -u +%FT%TZ)" > "$MARK"); fi
  require_marked
}
require_marked() {
  guard_dir
  { [ -d "$LIVE_DIR" ] && [ -f "$MARK" ] && [ -O "$LIVE_DIR" ] && [ -O "$MARK" ]; } || { echo "refused: $LIVE_DIR is not an experiment directory created by this harness (no marker owned by you). For a directory from an earlier version: live.sh adopt"; exit 2; }
}
unset TALON_SECRETS_KEY TALON_SIGNING_KEY TALON_ADMIN_KEY TALON_AGENTS_DIR TALON_GATEWAY_CONFIG TALON_DATA_DIR TALON_APPROVER_KEY
talon() { (cd "$INSTALL" && HOME="$LIVE_DIR/home" "$TALON_BIN" "$@"); }
start() { local n="$1"; shift; setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/$n.pid" "$@" > "$LIVE_DIR/$n.log" 2>&1 < /dev/null 3>&- 4>&- 5>&- 6>&- 7>&- 8>&- 9>&- & sleep 0.3; }
# A pid file is trusted only if the process is alive, ours, and runs this experiment: its command line names the
# experiment directory, or it runs the Talon executable from the installation directory. Never signal anything else.
ours() {
  local pid="$1" cmd
  [[ "$pid" =~ ^[0-9]+$ ]] && [ -r "/proc/$pid/cmdline" ] || return 1
  [ "$(stat -c %u "/proc/$pid" 2>/dev/null)" = "$(id -u)" ] || return 1
  cmd="$(tr '\0' ' ' < "/proc/$pid/cmdline")"
  case "$cmd" in *"$LIVE_DIR"*) return 0 ;; esac
  case "$cmd" in *"$TALON_BIN"*) [ "$(readlink "/proc/$pid/cwd" 2>/dev/null)" = "$(realpath -m "$INSTALL")" ] && return 0 ;; esac
  return 1
}
stop_one() {
  local f="$LIVE_DIR/$1.pid" pid
  [ -f "$f" ] || return 0
  pid="$(cat "$f")"
  if ours "$pid"; then kill "$pid" 2>/dev/null || true
  else echo "note: $1.pid ($pid) is not a running process of this experiment; nothing signalled"; fi
  rm -f "$f"
}
code() { curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$@" 2>/dev/null || true; }
UCS="ai-chat-agent:internal-it email-assistant:customer-support pdf-analyzer:finance lead-qualification:sales-operations support-fallback:customer-support"

# The spending gate: authorization present, and Talon's own accounting below every hard limit.
spend_gate() {
  [ "${LIVE_PROVIDER:-}" = 1 ] || { echo "refused: set LIVE_PROVIDER=1 to make paid requests"; exit 3; }
  local auth="${SPEND_AUTHORIZED_USD:-}"
  python3 -c 'import sys; a=float(sys.argv[1]); sys.exit(0 if 0 < a <= 5 else 1)' "${auth:-0}" || { echo "refused: SPEND_AUTHORIZED_USD must be set (0 < amount <= 5)"; exit 3; }
  # The month's period report (report_version 2): every recorded amount, and
  # no model call without a price.
  local month; month="$(talon costs --period month --json 2>/dev/null || true)"
  python3 -c '
import json, sys
try:
    c = json.loads(sys.argv[3]); r = c["current"]["receipt"]
    assert c["report_version"] == 2
    spent = sum(float(v) for v in r["amounts"].values()) + float((r.get("unknown_currency") or {}).get("amount", 0))
    assert not [g for g in r["completeness"] if g["code"] == "unpriced_usage"]
except Exception:
    print("refused: Talon accounting unavailable or incomplete"); sys.exit(5)
hard, auth = float(sys.argv[1]), float(sys.argv[2])
limit = min(hard, auth)
print("spend gate: Talon-estimated %.6f of %.2f (currency as in talon costs)" % (spent, limit))
sys.exit(0 if spent < limit else 4)' "$HARD_USD" "$auth" "$month" || { echo "refused: the spending limit is reached"; exit 4; }
  local tokens; tokens="$(python3 -c 'import json, sys; t = json.loads(sys.argv[1])["current"]["receipt"]["tokens"]; print(int(t["input"]) + int(t["output"]))' "$month" 2>/dev/null || true)"
  [ -n "$tokens" ] || { echo "refused: Talon accounting unavailable or incomplete"; exit 5; }
  [ "${tokens:-0}" -lt "$HARD_TOKENS" ] || { echo "refused: ${tokens} provider-reported tokens this month (limit $HARD_TOKENS)"; exit 4; }
  local n; n="$(talon audit list --limit 100000 2>/dev/null | grep -c 'gw_' || true)"
  [ "$n" -lt "$HARD_REQUESTS" ] || { echo "refused: $n recorded model requests (limit $HARD_REQUESTS)"; exit 4; }
}


restart_talon() {
  stop_one talon; sleep 1
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/talon.pid" "$TALON_BIN" serve --port "$TPORT" --gateway --gateway-config talon.config.yaml >> "$LIVE_DIR/talon.log" 2>&1 < /dev/null &) > /dev/null 2>&1
  for _ in $(seq 1 150); do [ "$(code "http://127.0.0.1:$TPORT/health")" = 200 ] && return 0; sleep 0.2; done
  echo "talon serve did not come back"; tail -5 "$LIVE_DIR/talon.log"; exit 1
}
wait_loaded() { for _ in $(seq 1 30); do talon agents show "$1" --effective 2>&1 | grep -q loaded_matches_file && return 0; sleep 1; done; echo "warning: $1 not reloaded within 30 s"; }
stage() { spend_gate; LIVE_DIR="$LIVE_DIR" TALON_BIN="$TALON_BIN" TPORT="$TPORT" python3 "$HERE/driver.py" "$@"; }
stop_ollama() { stop_one ollama; pkill -u "$(id -u)" -f "$LIVE_DIR/ollama/bin/ollama serve" 2>/dev/null || true; pkill -u "$(id -u)" -f "$LIVE_DIR/ollama/lib/ollama" 2>/dev/null || true; }
stop_all() { [ -d "$LIVE_DIR" ] && touch "$LIVE_DIR/traffic.stop"; for p in caddy console talon; do stop_one "$p"; done; stop_ollama; }
case "${1:-}" in
  install-talon|prepare) ensure_dir ;;
  adopt|status|report|imports|evidence-near|gate|""|help|-h|--help) guard_dir ;;
  *) require_marked ;;
esac
case "${1:-}" in
adopt)
  # Mark a directory created by an earlier version of this harness, after checking it is one.
  [ -d "$LIVE_DIR" ] && [ -O "$LIVE_DIR" ] && [ -f "$LIVE_DIR/keys.txt" ] && [ -f "$INSTALL/talon.config.yaml" ] && [ -d "$LIVE_DIR/private" ] || { echo "refused: $LIVE_DIR does not look like this harness's directory (keys.txt, install/talon.config.yaml, private/)"; exit 2; }
  [ -f "$MARK" ] || (umask 077; printf 'talon-n8n-live-experiment %s %s adopted\n' "$(openssl rand -hex 8)" "$(date -u +%FT%TZ)" > "$MARK")
  chmod 700 "$LIVE_DIR"; echo "adopted $LIVE_DIR as this experiment's directory"
  ;;
install-talon)
  (umask 077; mkdir -p "$LIVE_DIR/bin")
  bash "$REPO/scripts/verify-release.sh" --tag v1.18.0 --skip-images --work-dir "$LIVE_DIR/release" --install "$LIVE_DIR/bin"
  [ "$(sha256sum "$LIVE_DIR/bin/talon" | cut -d' ' -f1)" = "$TALON_SHA" ] || { echo "the installed talon is not the expected v1.18.0 executable"; exit 1; }
  echo "verified Talon v1.18.0 in $LIVE_DIR/bin/talon (sha256 $TALON_SHA); next: live.sh prepare"
  ;;
prepare)
  [ ! -e "$INSTALL" ] || { echo "already prepared ($LIVE_DIR); 'cleanup' first"; exit 1; }
  umask 077
  [ -x "$TALON_BIN" ] || { echo "no Talon executable at $TALON_BIN: run live.sh install-talon first"; exit 1; }
  [ "$(sha256sum "$TALON_BIN" | cut -d' ' -f1)" = "$TALON_SHA" ] || { echo "$TALON_BIN is not the verified v1.18.0 executable"; exit 1; }
  mkdir -p "$INSTALL" "$LIVE_DIR/home"
  (umask 077; printf 'TALON_SECRETS_KEY=%s\nTALON_SIGNING_KEY=%s\nTALON_ADMIN_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > "$INSTALL/talon.env")
  # The released catalogue already prices local-llama (zero-cost, like ollama): use it unchanged.
  git -C "$REPO" show v1.18.0:pricing/models.yaml > "$INSTALL/pricing.yaml"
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
  # n8n Cloud import files: test copies for automation (random webhook paths), the support variant for
  # the local model (Phase G), and the shipped originals for the manual entry points.
  mkdir -p "$LIVE_DIR/import"; T="$(openssl rand -hex 12)"; echo "$T" > "$LIVE_DIR/import-token"
  CAT="$REPO/examples/n8n/catalogue.json"
  mapfile -t WFS < <(python3 -c 'import json,sys; print("\n".join(t["workflow"] for t in json.load(open(sys.argv[1]))["templates"] if t["id"] != "refund-approval"))' "$CAT")
  (cd "$REPO" && python3 tests/n8n/examples_test_copies.py "$REPO" "$LIVE_DIR/import/paths.json" cloud "${WFS[@]}")
  mv "$LIVE_DIR/import/paths.json" "$LIVE_DIR/paths.json"   # webhook paths trigger paid executions: never in the served folder
  python3 - "$LIVE_DIR/import" <<'PY'
import json, sys, os
d = sys.argv[1]; pp = os.path.join(os.path.dirname(d), "paths.json"); wf = json.load(open(os.path.join(d, "support-fallback.cloud.json"))); paths = json.load(open(pp))
wf["name"] = wf["name"].replace("[test copy]", "[local model variant, Phase G]"); wf["id"] = "tlnexsupportloca"
for n in wf["nodes"]:
    if n["type"] == "n8n-nodes-base.webhook": n["parameters"]["path"] += "-local"; n["webhookId"] = n["webhookId"] + "-local"; p = n["parameters"]["path"]
    if n["type"].endswith("lmChatOpenAi"):
        n["parameters"] = {"model": {"__rl": True, "mode": "id", "value": "llama3.2:1b"}, "responsesApiEnabled": False, "options": {}}
        n["credentials"] = {"openAiApi": {"id": "talon-support-fallback-local", "name": "Talon · support-fallback (local model)"}}
paths["support-fallback-local"] = [p]
json.dump(wf, open(os.path.join(d, "support-fallback-local.cloud.json"), "w"), indent=1); json.dump(paths, open(pp, "w"), indent=1)
PY
  for f in "${WFS[@]}"; do cp "$REPO/$f" "$LIVE_DIR/import/original-$(basename "$f")"; done
  echo "prepared $LIVE_DIR: five use cases (keys in $LIVE_DIR/keys.txt, mode 600); next: live.sh set-openai-key"
  ;;
set-openai-key)
  [ -t 0 ] || { echo "run this in your own terminal: it reads the key without echoing it"; exit 2; }
  read -rsp "OpenAI key of the dedicated experiment project (not shown): " k; echo
  [ -n "$k" ] || { echo "empty"; exit 1; }
  printf '%s' "$k" | talon secrets set openai-api-key > /dev/null; unset k
  echo "stored in Talon's vault as openai-api-key (never printed, never written elsewhere)"
  ;;
console-start)
  stop_one console
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/console.pid" "$TALON_BIN" ui serve --listen "$UI" --store-wait 10s --gateway-config talon.config.yaml >> "$LIVE_DIR/console.log" 2>&1 < /dev/null &) > /dev/null 2>&1
  for _ in $(seq 1 50); do grep -qE 'pairing code: [A-Z2-9-]+' "$LIVE_DIR/console.log" && break; sleep 0.2; done
  if grep -qE 'pairing code: [A-Z2-9-]+' "$LIVE_DIR/console.log"; then echo "Console on $UI (from your laptop: ssh -L ${UI##*:}:$UI <user>@<this host>, then http://$UI/; pairing code: live.sh pair)"
  else tail -3 "$LIVE_DIR/console.log"; exit 1; fi
  ;;
up)
  [ -f "$LIVE_DIR/keys.txt" ] || { echo "not prepared"; exit 1; }
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/talon.pid" "$TALON_BIN" serve --port "$TPORT" --gateway --gateway-config talon.config.yaml >> "$LIVE_DIR/talon.log" 2>&1 < /dev/null &) > /dev/null 2>&1
  for _ in $(seq 1 100); do [ "$(code "http://127.0.0.1:$TPORT/health")" = 200 ] && break; sleep 0.2; done
  [ "$(code "http://127.0.0.1:$TPORT/health")" = 200 ] || { tail -5 "$LIVE_DIR/talon.log"; echo "talon serve did not start"; exit 1; }
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" setsid sh -c 'echo $$ > "$0"; exec "$@"' "$LIVE_DIR/console.pid" "$TALON_BIN" ui serve --listen "$UI" --store-wait 10s --gateway-config talon.config.yaml >> "$LIVE_DIR/console.log" 2>&1 < /dev/null &) > /dev/null 2>&1
  sleep 2
  if [ "${LIVE_FRONT:-}" = 1 ]; then
    getcap "$LIVE_DIR/bin/caddy" 2>/dev/null | grep -q cap_net_bind_service || { echo "front: in your own terminal: sudo setcap cap_net_bind_service=+ep $LIVE_DIR/bin/caddy"; exit 1; }
    start caddy "$LIVE_DIR/bin/caddy" run --config "$LIVE_DIR/Caddyfile" --adapter caddyfile
    for _ in $(seq 1 90); do [ "$(code "https://$LIVE_NAME/v1/proxy/openai/v1/models" -H "Authorization: Bearer $(awk 'NR==1{print $2}' "$LIVE_DIR/keys.txt")")" = 200 ] && break; sleep 2; done
    echo "front: https://$LIVE_NAME/v1/proxy/openai/v1/models -> $(code "https://$LIVE_NAME/v1/proxy/openai/v1/models" -H "Authorization: Bearer $(awk 'NR==1{print $2}' "$LIVE_DIR/keys.txt")"); /v1/secrets -> $(code "https://$LIVE_NAME/v1/secrets"); / -> $(code "https://$LIVE_NAME/")"
    echo "Import from URL (n8n Cloud), one per line:"
    for f in "$LIVE_DIR"/import/*.json; do [ "$(basename "$f")" = paths.json ] || echo "  https://$LIVE_NAME/import-$(cat "$LIVE_DIR/import-token")/$(basename "$f")"; done
  fi
  echo "Talon on 127.0.0.1:$TPORT; Console on $UI. From your laptop: ssh -L ${UI##*:}:$UI <user>@<this host>, open http://$UI/, pairing code: live.sh pair"
  ;;
status)
  for p in talon console caddy; do printf '%-8s %s\n' "$p" "$( [ -f "$LIVE_DIR/$p.pid" ] && kill -0 "$(cat "$LIVE_DIR/$p.pid")" 2>/dev/null && echo running || echo stopped)"; done
  for pair in $UCS; do talon agents show "${pair%%:*}" 2>&1 | sed -n '1p;4p'; done
  talon costs 2>&1 | sed -n '1,12p'
  ;;
stop)
  stop_all
  echo "stopped: Talon, Console, front, background traffic and Ollama; this installation dispatches no further model request. Next: revoke the experiment key in the provider console; in n8n, unpublish the workflows (their public webhooks still start executions) and delete the Talon credentials."
  ;;
cleanup)
  stop_all
  require_marked; rm -rf -- "${LIVE_DIR:?}"
  echo "removed $LIVE_DIR. Outside this host: close port 443 (sudo ufw delete allow 443/tcp), delete the n8n workflows and the Talon credentials in n8n, revoke the provider key."
  ;;
front-prepare)
  [ -f "$LIVE_DIR/keys.txt" ] || { echo "not prepared"; exit 1; }
  mkdir -p "$LIVE_DIR/bin" "$LIVE_DIR/dl"; base="https://github.com/caddyserver/caddy/releases/download/v$CADDY_V"
  curl -fsSL -o "$LIVE_DIR/dl/caddy.tar.gz" "$base/caddy_${CADDY_V}_linux_amd64.tar.gz"; curl -fsSL -o "$LIVE_DIR/dl/caddy.sums" "$base/caddy_${CADDY_V}_checksums.txt"
  want="$(awk -v f="caddy_${CADDY_V}_linux_amd64.tar.gz" '$2 == f {print $1}' "$LIVE_DIR/dl/caddy.sums")"
  [ -n "$want" ] && [ "$(sha512sum "$LIVE_DIR/dl/caddy.tar.gz" | cut -d' ' -f1)" = "$want" ] || { echo "Caddy does not match its published sha512"; exit 1; }
  tar -xzf "$LIVE_DIR/dl/caddy.tar.gz" -C "$LIVE_DIR/bin" caddy
  cat > "$LIVE_DIR/Caddyfile" <<EOF
{
	admin off
	auto_https disable_redirects
	storage file_system {
		root $LIVE_DIR/caddy-data
	}
}
$LIVE_NAME {
	log {
		output file $LIVE_DIR/caddy-access.log
		format json
	}
	handle /v1/proxy/* {
		reverse_proxy 127.0.0.1:$TPORT
	}
	handle_path /import-$(cat "$LIVE_DIR/import-token")/* {
		root * $LIVE_DIR/import
		file_server
	}
	handle {
		respond 404
	}
}
EOF
  "$LIVE_DIR/bin/caddy" validate --config "$LIVE_DIR/Caddyfile" --adapter caddyfile > /dev/null
  echo "front prepared for $LIVE_NAME. In your own terminal: sudo setcap cap_net_bind_service=+ep $LIVE_DIR/bin/caddy && sudo ufw allow 443/tcp; then: LIVE_FRONT=1 live.sh up"
  ;;
set-endpoints)
  ws="${2:?workspace url}"; chat="${3:?chat production url of the chat agent test copy}"
  python3 - "$LIVE_DIR" "$ws" "$chat" <<'PY'
import json, os, sys
d, ws, chat = sys.argv[1:]
pp = d + "/paths.json" if os.path.exists(d + "/paths.json") else d + "/import/paths.json"  # earlier versions kept it in import/
paths = {k: v[0] for k, v in json.load(open(pp)).items() if v}
json.dump({"workspace": ws.rstrip("/"), "chat_url": chat, "paths": paths}, open(d + "/endpoints.json", "w"), indent=1)
print("endpoints recorded:", ", ".join(sorted(paths)), "+ chat")
PY
  chmod 600 "$LIVE_DIR/endpoints.json"
  # Setup is over: stop serving the import files (the front's import route now answers 404).
  [ -d "$LIVE_DIR/import" ] && [ -f "$MARK" ] && rm -rf -- "$LIVE_DIR/import" && echo "import files removed: the temporary import route now answers 404"
  ;;
smoke|probe|expand|budget|budget-admission|policy|data|fallback) stage "$1" ;;
evidence-near)
  uc="${2:?use case}"; at="${3:?time HH:MM[:SS], UTC}"; win="${4:-2}"
  talon audit list --agent "$uc" --json --limit 2000 | python3 -c '
import json, sys, datetime as dt
at, win = sys.argv[1], float(sys.argv[2]); day = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
t = dt.datetime.fromisoformat(day + "T" + (at if at.count(":") == 2 else at + ":00") + "+00:00")
rows = [r for r in json.load(sys.stdin) if abs((dt.datetime.fromisoformat(r["timestamp"][:19] + "+00:00") - t).total_seconds()) <= win * 60]
print("Talon records within %s min of %s UTC (a time window: candidates, not an exact link to an n8n execution):" % (win, at))
for r in sorted(rows, key=lambda r: r["timestamp"]):
    o = r.get("outcome") or {}
    print("  %s  %-15s %-24s %-7s %-14s %-9s %-12s cost %.6f  session %s" % (r["timestamp"][11:19], r["id"], r["invocation_type"], o.get("decision", ""), o.get("dispatch", ""), o.get("downstream", ""), r.get("model_used") or "-", r.get("cost") or 0, r["session_id"]))
if not rows: print("  none")' "$at" "$win"
  ;;
report) LIVE_DIR="$LIVE_DIR" TALON_BIN="$TALON_BIN" python3 "$HERE/driver.py" report ;;
workload) stage workload --minutes "${2:-10}" ;;
latency)
  [ -t 0 ] || { echo "run in your own terminal (hidden prompt)"; exit 2; }
  read -rsp "OpenAI key for the direct baseline (same experiment project; not stored): " DIRECT_OPENAI_KEY; echo; export DIRECT_OPENAI_KEY
  TPORT="$TPORT" stage latency; unset DIRECT_OPENAI_KEY
  ;;
budget-set)
  uc="${2:?use case}"; d="${3:?daily}"; f="$INSTALL/agents/$uc/agent.talon.yaml"
  sed -i -e "s|^    daily: .*|    daily: $d|" "$f"; wait_loaded "$uc"; echo "$uc daily budget: $d"
  ;;
export-checksums)
  (cd "$REPO" && python3 -c 'import json; print("\n".join(t["workflow"] for t in json.load(open("examples/n8n/catalogue.json"))["templates"]))' | xargs -d '\n' sha256sum)
  ;;
block-model|unblock-model)
  m="${2:?model}"; f="$INSTALL/talon.config.yaml"
  python3 - "$f" "$m" "$1" <<'PY'
import re, sys
f, m, op = sys.argv[1:]; s = open(f).read()
line = re.search(r'^(\s*blocked_models: )\[(.*)\](.*)$', s, re.M)
items = [x.strip().strip('"') for x in line.group(2).split(",") if x.strip()]
items = (items + [m]) if op == "block-model" and m not in items else [x for x in items if x != m]
s = s[:line.start()] + line.group(1) + "[" + ", ".join('"%s"' % x for x in items) + "]" + line.group(3) + s[line.end():]
open(f, "w").write(s); print("blocked_models in talon.config.yaml:", items, "(not active until restart-talon)")
PY
  ;;
restart-talon) t0=$(date +%s.%N); restart_talon; echo "restarted in $(python3 -c "import time; print(round(time.time()-$t0,2))") s" ;;
ollama-install)
  mkdir -p "$LIVE_DIR/ollama"; cd "$LIVE_DIR/ollama"; base="https://github.com/ollama/ollama/releases/download/$OLLAMA_V"
  [ -f ollama-linux-amd64.tar.zst ] || curl -fL -o ollama-linux-amd64.tar.zst "$base/ollama-linux-amd64.tar.zst"
  curl -fsSL -o sha256sum.txt "$base/sha256sum.txt"
  # The published file lists "./ollama-linux-amd64.tar.zst".
  want="$(awk '$2 == "./ollama-linux-amd64.tar.zst" || $2 == "ollama-linux-amd64.tar.zst" {print $1}' sha256sum.txt)"
  [ -n "$want" ] && [ "$(sha256sum ollama-linux-amd64.tar.zst | cut -d' ' -f1)" = "$want" ] || { echo "Ollama archive does not match its published sha256"; rm -f ollama-linux-amd64.tar.zst; exit 1; }
  echo "Ollama archive verified (sha256 $want)"
  tar --zstd -xf ollama-linux-amd64.tar.zst && rm -f ollama-linux-amd64.tar.zst
  echo "Ollama $OLLAMA_V unpacked in $LIVE_DIR/ollama (user files only); next: live.sh ollama-start"
  ;;
ollama-start)
  [ -x "$LIVE_DIR/ollama/bin/ollama" ] || { echo "run ollama-install first"; exit 1; }
  # Start only when nothing answers yet: a second "ollama serve" fails to bind, exits, and must not
  # overwrite the pid file of the one that runs.
  if [ "$(code http://127.0.0.1:11434/api/version)" != 200 ]; then
    OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS="$LIVE_DIR/ollama/models" start ollama "$LIVE_DIR/ollama/bin/ollama" serve
    for _ in $(seq 1 60); do [ "$(code http://127.0.0.1:11434/api/version)" = 200 ] && break; sleep 1; done
  fi
  OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS="$LIVE_DIR/ollama/models" "$LIVE_DIR/ollama/bin/ollama" pull "$LOCAL_MODEL" > "$LIVE_DIR/ollama-pull.log" 2>&1 || { tail -3 "$LIVE_DIR/ollama-pull.log"; exit 1; }
  sed -i -e '/^    local-llama:/,/^      fallback:/ s/^      enabled: false/      enabled: true/' "$INSTALL/talon.config.yaml"
  grep -q '^  allowed_providers:' "$INSTALL/agents/support-fallback/agent.talon.yaml" || sed -i -e 's/^policies:$/policies:\n  allowed_providers: ["local-llama", "openai"]/' "$INSTALL/agents/support-fallback/agent.talon.yaml"
  restart_talon
  echo "Ollama on 127.0.0.1:11434 with $LOCAL_MODEL; local-llama enabled; support-fallback may use local-llama and openai"
  ;;
ollama-stop)
  stop_ollama
  for _ in $(seq 1 20); do [ "$(code http://127.0.0.1:11434/api/version)" != 200 ] && break; sleep 0.5; done
  [ "$(code http://127.0.0.1:11434/api/version)" != 200 ] || { echo "Ollama still answers on 127.0.0.1:11434"; exit 1; }
  echo "Ollama stopped: 127.0.0.1:11434 no longer answers (the local provider is unavailable)"
  ;;
forbid-cloud) sed -i -e 's/^  allowed_providers: \["local-llama", "openai"\]/  allowed_providers: ["local-llama"]/' "$INSTALL/agents/support-fallback/agent.talon.yaml"; wait_loaded support-fallback; echo "support-fallback may use local-llama only" ;;
allow-cloud) sed -i -e 's/^  allowed_providers: \["local-llama"\]/  allowed_providers: ["local-llama", "openai"]/' "$INSTALL/agents/support-fallback/agent.talon.yaml"; wait_loaded support-fallback; echo "support-fallback may use local-llama and openai" ;;
imports)
  [ -d "$LIVE_DIR/import" ] || { echo "the import files were removed after set-endpoints (setup is over)"; exit 0; }
  T="$(cat "$LIVE_DIR/import-token")"
  for f in "$LIVE_DIR"/import/*.json; do [ "$(basename "$f")" = paths.json ] || echo "https://$LIVE_NAME/import-$T/$(basename "$f")"; done
  ;;
pair)
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" "$TALON_BIN" ui pair --pid-file "$INSTALL/.talon/console.pid" > /dev/null 2>&1 || true); sleep 1
  grep -oE 'Talon console pairing code: [A-Z2-9-]+' "$LIVE_DIR/console.log" | tail -n1 | cut -d' ' -f5 | sed 's/^/fresh pairing code (single use, valid 10 minutes): /'
  ;;
shots)
  # CONSOLE_PIDFILE / CONSOLE_LOG (with UI_LISTEN) select another Console process on the same installation.
  label="${2:?label}"; shift 2; cpid="${CONSOLE_PIDFILE:-$INSTALL/.talon/console.pid}"; clog="${CONSOLE_LOG:-$LIVE_DIR/console.log}"
  (cd "$INSTALL" && HOME="$LIVE_DIR/home" "$TALON_BIN" ui pair --pid-file "$cpid" > /dev/null 2>&1 || true); sleep 1
  codev="$(grep -oE 'pairing code: [A-Z2-9]{5}(-[A-Z2-9]{5}){3}' "$clog" | tail -n1 | cut -d' ' -f3 || true)"
  [ -n "$codev" ] || { echo "no Console pairing code: is the Console running? (live.sh console-start)"; exit 1; }
  NODE="$(command -v node || true)"; [ -n "$NODE" ] || { echo "screenshots need Node.js 18+ and Playwright: (cd $REPO/tests/browser && npm ci && npx playwright install chromium)"; exit 1; }
  PLAYWRIGHT_BROWSERS_PATH="$HOME/.cache/ms-playwright" "$NODE" "$HERE/capture.js" console "http://$UI" "$codev" "$EXP/screenshots" "$label-" "$@"
  ;;
incident) shift; LIVE_DIR="$LIVE_DIR" TALON_BIN="$TALON_BIN" bash "$HERE/incidents.sh" "$@" ;;
traffic-loop) spend_gate; LIVE_DIR="$LIVE_DIR" TALON_BIN="$TALON_BIN" TPORT="$TPORT" python3 "$HERE/driver.py" traffic "${2:-}" ;;
stop-talon) stop_one talon; echo "Talon gateway stopped" ;;
pdf-secret)
  (umask 077; openssl rand -hex 16 > "$LIVE_DIR/pdf-secret"); echo "PDF webhook secret written to $LIVE_DIR/pdf-secret (owner-only); paste it into n8n's Header Auth credential (read it with: cat $LIVE_DIR/pdf-secret)"
  ;;
restore-key)
  uc="${2:?use case}"; k="$(awk -v u="$uc" '$1 == u {print $2}' "$LIVE_DIR/keys.txt")"
  printf '%s' "$k" | talon secrets set "$uc-talon-key" > /dev/null; restart_talon; echo "$uc: registered key restored"
  ;;
gate)
  spend_gate; echo "gate open"
  ;;
*) sed -n '2,26p' "$0"; exit 2 ;;
esac
