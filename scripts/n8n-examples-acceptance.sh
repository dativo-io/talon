#!/usr/bin/env bash
# The five n8n example workflows on ONE Talon installation: the "five n8n AI
# workflows, one company AI policy, one operating view" demonstration.
#
#   examples/n8n-ai-chat-agent         Governed AI chat agent
#   examples/n8n-email-assistant       Secure AI email assistant (reply drafts)
#   examples/n8n-document-processing   Governed AI PDF analyzer (pdf-analyzer.workflow.json)
#   examples/n8n-lead-qualification    AI lead qualification
#   examples/n8n-provider-fallback     Resilient AI customer support (provider fallback)
#
# Each workflow file is imported into one real n8n of the pinned release with
# its own Talon use case, key and budget, under one company policy. The model
# providers are local stand-ins that count what reaches them (no paid request).
#
#   N8N_BIN                n8n executable of the pinned release (required)
#   TALON_BIN              talon executable (default: bin/talon, then PATH)
#   TALON_EXPECT_VERSION   a published release under test: TALON_BIN must
#                          report exactly this version. This script never
#                          builds Talon.
#
# Triggers: the chat agent is driven through its own public chat endpoint and
# the PDF analyzer through its own authenticated webhook. The email assistant,
# the lead form and the support ticket start from a Manual Trigger or a Form
# Trigger, which only a person can start; for those, the test copy replaces
# the trigger and its sample-input node by a webhook that delivers the same
# fields. Every other node runs unchanged.
#
# Timings are printed, never asserted.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINNED_N8N="$(sed -n 's/^PINNED_N8N="\(.*\)"$/\1/p' "$REPO_ROOT/scripts/n8n-refund-live.sh")"
N8N_BIN="${N8N_BIN:?set N8N_BIN to the n8n executable of release $PINNED_N8N}"
TALON_BIN="${TALON_BIN:-}"
if [ -z "$TALON_BIN" ]; then
  if [ -x "$REPO_ROOT/bin/talon" ]; then TALON_BIN="$REPO_ROOT/bin/talon"; else TALON_BIN="$(command -v talon || true)"; fi
fi
if [ ! -f "$TALON_BIN" ] || [ ! -x "$TALON_BIN" ]; then echo "n8n-examples-acceptance: TALON_BIN '$TALON_BIN' is not an executable" >&2; exit 2; fi
for tool in python3 curl openssl; do command -v "$tool" >/dev/null 2>&1 || { echo "n8n-examples-acceptance: $tool is required" >&2; exit 2; }; done
version_line="$("$TALON_BIN" version | sed -n 1p)"
EXPECT_VERSION="${TALON_EXPECT_VERSION:-}"; EXPECT_VERSION="${EXPECT_VERSION#v}"
if [ -n "$EXPECT_VERSION" ] && [ "$version_line" != "Talon $EXPECT_VERSION" ]; then
  echo "FAIL n8n-examples-acceptance: the Talon under test reports '$version_line', not 'Talon $EXPECT_VERSION'" >&2; exit 1
fi
MOCK_PY="${MOCK_PY:-$REPO_ROOT/tests/n8n/mock_openai.py}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/n8n-examples.XXXXXX")"
PROVIDER_PORT="${PROVIDER_PORT:-19431}"; BACKUP_PORT="${BACKUP_PORT:-19432}"
TALON_PORT="${TALON_PORT:-19434}"; N8N_PORT="${N8N_PORT:-19435}"
TALON_URL="http://127.0.0.1:${TALON_PORT}"
N8N_URL="http://127.0.0.1:${N8N_PORT}"
pids=()
failures=0
started="$(date +%s)"

cleanup() {
  code=$?
  for p in "${pids[@]:-}"; do
    if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi
  done
  wait 2>/dev/null || true
  if [ "$code" -ne 0 ] || [ "$failures" -ne 0 ] || [ -n "${KEEP_N8N_EXAMPLES:-}" ]; then
    if [ "$code" -ne 0 ] || [ "$failures" -ne 0 ]; then
      echo "--- n8n log (tail)"; tail -n 30 "$WORK/n8n.log" 2>/dev/null || true
      echo "--- talon log (tail)"; tail -n 15 "$WORK/talon.log" 2>/dev/null || true
    fi
    echo "(kept: $WORK)"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT

check() { # check <description> <got> <want>
  if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (got '$2', want '$3')"; failures=$((failures + 1)); fi
}
wait_http() { # wait_http <url> <seconds>
  local deadline=$(( $(date +%s) + $2 ))
  until curl -fsS -o /dev/null "$1" 2>/dev/null; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "timeout waiting for $1" >&2; return 1; }
    sleep 1
  done
}
lines() { if [ -f "$1" ]; then wc -l < "$1" | tr -d ' '; else echo 0; fi; }

n8n_version="$("$N8N_BIN" --version 2>/dev/null | tail -n1)"
check "n8n is the pinned release" "$n8n_version" "$PINNED_N8N"

# ---- the model providers: a primary and a fallback candidate -------------
start_provider() { # start_provider [model the primary answers with 503]
  python3 "$MOCK_PY" "$PROVIDER_PORT" "$WORK/provider.jsonl" ${1:+"$1"} & provider_pid=$!; pids+=("$provider_pid")
  local deadline=$(( $(date +%s) + 20 ))
  until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROVIDER_PORT}/health")" = 404 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "the provider stand-in did not start" >&2; return 1; }
    sleep 0.2
  done
}
stop_provider() { kill "$provider_pid" 2>/dev/null || true; wait "$provider_pid" 2>/dev/null || true; }
start_provider
python3 "$MOCK_PY" "$BACKUP_PORT" "$WORK/backup.jsonl" & pids+=($!)
provider_calls() { echo "$(lines "$WORK/provider.jsonl")+$(lines "$WORK/backup.jsonl")"; }

# ---- Talon: one installation, one company policy, five use cases ----------
INSTALL="$WORK/install"
mkdir -p "$INSTALL" "$WORK/home"
export HOME="$WORK/home"
unset TALON_DATA_DIR TALON_AGENTS_DIR TALON_GATEWAY_CONFIG TALON_SECRETS_KEY TALON_SIGNING_KEY TALON_ADMIN_KEY TALON_APPROVER_KEY
talon() { (cd "$INSTALL" && "$TALON_BIN" "$@"); }
(umask 077; printf 'TALON_SECRETS_KEY=%s\nTALON_SIGNING_KEY=%s\nTALON_ADMIN_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > "$INSTALL/talon.env")
# The fallback candidates must be priced: Talon refuses to fall back to a
# provider it cannot price under a cost cap. gpt-5.5-pro is priced too, so that
# the company's block is the only reason not to fall back to it.
# The added provider changes the prices, so they get their own revision
# (#583): Talon refuses the shipped revision naming other prices.
{ sed 's/^revision: .*/revision: "n8n-examples-acceptance"/' "$REPO_ROOT/internal/pricing/default_models.yaml"
  printf '  openai-backup:\n    models:\n      gpt-4o-mini:\n        input_per_1m: 0.15\n        output_per_1m: 0.60\n      gpt-5.5-pro:\n        input_per_1m: 60.00\n        output_per_1m: 270.00\n'
} > "$INSTALL/pricing.yaml"
company_policy() { # company_policy <blocked models, YAML list> [fallback model]
  (umask 077; : > "$INSTALL/talon.config.yaml")
  cat > "$INSTALL/talon.config.yaml" <<YAML
# One company policy for every AI use case of this installation.
credentials_file: talon.env
data_dir: .talon
agents_dir: ./agents
serve:
  host: 127.0.0.1
llm:
  pricing_file: $INSTALL/pricing.yaml
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://127.0.0.1:${PROVIDER_PORT}"
      fallback:
        - provider: openai-backup
          model: ${2:-gpt-4o-mini}
    openai-backup:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://127.0.0.1:${BACKUP_PORT}"
  organization_policy:
    defaults:
      pii_action: block
      daily_cost: 50
      monthly_cost: 500
    constraints:            # always bind; no use case can lift them
      forbidden_tools: ["delete_*"]
      blocked_models: $1
YAML
}
company_policy '["gpt-5.5-pro"]'
printf '%s' mock-provider-key | talon secrets set openai-api-key >/dev/null

register() { # register <name> <owner> <description> → the key, once
  local out key
  out="$(talon agents add "$1" --owner "$2" --description "$3" 2>&1)" || { printf '%s\n' "$out" | sed -E 's/talon_uc_[0-9a-f]{48}/[key]/g' >&2; return 1; }
  key="$(printf '%s\n' "$out" | grep -oE 'talon_uc_[0-9a-f]{48}' | head -n1)"
  [ -n "$key" ] || { echo "talon agents add $1 printed no key" >&2; return 1; }
  printf '%s' "$key"
}
budget() { # budget <name> <daily> <monthly>: the use case's own budget, in its own file
  local f="$INSTALL/agents/$1/agent.talon.yaml"
  grep -q '^  cost_limits: {}' "$f" || { echo "$f does not end with the policies block talon agents add writes" >&2; return 1; }
  sed -i.bak -e "s|^  cost_limits: {}.*|  cost_limits:\n    daily: $2\n    monthly: $3|" "$f" && rm -f "$f.bak"
}
USE_CASES="ai-chat-agent email-assistant pdf-analyzer lead-qualification support-fallback"
declare -A KEY
KEY[ai-chat-agent]="$(register ai-chat-agent internal-it "n8n governed AI chat agent")"
KEY[email-assistant]="$(register email-assistant customer-support "n8n AI email assistant (reply drafts)")"
KEY[pdf-analyzer]="$(register pdf-analyzer back-office "n8n AI PDF analyzer")"
KEY[lead-qualification]="$(register lead-qualification sales-operations "n8n AI lead qualification")"
KEY[support-fallback]="$(register support-fallback customer-support "n8n resilient AI customer support")"
for uc in $USE_CASES; do budget "$uc" 5 50; done
check "five registrations issue five different keys" "$(printf '%s\n' "${KEY[@]}" | sort -u | grep -c talon_uc_)" "5"
talon validate >/dev/null

start_talon() {
  (cd "$INSTALL" && exec "$TALON_BIN" serve --port "$TALON_PORT" --gateway --gateway-config talon.config.yaml) >>"$WORK/talon.log" 2>&1 &
  talon_pid=$!; pids+=("$talon_pid")
  wait_http "${TALON_URL}/health" 30
}
restart_talon() { kill "$talon_pid" 2>/dev/null || true; wait "$talon_pid" 2>/dev/null || true; start_talon; }
start_talon
show() { talon agents show "$1" 2>&1; }

# ---- n8n: the five workflow files -----------------------------------------
export N8N_USER_FOLDER="$WORK/n8n" N8N_PORT N8N_LISTEN_ADDRESS=127.0.0.1 N8N_RUNNERS_BROKER_PORT="${N8N_BROKER_PORT:-19436}"
N8N_ENCRYPTION_KEY="$(openssl rand -hex 24)"; export N8N_ENCRYPTION_KEY
export N8N_DIAGNOSTICS_ENABLED=false N8N_VERSION_NOTIFICATIONS_ENABLED=false N8N_PERSONALIZATION_ENABLED=false N8N_HIRING_BANNER_ENABLED=false
export GENERIC_TIMEZONE=UTC N8N_LOG_LEVEL=warn N8N_TEMPLATES_ENABLED=false
mkdir -p "$N8N_USER_FOLDER"
PDF_CALLER="$(openssl rand -hex 16)"
python3 - "$WORK/credentials.json" "$TALON_URL" "$PDF_CALLER" "${KEY[ai-chat-agent]}" "${KEY[email-assistant]}" "${KEY[pdf-analyzer]}" "${KEY[lead-qualification]}" "${KEY[support-fallback]}" <<'PY'
import json, os, sys
out, url, caller, *keys = sys.argv[1:]
ucs = ["ai-chat-agent", "email-assistant", "pdf-analyzer", "lead-qualification", "support-fallback"]
creds = [{"id": "talon-" + uc, "name": "Talon · " + uc, "type": "openAiApi", "data": {"apiKey": k, "url": url + "/v1/proxy/openai/v1"}}
         for uc, k in zip(ucs, keys)]
creds.append({"id": "pdf-webhook-caller", "name": "PDF webhook caller", "type": "httpHeaderAuth", "data": {"name": "X-PDF-Caller", "value": caller}})
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f: json.dump(creds, f)
PY
EXAMPLES=(
  "examples/n8n-ai-chat-agent/ai-chat-agent.workflow.json"
  "examples/n8n-email-assistant/email-assistant.workflow.json"
  "examples/n8n-document-processing/pdf-analyzer.workflow.json"
  "examples/n8n-lead-qualification/lead-qualification.workflow.json"
  "examples/n8n-provider-fallback/provider-fallback.workflow.json"
)
python3 "$REPO_ROOT/tests/n8n/examples_test_copies.py" "$REPO_ROOT" "$WORK/workflows.json" local "${EXAMPLES[@]}"
{
  "$N8N_BIN" import:credentials --input="$WORK/credentials.json"
  "$N8N_BIN" import:workflow --input="$WORK/workflows.json"
  for id in $(python3 -c 'import json,sys; print(" ".join(w["id"] for w in json.load(open(sys.argv[1]))))' "$WORK/workflows.json"); do
    "$N8N_BIN" publish:workflow --id="$id"
  done
} >"$WORK/n8n-import.log" 2>&1
check "the five workflow files import and publish on n8n $n8n_version" "$(grep -ciE 'error|fail' "$WORK/n8n-import.log" || true)" "0"
"$N8N_BIN" start >"$WORK/n8n.log" 2>&1 & pids+=($!)
wait_http "${N8N_URL}/healthz" 180
# Production webhooks are registered a while after n8n reports healthy (503
# while it starts, 404 until the workflow is active). Registered means: the
# PDF analyzer's webhook refuses an unauthenticated call with 403, and the
# chat agent's public chat page is served.
CHAT_ID="$(python3 -c 'import json,sys; w=json.load(open(sys.argv[1])); print([n for n in w["nodes"] if n["type"].endswith("chatTrigger")][0]["webhookId"])' "$REPO_ROOT/${EXAMPLES[0]}")"
deadline=$(( $(date +%s) + 180 ))
until [ "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${N8N_URL}/webhook/talon-pdf-analyzer")" = 403 ] \
   && [ "$(curl -sS -o /dev/null -w '%{http_code}' "${N8N_URL}/webhook/${CHAT_ID}/chat")" = 200 ]; do
  [ "$(date +%s)" -lt "$deadline" ] || { echo "n8n never registered the example webhooks" >&2; exit 1; }
  sleep 1
done
setup_seconds=$(( $(date +%s) - started ))

# ---- drive the workflows ---------------------------------------------------
# call <name> <curl args...> → "<http status> <body>" (body on one line)
call() {
  local out="$WORK/call.$1.out" code; shift
  code="$(curl -sS -o "$out" -w '%{http_code}' --max-time 120 "$@" || echo 000)"
  printf '%s %s' "$code" "$(tr -d '\n' < "$out" 2>/dev/null | cut -c1-400)"
}
chat() { call chat -X POST "${N8N_URL}/webhook/${CHAT_ID}/chat" -H 'Content-Type: application/json' -d "$(python3 -c 'import json,sys; print(json.dumps({"action":"sendMessage","sessionId":"s1","chatInput":sys.argv[1]}))' "$1")"; }
hook() { local path="$1"; shift; call "$path" -X POST "${N8N_URL}/webhook/$path" -H 'Content-Type: application/json' -d "$1"; }
pdf() { call pdf -X POST "${N8N_URL}/webhook/talon-pdf-analyzer" -H "X-PDF-Caller: ${PDF_CALLER}" -F "data=@$1"; }


# The independent ledger: the provider requests each scenario caused, as line
# ranges of the providers' own logs, attributed to the use case that ran.
mark() { P0="$(lines "$WORK/provider.jsonl")"; B0="$(lines "$WORK/backup.jsonl")"; }
attribute() { printf '%s provider %s %s\n%s backup %s %s\n' "$1" "$P0" "$(lines "$WORK/provider.jsonl")" "$1" "$B0" "$(lines "$WORK/backup.jsonl")" >> "$WORK/ledger.txt"; }
last_provider() { tail -n1 "$WORK/$1.jsonl" | python3 -c 'import json,sys; r=json.loads(sys.stdin.read()); print(sys.argv[1].replace("MODEL", str(r.get("model"))).replace("STATUS", str(r.get("status", 200))).replace("AUTH", str(r.get("auth"))).replace("TOOLS", ",".join(r.get("tools") or [])))' "$2"; }
newest() { talon audit list --agent "$1" --limit 1 2>/dev/null | grep -oE '\[[A-Z_]+\]' | head -n1 | tr -d '[]'; }
direct() { # direct <use case> <model> <text> → http status of a request sent straight to Talon with the use case's key
  curl -sS -o "$WORK/direct.out" -w '%{http_code}' "${TALON_URL}/v1/proxy/openai/v1/chat/completions" -H "Authorization: Bearer ${KEY[$1]}" \
    -H 'Content-Type: application/json' -d "$(python3 -c 'import json,sys; print(json.dumps({"model": sys.argv[1], "messages": [{"role": "user", "content": sys.argv[2]}]}))' "$2" "$3")"
}
# The examples' own synthetic samples.
EX="$REPO_ROOT/examples"
EMAIL_CLEAN="$(cat "$EX/n8n-email-assistant/samples/email.json")"; EMAIL_PII="$(cat "$EX/n8n-email-assistant/samples/email-personal-data.json")"
LEAD_CLEAN="$(cat "$EX/n8n-lead-qualification/samples/enquiry.json")"; LEAD_PII="$(cat "$EX/n8n-lead-qualification/samples/enquiry-personal-data.json")"
TICKET="$(cat "$EX/n8n-provider-fallback/samples/ticket.json")"; TICKET_PII="$(cat "$EX/n8n-provider-fallback/samples/ticket-personal-data.json")"
SAMPLES="$EX/n8n-document-processing/samples"

echo; echo "== Governed AI chat agent (ai-chat-agent)"
models="$(curl -sS "${TALON_URL}/v1/proxy/openai/v1/models" -H "Authorization: Bearer ${KEY[ai-chat-agent]}" | python3 -c 'import json,sys; print(",".join(sorted(m["id"] for m in json.load(sys.stdin)["data"])))')"
check "model discovery with the agent's key lists only the models the company allows" "$models" "gpt-4o-mini"
mark; r="$(chat 'What is 17 * 23?')"; attribute ai-chat-agent
check "a chat message is answered (the agent used its Calculator tool)" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | grep -c '42')" "200 1"
check "the provider never saw the delete_* tool; it saw Calculator, with Talon's vault key" "$(last_provider provider 'TOOLS AUTH')" "Calculator provider-key"
check "the evidence names the tool Talon removed" "$(talon audit show "$(talon audit list --agent ai-chat-agent --limit 1 2>/dev/null | grep -oE 'gw_[0-9a-f-]+' | head -n1)" 2>/dev/null | sed -n 's/^ *Filtered: *//p')" "delete_customer_record"
before="$(provider_calls)"; mark; r="$(chat 'Email jane.doe@example.com the meeting summary')"; attribute ai-chat-agent
check "a message with an email address is refused (the run fails) and reached no provider" "$(echo "$r" | cut -d' ' -f1) $(provider_calls)" "500 $before"
check "Talon recorded the refusal for the chat agent" "$(newest ai-chat-agent)" "POLICY_DENIED_PII_INPUT"
before="$(provider_calls)"
check "the company-blocked model is refused by id, before any provider" "$(direct ai-chat-agent gpt-5.5-pro 'Hello') $(provider_calls)" "403 $before"

echo; echo "== Secure AI email assistant (email-assistant)"
mark; r="$(hook tpl-email-assistant "$EMAIL_CLEAN")"; attribute email-assistant
check "a customer email gets a reply draft" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | grep -c '"draft":"Hello"')" "200 1"
before="$(provider_calls)"; mark; r="$(hook tpl-email-assistant "$EMAIL_PII")"; attribute email-assistant
check "an email with a phone number is refused (the run fails) and reached no provider" "$(echo "$r" | cut -d' ' -f1) $(provider_calls)" "500 $before"
check "Talon recorded the refusal for the email assistant" "$(newest email-assistant)" "POLICY_DENIED_PII_INPUT"

echo; echo "== Governed AI PDF analyzer (pdf-analyzer)"
mark; r="$(pdf "$SAMPLES/invoice.pdf")"; attribute pdf-analyzer
check "the invoice PDF is extracted into the workflow's fields" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | cut -d' ' -f2- | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["result"], ",".join(sorted(d["fields"])))')" \
  "200 extracted currency,document_number,due_date,summary,total_amount,vendor"
before="$(provider_calls)"; mark; r="$(pdf "$SAMPLES/invoice-personal-data.pdf")"; attribute pdf-analyzer
check "a PDF with personal data is answered 422 request_rejected, and reached no provider" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | grep -c '"category":"request_rejected"') $(provider_calls)" "422 1 $before"
check "Talon recorded the refusal for the PDF analyzer" "$(newest pdf-analyzer)" "POLICY_DENIED_PII_INPUT"
# A provider failure is not a policy refusal: the primary fails for the PDF
# analyzer's model and the only fallback candidate is one the company blocks.
stop_provider; start_provider gpt-4o-mini
company_policy '["gpt-5.5-pro"]' gpt-5.5-pro; restart_talon
mark; r="$(pdf "$SAMPLES/invoice.pdf")"; attribute pdf-analyzer
check "with the provider failing, the PDF analyzer answers 502 provider_or_transport_failure (not a refusal)" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | grep -c '"category":"provider_or_transport_failure"')" "502 1"
check "Talon recorded a provider error for it, not a policy denial" "$(talon audit list --agent pdf-analyzer --limit 1 2>/dev/null | grep 'gw_' | grep -c '\[ERROR\]')" "1"
# A 400 is ambiguous: here the provider rejects the request after Talon dispatched it.
stop_provider; start_provider 400:gpt-4o-mini
P_before="$(lines "$WORK/provider.jsonl")"; mark; r="$(pdf "$SAMPLES/invoice.pdf")"; attribute pdf-analyzer
check "a provider's 400 is answered 422 request_rejected with no policy claim" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | grep -c '"category":"request_rejected"') $(echo "$r" | grep -ci 'polic')" "422 1 0"
check "yet that request was dispatched: the provider received it and Talon's newest record is no policy denial" "$([ "$(lines "$WORK/provider.jsonl")" -gt "$P_before" ] && echo dispatched) $(newest pdf-analyzer | grep -c DENIED)" "dispatched 0"
company_policy '["gpt-5.5-pro"]'; restart_talon
stop_provider; start_provider

echo; echo "== AI lead qualification (lead-qualification)"
mark; r="$(hook tpl-lead-qualification "$LEAD_CLEAN")"; attribute lead-qualification
check "an enquiry is qualified and routed (the contact details stayed in n8n: an email address would have been refused)" \
  "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | cut -d' ' -f2- | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["queue"] in ("follow-up-today","follow-up-this-week","nurture"), bool(d["enquiry_id"]))')" "200 True True"
before="$(provider_calls)"; mark; r="$(hook tpl-lead-qualification "$LEAD_PII")"; attribute lead-qualification
check "an enquiry whose message carries a phone number is refused and reached no provider" "$(echo "$r" | cut -d' ' -f1) $(provider_calls)" "500 $before"

echo; echo "== Resilient AI customer support (support-fallback)"
mark; r="$(hook tpl-support-fallback "$TICKET")"; attribute support-fallback
check "a ticket is answered by the primary provider (gpt-4o)" "$(echo "$r" | cut -d' ' -f1) $(last_provider provider 'MODEL STATUS')" "200 gpt-4o 200"
stop_provider; start_provider gpt-4o   # the primary provider now fails for gpt-4o
mark; r="$(hook tpl-support-fallback "$TICKET")"; attribute support-fallback
check "with the primary failing, the ticket is still answered" "$(echo "$r" | cut -d' ' -f1) $(echo "$r" | grep -c '"answer":"Hello"')" "200 1"
check "the primary answered 503 once and the configured fallback (gpt-4o-mini) answered once" "$(last_provider provider 'MODEL STATUS') $(last_provider backup 'MODEL STATUS')" "gpt-4o 503 gpt-4o-mini 200"
check "the evidence: the answer's record names the fallback that answered; the primary's attempt before it is recorded as an error" \
  "$(talon audit show "$(talon audit list --agent support-fallback --limit 1 2>/dev/null | grep -oE 'gw_[0-9a-f-]+' | head -n1)" 2>/dev/null | sed -n 's/^ *Selected: *//p') | $(talon audit list --agent support-fallback --limit 2 2>/dev/null | grep 'gw_' | sed -n 2p | grep -c '\[ERROR\]')" "openai-backup / gpt-4o-mini | 1"
before="$(provider_calls)"; mark; r="$(hook tpl-support-fallback "$TICKET_PII")"; attribute support-fallback
check "with the primary failing, a ticket with personal data is refused before any provider: fallback cannot bypass it" "$(echo "$r" | cut -d' ' -f1) $(provider_calls)" "500 $before"
company_policy '["gpt-5.5-pro"]' gpt-5.5-pro; restart_talon   # a fallback the company policy forbids
B_before="$(lines "$WORK/backup.jsonl")"
mark; r="$(hook tpl-support-fallback "$TICKET")"; attribute support-fallback
check "a fallback to a model the company blocks is never used: the run fails, the fallback provider got nothing" "$(echo "$r" | cut -d' ' -f1) $(( $(lines "$WORK/backup.jsonl") - B_before ))" "500 0"
company_policy '["gpt-5.5-pro"]'; restart_talon
stop_provider; start_provider

echo; echo "== One company policy: a central change, without touching a workflow"
digest_before="$(cd "$REPO_ROOT" && sha256sum "${EXAMPLES[@]}" | sha256sum | cut -c1-16)"
company_policy '["gpt-5.5-pro", "gpt-4o"]'; restart_talon    # the documented activation boundary of talon.config.yaml
before="$(provider_calls)"; mark; r="$(hook tpl-support-fallback "$TICKET")"; attribute support-fallback
check "support's model (gpt-4o) is now refused by the company rule, before any provider" "$(echo "$r" | cut -d' ' -f1) $(provider_calls)" "500 $before"
mark; r="$(hook tpl-email-assistant "$EMAIL_CLEAN")"; attribute email-assistant
check "the email assistant (gpt-4o-mini) is not affected" "$(echo "$r" | cut -d' ' -f1)" "200"
check "the effective policy of every use case names the new restriction" "$(for uc in $USE_CASES; do talon agents show "$uc" --effective 2>&1 | grep -cE '^ +blocked_models +gpt-5.5-pro, gpt-4o' ; done | sort -u | tr '\n' ' ')" "1 "
company_policy '["gpt-5.5-pro"]'; restart_talon
mark; r="$(hook tpl-support-fallback "$TICKET")"; attribute support-fallback
check "with the rule restored, support is answered again" "$(echo "$r" | cut -d' ' -f1)" "200"
check "no workflow file changed" "$(cd "$REPO_ROOT" && sha256sum "${EXAMPLES[@]}" | sha256sum | cut -c1-16)" "$digest_before"

echo; echo "== Each budget is its own"
budget_file="$INSTALL/agents/support-fallback/agent.talon.yaml"
sed -i.bak -e 's|^    daily: 5$|    daily: 0.00001|' "$budget_file" && rm -f "$budget_file.bak"
deadline=$(( $(date +%s) + 30 ))
until talon agents show support-fallback --effective 2>&1 | grep -q 'loaded_matches_file' && talon agents show support-fallback --effective 2>&1 | grep -qE '^ +daily_cost +0?\.00001|^ +daily_cost +1e-05'; do
  [ "$(date +%s)" -lt "$deadline" ] || break; sleep 1
done
before="$(provider_calls)"; mark; r="$(hook tpl-support-fallback "$TICKET")"; attribute support-fallback
check "support's own budget is used up: the next ticket is refused before any provider (fallback cannot bypass it)" "$(echo "$r" | cut -d' ' -f1) $(provider_calls)" "500 $before"
check "Talon recorded a budget refusal for support" "$(newest support-fallback | grep -ciE 'budget|cost' )" "1"
mark; r="$(chat 'What is 6 * 7?')"; attribute ai-chat-agent
check "the chat agent, with its own budget, is still answered" "$(echo "$r" | cut -d' ' -f1)" "200"

echo; echo "== One operating view"
python3 "$REPO_ROOT/tests/n8n/examples_ledger.py" "$WORK" > "$WORK/ledger.json"
# The period report of the last seven days: one row per use case, amounts per
# recorded currency (the run records USD).
talon costs --json > "$WORK/costs.json" 2>/dev/null
check "Talon's cost per use case equals the independent ledger from the providers' logs" \
  "$(python3 -c 'import json,sys; l=json.load(open(sys.argv[1])); c={r["key"]: (r["spend"]["amounts"] or {}).get("USD", 0) for r in json.load(open(sys.argv[2]))["breakdown"]["rows"]}; print(all(abs(c.get(k,0)-v) < 1e-9 for k,v in l["cost"].items()) and set(k for k,v in c.items() if v) == set(k for k,v in l["cost"].items() if v))' "$WORK/ledger.json" "$WORK/costs.json")" "True"
echo "    ledger: $(python3 -c 'import json,sys; l=json.load(open(sys.argv[1])); print(", ".join("%s %.7f USD (%d req, %d+%d tokens)" % (k, v, l["requests"][k], l["tokens_in"][k], l["tokens_out"][k]) for k,v in sorted(l["cost"].items())))' "$WORK/ledger.json")"
check "the tokens Talon reports equal the providers' usage" "$(python3 -c 'import json,sys; t=json.load(open(sys.argv[1]))["current"]["receipt"]["tokens"]; print(t["input"], t["output"])' "$WORK/costs.json")" \
  "$(python3 -c 'import json,sys; l=json.load(open(sys.argv[1])); print(sum(l["tokens_in"].values()), sum(l["tokens_out"].values()))' "$WORK/ledger.json")"
for uc in $USE_CASES; do
  check "$uc: its own traffic, seen by the running Talon" "$(show "$uc" | grep -cE 'Runtime     loaded by the running Talon process|Traffic     last request')" "2"
done
ids="$(talon audit list --limit 500 2>/dev/null | grep -oE '(gw|al)_[0-9a-f-]+')"
valid=0; total=0; for id in $ids; do total=$((total + 1)); talon audit verify "$id" >/dev/null 2>&1 && valid=$((valid + 1)); done
check "every evidence record verifies ($total records)" "$valid" "$total"

echo
echo "setup (Talon, five use cases, n8n import and start): ${setup_seconds}s; total: $(( $(date +%s) - started ))s"
if [ "$failures" -ne 0 ]; then echo "FAIL n8n-examples-acceptance: $failures check(s) failed"; exit 1; fi
echo "PASS n8n-examples-acceptance: five n8n workflows, one Talon, one company policy (Talon: $version_line; n8n $n8n_version)"
