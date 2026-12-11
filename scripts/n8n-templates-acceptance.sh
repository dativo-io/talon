#!/usr/bin/env bash
# The two n8n acceptance templates on ONE Talon installation (#575; D2 of
# #579): Customer Support (examples/n8n-refund: an exact consequential action)
# and Document Processing (examples/n8n-document-processing: governed
# inference, cost, budget and provider fallback). Both workflow files are
# imported unchanged into one real n8n of the pinned release, each with its
# own Talon identity, key and budget, under one company policy. Nothing is
# mocked inside n8n; the model provider and the refund service are local
# stand-ins that count what reaches them, so no paid request is made and no
# payment happens.
#
#   N8N_BIN                n8n executable of the pinned release (required)
#   TALON_BIN              talon executable (default: bin/talon, then PATH)
#   TALON_EXPECT_VERSION   a published release under test: TALON_BIN must
#                          report exactly this version. This script never
#                          builds Talon.
#
# What is checked, each against a ledger Talon does not write (the refund
# service's call counter, the providers' request logs):
#   identities   two registrations, two keys, two budgets, one company policy,
#                one tenant: the Document Processing key can neither create,
#                read nor claim a refund (use-case isolation; tenant isolation
#                is the in-process suites')
#   support      EUR 25 refunded once, and found from its n8n execution id;
#                EUR 249 waits, cannot be approved with the workflow's key
#                or the admin key, is not refunded by the approval itself, is
#                refunded once after the claim; EUR 750 denied by the
#                company's rule; the workflow's own run of an approval ends
#                with exactly one refund
#   documents    a document is summarized through the use case's key; a
#                document with personal data is refused by the company's
#                rule before any provider is called; with the provider down
#                Talon's policy-checked fallback answers
#   one change   the company tightens two mandatory rules in
#                talon.config.yaml and restarts Talon; neither workflow file
#                changes; both restrictions bind (EUR 249 denied, the
#                document model refused) with nothing dispatched and are
#                named in each use case's effective policy; the rules are
#                restored and both workflows work again
#   budget       the Document Processing budget is used up: the next document
#                is refused before any provider is called, while a model
#                request with Customer Support's key is answered and its
#                refunds go on
#   money        Talon's cost report per use case, model and provider, its
#                token counts and its daily series equal an independent
#                ledger computed here from the providers' request logs and
#                the published prices; Talon records no cost for a refused
#                request or for a provider's error answer
#   evidence     every record verifies; each use case shows its own traffic
#   credentials  n8n's credential store holds the two use-case keys and no
#                provider key; every provider request carried Talon's vault key
#
# NOT covered here (their own qualification): the full refund matrix,
# replay, concurrency, UNKNOWN and queue mode (scripts/n8n-refund-live.sh);
# the native node profile, streaming, tools and model discovery
# (scripts/n8n-compat.sh). Timings are printed, never asserted.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PINNED_N8N="$(sed -n 's/^PINNED_N8N="\(.*\)"$/\1/p' "$REPO_ROOT/scripts/n8n-refund-live.sh")"
N8N_BIN="${N8N_BIN:?set N8N_BIN to the n8n executable of release $PINNED_N8N}"
TALON_BIN="${TALON_BIN:-}"
if [ -z "$TALON_BIN" ]; then
  if [ -x "$REPO_ROOT/bin/talon" ]; then TALON_BIN="$REPO_ROOT/bin/talon"; else TALON_BIN="$(command -v talon || true)"; fi
fi
if [ ! -f "$TALON_BIN" ] || [ ! -x "$TALON_BIN" ]; then echo "n8n-templates-acceptance: TALON_BIN '$TALON_BIN' is not an executable" >&2; exit 2; fi
for tool in python3 curl openssl; do command -v "$tool" >/dev/null 2>&1 || { echo "n8n-templates-acceptance: $tool is required" >&2; exit 2; }; done
version_line="$("$TALON_BIN" version | sed -n 1p)"
EXPECT_VERSION="${TALON_EXPECT_VERSION:-}"; EXPECT_VERSION="${EXPECT_VERSION#v}"
if [ -n "$EXPECT_VERSION" ] && [ "$version_line" != "Talon $EXPECT_VERSION" ]; then
  echo "FAIL n8n-templates-acceptance: the Talon under test reports '$version_line', not 'Talon $EXPECT_VERSION'" >&2; exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/n8n-templates.XXXXXX")"
PROVIDER_PORT="${PROVIDER_PORT:-19421}"; BACKUP_PORT="${BACKUP_PORT:-19422}"; REFUND_PORT="${REFUND_PORT:-19423}"
TALON_PORT="${TALON_PORT:-19424}"; N8N_PORT="${N8N_PORT:-19425}"
TALON_URL="http://127.0.0.1:${TALON_PORT}"
REFUND_HOOK="http://127.0.0.1:${N8N_PORT}/webhook/talon-refund"
DOCUMENT_HOOK="http://127.0.0.1:${N8N_PORT}/webhook/talon-document"
pids=()
failures=0
started="$(date +%s)"

cleanup() {
  code=$?
  for p in "${pids[@]:-}"; do
    if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi
  done
  wait 2>/dev/null || true
  if [ "$code" -ne 0 ] || [ "$failures" -ne 0 ] || [ -n "${KEEP_N8N_TEMPLATES:-}" ]; then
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
eventually() { # eventually <seconds> <command>: its output once that is "yes", else its last output
  local deadline=$(( $(date +%s) + $1 )) out; shift
  while :; do
    out="$("$@")"
    if [ "$out" = yes ] || [ "$(date +%s)" -ge "$deadline" ]; then break; fi
    sleep 0.5
  done
  echo "$out"
}

n8n_version="$("$N8N_BIN" --version 2>/dev/null | tail -n1)"
check "n8n is the pinned release" "$n8n_version" "$PINNED_N8N"

# ---- what stands for the outside world: two providers and a refund service
start_provider() { # start_provider [model answered 503]: the primary provider, healthy or down for one model
  python3 "$REPO_ROOT/tests/n8n/mock_openai.py" "$PROVIDER_PORT" "$WORK/provider.jsonl" ${1:+"$1"} & provider_pid=$!; pids+=("$provider_pid")
  local deadline=$(( $(date +%s) + 20 ))
  until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROVIDER_PORT}/health")" = 404 ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "the provider stand-in did not start" >&2; return 1; }
    sleep 0.2
  done
}
stop_provider() { kill "$provider_pid" 2>/dev/null || true; wait "$provider_pid" 2>/dev/null || true; }
start_provider
python3 "$REPO_ROOT/tests/n8n/mock_openai.py" "$BACKUP_PORT" "$WORK/backup.jsonl" & pids+=($!)
cat >"$WORK/refund_service.py" <<'PY'
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
state = {"calls": 0, "keys": [], "bodies": []}
lock = threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        with lock: self._json(200, state)
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        with lock:
            state["calls"] += 1; state["keys"].append(self.headers.get("Idempotency-Key")); state["bodies"].append(body)
            n = state["calls"]
        self._json(201, {"refund_id": "rf_%d" % n})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 "$WORK/refund_service.py" "$REFUND_PORT" & pids+=($!)
wait_http "http://127.0.0.1:${REFUND_PORT}/count" 20
refunds() { curl -fsS "http://127.0.0.1:${REFUND_PORT}/count" | python3 -c 'import json,sys; print(json.load(sys.stdin)["calls"])'; }
provider_calls() { echo "$(lines "$WORK/provider.jsonl")+$(lines "$WORK/backup.jsonl")"; }

# ---- Talon: one installation, one company policy --------------------------
INSTALL="$WORK/install"
mkdir -p "$INSTALL" "$WORK/home"
export HOME="$WORK/home"
unset TALON_DATA_DIR TALON_AGENTS_DIR TALON_GATEWAY_CONFIG TALON_SECRETS_KEY TALON_SIGNING_KEY TALON_ADMIN_KEY TALON_APPROVER_KEY
talon() { (cd "$INSTALL" && "$TALON_BIN" "$@"); }
(umask 077; printf 'TALON_SECRETS_KEY=%s\nTALON_SIGNING_KEY=%s\nTALON_ADMIN_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > "$INSTALL/talon.env")
# The fallback candidate must be priced: Talon refuses to fall back to a
# provider it cannot price under a cost cap.
# The added provider changes the prices, so they get their own revision
# (#583): Talon refuses the shipped revision naming other prices.
{ sed 's/^revision: .*/revision: "n8n-templates-acceptance"/' "$REPO_ROOT/internal/pricing/default_models.yaml"
  printf '  openai-backup:\n    models:\n      gpt-4o-mini:\n        input_per_1m: 0.15\n        output_per_1m: 0.60\n'
} > "$INSTALL/pricing.yaml"
company_policy() { # company_policy <refund ceiling> <blocked models, YAML list>
  # Owner-only: Talon refuses a configuration that names the key file when
  # anyone else could change it.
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
          model: gpt-4o-mini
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
      blocked_models: $2
      action_approvals:
        argument_rules:
          refund-too-large:
            actions: [create_refund_request]
            argument: amount
            type: decimal
            operator: gt
            value: "$1"
            effect: deny
YAML
}
company_policy 500.00 '["gpt-4-turbo"]'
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
SUPPORT_KEY="$(register customer-support support-operations "n8n Customer Support workflow")"
DOCUMENT_KEY="$(register document-processing back-office "n8n Document Processing workflow")"
check "two registrations issue two different keys" "$([ -n "$SUPPORT_KEY" ] && [ -n "$DOCUMENT_KEY" ] && [ "$SUPPORT_KEY" != "$DOCUMENT_KEY" ] && echo yes)" "yes"
# Customer Support: its budget, the refund action and its own approval rule
# (the example's fragment; the destination is the counting refund service).
budget customer-support 5 50
sed -e "s#https://refunds.internal/v1/refunds#http://127.0.0.1:${REFUND_PORT}/refunds#" \
  "$REPO_ROOT/examples/n8n-refund/use-case-action.append.yaml" >> "$INSTALL/agents/customer-support/agent.talon.yaml"
# Document Processing: a budget of its own.
budget document-processing 0.05 1
talon validate >/dev/null
REVIEWER_KEY="$(talon approver add --name lead-1 --tenant default --groups support-leads | grep -oE 'talon_appr_cred_[0-9a-f]+\.[A-Za-z0-9_-]+' | head -n1)"
[ -n "$REVIEWER_KEY" ] || { echo "no reviewer credential" >&2; exit 1; }

start_talon() {
  (cd "$INSTALL" && exec "$TALON_BIN" serve --port "$TALON_PORT" --gateway --gateway-config talon.config.yaml) >>"$WORK/talon.log" 2>&1 &
  talon_pid=$!; pids+=("$talon_pid")
  wait_http "${TALON_URL}/health" 30
}
restart_talon() { kill "$talon_pid" 2>/dev/null || true; wait "$talon_pid" 2>/dev/null || true; start_talon; }
start_talon
show() { talon agents show "$1" 2>&1; }
effective() { talon agents show "$1" --effective 2>&1; }
for uc in customer-support document-processing; do
  check "$uc is loaded by the running Talon and waits for its first request" "$(show "$uc" | grep -cE 'Status      Waiting for its first request|Runtime     loaded by the running Talon process')" "2"
done
check "administrative routes refuse a request without a credential" "$(curl -s -o /dev/null -w '%{http_code}' "${TALON_URL}/v1/secrets")" "401"
check "administrative routes refuse a use-case key" "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${SUPPORT_KEY}" "${TALON_URL}/v1/secrets")" "401"

approvals() { (cd "$INSTALL" && TALON_APPROVER_KEY="$REVIEWER_KEY" "$TALON_BIN" approvals "$@" --url "$TALON_URL"); }
approval_of() { # approval_of <operation id> → the id of its approval that can be decided now ("" if none)
  local id
  for id in $(approvals list --json 2>/dev/null | python3 -c 'import json,sys
try: print(" ".join(a.get("approval_id", "") for a in json.load(sys.stdin).get("approvals", [])))
except Exception: pass'); do
    if approvals show "$id" --json 2>/dev/null | python3 -c 'import json,sys
def has(x, want):
    if isinstance(x, dict): return x.get("operation_id") == want or any(has(v, want) for v in x.values())
    if isinstance(x, list): return any(has(v, want) for v in x)
    return False
try: sys.exit(0 if has(json.load(sys.stdin), sys.argv[1]) else 1)
except Exception: sys.exit(1)' "$1"; then echo "$id"; return 0; fi
  done
  echo ""
}
wait_pending() { # wait_pending <operation id>
  local deadline=$(( $(date +%s) + 30 )) id=""
  while [ -z "$id" ] && [ "$(date +%s)" -lt "$deadline" ]; do id="$(approval_of "$1")"; [ -n "$id" ] || sleep 1; done
  echo "$id"
}
operation() { # operation <key> <operation id> <field path> → the field of Talon's record, read with that key
  curl -sS "${TALON_URL}/v1/action-operations/$2" -H "Authorization: Bearer $1" | python3 -c 'import json,sys
try:
    v = (json.load(sys.stdin).get("operation") or {})
    for k in sys.argv[1].split("."): v = (v or {}).get(k)
    print("" if v is None else v)
except Exception: print("")' "$3"
}

# ---- n8n: both workflow files, imported unchanged -------------------------
export N8N_USER_FOLDER="$WORK/n8n" N8N_PORT N8N_LISTEN_ADDRESS=127.0.0.1 N8N_RUNNERS_BROKER_PORT="${N8N_BROKER_PORT:-19426}"
N8N_ENCRYPTION_KEY="$(openssl rand -hex 24)"; export N8N_ENCRYPTION_KEY
export N8N_DIAGNOSTICS_ENABLED=false N8N_VERSION_NOTIFICATIONS_ENABLED=false N8N_PERSONALIZATION_ENABLED=false N8N_HIRING_BANNER_ENABLED=false
export GENERIC_TIMEZONE=UTC N8N_LOG_LEVEL=warn N8N_TEMPLATES_ENABLED=false
mkdir -p "$N8N_USER_FOLDER"
REFUND_CALLER="$(openssl rand -hex 16)"; DOCUMENT_CALLER="$(openssl rand -hex 16)"
( umask 077; cat >"$WORK/credentials.json" <<JSON
[
  {"id": "talon-refund-bot-key", "name": "Talon refund-bot key", "type": "httpHeaderAuth", "data": {"name": "Authorization", "value": "Bearer ${SUPPORT_KEY}"}},
  {"id": "refund-webhook-caller", "name": "Refund webhook caller", "type": "httpHeaderAuth", "data": {"name": "X-Refund-Caller", "value": "${REFUND_CALLER}"}},
  {"id": "talon-document-processing", "name": "Talon document-processing (OpenAI-compatible)", "type": "openAiApi", "data": {"apiKey": "${DOCUMENT_KEY}", "url": "${TALON_URL}/v1/proxy/openai/v1"}},
  {"id": "document-webhook-caller", "name": "Document webhook caller", "type": "httpHeaderAuth", "data": {"name": "X-Document-Caller", "value": "${DOCUMENT_CALLER}"}}
]
JSON
)
SUPPORT_TEMPLATE="$REPO_ROOT/examples/n8n-refund/refund-approval.workflow.json"
DOCUMENT_TEMPLATE="$REPO_ROOT/examples/n8n-document-processing/document-processing.workflow.json"
python3 - "$SUPPORT_TEMPLATE" "$DOCUMENT_TEMPLATE" "$WORK/workflows.json" "$TALON_URL" <<'PY'
import json, sys
support, document = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
support["id"], document["id"] = "talontplsupport01", "talontpldocument1"
for n in support["nodes"]:
    if n["name"] == "Config":   # the one documented post-import edit: the Talon URL
        n["parameters"]["assignments"]["assignments"][0]["value"] = sys.argv[4]
json.dump([support, document], open(sys.argv[3], "w"))
PY
{
  "$N8N_BIN" import:credentials --input="$WORK/credentials.json"
  "$N8N_BIN" import:workflow --input="$WORK/workflows.json"
  "$N8N_BIN" publish:workflow --id=talontplsupport01
  "$N8N_BIN" publish:workflow --id=talontpldocument1
} >"$WORK/n8n-import.log" 2>&1
check "both workflow files import and publish on n8n $n8n_version" "$(grep -ciE 'error|fail' "$WORK/n8n-import.log" || true)" "0"
templates_digest() { sha256sum "$SUPPORT_TEMPLATE" "$DOCUMENT_TEMPLATE" | cut -c1-64 | tr '\n' ' '; }
digest_before="$(templates_digest)"
stored_workflows() { # what n8n itself runs: the nodes and connections of its published workflows, as "<sha256> <count>"
  rm -f "$WORK/stored.json"
  "$N8N_BIN" export:workflow --all --published --output="$WORK/stored.json" >/dev/null 2>&1 || true
  python3 - "$WORK/stored.json" <<'PY'
import hashlib, json, sys
try:
    doc = json.load(open(sys.argv[1]))
    doc = doc if isinstance(doc, list) else [doc]
    parts = sorted(([w.get("id"), w.get("nodes"), w.get("connections")] for w in doc), key=lambda w: str(w[0]))
    print(hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest(), len(doc))
except Exception as e:
    print("unreadable:", e)
PY
}
"$N8N_BIN" start >"$WORK/n8n.log" 2>&1 & pids+=($!)
wait_http "http://127.0.0.1:${N8N_PORT}/healthz" 180
# A production webhook is registered a while after n8n reports healthy. Both
# require a header credential, so registered means an unauthenticated call is
# refused with 403 (n8n answers 503 while it starts and 404 until the workflow
# is active; see scripts/n8n-refund-live.sh).
for hook in "$REFUND_HOOK" "$DOCUMENT_HOOK"; do
  deadline=$(( $(date +%s) + 180 ))
  until [ "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$hook" -H 'Content-Type: application/json' -d '{}')" = "403" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "the webhook $hook was never registered (it never answered an unauthenticated call with 403)" >&2; exit 1; }
    sleep 1
  done
done
stored_before="$(stored_workflows)"
check "n8n stores the two published workflows" "${stored_before#* }" "2"
ready="$(date +%s)"

refund() { # refund <ticket> <amount> → "<http status> <result>"
  local out; out="$(mktemp "$WORK/resp.XXXXXX")"
  printf '%s %s' "$(curl -sS -o "$out" -w '%{http_code}' --max-time 150 -X POST "$REFUND_HOOK" -H 'Content-Type: application/json' -H "X-Refund-Caller: ${REFUND_CALLER}" \
    -d "{\"ticket_id\":\"$1\",\"amount\":\"$2\",\"currency\":\"EUR\"}")" "$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("result", ""))
except Exception: print("")' "$out")"
}
document() { # document <text> → "<http status> <result>"
  local out; out="$(mktemp "$WORK/resp.XXXXXX")"
  printf '%s %s' "$(curl -sS -o "$out" -w '%{http_code}' --max-time 150 -X POST "$DOCUMENT_HOOK" -H 'Content-Type: application/json' -H "X-Document-Caller: ${DOCUMENT_CALLER}" \
    -d "$(python3 -c 'import json,sys; print(json.dumps({"text": sys.argv[1]}))' "$1")")" "$(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("result", ""))
except Exception: print("")' "$out")"
}
INVOICE="Invoice 2026-118 from Northwind Supplies: 14 office chairs, net 1,820.00 EUR, payment due in 30 days."
PERSONAL="Claim form: Jane Doe, SSN 123-45-6789, email jane.doe@example.com, requests reimbursement of 240.00 EUR."

echo; echo "== Customer Support: EUR 25 allowed, EUR 249 by approval, EUR 750 denied"
check "EUR 25.00 is refunded" "$(refund T-25 25.00)" "200 refunded"
check "EUR 25.00: exactly one refund reached the refund service" "$(refunds)" "1"
# The workflow file sends its n8n execution and workflow ids with the call
# that establishes the operation: an operator who has the execution id finds
# the operation from it. Attribution only: Talon records it as asserted.
correlation="$(talon audit verify --operation refund-T-25 2>/dev/null | sed -n 's/^ *Correlation *//p' || true)"
session="$(printf '%s\n' "$correlation" | sed -n 's/^session \(n8n-[0-9][0-9]*\) (client-asserted) · correlation id n8n-talontplsupport01 (client-asserted)$/\1/p')"
check "the workflow sent its n8n execution and workflow ids; Talon recorded them as client-asserted" "$([ -n "$session" ] && echo recorded || echo "${correlation:-nothing}")" "recorded"
check "the execution is found from its id: its session is Customer Support's and lists the refund" "$(talon audit list --session "${session:-none}" 2>/dev/null | grep -cE '^ +Agent: +customer-support$|create_refund_request')" "2"
check "EUR 750.00 is denied" "$(refund T-750 750.00)" "403 denied"
check "EUR 750.00 is denied by the company's rule" "$(operation "$SUPPORT_KEY" refund-T-750 matched_rule_source)" "company"
check "EUR 750.00: no refund" "$(refunds)" "1"
# EUR 249.00 step by step over the same HTTP interface the workflow uses, so
# that nothing claims between the approval and the check after it.
establish="$(curl -sS -o "$WORK/establish.json" -w '%{http_code}' -X POST "${TALON_URL}/v1/action-operations" -H "Authorization: Bearer ${SUPPORT_KEY}" -H 'Content-Type: application/json' \
  -d '{"operation_id":"refund-T-249","action":"create_refund_request","arguments":{"ticket_id":"T-249","amount":"249.00","currency":"EUR"}}')"
check "EUR 249.00 is accepted and waits for a reviewer" "$establish $(operation "$SUPPORT_KEY" refund-T-249 operation_status)" "202 awaiting_approval"
approval="$(wait_pending refund-T-249)"
check "EUR 249.00: a reviewer sees an approval to decide" "$([ -n "$approval" ] && echo pending || echo none)" "pending"
check "EUR 249.00: no refund before the decision" "$(refunds)" "1"
# Asked of the server (the CLI refuses a key that is not a reviewer's before
# it sends anything): neither the workflow's key nor the admin key decides.
decide_as() { curl -sS -o /dev/null -w '%{http_code}' -X POST "${TALON_URL}/v1/approvals/${approval:-none}/decisions" "$@" -H 'Content-Type: application/json' -d '{"decision":"approve","reason":"not a reviewer"}'; }
check "EUR 249.00: the server refuses a decision with the workflow's key, and with the admin key" \
  "$(decide_as -H "Authorization: Bearer ${SUPPORT_KEY}") $(decide_as -H "X-Talon-Admin-Key: $(sed -n 's/^TALON_ADMIN_KEY=//p' "$INSTALL/talon.env")") $(operation "$SUPPORT_KEY" refund-T-249 operation_status) $(refunds)" "401 401 awaiting_approval 1"
check "EUR 249.00: a separately authenticated reviewer approves it" "$(approvals approve "$approval" --reason "ticket checked" >/dev/null 2>&1 && echo ok || echo refused)" "ok"
check "EUR 249.00: the approval itself dispatches nothing" "$(operation "$SUPPORT_KEY" refund-T-249 operation_status) $(operation "$SUPPORT_KEY" refund-T-249 attempt_count) $(refunds)" "authorized 0 1"
claim="$(curl -sS -o "$WORK/claim.json" -w '%{http_code}' -X POST "${TALON_URL}/v1/action-operations/refund-T-249/attempts" -H "Authorization: Bearer ${SUPPORT_KEY}")"
check "EUR 249.00: the authorized claim dispatches exactly one refund" "$claim $(operation "$SUPPORT_KEY" refund-T-249 attempt_count) $(refunds)" "200 1 2"
check "EUR 249.00: a second claim is refused and dispatches nothing more" "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${TALON_URL}/v1/action-operations/refund-T-249/attempts" -H "Authorization: Bearer ${SUPPORT_KEY}") $(refunds)" "409 2"
check "the Document Processing key cannot read or claim Customer Support's operation" "$(curl -sS -o /dev/null -w '%{http_code}' "${TALON_URL}/v1/action-operations/refund-T-249" -H "Authorization: Bearer ${DOCUMENT_KEY}") $(curl -sS -o /dev/null -w '%{http_code}' -X POST "${TALON_URL}/v1/action-operations/refund-T-249/attempts" -H "Authorization: Bearer ${DOCUMENT_KEY}") $(refunds)" "404 404 2"
# Nor create one: the refund action is Customer Support's. Document
# Processing's key is refused before anything is bound, and no operation of
# that id exists for Customer Support either.
establish_as_document="$(curl -sS -o "$WORK/cross.json" -w '%{http_code}' -X POST "${TALON_URL}/v1/action-operations" -H "Authorization: Bearer ${DOCUMENT_KEY}" -H 'Content-Type: application/json' \
  -d '{"operation_id":"refund-T-999","action":"create_refund_request","arguments":{"ticket_id":"T-999","amount":"25.00","currency":"EUR"}}') $(python3 -c 'import json,sys
try: print(json.load(open(sys.argv[1])).get("error", {}).get("code", ""))
except Exception: print("")' "$WORK/cross.json")"
check "the Document Processing key cannot create a refund: action_not_found, nothing bound or dispatched" "$establish_as_document $(curl -sS -o /dev/null -w '%{http_code}' "${TALON_URL}/v1/action-operations/refund-T-999" -H "Authorization: Bearer ${SUPPORT_KEY}") $(refunds)" "404 action_not_found 404 2"
# The same approval through the workflow's own run: it waits, and claims once.
refund T-248 248.00 >"$WORK/t248.out" &
t248=$!
approval="$(wait_pending refund-T-248)"
check "the workflow's EUR 248.00 run waits for a reviewer; no refund" "$([ -n "$approval" ] && echo pending) $(refunds)" "pending 2"
approvals approve "$approval" --reason "ticket checked" >/dev/null 2>&1 || true
wait "$t248"
check "the workflow's EUR 248.00 run is refunded after the approval, exactly once" "$(cat "$WORK/t248.out") $(refunds)" "200 refunded 3"

echo; echo "== Document Processing: governed inference, the company's personal-data rule, provider fallback"
before="$(provider_calls)"
check "a document is processed" "$(document "$INVOICE")" "200 processed"
check "it reached the provider once, as gpt-4o, with Talon's vault key" "$(provider_calls) $(tail -n1 "$WORK/provider.jsonl" | python3 -c 'import json,sys; r=json.loads(sys.stdin.read()); print(r["model"], r["auth"])')" "$(( ${before%+*} + 1 ))+${before#*+} gpt-4o provider-key"
before="$(provider_calls)"
check "a document with personal data is refused (the workflow run fails)" "$(document "$PERSONAL" | cut -d' ' -f1)" "500"
check "the refused document reached no provider" "$(provider_calls)" "$before"
stop_provider; start_provider gpt-4o    # the provider is down for the document model
before="$(provider_calls)"
check "with the provider failing, the document is still processed" "$(document "$INVOICE")" "200 processed"
check "the provider answered 503 once and Talon's fallback candidate answered once" "$(provider_calls) $(tail -n1 "$WORK/provider.jsonl" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("status"))') $(tail -n1 "$WORK/backup.jsonl" | python3 -c 'import json,sys; r=json.loads(sys.stdin.read()); print(r["model"], r["auth"])')" "$(( ${before%+*} + 1 ))+$(( ${before#*+} + 1 )) 503 gpt-4o-mini provider-key"
stop_provider; start_provider           # the provider is back

echo; echo "== one change to the company policy binds both workflows; no workflow file changes"
company_policy 200.00 '["gpt-4-turbo", "gpt-4o"]'
restart_talon    # the documented activation boundary of talon.config.yaml
before_refunds="$(refunds)"; before="$(provider_calls)"
check "Customer Support: EUR 249.00 is now denied by the company's rule" "$(refund T-2491 249.00) $(operation "$SUPPORT_KEY" refund-T-2491 matched_rule_source)" "403 denied company"
check "Customer Support: EUR 25.00 is still refunded" "$(refund T-251 25.00)" "200 refunded"
check "Customer Support: one refund for the EUR 25.00, none for the EUR 249.00" "$(refunds)" "$(( before_refunds + 1 ))"
check "Document Processing: its model is now refused (the workflow run fails)" "$(document "$INVOICE" | cut -d' ' -f1)" "500"
check "Document Processing: the refused document reached no provider" "$(provider_calls)" "$before"
# Talon answers a refused request first and writes its record right after:
# the record is waited for (bounded), not assumed to be there already.
newest_is_an_undispatched_denial() { effective document-processing | grep -q 'denied, dispatch not_dispatched' && echo yes || echo no; }
check "Document Processing: Talon's newest decision for it is a denial that was never dispatched" "$(eventually 15 newest_is_an_undispatched_denial)" "yes"
check "the effective policy of both use cases names the company's blocked models" "$(effective document-processing | grep -cE '^ +blocked_models +gpt-4-turbo, gpt-4o +from union') $(effective customer-support | grep -cE '^ +blocked_models +gpt-4-turbo, gpt-4o +from union')" "1 1"
check "neither workflow changed: the files, and what n8n stores and runs" "$(templates_digest)$(stored_workflows)" "$digest_before$stored_before"
company_policy 500.00 '["gpt-4-turbo"]'
restart_talon
check "with the rules restored, a document is processed again" "$(document "$INVOICE")" "200 processed"

echo; echo "== the Document Processing budget is its own"
# The use case's own file lowers its daily budget below what it has already
# spent. A running Talon re-reads use-case files by itself: no restart, and
# the company policy is untouched.
sed -i.bak -e 's|^    daily: 0.05$|    daily: 0.0001|' "$INSTALL/agents/document-processing/agent.talon.yaml" && rm -f "$INSTALL/agents/document-processing/agent.talon.yaml.bak"
talon validate >/dev/null
deadline=$(( $(date +%s) + 60 ))
until effective document-processing | grep -q 'loaded_matches_file'; do
  [ "$(date +%s)" -lt "$deadline" ] || break
  sleep 1
done
check "the running Talon loaded the use case's new budget" "$(effective document-processing | grep -c 'loaded_matches_file') $(effective document-processing | grep -A0 '^   daily_cost' | awk '{print $2}')" "1 0.0001"
before="$(provider_calls)"
check "a document is now refused: the budget is used up (the workflow run fails)" "$(document "$INVOICE" | cut -d' ' -f1)" "500"
refused_on="$(date -u +%F)"
check "the document refused for budget reached no provider" "$(provider_calls)" "$before"
# Budgets are per use case: while Document Processing is refused, a model
# request with Customer Support's key (plain HTTP, a model the company
# allows) is answered under Customer Support's own budget.
before="$(provider_calls)"
check "a model request with Customer Support's key is answered while Document Processing is refused" \
  "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${TALON_URL}/v1/proxy/openai/v1/chat/completions" -H "Authorization: Bearer ${SUPPORT_KEY}" -H 'Content-Type: application/json' -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Say hello in one word."}]}') $(provider_calls)" "200 $(( ${before%+*} + 1 ))+${before#*+}"
check "Customer Support's refunds are unaffected" "$(refund T-252 25.00)" "200 refunded"
finished="$(date +%s)"

echo; echo "== evidence, money and credentials"
talon audit export --format signed-json --output "$WORK/evidence.json" >/dev/null 2>&1 || true
verified=0; talon audit verify --file "$WORK/evidence.json" > "$WORK/audit-verify.txt" 2>&1 || verified=$?
# The verifier's exit status and its own counts (invalid, unsigned,
# unparseable, unsupported); templates_check.py compares the totals.
check "every exported evidence record verifies" "$verified $(sed -n 's/^\(Invalid records\|Missing signature\|Could not parse\|Unsupported\): //p' "$WORK/audit-verify.txt" | tr '\n' ' ')" "0 0 0 0 0 "
# Strict, as scripts/n8n-refund-live.sh: exit 0 AND "Lifecycle: VALID" (an
# incomplete lifecycle also exits 0).
lifecycle="$(talon audit verify --operation refund-T-249 2>&1 || echo "Lifecycle: verifier failed")"
check "the EUR 249.00 lifecycle verifies as one complete operation" "$(printf '%s\n' "$lifecycle" | sed -n 's/^Lifecycle: //p')" "VALID"
# The period report: the last seven days (the default), today and the month.
talon costs --json --url "" > "$WORK/costs.json" 2>/dev/null || true
talon costs --json --period today --url "" > "$WORK/costs-today.json" 2>/dev/null || true
talon costs --json --period month --url "" > "$WORK/costs-month.json" 2>/dev/null || true
talon costs --json --period month --by-model --url "" > "$WORK/costs-by-model.json" 2>/dev/null || true
talon costs --json --period month --by-provider --url "" > "$WORK/costs-by-provider.json" 2>/dev/null || true
"$N8N_BIN" export:credentials --all --decrypted --output="$WORK/n8n-credentials.json" >/dev/null 2>&1 || true
python3 "$REPO_ROOT/tests/n8n/templates_check.py" "$WORK" || failures=$((failures + 1))
# What an operator reads for each use case, from the same evidence. Denied
# governed actions are counted apart from denied requests; a use case whose
# requests are Action Gateway operations reads "Needs attention" after a
# claim (examples/n8n-refund/README.md says why).
view="$(show customer-support)"
check "Customer Support: loaded; one request, none denied; two governed refunds denied before dispatch, counted apart" \
  "$(printf '%s\n' "$view" | grep -c '^  Runtime     loaded by the running Talon process$') $(printf '%s\n' "$view" | sed -n 's/^  Traffic     last request [^·]*· //p') $(printf '%s\n' "$view" | grep -c '^  Actions     2 governed action(s) denied by a policy rule in the last hour, before dispatch')" "1 1 in the last hour (0 denied) 1"
check "Customer Support: its newest record is a verified Action Gateway record" "$(printf '%s\n' "$view" | grep -c '· Action Gateway ·') $(printf '%s\n' "$view" | grep -c '(signature valid)')" "1 1"
printf '%s\n' "--- talon agents show customer-support" "$view" | sed -n 1,18p
view="$(show document-processing)"
check "Document Processing: loaded; six requests, three denied, one of them by its budget" \
  "$(printf '%s\n' "$view" | grep -c '^  Runtime     loaded by the running Talon process$') $(printf '%s\n' "$view" | sed -n 's/^  Traffic     last request [^·]*· //p')" "1 6 in the last hour (3 denied) · 1 of them by a spending cap"
if [ "$(date -u +%F)" = "$refused_on" ]; then
  check "Document Processing: blocked until its budget allows again, and the view says so" \
    "$(printf '%s\n' "$view" | grep -c '^  Status      Blocked$') $(printf '%s\n' "$view" | grep -c '^  Attention   blocked: daily budget exhausted')" "1 1"
else
  echo "NOTE the day changed (UTC) since the budget refusal: the daily budget is a new one, and the Blocked status is not checked"
fi
printf '%s\n' "--- talon agents show document-processing" "$view" | sed -n 1,18p

echo
echo "n8n-templates-acceptance receipt: $version_line, commit $("$TALON_BIN" version | sed -n 's/^Commit: *//p' | head -n1)${EXPECT_VERSION:+, published release v$EXPECT_VERSION} (executable sha256 $(sha256sum "$TALON_BIN" | cut -c1-64)); n8n $n8n_version, node $(node --version 2>/dev/null || echo unknown); templates sha256 $digest_before"
echo "Timing (automated, this host; not a person's onboarding time): fixtures, registration, n8n import and start $((ready - started))s; scenarios $((finished - ready))s"
if [ "$failures" -ne 0 ]; then echo "FAIL n8n-templates-acceptance: $failures check(s) failed"; exit 1; fi
echo "PASS n8n-templates-acceptance: Customer Support and Document Processing on one Talon installation"
