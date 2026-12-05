#!/usr/bin/env bash
# Live validation of examples/n8n-refund (#434): the REAL workflow, imported
# into a REAL n8n of one pinned release, against a real `talon serve` and an
# independently counting refund service. Nothing is mocked inside n8n.
#
#   N8N_BIN      path to the n8n executable of the pinned release (required)
#   TALON_BIN    talon binary (default: bin/talon, then `talon` on PATH)
#   N8N_EXPECT   expected `n8n --version` (default: the pinned release below)
#   TALON_EXPECT_VERSION   a published release under test: TALON_BIN must
#                report exactly this version
#
# The installation is set up the way the README documents it: the company
# configuration of the example, `talon agents add refund-bot`, the example's
# fragment appended to the registered agent file, `talon approver add`, and
# decisions through `talon approvals`.
#
# Every scenario checks the refund service's own call counter:
#   ingress          unauthenticated / wrong caller; malformed ticket, amount,
#                    currency, request_id → refused before Talon, zero
#   allow            30.00 and 50.00 EUR → one dispatch each
#   approval         50.01, 75.00 and 500.00 EUR → zero until a separately
#                    authenticated reviewer approves; then one each
#   deny             500.01 and 900.00 EUR → the company's rule, zero
#   reviewer         the workflow's key and the admin key cannot decide
#   rejection/expiry → zero
#   answers          an altered, contradictory or malformed answer to
#                    "establish" → no claim, zero
#   identity         changed arguments under one operation → conflict, zero;
#                    replay → recorded answer, no second dispatch; two stable
#                    request_ids on one ticket → two operations
#   concurrency      four identical requests → one dispatch
#   failures         Talon unreachable before the operation exists → zero;
#                    connection lost DURING the claim → the run fails, the
#                    operation completed in Talon, a retry reports it and
#                    dispatches nothing more; the refund service drops its
#                    answer → UNKNOWN, never retried
#   proof            every refund-service call carries Talon's idempotency
#                    key; every lifecycle verifies; `talon agents show`
#
# Queue mode (#576), N8N_QUEUE=1: the same checks against n8n in queue mode,
# one main process (webhook) and TWO workers (n8n worker --concurrency=2) on
# Postgres and Redis (DB_POSTGRESDB_* and QUEUE_BULL_REDIS_* from the
# environment; CI provides both as service containers pinned by digest, and
# the run prints both server versions). Added:
#   distribution     the concurrent requests run on both workers: one dispatch
#   worker restart   the worker running a 249.00 approval wait is killed; the
#                    reviewer approves: zero dispatch (nothing claims); the
#                    worker is restarted and the caller retries the same
#                    request: a NEW execution claims, exactly one dispatch;
#                    three execution ids, one operation, one attempt
#   reconciliation   (both modes) the UNKNOWN attempt's Idempotency-Key is in
#                    the refund service exactly once
#   persisted wait   the reference workflow's approval wait is a 5 s Wait node
#                    in a loop, and n8n keeps a timed wait under 65 s as a sleep
#                    in the worker (MAX_IN_PROCESS_WAIT_MS): a killed worker's
#                    wait is lost and the caller's retry recovers it (above). A
#                    wait of 65 s or longer is stored by n8n as a waiting
#                    execution and resumed by the main process on any worker.
#                    The same workflow with its Wait node set to 65 s, on its
#                    own webhook: the execution is stored as waiting, the
#                    worker that started it is killed, the reviewer approves:
#                    zero dispatch until n8n resumes it; the other worker
#                    resumes it and claims: exactly one dispatch.
#                    N8N_PERSISTED_WAIT=1 runs this in single-process mode too
#                    (without the worker kill).
# Queue mode is n8n's scaling of executions; Talon stays one process (no HA).
set -euo pipefail

PINNED_N8N="2.49.5"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXAMPLE="$REPO_ROOT/examples/n8n-refund"
N8N_BIN="${N8N_BIN:?set N8N_BIN to the n8n executable of release $PINNED_N8N}"
TALON_BIN="${TALON_BIN:-}"
if [ -z "$TALON_BIN" ]; then
  if [ -x "$REPO_ROOT/bin/talon" ]; then TALON_BIN="$REPO_ROOT/bin/talon"; else TALON_BIN="$(command -v talon)"; fi
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/n8n-refund-live.XXXXXX")"
REFUND_PORT="${REFUND_PORT:-19411}"; TALON_PORT="${TALON_PORT:-19412}"; N8N_PORT="${N8N_PORT:-19413}"; LINK_PORT="${LINK_PORT:-19414}"
TALON_URL="http://127.0.0.1:${TALON_PORT}"
WEBHOOK="http://127.0.0.1:${N8N_PORT}/webhook/talon-refund"
pids=()
failures=0

cleanup() {
  code=$?
  for p in "${pids[@]:-}"; do
    if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; fi
  done
  wait 2>/dev/null || true
  if [ "$code" -ne 0 ] || [ "$failures" -ne 0 ]; then
    echo "--- n8n log (tail)"; tail -n 40 "$WORK/n8n.log" 2>/dev/null || true
    if [ -n "${N8N_QUEUE:-}" ]; then for w in a b; do echo "--- worker $w log (tail)"; tail -n 20 "$WORK/worker-$w.log" 2>/dev/null || true; done; fi
    echo "--- talon log (tail)"; tail -n 15 "$WORK/talon.log" 2>/dev/null || true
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

n8n_version="$("$N8N_BIN" --version 2>/dev/null | tail -n1)"
check "n8n is the pinned release" "$n8n_version" "${N8N_EXPECT:-$PINNED_N8N}"
# TALON_EXPECT_VERSION: a published release under test (the workflow's
# dispatch with a tag). The run then tests an executable that reports
# exactly that version, or fails here.
talon_version="$("$TALON_BIN" version | sed -n 1p)"
if [ -n "${TALON_EXPECT_VERSION:-}" ] && [ "$talon_version" != "Talon ${TALON_EXPECT_VERSION#v}" ]; then
  echo "FAIL n8n-refund-live: the Talon under test reports '$talon_version', not 'Talon ${TALON_EXPECT_VERSION#v}'" >&2; exit 1
fi
echo "talon: $talon_version, commit $("$TALON_BIN" version | sed -n 's/^Commit: *//p' | head -n1)${TALON_EXPECT_VERSION:+, published release v${TALON_EXPECT_VERSION#v}} (executable sha256 $(sha256sum "$TALON_BIN" | cut -c1-64))"

# ---- the independently counting refund service ---------------------------
cat >"$WORK/refund_service.py" <<'PY'
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
state = {"calls": 0, "mode": "ok", "keys": [], "bodies": []}
lock = threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if self.path == "/count":
            with lock: self._json(200, state)
        elif self.path.startswith("/mode/"):
            with lock: state["mode"] = self.path.split("/")[-1]
            self._json(200, {"mode": state["mode"]})
        else: self._json(200, {"ok": True})
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode()
        with lock:
            state["calls"] += 1; state["keys"].append(self.headers.get("Idempotency-Key")); state["bodies"].append(body)
            mode = state["mode"]
        if mode == "lossy":   # the refund is "booked", the answer never arrives
            self.connection.close(); return
        self._json(201, {"refund_id": "rf_%d" % state["calls"]})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 "$WORK/refund_service.py" "$REFUND_PORT" & pids+=($!)
wait_http "http://127.0.0.1:${REFUND_PORT}/health" 20
refunds() { curl -fsS "http://127.0.0.1:${REFUND_PORT}/count" | python3 -c 'import json,sys; print(json.load(sys.stdin)["calls"])'; }

# ---- the network link between n8n and Talon -------------------------------
# n8n reaches Talon through this pass-through. Its modes stand for what a
# network path or a faulty intermediary can do to Talon's answers:
#   cut-claim         a claim reaches Talon, Talon answers, and the answer is
#                     dropped: a connection lost DURING a claim
#   tamper-id         the answer to "establish" names another operation
#   tamper-arguments  ... carries other arguments than were requested
#   tamper-status     ... is delivered with a conflict status
#   tamper-body       ... is not JSON
#   tamper-claim      the answer to a claim is delivered with a server-error
#                     status although its body says "succeeded"
cat >"$WORK/link.py" <<'PY'
import json, sys, threading, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
upstream, state, lock = sys.argv[2], {"mode": "ok", "cut": 0, "tampered": 0}, threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _relay(self):
        if self.path.startswith("/__link/"):
            with lock:
                if self.path.startswith("/__link/mode/"): state["mode"] = self.path.rsplit("/", 1)[-1]
                body = ("%s %d %d" % (state["mode"], state["cut"], state["tampered"])).encode()
            self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
        data = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)) or None
        req = urllib.request.Request(upstream + self.path, data=data, method=self.command)
        for k, v in self.headers.items():
            if k.lower() not in ("host", "content-length", "connection", "accept-encoding"): req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=60) as r: code, headers, body = r.status, r.headers, r.read()
        except urllib.error.HTTPError as e: code, headers, body = e.code, e.headers, e.read()
        except OSError:   # Talon is not reachable: neither is it through this link
            self.close_connection = True; self.connection.close(); return
        with lock: mode = state["mode"]
        if mode == "cut-claim" and self.command == "POST" and self.path.endswith("/attempts"):
            with lock: state["cut"] += 1   # Talon has answered; the caller never hears it
            self.close_connection = True; self.connection.close(); return
        if mode == "tamper-claim" and self.command == "POST" and self.path.endswith("/attempts"):
            with lock: state["tampered"] += 1
            code = 500
        if mode.startswith("tamper-") and mode != "tamper-claim" and self.command == "POST" and self.path == "/v1/action-operations":
            with lock: state["tampered"] += 1
            if mode == "tamper-status": code = 409
            elif mode == "tamper-body": body = b'{"operation": {"verdict": "ALLOW"'
            else:
                answer = json.loads(body)
                if mode == "tamper-id": answer["operation"]["operation_id"] += "-other"
                if mode == "tamper-arguments": answer["operation"]["review"]["amount"] = "1.00"
                body = json.dumps(answer).encode()
        self.send_response(code)
        self.send_header("Content-Type", headers.get("Content-Type", "application/json"))
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    do_GET = do_POST = _relay
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
PY
python3 "$WORK/link.py" "$LINK_PORT" "$TALON_URL" & pids+=($!)
link() { curl -fsS "http://127.0.0.1:${LINK_PORT}/__link/$1"; }

# ---- Talon: the installation, set up as the README documents it -----------
export TALON_DATA_DIR="$WORK/talon-data" TALON_AGENTS_DIR="$WORK/agents" TALON_GATEWAY_CONFIG="$WORK/talon.config.yaml"
export TALON_SECRETS_KEY="0123456789abcdef0123456789abcdef" TALON_SIGNING_KEY="n8n-live-signing-key-0123456789abcdef-0123456789" TALON_ADMIN_KEY="n8n-live-admin-key-0001"
unset TALON_APPROVER_KEY
cp "$EXAMPLE/talon.config.yaml" "$WORK/talon.config.yaml"
talon() { (cd "$WORK" && "$TALON_BIN" "$@"); }
view() { talon agents show refund-bot 2>&1; }

# 1. Register the AI use case. Its Talon key is issued once, here.
registration="$(talon agents add refund-bot --tenant acme --owner support-operations --description "Support refunds requested from the n8n workflow" 2>&1)"
AGENT_KEY="$(printf '%s\n' "$registration" | grep -oE 'talon_uc_[0-9a-f]{48}' | head -n1)"
[ -n "$AGENT_KEY" ] || { echo "the registration issued no key" >&2; printf '%s\n' "$registration" | grep -v talon_uc_ >&2; exit 1; }
check "talon agents add registers refund-bot under the company policy" "$(printf '%s\n' "$registration" | grep -c 'Registered refund-bot (tenant acme)')" "1"
# 2. Add the action and the use case's own rule to the registered file. The
# approval lifetime is shortened so that the expiry check below finishes in
# seconds. Queue mode needs longer: its worker-restart scenario approves,
# observes for 12 s that nothing claims, restarts an n8n worker and only then
# retries the claim (28.8 s from request to claim on a 2-vCPU host); with
# 25 s the retry's claim is refused approval_expired. The persisted wait claims
# 65 s after the request at the earliest: 120 s.
PERSISTED_WAIT=""; if [ -n "${N8N_QUEUE:-}" ] || [ "${N8N_PERSISTED_WAIT:-}" = 1 ]; then PERSISTED_WAIT=1; fi
if [ -n "$PERSISTED_WAIT" ]; then APPROVAL_LIFETIME=120s; elif [ -n "${N8N_QUEUE:-}" ]; then APPROVAL_LIFETIME=75s; else APPROVAL_LIFETIME=25s; fi
sed -e "s#https://refunds.internal/v1/refunds#http://127.0.0.1:${REFUND_PORT}/refunds#" -e "s#expires_after: 30m#expires_after: ${APPROVAL_LIFETIME}#" \
  "$EXAMPLE/use-case-action.append.yaml" >>"$TALON_AGENTS_DIR/refund-bot/agent.talon.yaml"
talon validate >/dev/null
# Registered is not connected: nothing runs yet.
check "before talon serve the use case is not active" "$(view | grep -c 'Status      Not active')" "1"
# 3. A reviewer: a separate identity with its own credential.
REVIEWER_KEY="$(talon approver add --name lead-1 --tenant acme --groups support-leads | grep -oE 'talon_appr_cred_[0-9a-f]+\.[A-Za-z0-9_-]+' | head -n1)"
[ -n "$REVIEWER_KEY" ] || { echo "no reviewer credential" >&2; exit 1; }
start_talon() {
  (cd "$WORK" && exec "$TALON_BIN" serve --host 127.0.0.1 --port "$TALON_PORT" --gateway --gateway-config talon.config.yaml) >>"$WORK/talon.log" 2>&1 &
  talon_pid=$!; pids+=("$talon_pid")
  wait_http "${TALON_URL}/health" 30
}
start_talon
wait_http "http://127.0.0.1:${LINK_PORT}/health" 20
check "a running Talon has loaded the use case; no request has arrived" "$(view | grep -cE 'Status      Waiting for its first request|Runtime     loaded by the running Talon process')" "2"

# The reviewer works with `talon approvals` and its own credential: never
# n8n, never the workflow's key, never the admin key.
approvals() { (cd "$WORK" && TALON_APPROVER_KEY="$REVIEWER_KEY" "$TALON_BIN" approvals "$@" --url "$TALON_URL"); }
approval_of() { # approval_of <operation id> → the id of its approval that can be decided now ("" if none)
  # As a reviewer does it: the listing names what needs a decision, and
  # `show` says which exact operation an approval authorizes.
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
decide() { # decide <approval id> approve|reject <reason> → "ok" or "refused"
  if approvals "$2" "$1" --reason "$3" >/dev/null 2>&1; then echo ok; else echo refused; fi
}
operation() { # operation <operation id> <field path> → the field of Talon's record, read with the use case's key
  curl -sS "${TALON_URL}/v1/action-operations/$1" -H "Authorization: Bearer ${AGENT_KEY}" | python3 -c 'import json,sys
try:
    v = (json.load(sys.stdin).get("operation") or {})
    for k in sys.argv[1].split("."): v = (v or {}).get(k)
    print("" if v is None else v)
except Exception: print("")' "$2"
}

# ---- n8n: import the real credentials and the real workflow, publish, start
export N8N_USER_FOLDER="$WORK/n8n" N8N_PORT N8N_LISTEN_ADDRESS=127.0.0.1 N8N_ENCRYPTION_KEY="n8n-live-encryption-key"
export N8N_DIAGNOSTICS_ENABLED=false N8N_VERSION_NOTIFICATIONS_ENABLED=false N8N_PERSONALIZATION_ENABLED=false N8N_HIRING_BANNER_ENABLED=false
export GENERIC_TIMEZONE=UTC N8N_LOG_LEVEL=warn N8N_TEMPLATES_ENABLED=false
if [ -n "${N8N_QUEUE:-}" ]; then
  # Every n8n process (the CLI imports too) uses Postgres; executions go
  # through Redis to the workers.
  export DB_TYPE=postgresdb EXECUTIONS_MODE=queue
  : "${DB_POSTGRESDB_HOST:?queue mode: set DB_POSTGRESDB_* (and QUEUE_BULL_REDIS_HOST)}" "${QUEUE_BULL_REDIS_HOST:?queue mode: set QUEUE_BULL_REDIS_HOST}"
  # The exact servers behind this run, asked with n8n's own drivers.
  node -e '
const need = require("module").createRequire(require("fs").realpathSync(process.argv[1])), env = process.env;
(async () => {
  const pg = new (need("pg").Client)({ host: env.DB_POSTGRESDB_HOST, port: env.DB_POSTGRESDB_PORT, database: env.DB_POSTGRESDB_DATABASE, user: env.DB_POSTGRESDB_USER, password: env.DB_POSTGRESDB_PASSWORD });
  await pg.connect();
  const postgres = (await pg.query("show server_version")).rows[0].server_version;
  await pg.end();
  const redis = new (need("ioredis"))({ host: env.QUEUE_BULL_REDIS_HOST, port: Number(env.QUEUE_BULL_REDIS_PORT || 6379) });
  console.log("queue mode: postgres %s, redis %s", postgres, /redis_version:(\S+)/.exec(await redis.info("server"))[1]);
  redis.disconnect();
})();' "$N8N_BIN"
fi
mkdir -p "$N8N_USER_FOLDER"
WEBHOOK_SECRET="n8n-live-webhook-caller-secret"
( umask 077; cat >"$WORK/credentials.json" <<JSON
[
  {"id": "talon-refund-bot-key", "name": "Talon refund-bot key", "type": "httpHeaderAuth", "data": {"name": "Authorization", "value": "Bearer ${AGENT_KEY}"}},
  {"id": "refund-webhook-caller", "name": "Refund webhook caller", "type": "httpHeaderAuth", "data": {"name": "X-Refund-Caller", "value": "${WEBHOOK_SECRET}"}}
]
JSON
)
python3 - "$EXAMPLE/refund-approval.workflow.json" "$WORK/workflow.json" "http://127.0.0.1:${LINK_PORT}" "${PERSISTED_WAIT:+persisted}" <<'PY'
import copy, json, sys
wf = json.load(open(sys.argv[1]))
wf["id"] = "talonrefundlive01"
for n in wf["nodes"]:
    if n["name"] == "Config":   # the one documented post-import edit: the Talon URL
        n["parameters"]["assignments"]["assignments"][0]["value"] = sys.argv[3]
out = [wf]
if sys.argv[4]:
    # The same workflow, two edits: its own webhook, and a 65 s Wait node,
    # which n8n stores as a waiting execution instead of sleeping in a worker.
    long = copy.deepcopy(wf)
    long["id"], long["name"] = "talonrefundwait01", wf["name"] + " (65 s wait)"
    for n in long["nodes"]:
        if n["type"] == "n8n-nodes-base.webhook":
            n["parameters"]["path"] = n["webhookId"] = "talon-refund-persisted"
        if n["type"] == "n8n-nodes-base.wait":
            assert n["parameters"] == {"amount": 5, "unit": "seconds"}, n["parameters"]
            n["parameters"]["amount"], n["webhookId"] = 65, "talon-refund-wait-persisted"
    out.append(long)
json.dump(out, open(sys.argv[2], "w"))
PY
{
  "$N8N_BIN" import:credentials --input="$WORK/credentials.json"
  "$N8N_BIN" import:workflow --input="$WORK/workflow.json"
  "$N8N_BIN" publish:workflow --id=talonrefundlive01
  if [ -n "$PERSISTED_WAIT" ]; then "$N8N_BIN" publish:workflow --id=talonrefundwait01; fi
} >"$WORK/n8n-import.log" 2>&1
check "the workflow imports and publishes on n8n $n8n_version" "$(grep -ciE 'error|fail' "$WORK/n8n-import.log" || true)" "0"
# Each n8n process runs its own task broker: one port each on this host.
N8N_RUNNERS_BROKER_PORT=5679 "$N8N_BIN" start >"$WORK/n8n.log" 2>&1 & pids+=($!)
declare -A worker_pid=()
start_worker() { # start_worker a|b: a queue worker; its log names the executions it runs
  local port=5680; [ "$1" = b ] && port=5681
  # info: the worker logs which executions it runs (warn elsewhere keeps the import log greppable).
  N8N_LOG_LEVEL=info N8N_RUNNERS_BROKER_PORT="$port" "$N8N_BIN" worker --concurrency=2 >>"$WORK/worker-$1.log" 2>&1 &
  worker_pid[$1]=$!; pids+=("$!")
  local deadline=$(( $(date +%s) + 180 ))
  until [ "$(grep -c 'n8n worker is now ready' "$WORK/worker-$1.log" 2>/dev/null || true)" -gt "${2:-0}" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "queue worker $1 did not start" >&2; tail -20 "$WORK/worker-$1.log" >&2; exit 1; }
    sleep 1
  done
}
worker_runs() { grep -c 'Worker started execution' "$WORK/worker-$1.log" 2>/dev/null || true; }
if [ -n "${N8N_QUEUE:-}" ]; then start_worker a; start_worker b; fi
wait_http "http://127.0.0.1:${N8N_PORT}/healthz" 180
# The production webhook is registered a while after n8n reports healthy.
# Registered means it answers an unauthenticated call with its credential
# check, 403: n8n answers other codes while it starts (503 "n8n is starting
# up", then 404 until the workflow is active), and a wait that stopped at the
# first answer that was not 404 let a run begin 60 s before the webhook
# existed (PR #658, 2026-12-05).
deadline=$(( $(date +%s) + 180 ))
for hook in "$WEBHOOK" ${PERSISTED_WAIT:+"${WEBHOOK%/talon-refund}/talon-refund-persisted"}; do
  until [ "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$hook" -H 'Content-Type: application/json' -d '{}')" = "403" ]; do
    [ "$(date +%s)" -lt "$deadline" ] || { echo "the workflow's webhook $hook was never registered (it never answered an unauthenticated call with 403)" >&2; exit 1; }
    sleep 1
  done
done

call() { # call <json body> [curl args...] → prints "<http status> <result field>" (FIELDS: other answer fields to print)
  local body="$1"; shift
  local st out
  out="$(mktemp "$WORK/resp.XXXXXX")"   # one answer file per call: a background call stays open across foreground calls
  # Longer than the longest approval lifetime (120 s): the expiry check waits it out.
  st="$(curl -sS -o "$out" -w '%{http_code}' --max-time 240 -X POST "$WEBHOOK" -H 'Content-Type: application/json' -H "X-Refund-Caller: ${WEBHOOK_SECRET}" "$@" -d "$body")"
  printf '%s %s' "$st" "$(python3 -c 'import json,sys
try: answer = json.load(open(sys.argv[1])); print(" ".join(str(answer.get(f, "")) for f in sys.argv[2].split()))
except Exception: print("")' "$out" "${FIELDS:-result}")"
}
refund() { printf '{"ticket_id":"%s","amount":"%s","currency":"EUR"}' "$1" "$2"; }
approved_refund() { # approved_refund <ticket> <amount> <reason>: the request waits, a reviewer approves, it is refunded
  local before; before="$(refunds)"
  call "$(refund "$1" "$2")" >"$WORK/$1.out" &
  local run=$! approval
  approval="$(wait_pending "refund-$1")"
  check "$2 EUR waits for a reviewer" "$([ -n "$approval" ] && echo pending)" "pending"
  check "$2 EUR: zero dispatch before the decision" "$(refunds)" "$before"
  check "$2 EUR: the reviewer approves with talon approvals" "$(decide "$approval" approve "$3")" "ok"
  wait "$run"
  check "$2 EUR is refunded after the approval" "$(cat "$WORK/$1.out")" "200 refunded"
  check "$2 EUR: exactly one dispatch" "$(refunds)" "$((before + 1))"
}

echo; echo "== ingress: nothing reaches Talon"
st="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$WEBHOOK" -H 'Content-Type: application/json' -d "$(refund T-1 30.00)")"
check "an unauthenticated webhook caller is refused by n8n" "$st" "403"
st="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$WEBHOOK" -H 'Content-Type: application/json' -H 'X-Refund-Caller: wrong' -d "$(refund T-1 30.00)")"
check "a wrong webhook credential is refused by n8n" "$st" "403"
check "a malformed ticket id is refused before Talon" "$(call '{"ticket_id":"T-1/../x","amount":"30.00","currency":"EUR"}')" "400 invalid_request"
check "a missing ticket id is refused before Talon" "$(call '{"amount":"30.00","currency":"EUR"}')" "400 invalid_request"
check "a numeric (non-string) amount is refused before Talon" "$(call '{"ticket_id":"T-2","amount":30,"currency":"EUR"}')" "400 invalid_request"
check "a missing amount is refused before Talon" "$(call '{"ticket_id":"T-2","currency":"EUR"}')" "400 invalid_request"
check "an amount with three fractional digits is refused before Talon" "$(call '{"ticket_id":"T-2","amount":"30.001","currency":"EUR"}')" "400 invalid_request"
check "a negative amount is refused before Talon" "$(call '{"ticket_id":"T-2","amount":"-30.00","currency":"EUR"}')" "400 invalid_request"
check "a missing currency is refused before Talon" "$(call '{"ticket_id":"T-2","amount":"30.00"}')" "400 invalid_request"
check "a malformed currency is refused before Talon" "$(call '{"ticket_id":"T-2","amount":"30.00","currency":"euro"}')" "400 invalid_request"
check "a malformed request_id is refused before Talon" "$(call '{"ticket_id":"T-2","amount":"30.00","currency":"EUR","request_id":"invalid/path"}')" "400 invalid_request"
check "ingress: no refund" "$(refunds)" "0"
# A well-formed currency the action does not accept reaches Talon and is
# refused by the action's trusted schema: nothing is bound, nothing dispatched.
check "a currency outside the action's schema is refused by Talon, not refunded" "$(call '{"ticket_id":"T-3","amount":"30.00","currency":"USD"}')" "409 not_authorized"
check "schema refusal: no refund" "$(refunds)" "0"

echo; echo "== allow: at or below 50.00"
check "30.00 EUR is refunded" "$(call "$(refund T-30 30.00)")" "200 refunded"
check "30.00 EUR: exactly one dispatch" "$(refunds)" "1"
# The workflow sends its n8n execution and workflow ids with the call that
# establishes the operation (docs/guides/investigate-an-action.md): an
# operator who has the execution id finds the operation from it.
correlation="$(talon audit verify --operation refund-T-30 2>/dev/null | sed -n 's/^ *Correlation *//p' || true)"
session="$(printf '%s\n' "$correlation" | sed -n 's/^session \(n8n-[0-9][0-9]*\) (client-asserted) · correlation id n8n-talonrefundlive01 (client-asserted)$/\1/p')"
check "the workflow sent its n8n execution and workflow ids; Talon recorded them as client-asserted" "$([ -n "$session" ] && echo recorded || echo "${correlation:-nothing}")" "recorded"
check "the execution is found from its id: its session is the use case's and lists the refund" "$(talon audit list --tenant acme --session "${session:-none}" 2>/dev/null | grep -cE '^ +Agent: +refund-bot$|create_refund_request')" "2"
check "50.00 EUR (the boundary) is refunded without a reviewer" "$(call "$(refund T-50 50.00)")" "200 refunded"
check "50.00 EUR: exactly one dispatch" "$(refunds)" "2"
check "replaying a finished operation answers 'refunded' from Talon's record" "$(call "$(refund T-30 30.00)")" "200 refunded"
check "replay: no second dispatch" "$(refunds)" "2"

echo; echo "== an answer that is not Talon's verdict for this operation never leads to a claim"
# Talon allows each of these 40.00 refunds and records the operation as
# authorized. The answer the workflow receives is altered on the way. The
# workflow must not claim: the operation stays authorized, nothing is
# dispatched.
tampered() { # tampered <mode> <ticket> <what>
  local before; before="$(refunds)"
  link "mode/$1" >/dev/null
  check "$3: the workflow reports no authorization" "$(call "$(refund "$2" 40.00)")" "409 not_authorized"
  link mode/ok >/dev/null
  check "$3: Talon had authorized the operation, and it was never claimed" "$(operation "refund-$2" operation_status) $(operation "refund-$2" attempt_count)" "authorized 0"
  check "$3: zero dispatch" "$(refunds)" "$before"
}
tampered tamper-id T-41 "the answer names another operation"
tampered tamper-arguments T-42 "the answer carries other arguments"
tampered tamper-status T-43 "an ALLOW delivered with a conflict status"
tampered tamper-body T-44 "an answer that is not JSON"
check "the four answers were really altered on the way" "$(link state | cut -d' ' -f3)" "4"

echo; echo "== deny: above 500.00 (the company's rule)"
check "500.01 EUR is denied" "$(call "$(refund T-501 500.01)")" "403 denied"
check "500.01 EUR is denied by the company's rule, not the use case's" "$(operation refund-T-501 matched_rule_source)" "company"
check "900.00 EUR is denied" "$(call "$(refund T-900 900.00)")" "403 denied"
check "deny: zero dispatch" "$(refunds)" "2"
check "a denied refund cannot be obtained under another id for the same ticket" "$(call '{"ticket_id":"T-900","amount":"900.00","currency":"EUR","request_id":"again"}')" "403 denied"
check "deny under another id: zero dispatch" "$(refunds)" "2"

echo; echo "== approval: above 50.00, at or below 500.00"
call "$(refund T-75 75.00)" >"$WORK/t75.out" &
t75=$!
approval="$(wait_pending refund-T-75)"
check "75.00 EUR waits for a reviewer" "$([ -n "$approval" ] && echo pending)" "pending"
check "75.00 EUR: zero dispatch before the decision" "$(refunds)" "2"
shown="$(approvals show "$approval" 2>&1 || true)"
check "talon approvals show names the action and the exact amount" "$(printf '%s\n' "$shown" | grep -q 'create_refund_request' && printf '%s\n' "$shown" | grep -q '75\.00' && echo yes || echo no)" "yes"
check "changed arguments under the same operation are a conflict, not a refund" "$(call "$(refund T-75 450.00)")" "409 not_authorized"
check "the workflow's own key cannot decide (reviewer API)" "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${TALON_URL}/v1/approvals/${approval}/decisions" -H "Authorization: Bearer ${AGENT_KEY}" -H 'Content-Type: application/json' -d '{"decision":"approve","reason":"self"}')" "401"
check "the workflow's own key cannot decide (talon approvals)" "$( (cd "$WORK" && TALON_APPROVER_KEY="$AGENT_KEY" "$TALON_BIN" approvals approve "$approval" --reason self --url "$TALON_URL" >/dev/null 2>&1) && echo decided || echo refused)" "refused"
check "the admin key cannot decide" "$(curl -sS -o /dev/null -w '%{http_code}' -X POST "${TALON_URL}/v1/approvals/${approval}/decisions" -H "X-Talon-Admin-Key: ${TALON_ADMIN_KEY}" -H "Authorization: Bearer ${TALON_ADMIN_KEY}" -H 'Content-Type: application/json' -d '{"decision":"approve","reason":"admin"}')" "401"
check "refused decisions: still zero dispatch" "$(refunds)" "2"
check "the reviewer approves with talon approvals" "$(decide "$approval" approve "customer verified")" "ok"
wait "$t75"
check "75.00 EUR is refunded after the approval" "$(cat "$WORK/t75.out")" "200 refunded"
check "75.00 EUR: exactly one dispatch" "$(refunds)" "3"
approved_refund T-5001 50.01 "just above the use case's threshold"
approved_refund T-500 500.00 "the upper boundary"
check "approvals: five dispatches so far" "$(refunds)" "5"

echo; echo "== rejection and expiry"
call "$(refund T-76 76.00)" >"$WORK/t76.out" &
t76=$!
approval="$(wait_pending refund-T-76)"
check "the reviewer rejects with talon approvals" "$(decide "$approval" reject "duplicate")" "ok"
wait "$t76"
check "a rejected approval is not refunded" "$(cat "$WORK/t76.out")" "409 not_approved"
check "the approval lifetime is ${APPROVAL_LIFETIME} here; an undecided approval expires" "$(call "$(refund T-77 77.00)")" "409 not_approved"
check "rejection and expiry: zero dispatch" "$(refunds)" "5"

echo; echo "== concurrent identical requests"
runs_a="$(worker_runs a)"; runs_b="$(worker_runs b)"
for i in 1 2 3 4; do call "$(refund T-31 31.00)" >"$WORK/c$i.out" & cpid[i]=$!; done
for i in 1 2 3 4; do wait "${cpid[$i]}"; done
check "four concurrent requests for one operation: one dispatch" "$(refunds)" "6"
if [ -n "${N8N_QUEUE:-}" ]; then
  check "queue mode: the four concurrent runs were executed by both workers" "$([ "$(worker_runs a)" -gt "$runs_a" ] && [ "$(worker_runs b)" -gt "$runs_b" ] && echo both)" "both"
fi
# Each run answers from Talon's state: the one that claimed reports the
# refund, one that arrives after it reports the same recorded refund, one
# that raced it reports 409. None causes a second dispatch.
check "at least one of them reports the refund" "$([ "$(cat "$WORK"/c[1-4].out | grep -c '200 refunded' || true)" -ge 1 ] && echo yes)" "yes"

echo; echo "== distinct operations sharing one business ticket"
check "a second legitimate request on T-30 is an operation of its own" "$(call '{"ticket_id":"T-30","amount":"30.00","currency":"EUR","request_id":"second"}')" "200 refunded"
check "two requests on one ticket: two dispatches" "$(refunds)" "7"
check "a retry reuses the same request_id" "$(call '{"ticket_id":"T-30","amount":"30.00","currency":"EUR","request_id":"second"}')" "200 refunded"
check "same request_id: no duplicate dispatch" "$(refunds)" "7"

echo; echo "== the refund service accepts the request and loses its answer"
curl -fsS "http://127.0.0.1:${REFUND_PORT}/mode/lossy" >/dev/null
check "the workflow reports UNKNOWN" "$(call "$(refund T-32 32.00)")" "202 unknown"
check "the refund service was called once" "$(refunds)" "8"
curl -fsS "http://127.0.0.1:${REFUND_PORT}/mode/ok" >/dev/null
check "the same request again still reports UNKNOWN" "$(call "$(refund T-32 32.00)")" "202 unknown"
check "unknown: no blind retry" "$(refunds)" "8"
# The operator's reconciliation step (Talon has no reconciliation command):
# the attempt's Idempotency-Key, read from Talon, looked up in the business
# system. Found once: the refund happened; nothing is to be resent.
check "reconciliation: the unknown attempt's Idempotency-Key is in the refund service exactly once" "$(curl -fsS "http://127.0.0.1:${REFUND_PORT}/count" | python3 -c 'import json,sys; print(json.load(sys.stdin)["keys"].count(sys.argv[1]))' "$(operation refund-T-32 latest_attempt.idempotency_key)")" "1"

echo; echo "== the connection to Talon is lost during the claim"
link mode/cut-claim >/dev/null
st="$(call "$(refund T-34 34.00)" | cut -d' ' -f1)"
check "the claim reached Talon and its answer was dropped on the way back" "$(link state | cut -d' ' -f2)" "1"
check "the run fails: it reports neither a refund nor that none happened" "$([ "$st" -ge 500 ] && echo failed || echo "$st")" "failed"
check "Talon's record of the operation is authoritative" "$(operation refund-T-34 operation_status)" "succeeded"
link mode/ok >/dev/null
check "the same request again reports the recorded refund" "$(call "$(refund T-34 34.00)")" "200 refunded"

echo; echo "== a contradictory answer to the claim is not a refund"
# Talon claims and dispatches; its answer arrives with a server-error status
# although the body says "succeeded". The workflow must not report a refund
# from it. The same request again is a legitimate replay: Talon answers from
# its record (409 operation_already_succeeded) and that IS reported.
before_contradiction="$(refunds)"
link mode/tamper-claim >/dev/null
check "a 'succeeded' body under a server-error status is not reported as refunded" "$(call "$(refund T-35 35.00)")" "409 not_completed"
link mode/ok >/dev/null
check "Talon had dispatched that refund once" "$(refunds)" "$((before_contradiction + 1))"
check "the same request again is a legitimate replay and reports the recorded refund" "$(call "$(refund T-35 35.00)")" "200 refunded"
check "contradictory claim answer: no second dispatch" "$(refunds)" "$((before_contradiction + 1))"

echo; echo "== Talon unavailable before the operation exists"
before_outage="$(refunds)"
kill "$talon_pid"; wait "$talon_pid" 2>/dev/null || true
st="$(call "$(refund T-33 33.00)" | cut -d' ' -f1)"
check "with Talon stopped the run fails (no fallback path)" "$([ "$st" -ge 500 ] && echo failed || echo "$st")" "failed"
check "Talon stopped: zero dispatch" "$(refunds)" "$before_outage"
start_talon

if [ -n "${N8N_QUEUE:-}" ]; then
  echo; echo "== queue mode: the worker running an approval wait is killed"
  before_restart="$(refunds)"; runs_a="$(worker_runs a)"; runs_b="$(worker_runs b)"
  call "$(refund T-249 249.00)" >"$WORK/t249-first.out" &
  first_run=$!
  approval="$(wait_pending refund-T-249)"
  check "249.00 EUR waits for a reviewer" "$([ -n "$approval" ] && echo pending)" "pending"
  if [ "$(worker_runs a)" -gt "$runs_a" ]; then victim=a; else victim=b; fi
  kill -9 "${worker_pid[$victim]}"; wait "${worker_pid[$victim]}" 2>/dev/null || true
  check "the reviewer approves after the worker holding the wait was killed" "$(decide "$approval" approve "worker restart")" "ok"
  sleep 12   # an observation window of more than two of the workflow's 5 s polls: no process is left to claim
  check "worker killed: the approved operation is not claimed by anyone; zero dispatch" "$(operation refund-T-249 operation_status) $(operation refund-T-249 attempt_count) $(refunds)" "authorized 0 $before_restart"
  start_worker "$victim" 1
  check "the caller retries the same request on the restarted fleet: refunded" "$(call "$(refund T-249 249.00)")" "200 refunded"
  check "worker restart: exactly one dispatch" "$(refunds)" "$((before_restart + 1))"
  # The workflow reads the approved operation instead of claiming it again:
  # "not approved" with Talon's status for it, and no dispatch.
  check "a further retry answers not_approved with status succeeded and dispatches nothing" "$(FIELDS="result status" call "$(refund T-249 249.00)") $(refunds)" "409 not_approved succeeded $((before_restart + 1))"
  wait "$first_run" || true
  check "the run on the killed worker reported no refund" "$(st="$(cut -d' ' -f1 < "$WORK/t249-first.out")"; [ "$st" = 200 ] && echo "refunded" || echo "no refund")" "no refund"
  # The executions the workers started during this scenario: the killed run,
  # the retry and the further retry. Their ids differ; the operation is one.
  executions="$( { grep -oE 'Worker started execution [0-9]+' "$WORK/worker-a.log" | tail -n +"$((runs_a + 1))"
                   grep -oE 'Worker started execution [0-9]+' "$WORK/worker-b.log" | tail -n +"$((runs_b + 1))"; } | awk '{print $4}' | sort -u | wc -l | tr -d ' ')"
  check "operation identity: three executions with distinct ids, one operation, one attempt" "$executions $(operation refund-T-249 attempt_count)" "3 1"
fi

if [ -n "$PERSISTED_WAIT" ]; then
  echo; echo "== a wait n8n stores (65 s): the approval is decided while no worker holds the execution"
  # The newest execution of the 65 s copy in n8n's own database: "<id> <status> <waitTill or ->".
  stored_execution() {
    if [ -n "${N8N_QUEUE:-}" ]; then
      node -e '
const need = require("module").createRequire(require("fs").realpathSync(process.argv[1])), env = process.env;
(async () => {
  const pg = new (need("pg").Client)({ host: env.DB_POSTGRESDB_HOST, port: env.DB_POSTGRESDB_PORT, database: env.DB_POSTGRESDB_DATABASE, user: env.DB_POSTGRESDB_USER, password: env.DB_POSTGRESDB_PASSWORD });
  await pg.connect();
  const r = (await pg.query(`select id, status, "waitTill" from execution_entity where "workflowId" = $1 order by id desc limit 1`, ["talonrefundwait01"])).rows[0];
  await pg.end();
  console.log(r ? [r.id, r.status, r.waitTill ? Math.floor(new Date(r.waitTill).getTime() / 1000) : "-"].join(" ") : "none");
})().catch(() => console.log("unreadable"));' "$N8N_BIN"
    else
      python3 -c 'import datetime, sqlite3, sys
r = sqlite3.connect(sys.argv[1]).execute("select id, status, waitTill from execution_entity where workflowId = ? order by id desc limit 1", ("talonrefundwait01",)).fetchone()
def epoch(v):  # stored as UTC "YYYY-MM-DD HH:MM:SS.sss"
    if not v: return "-"
    return str(int(datetime.datetime.strptime(str(v).replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()))
print(" ".join([str(r[0]), r[1], epoch(r[2])]) if r else "none")' "$N8N_USER_FOLDER/.n8n/database.sqlite" 2>/dev/null || echo unreadable
    fi
  }
  before_wait="$(refunds)"
  curl -sS -o "$WORK/t650.out" -w '%{http_code}' --max-time 240 -X POST "${WEBHOOK%/talon-refund}/talon-refund-persisted" -H 'Content-Type: application/json' -H "X-Refund-Caller: ${WEBHOOK_SECRET}" \
    -d "$(refund T-650 249.00)" >"$WORK/t650.status" 2>/dev/null &
  persisted_run=$!
  approval="$(wait_pending refund-T-650)"
  check "249.00 EUR on the 65 s copy waits for a reviewer" "$([ -n "$approval" ] && echo pending)" "pending"
  stored_state() { printf '%s' "$1" | awk '{ print $2, ($3 ~ /^[0-9]+$/ ? "set" : "-") }'; }
  deadline=$(( $(date +%s) + 30 )); stored="$(stored_execution)"
  until [ "$(stored_state "$stored")" = "waiting set" ] || [ "$(date +%s)" -ge "$deadline" ]; do sleep 1; stored="$(stored_execution)"; done
  check "n8n stored the execution as waiting, with the time it resumes" "$(stored_state "$stored")" "waiting set"
  execution_id="$(printf '%s' "$stored" | cut -d' ' -f1)"; resume_at="$(printf '%s' "$stored" | cut -d' ' -f3)"
  if [ -n "${N8N_QUEUE:-}" ]; then
    starter=""; for w in a b; do grep -qE "Worker started execution ${execution_id}([^0-9]|$)" "$WORK/worker-$w.log" 2>/dev/null && starter="$w"; done
    check "a worker started the execution" "$([ -n "$starter" ] && echo yes)" "yes"
    survivor=a; [ "$starter" = a ] && survivor=b
    # Killed once its job is complete (the execution is stored, the worker
    # holds nothing): a kill before that could leave a stalled job that the
    # queue hands to the other worker, which is not the case under test.
    deadline=$(( $(date +%s) + 30 ))
    until grep -qE "Worker finished execution ${execution_id}([^0-9]|$)" "$WORK/worker-${starter:-a}.log" 2>/dev/null || [ "$(date +%s)" -ge "$deadline" ]; do sleep 1; done
    check "the worker that started the execution finished its job (the wait is n8n's now)" "$(grep -cE "Worker finished execution ${execution_id}([^0-9]|$)" "$WORK/worker-${starter:-a}.log" 2>/dev/null || true)" "1"
    kill -9 "${worker_pid[${starter:-a}]}"; wait "${worker_pid[${starter:-a}]}" 2>/dev/null || true
  fi
  check "the reviewer approves while n8n holds the execution as waiting" "$(decide "$approval" approve "persisted wait")" "ok"
  check "the approval itself dispatches nothing" "$(operation refund-T-650 operation_status) $(operation refund-T-650 attempt_count) $(refunds)" "authorized 0 $before_wait"
  # Approved, and still nothing until n8n resumes the execution at its stored
  # time: looked at again 3 s before that time.
  if [[ "$resume_at" =~ ^[0-9]+$ ]]; then
    while [ "$(date +%s)" -lt "$(( resume_at - 3 ))" ]; do sleep 1; done
    check "approved, and zero dispatch until 3 s before the stored resume time" "$(operation refund-T-650 attempt_count) $(refunds)" "0 $before_wait"
  fi
  # n8n resumes the execution at its wait time (65 s after it began waiting);
  # the refund service's own counter decides.
  deadline=$(( $(date +%s) + 150 ))
  until [ "$(refunds)" -gt "$before_wait" ] || [ "$(date +%s)" -ge "$deadline" ]; do sleep 2; done
  check "n8n resumed the stored execution and it claimed: exactly one dispatch" "$(refunds)" "$((before_wait + 1))"
  if [ -n "${N8N_QUEUE:-}" ]; then
    check "the other worker resumed it (the one that started it was killed)" "$(grep -cE "Worker started execution ${execution_id}([^0-9]|$)" "$WORK/worker-${survivor}.log" 2>/dev/null || true)" "1"
  fi
  deadline=$(( $(date +%s) + 30 )); stored="$(stored_execution)"
  until [ "$(printf '%s' "$stored" | cut -d' ' -f2)" = "success" ] || [ "$(date +%s)" -ge "$deadline" ]; do sleep 1; stored="$(stored_execution)"; done
  check "the resumed execution is the same one, and it finished" "$(printf '%s' "$stored" | cut -d' ' -f1-2)" "$execution_id success"
  check "persisted wait: one operation, one attempt, succeeded; no second dispatch" "$(operation refund-T-650 operation_status) $(operation refund-T-650 attempt_count) $(refunds)" "succeeded 1 $((before_wait + 1))"
  wait "$persisted_run" || true
  echo "INFO the caller of the 65 s run received HTTP $(cat "$WORK/t650.status" 2>/dev/null || echo none): $(head -c 200 "$WORK/t650.out" 2>/dev/null)"
  if [ -n "${N8N_QUEUE:-}" ]; then start_worker "${starter:-a}" "$(grep -c 'n8n worker is now ready' "$WORK/worker-${starter:-a}.log")"; fi
fi

echo; echo "== no bypass, and proof"
check "every call the refund service received carried Talon's idempotency key" "$(curl -fsS "http://127.0.0.1:${REFUND_PORT}/count" | python3 -c 'import json,sys
s = json.load(sys.stdin); keys = s["keys"]
print("yes" if len(keys) == s["calls"] and all(keys) else "no")')" "yes"
check "the workflow export names no refund service" "$(grep -c "127.0.0.1:${REFUND_PORT}\|refunds.internal" "$WORK/workflow.json" || true)" "0"
# Strict: the verifier must exit 0 AND print "Lifecycle: VALID". The absence
# of the word INVALID proves nothing (a missing or incomplete lifecycle does
# not print it either).
lifecycle() { # lifecycle <operation id> [data dir] → "valid", or what the verifier said instead
  local out
  if ! out="$(cd "$WORK" && TALON_DATA_DIR="${2:-$TALON_DATA_DIR}" "$TALON_BIN" audit verify --operation "$1" 2>&1)"; then echo "not valid (the verifier failed)"; return 0; fi
  case "$(printf '%s\n' "$out" | sed -n 's/^Lifecycle: //p')" in
    VALID) echo valid ;;
    "") echo "not valid (no lifecycle verdict)" ;;
    *) echo "not valid ($(printf '%s\n' "$out" | sed -n 's/^Lifecycle: //p'))" ;;
  esac
}
# Every operation that reached an end: allowed, approved, denied, rejected,
# unknown, and the two whose claim answer was lost or altered on the way.
queue_ops=""; if [ -n "${N8N_QUEUE:-}" ]; then queue_ops="refund-T-249"; fi
if [ -n "$PERSISTED_WAIT" ]; then queue_ops="$queue_ops refund-T-650"; fi
for op in refund-T-30 refund-T-50 refund-T-75 refund-T-5001 refund-T-500 refund-T-501 refund-T-900 refund-T-76 refund-T-31 refund-T-32 refund-T-34 refund-T-35 refund-T-30-second $queue_ops; do
  check "lifecycle of $op: the verifier exits 0 and prints Lifecycle: VALID" "$(lifecycle "$op")" "valid"
done
# The approval that expired undecided was never claimed, and Talon records
# an expiry when the operation is next claimed. Its lifecycle is therefore
# open, and the verifier says so: it must not read VALID, and it shows that
# nothing was attempted.
check "the expired, never claimed operation has an open lifecycle, not a VALID one" "$(lifecycle refund-T-77)" "not valid (INCOMPLETE)"
check "the expired operation was never attempted" "$(operation refund-T-77 operation_status) $(operation refund-T-77 attempt_count)" "awaiting_approval 0"
# The assertion can fail: missing, altered and incomplete evidence do not
# pass it. Copies of the evidence store are altered, with Talon stopped.
kill "$talon_pid"; wait "$talon_pid" 2>/dev/null || true
check "an operation without evidence does not pass" "$(lifecycle refund-NONE-0 | cut -c1-9)" "not valid"
alter_evidence() { # alter_evidence <copy dir> <operation id> alter|drop → rows touched
  cp -R "$TALON_DATA_DIR" "$1"
  python3 - "$1" "$2" "$3" <<'PY'
import glob, sqlite3, sys
touched = 0
for path in glob.glob(sys.argv[1] + "/*.db"):
    db = sqlite3.connect(path)
    try:
        like = '%"' + sys.argv[2] + '"%'
        if sys.argv[3] == "alter":
            touched += db.execute("UPDATE evidence SET evidence_json = replace(evidence_json, 'create_refund_request', 'create_refund_requesX') WHERE evidence_json LIKE ?", (like,)).rowcount
        else:
            row = db.execute("SELECT rowid FROM evidence WHERE evidence_json LIKE ? ORDER BY rowid LIMIT 1", (like,)).fetchone()
            if row: touched += db.execute("DELETE FROM evidence WHERE rowid = ?", row).rowcount
        db.commit()
    except sqlite3.OperationalError:
        pass
    finally:
        db.close()
print(touched)
PY
}
check "evidence of refund-T-30 was altered in a copy of the store" "$([ "$(alter_evidence "$WORK/evidence-altered" refund-T-30 alter)" -ge 1 ] && echo yes)" "yes"
check "altered evidence does not pass" "$(lifecycle refund-T-30 "$WORK/evidence-altered" | cut -c1-9)" "not valid"
check "the first record of refund-T-75 was removed in a copy of the store" "$(alter_evidence "$WORK/evidence-incomplete" refund-T-75 drop)" "1"
check "an incomplete lifecycle does not pass" "$(lifecycle refund-T-75 "$WORK/evidence-incomplete" | cut -c1-9)" "not valid"
check "the untouched store still passes" "$(lifecycle refund-T-30)" "valid"
start_talon
check "talon agents show names the use case's newest Action Gateway record, from this installation's evidence" "$(view | grep -c '· Action Gateway ·' | sed 's/^[1-9][0-9]*$/yes/')" "yes"
echo "--- talon agents show refund-bot"; view | sed -n 1,24p
echo "--- refund service: $(refunds) calls"

echo
if [ "$failures" -eq 0 ]; then echo "PASS n8n-refund-live on n8n $n8n_version"; else echo "FAIL n8n-refund-live: $failures failed"; exit 1; fi
