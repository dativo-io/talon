"""Checks one scripts/n8n-compat.sh run (#575): model discovery through n8n's
credential test and model picker, what each stock n8n workflow returned,
what Talon forwarded to the mock provider, and Talon's own view; in the
private-network profile also Talon's boundary as seen from n8n's network.
Prints one PASS or FAIL line per check; exits 1 on any FAIL.

Usage: check.py <run-dir>
"""
import json
import os
import re
import sys

from n8n_output import execution_document, predates_discovery, sanitized_tail  # noqa: E402


def load(name):
    path = os.path.join(W, name)
    return [json.loads(line) for line in open(path)] if os.path.exists(path) else []


W = sys.argv[1]
REQUESTS = load("requests.jsonl")
BACKUP = load("requests-backup.jsonl")
DROP = load("requests-drop.jsonl")
PRIVATE = open(os.path.join(W, "network.txt")).read().strip() == "private"
TALON_KEY = next(c for c in json.load(open(os.path.join(W, "wf", "credentials.json"))) if c["type"] == "openAiApi")["data"]["apiKey"]
failures = 0
streamed = True


def check(ok, what):
    global failures
    print(("PASS " if ok else "FAIL ") + what)
    if not ok:
        failures += 1


def forwarded(name, log=None, prefix="slice"):
    start, end = (int(x) for x in open(os.path.join(W, "%s-%s.txt" % (prefix, name))).read().split())
    return (REQUESTS if log is None else log)[start:end]


def execution(wid):
    """(exit code, last node's first output item or None, raw output). A
    successful exit without a well-formed execution document is a failure
    with the reason printed, never a parse crash."""
    raw = open(os.path.join(W, "out-%s.txt" % wid)).read()
    code = int(open(os.path.join(W, "exit-%s.txt" % wid)).read().strip())
    if code != 0:
        return code, None, raw
    doc = execution_document(raw)
    if doc is None:
        check(False, "%s: n8n printed no execution document\n%s" % (wid, sanitized_tail(raw)))
        return code, None, raw
    rd = doc["data"]["resultData"]
    try:
        output = rd["runData"][rd["lastNodeExecuted"]][0]["data"]["main"][0][0]["json"]
    except (KeyError, IndexError, TypeError):
        check(False, "%s: the execution document has no output for its last node (%r)\n%s" % (wid, rd.get("lastNodeExecuted"), sanitized_tail(raw)))
        return code, None, raw
    return code, output, raw


# --- Model discovery through n8n, before the first workflow -------------
# n8n's OpenAI credential test and the Chat Model's model picker list models
# with GET <Base URL>/models. Releases before v1.18.0 do not serve it (Talon
# answers 405): for such a release, keyed on `talon version`, the discovery
# checks are NOT RUN. A source build ("Talon dev") must serve discovery.
version_line = (open(os.path.join(W, "talon-version.txt")).read().splitlines() or [""])[0]
legacy = predates_discovery(version_line)
DISC = json.load(open(os.path.join(W, "discovery.json")))
test_body = DISC["credential_test"]["body"] if isinstance(DISC["credential_test"]["body"], dict) else {}
picker = DISC["model_picker"]
picked = None
if picker["status"] == 200 and isinstance(picker["body"], dict):
    picked = [r.get("value") for r in picker["body"].get("results") or []]
check(DISC["owner_setup"]["session"], "n8n REST API: the owner is set up and signed in (HTTP %s)" % DISC["owner_setup"]["status"])
if legacy:
    print("NOTE n8n's credential test and model picker NOT RUN: %s predates model discovery (v1.18.0)" % version_line)
else:
    auths = [r.get("authorization") or "" for r in load("requests-models.jsonl")]
    log = re.sub(r"\x1b\[[0-9;]*m", "", open(os.path.join(W, "serve.log"), errors="replace").read())
    served = [line for line in log.splitlines() if re.search(r"\bgateway_model_list\b", line) and "n8n-support" in line]
    check(test_body.get("status") == "OK", "model discovery: n8n's OpenAI credential test passes (got %s)" % json.dumps(test_body))
    check(picked == ["gpt-4o-mini"],
          "model discovery: the Chat Model's model picker (v1.3) lists gpt-4o-mini and leaves out gpt-4-turbo, which the provider lists and the company policy blocks (got HTTP %s, %s)" % (picker["status"], picked))
    check(len(auths) == 2 and all(a == "Bearer mock-provider-key" for a in auths),
          "model discovery: Talon read the provider's model list with its vault key, never the use case's key (%d calls)" % len(auths))
    check(len(served) == 2, "model discovery: Talon logged each list it served (gateway_model_list, %d lines)" % len(served))
show = open(os.path.join(W, "agents-show-discovery.txt")).read()
check("Waiting for its first request" in show,
      "model discovery before the first workflow: talon agents show still reads Waiting for its first request")
check(open(os.path.join(W, "requests-after-discovery.txt")).read().strip() == "0",
      "model discovery: no model request reached the provider (no inference, nothing to account)")

# --- Executed workflows: stock nodes, the guide's credential -------------
OK_CASES = [
    ("w1chainrespapi01", "Basic LLM Chain, Chat Model v1.3 defaults (Responses API)", {"text": "Hello"}, ["/v1/responses"]),
    ("w2chaincompl0001", "Basic LLM Chain, Responses API off (Chat Completions)", {"text": "Hello"}, ["/v1/chat/completions"]),
    ("w3agenttool00001", "AI Agent v3.1 with a tool, two-step tool round trip", {"output": "The answer is 42."}, ["/v1/responses", "/v1/responses"]),
    ("w4chainjson00001", "JSON response format", {"greeting": "hello", "language": "en"}, ["/v1/chat/completions"]),
    ("w6agentforbid001", "AI Agent with a tool the company forbids", {"output": "Hello"}, ["/v1/responses"]),
]
for wid, what, want, paths in OK_CASES:
    code, output, raw = execution(wid)
    reqs = forwarded(wid)
    ok = code == 0 and output == want
    check(ok, "%s: the workflow returns %s (got exit %d, %s)%s" % (what, json.dumps(want), code, json.dumps(output), "" if ok else "\n" + sanitized_tail(raw)))
    check([r["path"] for r in reqs] == paths, "%s: Talon forwarded %s (got %s)" % (what, paths, [r["path"] for r in reqs]))

reqs = forwarded("w3agenttool00001")
check(len(reqs) == 2 and reqs[0].get("tools") == ["Calculator"] and reqs[1].get("has_tool_output") is True,
      "AI Agent: the tool definition reached the model and the tool's result came back to it")
reqs = forwarded("w4chainjson00001")
check(len(reqs) == 1 and reqs[0].get("json") is True, "JSON response format: the JSON request reached the model")
reqs = forwarded("w6agentforbid001")
check(len(reqs) == 1 and reqs[0].get("tools") == [], "forbidden tool (delete_*): removed from the request before the model saw it")

code, output, raw = execution("w8httpnode000001")
reqs = forwarded("w8httpnode000001")
content = ((output or {}).get("choices") or [{}])[0].get("message", {}).get("content")
check(code == 0 and content == "Hello", "HTTP Request node with Header Auth: answered through Talon (got exit %d, content %r)" % (code, content))
check([r["path"] for r in reqs] == ["/v1/chat/completions"], "HTTP Request node: Talon forwarded /v1/chat/completions")

# A provider that breaks off its answer after the success headers: before
# #627 Talon relayed an empty 200 and the stock node finished with an empty
# item, so the workflow continued on nothing.
code, output, raw = execution("wDhttpdrop000001")
check(code != 0 and "upstream provider failed" in raw,
      "HTTP Request node, provider breaks off its answer: the node fails with Talon's explicit 502, it does not finish with an empty item (got exit %d)%s" % (code, "" if code != 0 else "\n" + sanitized_tail(raw)))
check(len(DROP) == 1, "HTTP Request node, provider breaks off its answer: the provider received the request once (got %d)" % len(DROP))

# --- The company policy denies before any provider call -----------------
for wid, what in (("w5chainpii000001", "Chat Completions"), ("w7chainpiiresp01", "Responses API")):
    code, _, raw = execution(wid)
    check(code != 0, "personal data (%s): the n8n node fails" % what)
    check("PII" in raw, "personal data (%s): Talon's reason reaches n8n's error details" % what)
    check(forwarded(wid) == [] and forwarded(wid, BACKUP, "slice-backup") == [], "personal data (%s): nothing reached the provider or the backup provider" % what)

# --- Fallback stays governed --------------------------------------------
# n8n-managed: the agent's primary model is one Talon refuses (unpriced under
# the company cost cap); its fallback model, on the same Talon credential,
# answers. Only the fallback request reached the provider.
code, output, raw = execution("wBn8nfallback001")
reqs = forwarded("wBn8nfallback001")
ok = code == 0 and output == {"output": "Hello"}
check(ok, "n8n fallback model on the Talon credential: the agent answers through its fallback (got exit %d, %s)%s" % (code, json.dumps(output), "" if ok else "\n" + sanitized_tail(raw)))
check([r.get("model") for r in reqs] == ["gpt-4o-mini"],
      "n8n fallback: Talon refused the primary model before any dispatch; only the fallback request reached the provider (got %s)" % [r.get("model") for r in reqs])
# Talon-managed: the upstream answers the model 503; Talon's provider fallback
# chain sends it to the backup provider; n8n sees one answer.
code, output, raw = execution("wCtalonfallback1")
reqs, backup = forwarded("wCtalonfallback1"), forwarded("wCtalonfallback1", BACKUP, "slice-backup")
ok = code == 0 and output == {"text": "Hello"}
check(ok, "Talon provider fallback: the workflow gets the backup provider's answer (got exit %d, %s)%s" % (code, json.dumps(output), "" if ok else "\n" + sanitized_tail(raw)))
check([(r.get("model"), r.get("status")) for r in reqs] == [("gpt-4o", 503)] and [r.get("model") for r in backup] == ["gpt-4o-mini"],
      "Talon provider fallback: the primary failed once (503), the backup provider answered the rewritten model (primary %s, backup %s)"
      % ([(r.get("model"), r.get("status")) for r in reqs], [r.get("model") for r in backup]))
print("NOTE fallback to a model on a direct provider credential bypasses Talon: outside the supported governed configuration, NOT TESTED")

# --- Streaming through a streaming webhook and the AI Agent -------------
for path, upstream in (("talon-stream-responses", "/v1/responses"), ("talon-stream-completions", "/v1/chat/completions")):
    body = open(os.path.join(W, "body-%s.txt" % path)).read()
    events = [json.loads(line) for line in body.replace("}{", "}\n{").splitlines() if line.strip().startswith("{")]
    text = "".join(e.get("content", "") for e in events if e.get("type") == "item")
    reqs = forwarded(path)
    streamed = streamed and text == "Hello"
    check(text == "Hello" and any(e.get("type") == "end" for e in events),
          "streaming (%s): n8n streamed the answer to its caller (got %r)" % (upstream, text))
    check([r["path"] for r in reqs] == [upstream] and all(r["stream"] for r in reqs),
          "streaming (%s): Talon forwarded a streaming request" % upstream)

# --- Every provider request came through Talon, and Talon recorded it ---
# Talon replaces the use-case key n8n holds with the provider key from its
# vault, so a request carrying that key came through Talon. Each provider's
# ledger must equal the allowed Talon records naming that provider (a request
# record, or a failover-attempt record for an attempt retried elsewhere); a
# denied record reached no provider.
upstream = REQUESTS + BACKUP + DROP
check(len(upstream) > 0 and all(r.get("auth") == "provider-key" for r in upstream),
      "credentials: every request the providers received carried the provider key from Talon's vault, never the use-case key n8n holds (%d requests)" % len(upstream))
evidence_path = os.path.join(W, "evidence.json")
records = json.load(open(evidence_path)).get("records", []) if os.path.exists(evidence_path) else []
dispatched = {}
for r in records:
    if r.get("invocation_type") in ("gateway", "gateway_failover_attempt") and (r.get("policy_decision") or {}).get("allowed"):
        provider = (r.get("routing_decision") or {}).get("selected_provider")
        dispatched[provider] = dispatched.get(provider, 0) + 1
want = {"openai": len(REQUESTS), "openai-backup": len(BACKUP), "openai-drop": len(DROP)}
check(len(records) > 0 and dispatched == {k: v for k, v in want.items() if v},
      "ledgers agree with Talon's evidence: requests each provider received %s, allowed Talon records per provider %s" % (want, dispatched))

# --- The private-network profile (TALON_N8N_NETWORK=private) -------------
if PRIVATE:
    raw = open(os.path.join(W, "private-probe.json")).read()
    try:
        probe = dict(json.loads(raw))
    except (ValueError, TypeError):
        probe = {}
        check(False, "private network: the probe from n8n's network printed no result\n%s" % sanitized_tail(raw))
    check(probe.get("health") == 200, "private network: n8n's network reaches Talon by service name, http://talon:8080 (health %s)" % probe.get("health"))
    check((probe.get("admin"), probe.get("noauth"), probe.get("usecase")) == (200, 401, 401),
          "private network: from n8n's network, Talon's admin API answers the admin key and refuses no credential and n8n's use-case key (%s, %s, %s)"
          % (probe.get("admin"), probe.get("noauth"), probe.get("usecase")))
    creds = json.load(open(os.path.join(W, "n8n-credentials.json")))
    stored = next((c["data"] for c in creds if c.get("type") == "openAiApi"), {})
    check(stored.get("url") == "http://talon:8080/v1/proxy/openai/v1" and stored.get("apiKey") == TALON_KEY,
          "private network: n8n's stored OpenAI credential holds the use-case key and Base URL http://talon:8080/v1/proxy/openai/v1 (got %r)" % stored.get("url"))
    check("mock-provider-key" not in json.dumps(creds), "private network: n8n's credential store holds no provider key")
    check(streamed, "private network: after Talon's container was replaced by a new one on the same data, a new n8n container streamed both answers through it with the credential stored at import")

# --- Talon's own view of the use case -----------------------------------
show = open(os.path.join(W, "agents-show.txt")).read()
check("Status      Working" in show, "talon agents show: the n8n use case is Working")
verify = dict(line.split(": ", 1) for line in open(os.path.join(W, "audit-verify.txt")).read().splitlines() if ": " in line)
total, valid = int(verify.get("Total records", 0)), int(verify.get("Valid records", 0))
check(total > 0 and valid == total, "talon audit verify: every evidence record of this run carries a valid signature (%d of %d)" % (valid, total))

if failures:
    print("FAIL n8n-compat: %d check(s) failed" % failures)
else:
    print("PASS n8n-compat: every check passed")
sys.exit(1 if failures else 0)
