"""Money, evidence and credentials of the two-template acceptance
(scripts/n8n-templates-acceptance.sh). Usage: templates_check.py <run dir>

The expected amounts come from a ledger this file computes itself: the
requests each provider stand-in received (its own log), the token usage it
answered with, and the published prices written below. Talon's cost report
and its evidence are then compared with that ledger; Talon's own totals are
never the expectation.
"""
import collections
import datetime
import json
import os
import re
import sys

W = sys.argv[1]
failures = 0


def check(what, got, want):
    global failures
    if got == want:
        print("PASS " + what)
    else:
        failures += 1
        print("FAIL %s (got %r, want %r)" % (what, got, want))


def close(what, got, want):
    global failures
    if isinstance(got, (int, float)) and abs(got - want) < 1e-12:
        print("PASS %s (%.10f)" % (what, want))
    else:
        failures += 1
        print("FAIL %s (got %r, want %.10f)" % (what, got, want))


def load(name):
    return json.load(open(os.path.join(W, name)))


def log(name):
    path = os.path.join(W, name)
    return [json.loads(line) for line in open(path)] if os.path.exists(path) else []


# --- the independent ledger -------------------------------------------------
# USD per one million tokens (pricing/models.yaml at this revision), and what
# the provider stand-in reports for every answer (tests/n8n/mock_openai.py).
PRICES = {"gpt-4o": (2.50, 10.00), "gpt-4o-mini": (0.15, 0.60)}
INPUT_TOKENS, OUTPUT_TOKENS = 12, 4
received = {"openai": log("provider.jsonl"), "openai-backup": log("backup.jsonl")}
by_provider, by_model = collections.Counter(), collections.Counter()
answered = errors = 0
for provider, requests in received.items():
    for r in requests:
        if r.get("status") == 503 or r.get("dropped"):
            errors += 1   # the provider answered an error: Talon records no cost for it
            continue
        price_in, price_out = PRICES[r["model"]]
        cost = (INPUT_TOKENS * price_in + OUTPUT_TOKENS * price_out) / 1e6
        by_provider[provider] += cost
        by_model[r["model"]] += cost
        answered += 1
total = sum(by_provider.values())
print("ledger: %d answered request(s), %d provider error answer(s), %.10f USD; by provider %s; by model %s"
      % (answered, errors, total, dict(by_provider), dict(by_model)))
check("the ledger has spend to reconcile, on both providers", answered >= 3 and errors == 1 and set(by_provider) == {"openai", "openai-backup"}, True)
check("every request a provider received carried Talon's vault key, never a use-case key",
      sorted({r["auth"] for rs in received.values() for r in rs}), ["provider-key"])

# --- Talon's cost report -----------------------------------------------------
costs, per_model, per_provider = load("costs.json"), load("costs-by-model.json"), load("costs-by-provider.json")
stamps = [r["t"] for rs in received.values() for r in rs]
days = {datetime.datetime.fromtimestamp(t, datetime.timezone.utc).date() for t in stamps}
one_day = len(days) == 1 and datetime.datetime.now(datetime.timezone.utc).date() in days
check("the report is in one currency, USD", (costs.get("currency"), sorted(costs.get("currencies", {}).get("seven_days", {}))), ("USD", ["USD"]))
close("spend of the last seven days", costs.get("seven_days_eur"), total)
close("spend of the month", costs.get("month_eur"), total)
close("Document Processing, this month", costs.get("by_agent_month_eur", {}).get("document-processing"), total)
close("Customer Support, this month (it sent no model request)", costs.get("by_agent_month_eur", {}).get("customer-support"), 0.0)
check("per model: the models the providers answered", sorted(per_model.get("by_model_month_eur", {})), sorted(by_model))
for model, amount in sorted(by_model.items()):
    close("per model: %s" % model, per_model.get("by_model_month_eur", {}).get(model), amount)
check("per provider: the providers that answered", sorted(per_provider.get("by_provider_month_eur", {})), sorted(by_provider))
for provider, amount in sorted(by_provider.items()):
    close("per provider: %s" % provider, per_provider.get("by_provider_month_eur", {}).get(provider), amount)
series = costs.get("daily", [])
close("the daily series adds up to the ledger", sum(sum(d.get("amounts", {}).values()) for d in series), total)
check("the daily series counts each answered request once", sum(d.get("records", 0) for d in series), answered)
tokens = costs.get("tokens", {}).get("seven_days", {})
check("tokens: fresh input and output as the providers reported them, no cache tokens invented",
      (tokens.get("input"), tokens.get("output"), tokens.get("cache_read"), tokens.get("cache_write"), tokens.get("records_with_usage")),
      (answered * INPUT_TOKENS, answered * OUTPUT_TOKENS, 0, 0, answered))
check("no unpriced record", costs.get("unpriced_records"), 0)
if one_day:
    close("spend of today", costs.get("today_eur"), total)
    close("Document Processing, today", costs.get("by_agent_eur", {}).get("document-processing"), total)
else:
    print("NOTE the run crossed midnight UTC: the figures for today are not compared, the seven-day and monthly ones are")
check("budget refusals are counted apart from other refusals: one", costs.get("budget_denials", {}).get("seven_days", {}).get("total"), 1)

# --- Talon's evidence ---------------------------------------------------------
records = load("evidence.json")["records"]
by_use_case = collections.defaultdict(collections.Counter)
for r in records:
    by_use_case[r.get("agent_id")][r.get("invocation_type")] += 1
check("Customer Support's records are action lifecycles, none is a model request",
      (by_use_case["customer-support"]["action_lifecycle"] > 0, by_use_case["customer-support"]["gateway"]), (True, 0))
check("Document Processing's records are model requests, none is an action",
      (by_use_case["document-processing"]["gateway"] > 0, by_use_case["document-processing"]["action_lifecycle"]), (True, 0))
requests = [r for r in records if r.get("invocation_type") == "gateway"]
allowed = [r for r in requests if r["policy_decision"].get("allowed")]
check("one allowed request record per request a provider answered", len(allowed), answered)
close("every record that carries a cost, added up: nothing dropped, nothing counted twice",
      sum((r.get("execution") or {}).get("cost") or 0 for r in records), total)
refused = collections.Counter()
for r in requests:
    if not r["policy_decision"].get("allowed"):
        reason = " ".join(r["policy_decision"].get("reasons") or [])
        kind = "budget" if "budget_exceeded" in reason else "company model rule" if "blocked by organization policy" in reason else "personal data" if "PII" in reason else reason
        refused[kind] += 1
        if (r.get("execution") or {}).get("cost"):
            check("Talon records no cost for a refused request (%s)" % r.get("id"), r["execution"]["cost"], 0)
check("the refusals and their reasons: the company's personal-data rule, the company's model rule, the use case's budget",
      dict(refused), {"personal data": 1, "company model rule": 1, "budget": 1})
attempts = [r for r in records if r.get("invocation_type") == "gateway_failover_attempt"]
check("the provider's error answer is one attempt record that carries no cost",
      [(a["execution"].get("model_used"), a["execution"].get("cost") or 0) for a in attempts], [("gpt-4o", 0)])

# --- n8n's credential store ---------------------------------------------------
stored = open(os.path.join(W, "n8n-credentials.json")).read()
check("n8n holds the two use-case keys", len(set(re.findall(r"talon_uc_[0-9a-f]{48}", stored))), 2)
check("n8n holds no provider key", any(marker in stored for marker in ("mock-provider-key", "sk-", "api.openai.com")), False)

sys.exit(1 if failures else 0)
