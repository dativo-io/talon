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
by_provider, by_model, by_use_case_spend = collections.Counter(), collections.Counter(), collections.Counter()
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
        # Whose request it was, from what the run sends: the document workflow
        # asks for gpt-4o (its fallback answers on the backup provider); the
        # one request made with Customer Support's key asks the primary
        # provider for gpt-4o-mini.
        support = provider == "openai" and r["model"] == "gpt-4o-mini"
        by_use_case_spend["customer-support" if support else "document-processing"] += cost
        answered += 1
total = sum(by_provider.values())
print("ledger: %d answered request(s), %d provider error answer(s), %.10f USD; by use case %s; by provider %s; by model %s"
      % (answered, errors, total, dict(by_use_case_spend), dict(by_provider), dict(by_model)))
check("the ledger has spend to reconcile: both use cases, both providers, one provider error",
      (answered >= 4, errors, sorted(by_provider), sorted(by_use_case_spend)), (True, 1, ["openai", "openai-backup"], ["customer-support", "document-processing"]))
check("every request a provider received carried Talon's vault key, never a use-case key",
      sorted({r["auth"] for rs in received.values() for r in rs}), ["provider-key"])

# --- Talon's cost report -----------------------------------------------------
# `talon costs --json` is the period report (report_version 2): the last seven
# days by default, today and the month by --period; amounts are keyed by
# recorded currency and never added across currencies.
costs, today, month = load("costs.json"), load("costs-today.json"), load("costs-month.json")
per_model, per_provider = load("costs-by-model.json"), load("costs-by-provider.json")


def receipt(report):
    return report.get("current", {}).get("receipt", {})


def usd(report):
    return (receipt(report).get("amounts") or {}).get("USD")


def rows(report):
    """A report's breakdown rows that carry recorded spend, key -> USD."""
    out = {}
    for row in report.get("breakdown", {}).get("rows", []):
        amount = (row.get("spend", {}).get("amounts") or {}).get("USD")
        if amount:
            out[row.get("key")] = amount
    return out


stamps = [r["t"] for rs in received.values() for r in rs]
days = {datetime.datetime.fromtimestamp(t, datetime.timezone.utc).date() for t in stamps} | {datetime.datetime.now(datetime.timezone.utc).date()}
one_day, one_month = len(days) == 1, len({(d.year, d.month) for d in days}) == 1
check("the report is the period report of the last seven days", (costs.get("report_version"), costs.get("period", {}).get("preset")), (2, "7d"))
check("the report is in one currency, USD", (costs.get("currency"), sorted(receipt(costs).get("amounts") or {}), receipt(costs).get("unknown_currency")), ("USD", ["USD"], None))
close("spend of the last seven days", usd(costs), total)
if one_month:
    close("spend of the month", usd(month), total)
    for use_case, amount in sorted(by_use_case_spend.items()):
        close("per use case, this month: %s" % use_case, rows(month).get(use_case), amount)
    check("per model: the models the providers answered", sorted(rows(per_model)), sorted(by_model))
    for model, amount in sorted(by_model.items()):
        close("per model: %s" % model, rows(per_model).get(model), amount)
    check("per provider: the providers that answered", sorted(rows(per_provider)), sorted(by_provider))
    for provider, amount in sorted(by_provider.items()):
        close("per provider: %s" % provider, rows(per_provider).get(provider), amount)
else:
    print("NOTE the run crossed a month boundary (UTC): the monthly figures per use case, model and provider are not compared; the seven-day total and the trend are")
trend = costs.get("trend", [])
close("the daily trend adds up to the ledger", sum(sum((b.get("amounts") or {}).values()) for b in trend), total)
check("the daily trend counts each model request once", sum(b.get("model_requests", 0) for b in trend), costs.get("current", {}).get("model_requests"))
answers = receipt(costs).get("by_outcome", {}).get("answered", {})
check("each answered request is counted once", answers.get("records"), answered)
close("the answered requests carry the ledger's spend", (answers.get("amounts") or {}).get("USD"), total)
tokens = receipt(costs).get("tokens", {})
check("tokens: fresh input and output as the providers reported them, no cache tokens invented",
      (tokens.get("input"), tokens.get("output"), tokens.get("cache_read"), tokens.get("cache_write"), tokens.get("records_with_usage")),
      (answered * INPUT_TOKENS, answered * OUTPUT_TOKENS, 0, 0, answered))
# The stand-ins report no cache fields: every answered request is counted as
# usage without a cache count, so missing cache telemetry stays visible
# instead of reading as zero cache use.
check("missing cache telemetry is counted, not read as zero cache use", tokens.get("records_without_cache_count"), answered)
check("no unpriced model call: cost per request is not withheld for unpriced usage",
      "unpriced_usage" in (costs.get("current", {}).get("cost_per_request", {}).get("unavailable") or []), False)
if one_day:
    close("spend of today", usd(today), total)
    for use_case, amount in sorted(by_use_case_spend.items()):
        close("per use case, today: %s" % use_case, rows(today).get(use_case), amount)
else:
    print("NOTE the run crossed midnight UTC: the figures for today are not compared, the seven-day and monthly ones are")
check("budget refusals are counted apart from other refusals: one", (costs.get("budget_denials") or {}).get("total"), 1)

# --- Talon's evidence ---------------------------------------------------------
records = load("evidence.json")["records"]
verdict = dict(line.split(": ", 1) for line in open(os.path.join(W, "audit-verify.txt")).read().splitlines() if ": " in line)
check("the verifier read every exported record and found each one valid",
      (int(verdict.get("Total records", -1)), int(verdict.get("Valid records", -2)), len(records) > 0), (len(records), len(records), True))
by_use_case = collections.defaultdict(collections.Counter)
for r in records:
    by_use_case[r.get("agent_id")][r.get("invocation_type")] += 1
check("Customer Support's records: its action lifecycles and its one model request",
      (by_use_case["customer-support"]["action_lifecycle"] > 0, by_use_case["customer-support"]["gateway"]), (True, 1))
check("Document Processing's records are model requests, none is an action",
      (by_use_case["document-processing"]["gateway"] > 0, by_use_case["document-processing"]["action_lifecycle"]), (True, 0))
requests = [r for r in records if r.get("invocation_type") == "gateway"]
allowed = [r for r in requests if r["policy_decision"].get("allowed")]
check("one allowed request record per request a provider answered", len(allowed), answered)
recorded = collections.Counter()
for r in allowed:
    recorded[r.get("agent_id")] += (r.get("execution") or {}).get("cost") or 0
for use_case, amount in sorted(by_use_case_spend.items()):
    close("the allowed request records of %s carry its spend" % use_case, recorded[use_case], amount)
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
# Budget warnings and the budget refusal (#580): the warning thresholds of the
# Document Processing daily budget are each recorded once, signed, with the
# binding limit and the spend that crossed them; the refusal records the
# window it decided on. Customer Support, far below its budget, crossed none.
crossings = sorted((r.get("agent_id"), (r.get("cost_budget") or {}).get("period"), (r.get("cost_budget") or {}).get("threshold_pct"))
                   for r in records if r.get("invocation_type") == "budget_threshold")
check("each warning threshold of Document Processing's daily budget was recorded once (80 %, 95 %); none for Customer Support",
      crossings, [("document-processing", "daily", 80), ("document-processing", "daily", 95)])
for r in records:
    if r.get("invocation_type") == "budget_threshold":
        close("the %s %% warning records the spend that crossed it" % r["cost_budget"]["threshold_pct"], r["cost_budget"].get("spent"), by_use_case_spend["document-processing"])
        check("the %s %% warning carries a signature" % r["cost_budget"]["threshold_pct"], bool(r.get("signature")), True)
budget_refusals = [r for r in requests if "budget_exceeded" in " ".join(r["policy_decision"].get("reasons") or [])]
check("the budget refusal records its window: daily, the use case's limit", [((r.get("cost_budget") or {}).get("period"), (r.get("cost_budget") or {}).get("limit")) for r in budget_refusals], [("daily", 0.0001)])
for r in budget_refusals:
    close("the budget refusal records the spend it decided on", (r.get("cost_budget") or {}).get("spent"), by_use_case_spend["document-processing"])
attempts = [r for r in records if r.get("invocation_type") == "gateway_failover_attempt"]
check("the provider's error answer is one attempt record that carries no cost",
      [(a["execution"].get("model_used"), a["execution"].get("cost") or 0) for a in attempts], [("gpt-4o", 0)])

# --- n8n's credential store ---------------------------------------------------
stored = open(os.path.join(W, "n8n-credentials.json")).read()
check("n8n holds the two use-case keys", len(set(re.findall(r"talon_uc_[0-9a-f]{48}", stored))), 2)
check("n8n holds no provider key", any(marker in stored for marker in ("mock-provider-key", "sk-", "api.openai.com")), False)

sys.exit(1 if failures else 0)
