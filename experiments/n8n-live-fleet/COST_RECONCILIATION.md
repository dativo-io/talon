# Cost reconciliation: Talon's records against the OpenAI project's usage

**Status: PARTIAL.** The totals agree at the provider dashboard's precision: OpenAI's usage page showed **USD 0.05** for the month (read by the owner at about 17:05 UTC on 2026-12-07). Talon's month-to-date estimate was USD 0.050908 at that time, including the later drill traffic; with the 15 direct baseline requests (about USD 0.00004), that makes about USD 0.0509, which rounds to USD 0.05. Not yet compared: per-model request and token counts from OpenAI's usage export, which would make the comparison exact. Talon's final month-to-date total, after the drill traffic stopped, is USD 0.0511 (`results/talon-costs.json`).

The whole run happened within one UTC day: 12:17–16:05 UTC, or 13:17–17:05 in Central European Time, so it falls in a single daily bucket either way. The figures come from Talon's own signed records:
- `talon audit list --json` gives each record's type, outcome and cost;
- `talon audit show --json` gives the provider-reported tokens of each dispatched request.

The machine-readable version is `results/cost-talon-side.json`; the index receipt is `results/talon-audit-index.json`.

## What Talon recorded (USD, released price list)

| Source | Model | Outcome | Requests | Tokens in / out | Cost |
|---|---|---|---:|---:|---:|
| Scored executions (`results/*.jsonl`) | gpt-4o-mini | allowed, dispatched | 283 | 67,619 / 11,675 | 0.017148 |
| | gpt-4o-mini | **refused after the provider answered** (billed) | 2 | 198 / 250 | 0.000180 |
| | gpt-4o-mini | refused before dispatch | 18 | 0 | 0 |
| | gpt-4o | allowed, dispatched | 55 | 1,692 / 2,144 | 0.025670 |
| | gpt-4o | **refused after the provider answered** (billed) | 1 | 32 / 55 | 0.000630 |
| | gpt-4o | refused before dispatch | 3 | 0 | 0 |
| | llama3.2:1b (local) | allowed, dispatched | 4 | 130 / 226 | 0 |
| | llama3.2:1b (local) | allowed, never reached a provider | 6 | 0 | 0 |
| | llama3.2:1b (local) | refused before dispatch | 1 | 0 | 0 |
| Invalidated attempts (`results/*-attempt-*`) | gpt-4o-mini | allowed, dispatched | 6 | 1,301 / 279 | 0.000363 |
| | gpt-4o | allowed, dispatched | 2 | 62 / 88 | 0.001035 |
| | llama3.2:1b (local) | dispatched / refused after inference / refused before | 10 / 3 / 1 | 76 / 734 | 0 |
| Latency test, through Talon | gpt-4o-mini | allowed, dispatched | 15 | 210 / 15 | 0.000040 |
| Manual original entry points (14:12–14:17) | gpt-4o-mini | allowed, dispatched | 4 | 793 / 164 | 0.000217 |
| | gpt-4o-mini | refused before dispatch | 4 | 0 | 0 |
| Bounded admission test (16:04) | gpt-4o-mini | allowed, dispatched | 3 | 1,521 / 157 | 0.000322 |
| | gpt-4o-mini | refused before dispatch | 3 | 0 | 0 |
| **Talon total** | | | **424 request records** | | **0.045605** |

The store also holds 40 other records that are not model requests: 14 configuration reloads, 10 failover attempts, 2 budget-threshold alerts, 10 registration records and 4 enable/disable records. Their cost is zero.

## What should appear on OpenAI's side

| | gpt-4o-mini | gpt-4o |
|---|---:|---:|
| Requests sent through Talon, all outcomes that reached OpenAI | 313 | 58 |
| Direct baseline requests, not through Talon (latency test; same bodies as the Talon-side ones) | 15 (≈ 210 / 15 tokens) | 0 |
| **Expected requests** | **328** | **58** |
| **Expected tokens in / out** | **≈ 71,852 / 12,555** | **1,786 / 2,287** |
| Expected cost at list price | ≈ USD 0.018311 | USD 0.027335 |
| **Expected total** | | **≈ USD 0.04565** |

Notes:
- **Requests refused before dispatch** (28 to OpenAI models) never reached OpenAI and cost nothing.
- **Answers refused after inference** (3) reached OpenAI and were billed; Talon recorded their cost too (USD 0.00081).
- **Local-model requests** (Ollama) never touch OpenAI.
- **n8n's retries** are already inside these numbers: each retry is a separate request through Talon.
- **The baseline's tokens** are estimated from the identical requests Talon recorded; OpenAI's own count is authoritative.

## Reading OpenAI's side (owner, 5 minutes)

platform.openai.com → **Usage** → project **talon-live-fleet** → date **2026-12-07** (or **Export**). Read, per model: requests, input tokens (and cached input, if shown), output tokens, cost.

| | gpt-4o-mini | gpt-4o | Total |
|---|---:|---:|---:|
| Requests (OpenAI) | not read | not read | |
| Input tokens (OpenAI) | not read | not read | |
| Cached input tokens (OpenAI) | not read | not read | |
| Output tokens (OpenAI) | not read | not read | |
| Cost (OpenAI, month, cent precision) | | | **USD 0.05** |
| Difference to the expectation, and why | | | none at cent precision: Talon about USD 0.0509 including the drill traffic up to the reading |

## Why the totals may differ, and how to explain a difference

Do not force the totals to match. Explain each difference with one of these causes:

| Cause | Effect |
|---|---|
| Reporting delay | Usage appears within minutes to hours; cost can take up to a day. Read it the next day. |
| Display rounding | The cost view rounds to cents: about USD 0.05 is the expected display. Request and token counts are the precise comparison. |
| Accounting window | OpenAI buckets by UTC day; the run lies within one UTC day. |
| Prompt caching | OpenAI discounts cached input on prompts of 1,024+ tokens. Talon prices cached reads at the catalogue rate when the provider reports them. Most prompts here are far shorter. |
| Requests outside Talon | Only the 15 direct baseline requests are expected. Anything else on the project that day (another key, a playground test) shows up as a surplus. |
| Talon's estimate vs settlement | Budget admission uses a fixed estimate (USD 0.000375 per gpt-4o-mini request); spend uses provider-reported tokens. Only settled costs are in the totals above. |

## The zero-token "allowed" records (investigated)

The first execution of the first budget run (`results/budget-sequential.jsonl`, inv-01) was joined to three records: one refusal and two zero-token "allowed" records. Talon's stored records show that the two are `invocation_type: budget_threshold`: signed alerts written when the use case crossed its spending thresholds, with no model and no request.

So **no runaway request was admitted in that run.** The USD 0.00027 left under the cap was below Talon's admission estimate (USD 0.000375), and all 10 executions were refused before dispatch. Earlier versions of the report said "2 admitted, then refused". That was wrong, and it is corrected in `RESULTS.md` and `FINDINGS.md`. The report now classifies every record by type from Talon's own index and counts only real requests.
