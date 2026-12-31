# Cap AI spend for a Slack/support bot in 10 minutes

If your bot or app's AI spend is growing, Talon gives you a simple promise:

> You can deny requests before provider access using estimated-cost admission caps, and verify allow/deny decisions with signed evidence. Actual charges can exceed estimates; these are not invoice ceilings.

This guide shows that outcome for a support-bot use case. See [budget limitations](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) for estimation, reservation and recovery boundaries.

---

For first-time installation, use [connect an existing application](add-talon-to-existing-app.md) to configure `agents_dir`, credentials and the serving process. Active rules are always enforced; the legacy `gateway.mode` setting was removed in #442 and is rejected in v1.17. The abbreviated example below illustrates policy and verification, not a standalone installation procedure.

## What this guide covers

- Enforced daily/monthly estimate-based admission caps for one agent (`support-slack-bot`)
- Deny **before** any upstream provider call when the next request would exceed cap
- Signed evidence for both allowed and denied decisions
- CLI + API visibility for today/month, by agent/model/provider; session caps use estimate reservation, not a guarantee of final provider charges
- Provider-reported tokens and the requests a cap denied, in `talon costs --json` and the operations console, for one tenant or every tenant (`talon costs --all-tenants`)

---

## 1. Define the use case with admission caps

The bot is one AI use case, so it gets one `agent.talon.yaml` — its Talon traffic identity and its one policy override over the organization baseline:

```yaml
agent:
  name: support-slack-bot
  tenant_id: default            # optional; omitted = "default"
  key:
    secret_name: support-slack-bot-talon-key   # vault reference — never a raw key

policies:
  cost_limits:
    daily: 10.00                # replaces the baseline daily cap
    monthly: 200.00             # replaces the baseline monthly cap
  models:
    allowed: ["gpt-5.4-mini"]    # gateway model allowlist for this agent
  data_classification:
    input_scan: true            # scan-only does not override the company PII floor
```

Mint the agent key the bot will present to the gateway (the vault stores it encrypted; keep the value in your secret manager):

```bash
AGENT_KEY="$(openssl rand -hex 24)"
printf '%s' "$AGENT_KEY" | talon secrets set support-slack-bot-talon-key
```

The gateway side of `talon.config.yaml` holds only providers and the organization baseline (see [examples/gateway/talon.config.gateway.yaml](../../examples/gateway/talon.config.gateway.yaml)):

```yaml
gateway:
  enabled: true
  listen_prefix: "/v1/proxy"

  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"

  organization_policy:
    defaults:
      pii_action: "warn"
      daily_cost: 100.00        # organization baseline; the agent override above wins for this agent
      monthly_cost: 2000.00
    constraints:
      max_daily_cost: 500.00    # optional org ceiling no agent override can exceed (#287)
```

The amounts are in the installation's configured cost currency; inspect the `currency` field in `talon costs --agent support-slack-bot --json`. Recorded amounts are keyed by their currency code; the `used_eur` and `limit_eur` of budget utilization are historical names, in `currency`. Use a dedicated synthetic installation for denial testing.

**Effective caps = one calculation path.** The caps enforcement applies are resolved by the same function that feeds `talon costs` and the `/v1/costs/budget` endpoint: organization baseline (`organization_policy.defaults.daily_cost` / `monthly_cost`) → the agent's one override (an agent cap replaces the baseline when > 0). Org budget ceilings (`organization_policy.constraints.max_daily_cost` / `max_monthly_cost`, #287) are enforced **in addition** to the resolved per-agent cap — an agent override can never raise them, and a ceiling denial names the organization in the deny reason (`budget_exceeded: request would exceed organization daily cost limit`). What you see reported is exactly what is enforced.

---

## 2. Start Talon gateway

```bash
talon serve --host 127.0.0.1 --gateway --gateway-config=path/to/talon.config.yaml
```

Start it with `TALON_ADMIN_KEY` set, as in [connect an existing application](add-talon-to-existing-app.md#1-prepare-talon-once): without the admin key the administrative endpoints refuse every request, and without `--host` the server listens on every network interface.

Ensure provider keys are in the vault. Give the value on stdin so it never appears in the process list or the shell history:

```bash
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key
```

---

## 3. Run the 6-step demo flow

1. Start with a cap sufficient for a permitted synthetic request and confirm the effective caps and that the model [has a price](../reference/provider-registry.md#a-model-without-a-price).
2. Send one request and inspect settled usage and signed evidence.
3. In the test installation, lower the positive admission cap below the already settled spend (or below the next known estimate); wait for the new agent generation to load and verify it using `talon agents show support-slack-bot --effective`. Send a request again.
4. Verify Talon denies **before** the provider call
5. Verify signed evidence exists for the denial
6. Verify `budget_status` in the metrics snapshot reflects the event

Example calls — the bot authenticates with its **agent key** (`$AGENT_KEY` from step 1). These calls are illustrative; two identical requests alone do not guarantee one allow and one deny. Use a deterministic mock for a reproducible test and inspect an independent upstream count. For released implementation coverage, see `internal/gateway/budget_enforcement_test.go` and `internal/gateway/session_budget_test.go` in the matching checkout.

```bash
# Allowed request (first call)
curl -sS "http://localhost:8080/v1/proxy/openai/v1/chat/completions" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-5.4-mini","messages":[{"role":"user","content":"Summarize ticket #123"}]}'

# After the lower cap is active: repeat and check the actual decision
curl -sS "http://localhost:8080/v1/proxy/openai/v1/chat/completions" \
  -H "Authorization: Bearer $AGENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-5.4-mini","messages":[{"role":"user","content":"Summarize ticket #124"}]}'
```

Expected deny characteristics when the binding cap is exceeded (missing pricing or unavailable budget state are distinct errors):

- HTTP 403
- Machine-readable error code/reason contains `budget_exceeded`
- No upstream provider execution for the denied call
- Signed evidence row recorded with denial reason and estimated pre-call cost

---

## 4. Verify with CLI and API

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

In v1.18.6 and earlier, `talon costs` prints today, the last 7 days and the month (`*_eur` fields in `--json`); it has no `--period`, `--by`, `--sessions` or `--currency`, and takes `--tenant`, `--agent`, `--session`, `--by-provider`, `--by-model`, `--by-team`, `--all-tenants`, `--json` and `--url`.

CLI:

```bash
talon costs --tenant default                         # the last seven days, ranked by AI use case
talon costs --agent support-slack-bot --json
talon costs --period today --by-provider --tenant default
talon costs --period month --by consumer_department  # who consumed (needs consumer principals)
talon costs --period 7d --agent support --sessions   # the period's identified sessions, with owner and outcome
talon costs --period 30d --currency EUR              # rank and share the breakdown in another recorded currency (nothing is converted)
talon costs --all-tenants --by model --json          # every tenant, per (tenant, AI use case) by default
```

`talon costs` prints the period report: observed spend per recorded currency, model requests, cost per request and active people against the previous period of equal elapsed length, a ranked breakdown, the contributions to the change in spend, the session coverage, and budget utilization. `--period` takes `today`, `7d` (the default), `30d` or `month`. `--by` takes `application`, `model`, `provider`, `consumer_department`, `consumer_team`, `consumer` or `application_team`; `--by-model`, `--by-provider` and `--by-team` are the same rankings, and `--by-team` stays the team configured on the use case. A figure that cannot be derived is printed with its reason, not as zero.

`talon costs --agent` reports the agent's **effective** daily/monthly caps — resolved through the same computation enforcement uses, so the numbers can never drift from runtime behavior. Each cap is read over its own window (the UTC day, the calendar month), whatever period the report covers.

`--json` emits the same projection the Console reads (`report_version: 2`, `internal/costs`): `period` and `previous_period` with their exact UTC bounds, `current.receipt` (`amounts` per currency, `tokens` as the provider reported them, `models`, `completeness`), `current.model_requests`, `cost_per_request`, `active_consumers`, `change`, `trend`, `breakdown.rows`, `sessions`, `budget_denials` (requests a cap refused before dispatch, with the newest signed record) and `budgets.daily` / `budgets.monthly` with `source`. `talon costs --all-tenants` is the same report over every tenant: one row per (tenant, AI use case), including use cases no longer configured, and no cap. Definitions are in [financial semantics](../reference/financial-semantics.md#period-report-645).

In v1.18.6 and earlier this command prints fixed today / 7-day / month windows in `*_eur` fields. [The mapping](../reference/financial-semantics.md#migration-from-the-fixed-window-report-645) lists each old field with the query and field that replace it.

Export cost rows (joinable to signed evidence by `evidence_id`):

```bash
talon costs export --tenant default --agent support-slack-bot --format csv
talon audit export --tenant default --agent support-slack-bot --format signed-json
```

HTTP/API equivalents:

- `GET /v1/costs`
- `GET /v1/costs/budget?agent_id=support-slack-bot`
- `POST /v1/costs/export`

Real-time snapshot (requires `--gateway`):

- `talon metrics` or `GET /api/v1/metrics` — `budget_status`, `agent_stats`, `model_breakdown`, `provider_breakdown`

---

## Cost visibility vs caps vs evidence attribution

- **Cost visibility**: spend, model requests and active people for today, the last 7 or 30 days or the month, against the previous period, ranked by AI use case, model, provider or consumer, with provider-reported tokens, for one tenant or the whole installation (periods, previous-period change and the consumer ranking are unreleased: on `main`, not in v1.18.6 or earlier)
- **Budget admission caps**: deny requests whose estimated cost would exceed the effective daily/monthly cap before the provider call
- **Evidence-backed attribution**: every allow/deny is signed and traceable by evidence ID, including budget-denied rows with zero provider cost and denial reason

## What the numbers are, and what they are not

> **Unreleased:** on `main`, not in v1.18.6 or earlier. The field names below are the period report's; v1.18.6 reports the same facts in the fixed-window fields ([mapping](../reference/financial-semantics.md#migration-from-the-fixed-window-report-645)).

| You see | It is | It is not |
|---|---|---|
| Spend (`current.receipt.amounts`, breakdown rows) | Talon-observed priced API usage: the cost Talon calculated from its pricing table for each request it recorded, settled once per request | the provider's invoice, or company-wide AI spend |
| `tokens` | the counts the provider reported on calls through Talon; on gateway records input excludes cache reads | a count of usage that bypassed Talon |
| `records_without_cache_count` | calls whose usage has no cache count and no statement that the provider reported zero (`cache_reported`), or cache counts marked as a partial report (`cache_incomplete`): unknown | zero cache tokens, or complete cache totals |
| `records_cost_without_usage` | calls with a cost but no reported usage, and failed provider attempts that carry their own estimate (an attempt the provider may have processed before a fallback answered): the cost is Talon's pre-request estimate | a price of reported tokens |
| `budget_denials` | gateway requests a cap denied before dispatch (`budget_exceeded` or `session_budget_exceeded` among their reasons): not sent, cost 0 | spend, or a saving: the estimate they were refused on is not counted anywhere; native `talon run` cost denials are not in it |
| `budgets.daily` / `budgets.monthly` `status` | WARNING from 80%, CRITICAL from 95% of the effective cap, BLOCKED at 100% | a forecast; a denial can occur below 80% when one request's estimate exceeds the headroom |
| `unpriced_usage` (in `completeness`, and as the reason a derived figure is absent), `pricing_unavailable` denials | calls Talon could not price: the amounts understate spend, so cost per request and comparisons are withheld; under a cap such calls are denied | free calls |
| `amounts` | each recorded currency's amount, side by side; `total` only when the period holds one currency | a converted total |
| `trend` | the recorded spend, model requests and tokens of each UTC day of the period (each hour for `today`), per recorded currency; the buckets add up to the period | a forecast, a trend of the provider's invoice, or a statement about days with usage outside Talon's route: a bucket without an amount only says Talon recorded no spend |

Not in any report: estimates reserved by requests still in flight (the agent ledger is process-local), a charge whose evidence record failed to commit after the provider answered (counted by the serving process until it restarts), and traffic that does not pass through Talon, such as a coding agent on a subscription that calls the provider directly. [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) states each of these, with estimation error and cache pricing that falls back to the input rate.

### Workload cost receipts

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

To measure one workload, such as a benchmark run or a before/after configuration change, ask for the receipt of its AI use case over the exact window it ran in (at most 31 days). You can narrow it to one session:

```bash
talon costs receipt --agent support-slack-bot --from 2026-12-07T12:00:00Z --to 2026-12-07T16:00:00Z --json
talon costs receipt --agent support-slack-bot --session run-42 --from 2026-12-07 --to 2026-12-07
```

The receipt reads the same ledger as `talon costs`: its `total` equals that use case's recorded spend over the same window, and its `tokens` are the cost report's token categories. It splits the records along each independent dimension of Talon's [financial vocabulary](../reference/financial-semantics.md). Each breakdown adds up to the total and counts every record once. The breakdowns are views of the same records, so never add one to another:

| Field | Values |
|---|---|
| `by_source` | How the amount was derived: `calculated_from_reported_usage` (the provider reported the tokens and Talon priced them), `estimated_without_usage` (Talon's own estimate: a failed provider attempt, or a response without usage or never observed), `unpriced` (no price: the amount is zero or a flat placeholder), `no_charge` (nothing charged and nothing consumed: refused before dispatch, cache answer, pending decision) |
| `by_pricing` | Whether a price applied: `priced`, `priced_cache_at_input_rate` (no cache rate in the table, so cache tokens at the input rate), `priced_cache_write_estimate` (cache writes priced as an estimate: an extended-retention write without an extended rate, or a write without its retention class; a record that also priced cache tokens at the input rate is counted here and names both in `by_pricing_basis` as `cache_fallback_and_write_retention_estimate`), `explicit_zero_cost` (a provider declared free), `not_recorded` (a booked estimate or failed attempt), `unpriced`, `not_applicable` |
| `by_settlement` | `settled`, `pending` (a delegated decision whose cost is booked on its settlement record), `adjustment` (a late reconciliation: the increment over a booked estimate), `not_applicable` |
| `by_outcome` | `answered`, `failed`, `refused` (a refusal after the provider answered keeps the provider's charge), `served_from_cache`, `delegated`, `not_observed`, `not_applicable` |
| `by_sequence` | `initial`, `declared_retry` (declared by the caller with `X-Talon-Retry-Attempt`: client-asserted) |
| `by_pricing_basis` | records per recorded `execution.pricing_basis`, the raw provenance behind the classification |
| `pricing` | records and amounts per pricing identity (revision, digest, provenance); records from before pricing provenance form one `unknown` entry |
| `models` | records, amounts and tokens per (provider, model) |
| `latency` | mean, minimum and maximum duration Talon measured for attempts the provider answered with usage |
| `generated_at` | a conservative read-time marker (UTC), taken just before the read snapshot opens; not a transactional watermark. Every figure comes from that one snapshot. Every record committed before this time is in it, and some committed shortly after may be. A record timestamped earlier can still be missing when it committed later (a write in flight, a late reconciliation, a record held through a store outage), so it orders reads and marks a window as provisional; it does not prove completeness |
| `completeness` | why the receipt is not a complete priced measurement, with the number of records: `unpriced_usage`, `estimated_amounts`, `cache_write_estimated`, `prompt_tier_estimated` (records priced at the highest prompt-length tier of their model: an upper estimate), `cache_counts_unknown`, `foreign_currency`, `currency_not_recorded` (records without a recorded currency: their amount is in `unknown_currency`, outside every total), `pending_settlement` (decisions without a settlement record before the end of the window), `pricing_revision_unknown`, `pricing_revision_not_declared`, `no_records`, and always `provider_invoice_not_reconciled` |

`talon costs pricing [--json]` shows the pricing file on disk next to the pricing the last `talon serve` start loaded. Prices are restart-required, and every price change needs a new `revision` ([pricing revisions](../reference/provider-registry.md#pricing-revisions-and-provenance)). After an upgrade, `talon costs pricing update` adds the models the new release prices ([keep the list current](../reference/provider-registry.md#keep-the-list-current)).

Amounts in another currency than the pricing table's are listed per currency in `amounts`, and `total` is then absent. `total` is also absent when every charged amount has no recorded currency: that is not a known zero. A late settlement records only the difference to the estimate it replaces, so the estimate and the settlement together are the request's cost, never twice. A session (`X-Talon-Session-ID`) is attribution the client asserts. It narrows a use case's records but is not an authorization boundary. `receipt_version` versions the shape.

A receipt is a measurement of what Talon recorded, not a saving. A cost difference between two receipts is not an optimization result unless the workloads are matched and their quality is judged independently. Talon has no comparison command: benchmark tooling compares receipt JSON with the rules in [comparing receipts](../reference/financial-semantics.md#comparing-receipts), and amounts are exact to the bounds in [monetary precision](../reference/financial-semantics.md#monetary-precision).

This is the launch narrative connection to evidence integrity:

> Verified evidence proves both governance decisions and cost attribution.

---

### Provider prompt caching

> **Unreleased:** on `main`, not in v1.18.6 or earlier. v1.18.6 records and prices cache-read and cache-write tokens; the extended retention class, the reported-zero flag and the uncached-input comparison are on `main` only.

Anthropic and OpenAI cache the beginning of a prompt and charge less for tokens read from that cache; some models charge more for writing it. Talon records what the provider reports and prices it. It does not create, extend or route for a provider's cache.

What Talon does:

- Records fresh input, cache-read and cache-write tokens per request, the extended-retention part of a write, and whether the provider reported its cache counts at all (a reported zero is not the same as no telemetry).
- Prices each class at its rate from the pricing table and says when an amount is an estimate ([provider registry](../reference/provider-registry.md)).
- Reports, per period and per model, the input cost at recorded rates against the same tokens at the input rate ([financial semantics](../reference/financial-semantics.md)). That comparison is a price-list estimate, not a saving.

What Talon does not do:

- It never adds, removes, moves or rewrites a cache setting. A client's `cache_control` reaches the provider exactly as sent, and a request without one is forwarded without one.
- It does not reorder, summarize or rewrite a prompt to improve reuse.
- It does not control the provider's cache. A provider isolates its cache by its own account boundary (for example the organization or workspace of the upstream credential), not by Talon tenant or use case. Use cases that share one upstream credential share that provider's cache namespace. Give them separate upstream credentials if that matters to you.
- A provider's prompt cache is unrelated to Talon's own response cache.

Guidance for the application that builds the prompt (the client, not Talon):

- Put content that repeats between requests first (system prompt, tool definitions, reference documents) and content that varies last. A provider matches from the start of the prompt; one changed character early in the prompt ends the match there.
- Do not put timestamps, request IDs or per-user text in the repeated part.
- Each provider and model has a minimum cacheable length and a retention period. Measure them for your model; do not assume.
- On Anthropic, the top-level automatic control places the breakpoint on the last block. An application that sends a stable system prompt and a different user message each time then writes the whole prompt at the write rate on every request and reads nothing: it pays more than without caching. Such an application needs an explicit breakpoint at the end of its stable part. The period report shows this case as a negative difference. In the [recorded run](../../experiments/prompt-cache-benchmark/README.md) on `claude-haiku-4-5`, the automatic control cost 22.8 % and 23.6 % more than no caching on two one-shot workloads, and the breakpoint after the system prompt 54.5 % and 62.0 % less.
- A longer retention costs more per write. It pays only if the prefix is reused within that period often enough.

#### The benchmark

`tests/e2e/prompt_cache_benchmark_test.go` is benchmark tooling outside the runtime. It drives the built binary as a client would and compares the usage each provider reports, priced by hand at the catalogue's rates, with Talon's receipts. Its representative plan runs the same tasks through OpenAI Chat Completions, OpenAI Responses and Anthropic Messages:

| Workload | Calls per arm | Stable context |
|---|---|---|
| Customer support | the four support tickets of the live-fleet datasets, one-shot, the last one streamed | a synthetic support handbook |
| Document processing | the five sample invoices, one-shot | a synthetic extraction guide |
| Growing conversation | the four tickets in one conversation, each turn resending the earlier ones | the support handbook |
| Cache expiry | one call, a wait (6 minutes by default), the same call again | the support handbook |

On Anthropic each workload runs under three matched client-side arms: no cache control, the top-level automatic control, and a breakpoint at the end of the system prompt; cache expiry runs with standard and with 1-hour retention. The arms send the same tasks in the same order with the same context, each under its own tag so that no arm reads what another wrote. OpenAI caches without a client setting and runs one arm. Each answer is scored by the datasets' own acceptance criteria; the report gives, per workload and arm, every call made, the tokens by class, the hand-priced and the recorded amount, the amount per accepted task, and the end-to-end latency (request sent to whole response read, through the gateway on the benchmark host; the time to response headers is recorded apart and is not task latency). Amounts are list prices applied to reported usage, not a provider invoice.

Each row reports three separate results:

- **Accounting**: PASS, FAIL, NOT RUN or BLOCKED. PASS needs every planned call made, every response's usage readable, a usage that is not empty, and Talon's tokens and amount equal to the provider's usage priced by hand: two zeros are never an agreement. A response counts only when it says that the generation finished (a stop reason, a finish reason or a completed status) and, when streamed, ends with its API's terminal event (`message_stop`, `[DONE]`, `response.completed`) with no error event before it; plausible usage without that is not a known outcome and keeps its reservation. A provider without a key is NOT RUN; a provider whose run ended (a rejected key, a rate limit, an outage, a response without usable usage) is BLOCKED from that call on, and nothing more is sent to it.
- **Tasks**: the answers the datasets' acceptance criteria accepted. Exact accounting says nothing about the answers.
- **Cache**: what the provider reported (reads, writes only, no cache activity), and in the matched arms whether the same tasks cost more or less with caching. A higher cost with caching is a valid result, not a failure.

| Leg | Command | Status |
|---|---|---|
| Ledger, bound, usage reader, statuses | `go test -tags=e2e ./tests/e2e -run 'TestE2E_PromptCacheBenchmark_(Ledger\|Bound\|UsageReader\|Status)$' -v` | Run in CI; no provider involved |
| Deterministic | `-run TestE2E_PromptCacheBenchmark_Deterministic` | Run in CI against a simulated provider: rows MOCKED, Talon's accounting of each cache class |
| Plan, simulated | `-run TestE2E_PromptCacheBenchmark_PlanSimulated` | Run in CI: the live plan, unchanged, against the simulated provider and a simulated clock. Rows MOCKED: they prove the acceptance logic and the spending controls, not any provider's behaviour or prices |
| Live | `-run TestE2E_PromptCacheBenchmark_Live -timeout 60m` with the environment below | Not run in CI: it sends real, billed requests. Run once, on 2026-12-13 |
| Recorded run | `-run TestE2E_PromptCacheBenchmark_RecordedEvidence` | Run in CI: re-checks the committed live run of 2026-12-13 from its files ([recorded run](../../experiments/prompt-cache-benchmark/README.md)) |

The live leg needs `TALON_CACHE_BENCH_LIVE=1`, `TALON_CACHE_BENCH_LEDGER` (the absolute path of an existing file, created once and never reset), `TALON_CACHE_BENCH_OUT` (an existing directory for the evidence) and `ANTHROPIC_API_KEY` and/or `OPENAI_API_KEY`. Keys are read from the environment and stored in the test's own vault over stdin. Spending is controlled outside Talon, by the ledger:

- Before each request the harness reserves the most it can cost and does not send it if the ledger's total would pass the cap (USD 10 at most, lower with `TALON_CACHE_BENCH_CAP_USD`). The bound counts one input token per byte of the request body plus 256 for framing, each at the model's highest input-side rate, and the request's output cap, which includes reasoning tokens, at the output rate. Every request asks for the standard service tier explicitly (`standard_only` on Anthropic, `default` on OpenAI), because the providers' default may use a tier priced differently; a response that reports another tier has an unknown cost and ends the provider's run. A request with anything but text (tools, images, files, a previous response) is refused, not estimated.
- Before any paid request, a preflight checks each provider without a billed call: Anthropic's free token-count endpoint counts the plan's largest requests for the exact model (the bound must be at least twice the count) and confirms the key; OpenAI's key is confirmed by listing models, which must include the plan's model. A provider that fails is BLOCKED and receives nothing. The preflight's evidence (the models, rates and pricing revision, the tier, the bound of each workload's largest request, and what each unbilled endpoint answered) is written to `TALON_CACHE_BENCH_OUT` before the first paid call; without that directory the run does not start.
- Every call compares its bound with the usage the provider reported and with Talon's count. A call above its bound is recorded in the ledger as `bound_exceeded` before its settlement, whatever it cost: the run stops, no further call is reserved, and the ledger stays closed to further runs until its owner has reviewed it.
- A request whose outcome is unknown keeps its reservation. A settlement above its reservation is recorded, stops the run, and keeps the ledger closed to further runs until its owner has reviewed it.
- One run holds the ledger at a time, through a lock file next to its resolved path; a lock left by a crashed run is removed by hand. A final line cut short by a crash is dropped when the ledger is next opened; any other line that does not parse, or that does not follow from the lines before it, stops the run.

The use case's Talon daily budget is set to the same cap as a second line; it admits on a flat estimate and is not the limit. `TALON_CACHE_BENCH_EXPIRY_WAIT` changes the expiry wait (above 5 minutes, at most 55). Confirm the models' current prices on the providers' pages before a run: the harness refuses to start when its rates differ from the pricing table's. Prompts and contexts are synthetic.

## Budget admission and settlement

How the LLM gateway decides and settles caps. The limits are summarized in [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

- **Estimate.** Every cap (`max_session_cost`, the use case's daily and monthly caps, the organization ceilings) is decided before dispatch on a fixed estimate of 500 input and 500 output tokens priced from the table, its input side at the model's highest input-side rate (a cache-write rate where the model declares one). The real token count is known only from the provider's answer, so the estimate is not a ceiling on what the provider charges.
- **Concurrency.** The session cap is reserved atomically in the session store; the daily and monthly caps count each admitted request's estimate in an in-flight ledger until its settled record commits, so a 5-request burst against a 3-request cap admits exactly 3. What remains is estimation error: the overshoot is bounded by the sum of (actual − estimate) over the requests in flight when the cap is crossed, and the next request is denied. The ledger is process-local: two processes sharing one evidence database do not see each other's in-flight estimates. A session reservation leaked by a crash heals on the session's next touch after 15 minutes of inactivity.
- **Settlement.** A request whose provider reported no usage settles at its estimate, because the provider may have processed it. A request none of whose attempts connected to a provider (the dial, DNS or TLS handshake failed) is charged nothing, its reservations are released and its record carries `not_dispatched`. A provider error answer (4xx/5xx without usage) settles at zero and is recorded `provider_error`: Talon's accounting rule for an answer without usage, not a check against the provider's invoice.
- **Retries and failover.** Each failed attempt's record carries its own charge (its estimate when the provider may have processed it, zero after an error status or when nothing was sent), the answering attempt's usage stays on the request record, and no attempt is counted twice. A failover candidate, or a same-provider retry after a charged attempt, is re-admitted at its own estimate plus the charges so far, on both caps. When that exceeds a cap it is not dispatched: the request ends with the upstream failure it already had (`502`/`504`), and the refusal is named in its record, not counted as a spending-cap denial. A request with same-provider retries and no fallback chain has no terminal failover record, so `talon audit verify --failover` reads its group *insufficient*.
- **Invalid usage.** A gateway token count that is not a whole number from 0 to 1,000,000,000, or counts that contradict one another, discard that response's whole usage block: the request books the admission estimate, counted in `records_cost_without_usage` and logged as `gateway_provider_usage_invalid`. A native run with an invalid or missing count keeps its result and books that path's own estimate (300 input, 300 output tokens, `pricing_basis: estimate_no_usage`, log `native_provider_usage_unavailable`); a count the native decoder cannot hold fails the provider call, which then records no cost although the provider may have charged it. A record written by an earlier version with a negative token count keeps its signed cost in reports and receipts but is left out of budget sums; a session total it already lowered is not corrected.
- **Evidence outage.** Requests already in flight complete and their records are held in memory; later model requests are refused `store_unavailable` until the held records are written ([when something is unavailable](single-node-production.md#when-something-is-unavailable)).

## Native agents (no gateway)

The same `agent.talon.yaml` governs `talon run` — same file, same caps, same derived tenant. Native runs check those caps differently from the gateway: there is no in-flight ledger or session reservation, so concurrent runs can each be admitted past a cap. Since v1.18.4 a run whose binding cap's state cannot be read is denied `budget_unavailable`. On `main` (not in v1.18.6 or earlier) a native cap reads the use case's own spend and `session_limits.max_cost` is checked against the joined session's total; v1.18.6 and earlier sum the whole tenant's spend and do not evaluate the session cap ([limitations](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)):

```yaml
policies:
  cost_limits:
    per_request: 0.50
    daily: 20.00
    monthly: 400.00
```

---

<a id="fleet-walkthrough"></a>

## Fleet walkthrough: can an outage undo a model restriction?

Optional, after the [Fleet quickstart](../QUICKSTART.md#send-a-request-of-your-own); it uses that directory only, not the Slack bot setup above. A maintainer moves routine support tickets from `gpt-4o` to the lower-priced `gpt-4o-mini`, and the platform operator then blocks `gpt-4o` for the company. You check that a provider failure cannot send a ticket back to the blocked model, that a second application keeps working, and that the change can be handed over and undone.

- **Scope.** Commands are written for the release the quickstart pins. Evidence class: tested on a source build of `main` ([record](../contributor/documentation-acceptance.md#task-acceptance-runs)); not yet run on a published archive. Providers are local stand-ins and every input is synthetic.
- **Who decides what.** The application selects the model. The platform operator owns the shared rule in `talon.config.yaml`. Talon enforces it on requests routed through the gateway, including its own fallback attempts. An application that calls a provider directly is outside this check, and nothing here tests it.

| State | Terminal A | Terminal B, a Bash session in the quickstart directory | Listening on 127.0.0.1 |
|---|---|---|---|
| Quickstart passed | `quickstart.sh` waiting in step 7 | prepare, then the budget check | 18080 gateway, 18081 synthetic provider, 8787 console |
| Model check | `talon ui` | gateway and two counting providers as background jobs | 18080, 18081 primary, 18082 backup, 8787 |
| Restored | `quickstart.sh` again | nothing running | as after the quickstart |

### Prepare terminal B

The seven-request quickstart must have passed unchanged on its stock ports, and its launcher still waits. Whatever your login shell is, start a Bash session of its own in the quickstart directory and type every terminal B command there:

```bash
cd talon-fleet && bash --noprofile --norc
```

Then define the helpers. `prepare` edits nothing: it checks the shell, directory and ports, drops inherited `TALON_*` variables as the launcher does, records the directory's physical path and saves both files it will later edit outside the directory Talon watches. Every later path, key, counter and `talon` command is bound to that directory, wherever the session's current directory is.

```bash
fail() { echo "FAIL: $*" >&2; return 1; }
base=http://127.0.0.1:18080
root= root_id= work= cfg= agent= cfg_dirty= agent_dirty= serve_pid= primary_pid= backup_pid=
phases="budget-before coding-before budget-denied-1 budget-cheaper budget-denied-2 coding-capped budget-restored original switch document-before allowed-recovery direct-block restricted document-under restricted-recovery rollback-recovery original-again document-after"
code() { curl -q --noproxy '*' -s -o /dev/null --max-time 2 -w '%{http_code}' "$1"; }
unused() { local port; for port in "$@"; do [ "$(code "http://127.0.0.1:$port/")" = 000 ] || { fail "port $port is in use"; return 1; }; done; }
same() { cmp -s "$1" "$2" && [ "$(ls -l "$1" | cut -c1-10)" = "$(ls -l "$2" | cut -c1-10)" ]; }
# count <file>: its number of lines; fails when the file is missing or unreadable
count() { local n; [ -r "$1" ] && n=$(wc -l <"$1") || return 1; n=${n//[!0-9]/}; [ -n "$n" ] && echo "$n"; }
# at_home: the prepared path still is the directory that was prepared
at_home() { [ -n "$root" ] && [ -n "$root_id" ] && [ "$(ls -di "$root" 2>/dev/null | awk '{print $1}')" = "$root_id" ]; }
ok() { [ -n "$work" ] && [ -d "$work/orig" ] && at_home || fail "not prepared, or the prepared directory is gone: nothing was changed"; }
# every talon command of this session runs in the prepared directory, wherever the session is
talon() { ( [ -n "$root" ] && cd "$root" && command talon "$@" ); }
# will_edit <file>: allow an edit only when prepared, and remember the file for restore
will_edit() { ok || return 1; [ "$1" != "$cfg" ] || cfg_dirty=1; [ "$1" != "$agent" ] || agent_dirty=1; }
wait_for() { local end=$((SECONDS + $1)); shift; until "$@" 2>/dev/null; do [ "$SECONDS" -lt "$end" ] || { fail "timed out: $*"; return 1; }; sleep 1; done; }
mine() { [ -n "$1" ] && jobs -p | grep -qx "$1"; }
stop_jobs() { local pid; for pid in $serve_pid $primary_pid $backup_pid; do mine "$pid" && { kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null; }; done; serve_pid= primary_pid= backup_pid=; }
# restore: stop this session's jobs and put back every file it changed. restore <file>: that file only.
# A file is written once: after a successful restore it is no longer this session's to touch.
restore() {
  local f o bad=0 did=
  [ -n "$work" ] && [ -d "$work/orig" ] || { fail "not prepared: nothing to restore"; return 1; }
  [ $# -gt 0 ] || { stop_jobs; set -- "$cfg" "$agent"; }
  at_home || { fail "$root is not the directory that was prepared: nothing was written, the originals stay in $work/orig"; return 1; }
  for f in "$@"; do
    case $f in "$cfg") [ -n "$cfg_dirty" ] || continue ;; "$agent") [ -n "$agent_dirty" ] || continue ;; *) continue ;; esac
    o="$work/orig/${f##*/}"
    same "$o" "$f" || cp -p "$o" "$f"
    if same "$o" "$f"; then did="$did ${f#"$root"/}"; [ "$f" != "$cfg" ] || cfg_dirty=; [ "$f" != "$agent" ] || agent_dirty=; else bad=1; fi
  done
  [ "$bad" = 0 ] && echo "restored in $root:${did:- nothing left to restore}" ||
    fail "not restored; the originals stay in $work/orig: cp -p \"$work/orig/${cfg##*/}\" \"$cfg\"; cp -p \"$work/orig/${agent##*/}\" \"$agent\""
}
leave() { [ -n "$work" ] || return 0; restore && case $work in */talon-walkthrough.*) rm -rf -- "$work"; work= ;; esac; }
prepare() {
  local v m here
  [ -n "${BASH_VERSION:-}" ] || { fail "this shell is not Bash: run the first command"; return 1; }
  [ -z "$work" ] || { fail "already prepared: $work"; return 1; }
  for v in $(env | sed -n 's/^\(TALON_[A-Za-z0-9_]*\)=.*/\1/p'); do unset "$v"; done
  here=$(pwd -P) && [ -f "$here/quickstart.sh" ] && [ -d "$here/.quickstart/keys" ] || { fail "not a Fleet quickstart directory"; return 1; }
  grep -q 'base_url: "http://127.0.0.1:18081"' "$here/talon.config.yaml" && [ "$(code "$base/health")" = 200 ] ||
    { fail "needs the stock ports 18080 and 18081 and the launcher waiting in step 7"; return 1; }
  grep -q '^  cost_limits: {}' "$here/agents/customer-support/agent.talon.yaml" && ! grep -qE 'blocked_models|openai-backup' "$here/talon.config.yaml" &&
    ! grep pricing_file "$here/talon.config.yaml" | grep -qv '^  pricing_file: pricing/models.yaml ' ||
    { fail "talon.config.yaml or the customer-support agent file is not the stock file: restore it from an earlier talon-walkthrough directory"; return 1; }
  umask 077; work=$(mktemp -d "${TMPDIR:-/tmp}/talon-walkthrough.XXXXXX") && mkdir "$work/orig" "$work/ids" "$work/ok" "$work/arrivals" &&
    cp -p "$here/talon.config.yaml" "$here/agents/customer-support/agent.talon.yaml" "$work/orig/" || { work=; fail "could not save the originals"; return 1; }
  root=$here root_id=$(ls -di "$root" | awk '{print $1}') cfg=$root/talon.config.yaml agent=$root/agents/customer-support/agent.talon.yaml
  for m in gpt-4o gpt-4o-mini; do
    printf '{"model":"%s","messages":[{"role":"user","content":"I need a copy of last month'"'"'s invoice"}]}' "$m" >"$work/support-$m.json"
  done
  printf '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Summarize this report in two sentences."}]}' >"$work/document-gpt-4o-mini.json"
  trap leave EXIT; trap 'exit 129' HUP; trap 'exit 143' TERM
  echo "ready: $root prepared, originals saved in $work/orig"
}
# ids <use case>: its newest record ids. A failed read is a failure, not an empty list.
ids() {
  local out; out=$(talon audit list --agent "$1" --limit 50 2>/dev/null) || { fail "talon audit list failed for $1"; return 1; }
  printf '%s\n' "$out" | grep -oE 'gw_[0-9a-f-]+' | sort -u
}
# ask <phase> <use case> <input> <status> <records> [<counter file> <change>]...
# One request with that use case's own key and no client retry. Saves the ids of the records it
# created as $work/ids/<phase>. The phase is ok only when the status, the number of new records and
# every counter change match; a counter that cannot be read before means nothing is sent, and one
# that cannot be read after, or shrank, means the arrivals are unknown.
ask() {
  ok || return 1
  local phase=$1 uc=$2 input=$3 want=$4 recs=$5 i d now got line t=10 bad=0; local -a files=() wants=() was=(); shift 5
  rm -f "$work/ok/$phase" "$work/ok/$phase.checked" "$work/ids/$phase" "$work/arrivals/$phase"
  while [ $# -ge 2 ]; do
    d=$(count "$1") || { fail "$phase: counter ${1##*/} cannot be read; nothing was sent"; return 1; }
    files+=("$1"); wants+=("$2"); was+=("$d"); shift 2
  done
  ids "$uc" >"$work/before" || return 1
  : >"$work/answer.json"
  got=$(printf 'Authorization: Bearer %s\n' "$(cat "$root/.quickstart/keys/$uc")" |
    curl -q --noproxy '*' -sS --retry 0 --max-time 30 -o "$work/answer.json" -w '%{http_code}' \
      -H @- -H 'Content-Type: application/json' -d @"$work/$input.json" "$base/v1/proxy/openai/v1/chat/completions")
  got=$got$(grep -oE '"type": ?"[a-z_]+"' "$work/answer.json" | head -n 1 | cut -d'"' -f4 | sed 's|^|/|')
  while :; do
    ids "$uc" >"$work/after" || return 1
    comm -13 "$work/before" "$work/after" >"$work/ids/$phase"
    t=$((t - 1)); [ "$(count "$work/ids/$phase")" -lt "$recs" ] && [ "$t" -gt 0 ] || break; sleep 0.5
  done
  line="$phase: $got"; [ "$got" = "$want" ] || bad=1
  for i in "${!files[@]}"; do
    if now=$(count "${files[i]}") && [ "$now" -ge "${was[i]}" ]; then
      d=$((now - was[i])); echo "${was[i]} $now ${files[i]}" >>"$work/arrivals/$phase"
      line="$line | ${files[i]##*/} +$d"; [ "$d" = "${wants[i]}" ] || bad=1
    else line="$line | ${files[i]##*/} arrivals unknown"; bad=1; fi
  done
  d=$(count "$work/ids/$phase"); line="$line | $d new record(s)"; [ "$d" = "$recs" ] || bad=1
  [ "$bad" = 0 ] && : >"$work/ok/$phase" && echo "$line | ok" || fail "$line | expected $want, counters ${wants[*]}, $recs record(s)"
}
# receipt <phase> <counter file> <model>: every arrival that phase caused there names that model
receipt() {
  local ph=$1 a= z= got
  read -r a z <<<"$(awk -v f="$2" '$3 == f {print $1, $2}' "$work/arrivals/$ph" 2>/dev/null)"
  [ -f "$work/ok/$ph" ] && [ -n "$z" ] && [ "$z" -gt "$a" ] && got=$(sed -n "$((a + 1)),${z}p" "$2" | grep -c "\"model\": \"$3\"") &&
    [ "$got" = "$((z - a))" ] && : >"$work/ok/$ph.checked" && echo "$ph: ${2##*/} arrival $z names model $3 | ok" ||
    { rm -f "$work/ok/$ph" "$work/ok/$ph.checked"; fail "$ph: no fresh arrival naming $3 in ${2##*/}"; }
}
# skipped <phase> <provider> <model> <reason>: a record of that phase names this skipped candidate
skipped() {
  local ph=$1 id hit=
  while read -r id; do
    talon audit show "$id" --json 2>/dev/null | perl -MJSON::PP -0e '
      my $d = eval { decode_json(join "", <STDIN>) } or exit 1; my @q = ($d);
      while (@q) { my $x = shift @q;
        if (ref $x eq "ARRAY") { push @q, @$x } elsif (ref $x eq "HASH") {
          exit 0 if exists $x->{filter} && ($x->{provider} // "") eq $ARGV[0] && ($x->{model} // "") eq $ARGV[1] && ($x->{reason} // "") =~ /^\Q$ARGV[2]\E/;
          push @q, values %$x } }
      exit 1' "$2" "$3" "$4" && hit=$id
  done <"$work/ids/$ph" 2>/dev/null
  [ -f "$work/ok/$ph" ] && [ -n "$hit" ] && : >"$work/ok/$ph.checked" && echo "$ph: $hit records $2 / $3 skipped, $4 | ok" ||
    { rm -f "$work/ok/$ph" "$work/ok/$ph.checked"; fail "$ph: no record names $2 / $3 as skipped for $4: the cause is unknown"; }
}
# verify <count> [<phase>...]: signatures only, of the saved records of those phases (all saved
# phases when none is named). It says nothing about whether a phase had the expected outcome.
verify() {
  ok || return 1
  local want=$1 f id out good=0 bad=0; local -a files=(); shift
  if [ $# -eq 0 ]; then files=("$work"/ids/*); else for f in "$@"; do files+=("$work/ids/$f"); done; fi
  for f in "${files[@]}"; do
    [ -s "$f" ] || { echo "no saved record for ${f##*/}" >&2; bad=1; continue; }
    while read -r id; do
      out=$(talon audit verify "$id" 2>&1) && case $out in *"$id: signature VALID"*) good=$((good + 1)); continue ;; esac
      echo "not verified: $id (${f##*/}): $(printf '%s\n' "$out" | head -n 1)" >&2; bad=1
    done <"$f"
  done
  [ "$bad" = 0 ] && [ "$good" = "$want" ] && echo "signatures valid: $good of $want" || fail "signatures valid: $good of $want"
}
# finish: the whole exercise. Every phase ok, the three recovery checks done, 21 distinct record ids, 21 valid signatures.
finish() {
  ok || return 1
  local ph miss= all n d sig=failed
  for ph in $phases; do [ -f "$work/ok/$ph" ] && [ -s "$work/ids/$ph" ] || miss="$miss $ph"; done
  for ph in allowed-recovery restricted-recovery rollback-recovery; do [ -f "$work/ok/$ph.checked" ] || miss="$miss $ph(check)"; done
  all=$(for ph in $phases; do cat "$work/ids/$ph" 2>/dev/null; done)
  n=$(printf '%s\n' "$all" | grep -c .); d=$(printf '%s\n' "$all" | sort -u | grep -c .)
  verify 21 $phases && sig=valid
  [ -z "$miss" ] && [ "$n" = 21 ] && [ "$d" = 21 ] && [ "$sig" = valid ] && echo "complete: 18 phases ok, 21 distinct records, 21 signatures valid" ||
    fail "not complete. Phases not ok:${miss:- none}. Record ids: $n, distinct: $d, expected 21. Signatures: $sig"
}
prepare
```

Go on only after `ready`. Every later edit starts with `will_edit`, so nothing is written unless the originals are saved and the prepared directory is still there. Leaving the session (`exit`, or closing the terminal) stops the jobs it started, puts back the files it changed and has not yet restored, checks bytes and permissions, and only then removes `$work`. If the directory cannot be identified or a file does not match, `$work` stays and the message names the originals. The key reaches curl on stdin; nothing prints a key, a pairing code or a request body. The expected handling of the ticket is fixed before any run: queue `billing`, no escalation. The stand-ins answer a fixed text, so a `200` proves transport and policy, never that the ticket was handled correctly.

### Budget check: a refusal is not a fallback

Independent of the model check, and run first, on the unchanged quickstart processes. The counter is the synthetic provider's own request log. Each `ask` line ends `ok` or `FAIL`; the arguments after the input are the expected status, new records and counter change.

```bash
stock=$root/.quickstart/synthetic.requests
ask budget-before customer-support support-gpt-4o 200 1 "$stock" 1
ask coding-before coding-assistant support-gpt-4o 200 1 "$stock" 1
```

Every cap is decided at admission on a fixed estimate of 500 input and 500 output tokens at table prices: 0.000375 for `gpt-4o-mini` and 0.00625 for `gpt-4o`, in the pricing table's currency (USD here). A daily cap of the settled spend plus 0.003 leaves room for the first and not for the second. Nothing is written when the spend cannot be read. Change only that cap:

```bash
# budget used|limit: today's figure for customer-support, from either layout of the report
budget() {
  talon costs --agent customer-support --url "$base" --json 2>/dev/null | perl -MJSON::PP -0e '
    my $d = eval { decode_json(join "", <STDIN>) } or exit 1;
    my $b = $d->{budgets}{daily} // $d->{daily_budget} // $d->{daily} or exit 1;
    my $v = $b->{"$ARGV[0]_eur"}; defined $v && $v =~ /^[0-9]+(\.[0-9]+)?(e-?[0-9]+)?$/i or exit 1; print $v' "$1" ||
    fail "the daily $1 is unavailable from $base"
}
cap_is() { local now; now=$(budget limit) && perl -e 'exit($ARGV[0] == $ARGV[1] ? 0 : 1)' "$now" "$1"; }
will_edit "$agent" && spent=$(budget used) && cap=$(perl -e 'printf "%.6f", $ARGV[0] + 0.003' "$spent") &&
  perl -pi -e "s|^  cost_limits: \\{\\}.*|  cost_limits:\n    daily: $cap|" "$agent" && diff -u "$work/orig/agent.talon.yaml" "$agent"
```

```diff
-  cost_limits: {}   # inherit organization_policy.defaults daily_cost / monthly_cost
+  cost_limits:
+    daily: <cap>
```

An agent file is loaded without a restart. Wait until the running gateway reports the cap, then check the limits that still apply. `wait_for 30` gives up 30 seconds after it starts, plus the one probe then in flight:

```bash
wait_for 30 cap_is "$cap" && talon agents show customer-support --effective 2>/dev/null | grep -E '^ +(daily|monthly|session)_cost '
```

```bash
ask budget-denied-1 customer-support support-gpt-4o 403/budget_exceeded 1 "$stock" 0
ask budget-cheaper customer-support support-gpt-4o-mini 200 1 "$stock" 1    # the caller resubmitted on the cheaper model
ask budget-denied-2 customer-support support-gpt-4o 403/budget_exceeded 1 "$stock" 0    # a fresh refusal
ask coding-capped coding-assistant support-gpt-4o 200 1 "$stock" 1          # its own budget
verify 2 budget-denied-1 budget-denied-2
```

Restore the cap, confirm it is live, and repeat:

```bash
restore "$agent" && wait_for 30 cap_is 10
ask budget-restored customer-support support-gpt-4o 200 1 "$stock" 1
verify 2 budget-denied-1 budget-denied-2
```

A refused ticket stays unresolved until the caller acts: Talon answered `403 budget_exceeded`, sent nothing and chose no other model. The counter's `+0` shows that nothing arrived; a verified denial record alone does not. The second request succeeded because the caller named `gpt-4o-mini`. This is the gateway's behaviour; [native runs](#native-agents-no-gateway) check caps differently. It is also not fallback, which only follows a provider failure.

### Model check: two counting providers

1. **Terminal A:** press Ctrl-C. The launcher stops its gateway, console and provider and keeps the directory with its keys, vault and `.talon` history. Do not run `talon init` again.
2. **Terminal B:** fetch the counting provider (it needs `python3`), and stop here if the download or its checksum fails. From a source checkout, copy `tests/n8n/mock_openai.py` to `$work` instead.

```bash
ok && unused 18080 18081 18082 &&
  curl -q -fsSL -o "$work/mock_openai.py" https://raw.githubusercontent.com/dativo-io/talon/v1.18.6/tests/n8n/mock_openai.py &&
  echo "c803e406e7ec49ff6a94fd72ef60e7a8290a484f350d0d0c42fb48afb121404e  $work/mock_openai.py" | shasum -a 256 -c - ||
  { [ -z "$work" ] || rm -f "$work/mock_openai.py"; fail "no verified fixture: stop, nothing was edited"; }
```

Price the backup and add it as the fallback of `openai`. A fallback target without a price is refused under a cap, which would make a zero count mean nothing. The exercise uses a price list of its own, with the rates of the built-in one, so the installation's `pricing/models.yaml` stays untouched. The edit replaces the `pricing_file` line, and adds one where the quickstart wrote none (v1.18.6 and earlier): a second `llm:` block would make the file invalid.

```bash
ok && cat >"$work/pricing.yaml" <<'EOF'
version: "1"
revision: "fleet-model-walkthrough"
currency: USD
providers:
  openai:
    models:
      gpt-4o: {input_per_1m: 2.50, output_per_1m: 10.00}
      gpt-4o-mini: {input_per_1m: 0.15, output_per_1m: 0.60}
  openai-backup:
    models:
      gpt-4o: {input_per_1m: 2.50, output_per_1m: 10.00}
EOF
will_edit "$cfg" && [ -f "$work/mock_openai.py" ] && [ -f "$work/pricing.yaml" ] &&
  perl -0pi -e 's|(      allowed_models: \["gpt-4o-mini", "gpt-4o"\][^\n]*\n)|$1      fallback:\n        - provider: openai-backup\n          model: gpt-4o\n    openai-backup:\n      enabled: true\n      secret_name: "openai-api-key"\n      base_url: "http://127.0.0.1:18082"\n      allowed_models: ["gpt-4o"]\n|' "$cfg" &&
  prices="$work/pricing.yaml" perl -0pi -e 's|^  pricing_file: [^\n]*|  pricing_file: "$ENV{prices}"|m or $_ .= qq(\nllm:\n  pricing_file: "$ENV{prices}"\n)' "$cfg" &&
  { grep -q openai-backup "$cfg" && talon validate >/dev/null 2>&1 || fail "the edit did not apply or does not validate: run restore"; } &&
  diff -u "$work/orig/talon.config.yaml" "$cfg"
```

```diff
 llm:
-  pricing_file: pricing/models.yaml     # the price of every model; one without a price is refused
+  pricing_file: "<work>/pricing.yaml"
…
       allowed_models: ["gpt-4o-mini", "gpt-4o"]     # the company's model policy
+      fallback:
+        - provider: openai-backup
+          model: gpt-4o
+    openai-backup:
+      enabled: true
+      secret_name: "openai-api-key"
+      base_url: "http://127.0.0.1:18082"
+      allowed_models: ["gpt-4o"]
```

The backup endpoint and its model stay the same for the whole check: only the block list changes between the two failure trials.

3. **Terminal B:** start both providers and the gateway on the quickstart's address. Each start gives up 20 seconds after it began, plus at most 2 seconds for the probe in flight, and fails if the process it started is gone.

```bash
ok && p="$work/primary.jsonl" b="$work/backup.jsonl" && : >"$p" && : >"$b"
# up <pid> <url> <status>: wait until the process this session started answers
up() {
  local end=$((SECONDS + 20))
  until [ "$(code "$2")" = "$3" ]; do
    mine "$1" && kill -0 "$1" 2>/dev/null || { fail "process $1 exited; its output is in $work/*.log. Fix the cause, or run restore"; return 1; }
    [ "$SECONDS" -lt "$end" ] || { fail "$2 did not answer $3 within 20 s"; return 1; }; sleep 0.2
  done
  mine "$1" && kill -0 "$1" 2>/dev/null || fail "$2 answers, but not from process $1: another process holds the port"
}
primary() { ok && { python3 "$work/mock_openai.py" 18081 "$p" "$@" >>"$work/providers.log" 2>&1 & primary_pid=$!; up "$primary_pid" http://127.0.0.1:18081/health 404; }; }
fault() { mine "$primary_pid" && { kill "$primary_pid" 2>/dev/null; wait "$primary_pid" 2>/dev/null; }; primary "$@"; }   # fault gpt-4o-mini: 503 for that model; fault: healthy
serve() { ok && { ( cd "$root" && exec talon serve --gateway --host 127.0.0.1 --port 18080 ) >>"$work/serve.log" 2>&1 & serve_pid=$!; up "$serve_pid" "$base/health" 200; }; }
restart() { mine "$serve_pid" && { kill "$serve_pid" 2>/dev/null; wait "$serve_pid" 2>/dev/null; }; serve; }
ok && { python3 "$work/mock_openai.py" 18082 "$b" >>"$work/providers.log" 2>&1 & backup_pid=$!; } &&
  up "$backup_pid" http://127.0.0.1:18082/health 404 && primary && serve && echo started
```

4. **Terminal A (optional):** `talon ui --listen 127.0.0.1:8787` and enter its pairing code in the browser.
5. **Terminal B:** the original choice, the caller's switch, and a recovery while `gpt-4o` is still allowed. Each line is one request; the two counters are the primary and the backup.

```bash
ask original customer-support support-gpt-4o 200 1 "$p" 1 "$b" 0
ask switch customer-support support-gpt-4o-mini 200 1 "$p" 1 "$b" 0
ask document-before document-processing document-gpt-4o-mini 200 1 "$p" 1 "$b" 0   # control, before
fault gpt-4o-mini
ask allowed-recovery customer-support support-gpt-4o-mini 200 2 "$p" 1 "$b" 1      # failed attempt and answer
receipt allowed-recovery "$b" gpt-4o                                               # the backup's own log names the model
```

6. **Terminal B:** block `gpt-4o` for the company. `talon serve` reads `talon.config.yaml` only when it starts, so restart it and prove the rule with fresh traffic; the file on disk and an agent rescan prove nothing about the running process.

```bash
will_edit "$cfg" && perl -pi -e '$_ .= qq(      blocked_models: ["gpt-4o"]\n) if /^      forbidden_tools:/' "$cfg" && restart &&
  talon agents show customer-support --effective 2>/dev/null | grep -E '^ +blocked_models '
ask direct-block customer-support support-gpt-4o 403/model_not_allowed 1 "$p" 0 "$b" 0
fault
ask restricted customer-support support-gpt-4o-mini 200 1 "$p" 1 "$b" 0
ask document-under document-processing document-gpt-4o-mini 200 1 "$p" 1 "$b" 0    # control, under the rule
fault gpt-4o-mini
ask restricted-recovery customer-support support-gpt-4o-mini 503/server_error 2 "$p" 1 "$b" 0
skipped restricted-recovery openai-backup gpt-4o model_not_allowed
```

```diff
       forbidden_tools: ["delete_*"]
+      blocked_models: ["gpt-4o"]
```

The last request is the answer to the title: the primary failed once, the backup received nothing, and the caller got the provider's `503`. Read `backup +0` as prevention only because step 5 showed the same counter moving under the same fault, the gateway was restarted in between, the backup is priced and the budget is far from its cap. `skipped` requires a record that names the skipped provider, its model and the reason; without it the cause stays unknown and the phase does not count. The document control ran with the fault cleared, because the stand-in fails every `gpt-4o-mini` request while the fault is set: it shows that the rule leaves the second application alone, not that it survives the outage.

7. **Terminal B:** undo the rule while both counters are live, then return to the original choice.

```bash
will_edit "$cfg" && perl -ni -e 'print unless /^      blocked_models:/' "$cfg" && restart
ask rollback-recovery customer-support support-gpt-4o-mini 200 2 "$p" 1 "$b" 1     # the same backup works again
receipt rollback-recovery "$b" gpt-4o
fault
ask original-again customer-support support-gpt-4o 200 1 "$p" 1 "$b" 0
ask document-after document-processing document-gpt-4o-mini 200 1 "$p" 1 "$b" 0    # control, after
```

8. **Restore the quickstart.** In terminal A stop `talon ui` with Ctrl-C. In terminal B run `restore`: it stops the three jobs of step 3, puts back the files this session changed and reports which. The saved records stay in `$work`. Then run `bash ./quickstart.sh` in terminal A again: the same `PASS` lines, three requests on its own counter. Finally check the whole exercise:

```bash
finish
```

`finish` succeeds only with all 18 phases `ok`, both receipts and the skip check done, 21 distinct record ids and 21 valid signatures. `verify` reports signatures only: a valid signature says a record is intact, not that its phase had the expected outcome, and a failed phase keeps its ids for diagnosis without counting. Copy what the handover needs out of `$work` (the saved ids and the two counters), then `exit` the session.

| You see | Do |
|---|---|
| an `ask` line with `arrivals unknown`, or `cannot be read` | a counter file is missing, unreadable or shorter than before: the observation is void, not a zero. Run `restore` and start again |
| an `ask` line with `000` | the gateway is not running; the reason is in `$work/serve.log`. Run `serve` |
| `FAIL: process … exited` after an edit | `restore`, start `bash ./quickstart.sh` in terminal A and begin again |
| `allowed-recovery` ends `503` with backup `+0` | the record's skipped reason says why; `pricing_unavailable` means `pricing_file` is not the file you wrote |
| the session was killed or the machine stopped | a closed terminal restores by itself; a killed one cannot. `ls -d "${TMPDIR:-/tmp}"/talon-walkthrough.*/orig` holds both originals: with `cp -p`, copy `talon.config.yaml` to the quickstart directory and `agent.talon.yaml` to `agents/customer-support/`, and stop the `talon serve` and `mock_openai.py` it left on ports 18080 to 18082 |

### Hand over the result

Give the next operator the observed lines next to this expected table, one row per saved phase, and write *unavailable* where a value could not be read.

| Saved phase | Caller → requested model | Primary attempt | Backup | Arrivals: primary, backup | Caller receives | Records |
|---|---|---|---|---|---|---|
| `original`, `original-again` | support → `gpt-4o` | answered | not a candidate | 1, 0 | 200 | 1 |
| `switch`, `restricted` | support → `gpt-4o-mini` | answered | not needed | 1, 0 | 200 | 1 |
| `allowed-recovery`, `rollback-recovery` | support → `gpt-4o-mini`, primary failing | failed, 503 | attempted, answered on `gpt-4o` | 1, 1 | 200 | 2: failed attempt, answer |
| `direct-block` | support → `gpt-4o`, blocked | none: refused first | none | 0, 0 | 403 `model_not_allowed` | 1 |
| `restricted-recovery` | support → `gpt-4o-mini`, primary failing, `gpt-4o` blocked | failed, 503 | skipped candidate, `model_not_allowed`: no attempt | 1, 0 | 503 | 2: failed attempt, blocked fallback decision |
| `document-before`, `-under`, `-after` | document → `gpt-4o-mini` (the unaffected caller) | answered | not needed | 1, 0 | 200 | 1 each |

Records and arrivals count different things. The restricted outage leaves two records, the failed primary attempt and the final decision that blocked the fallback, and one upstream arrival. A skipped candidate is not an attempt, and neither is a retry: the client retried nothing (`--retry 0`), and every attempt Talon made has its own record.

For each row add:

- **Evidence:** the ids in `$work/ids/<phase>` and the `finish` line.
- **Arrivals:** the two counters, which are the providers' own logs and independent of the records; *unknown* when a counter could not be read.
- **Output check:** transport and policy only; correctness of the answer is unavailable with a stand-in.
- **Cost:** two different figures. The *admission estimate* (0.000375 or 0.00625) decides a cap before dispatch. The *usage-priced cost* is `execution.cost` in the record, with its basis and currency in `execution.pricing_basis` and `execution.currency`: Talon's table price for the stand-in's token counts, not a bill.

Three sources answer three different questions, and they can disagree:

- **Configured:** `talon agents show customer-support --effective --json` reads the files and says whether a running process loaded them.
- **Observed now:** a fresh `ask` and the providers' counters.
- **History:** `talon audit show "$id" --json` and `talon audit verify "$id"` for a record id; a record describes its own request, not the rule the next one meets.

**Console (not exercised for this walkthrough; labels read from the console's source).** Open **AI Use Cases**, select the caller, read **Summary**, follow the **Policy & Runtime** link for the loaded files and model lists, then **Sessions & Activity** and a record's **Evidence** link. Compare the use case's cost section (*Costs*; *Economics* on `main`, not in v1.18.6 or earlier) for the same tenant, period and currency. A decision older than the last restart says nothing about the rule now loaded. The console does not show which upstream instance answered: take that from the counters.

**Self-check.** You receive the id of the *restricted recovery* answer and the original policy, nothing else. Who retried? Which destination received work? What is untested? What is the safe next step?

Answers: nobody retried; the client sent one request, and Talon made one primary attempt and skipped the fallback (`failover.skipped_candidates` in the record). The primary received the request once and failed it; the backup received nothing. Direct provider access, real billing, answer quality and other failure kinds are untested. Keep the rule and resubmit the ticket when the primary recovers, or have the platform owner approve a permitted backup model; do not lift the block to make the outage disappear.

### What cheaper means

Compare the same tickets three ways, with inputs, retry rules and the expected queue and escalation fixed beforehand: **A** the original model, **B** the cheaper model with the existing controls, **C** the same cheaper model with Talon enforcing the rule. Judge each answer against the expectation, independently of its HTTP status. Sum every attributable billed attempt once (first calls, failures, retries, fallback) and divide by the tickets accepted, each counted once. Zero accepted is a failure; missing billing or quality is *unavailable*, not zero. Record mismatches, rework, latency, review time and operating effort separately. The [receipt](#workload-cost-receipts) fields `by_outcome`, `by_sequence` and `models` carry the attempts (on `main`, not in v1.18.6 or earlier).

Illustrative arithmetic only, ten tickets, USD: A bills 10 × 0.10 for ten accepted, 0.10 each. B bills 12 × 0.06, two of them retries, for six accepted: 0.72 / 6 = 0.12 each. C has the same charges and outcomes: 0.12. A→B is the effect of the model choice under fixed conditions; B→C shows no further difference in this illustration. The stand-ins' request counts establish no billing, quality or saving.

**Personal data (optional).** The quickstart's second request is the block check: `400 pii_policy_violation` with its provider count unchanged. A redaction check additionally needs an upstream that records what it received; neither stand-in does, so this walkthrough does not claim one.

---

## Next steps

| I want to… | Doc |
|------------|-----|
| Verify signed exports and tamper checks | [How to export evidence for auditors](compliance-export-runbook.md) |
| Understand the metrics snapshot schema | [Gateway metrics API](../reference/gateway-metrics-api.md) |
| Add more agents/models | [Configuration and environment](../reference/configuration.md) |
| Apply additional governance snippets | [Policy cookbook](policy-cookbook.md) |
