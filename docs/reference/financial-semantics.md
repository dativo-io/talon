# Financial semantics

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

In v1.18.6 and earlier, `talon costs` reports fixed today, 7-day and month windows, and the vocabulary, receipts, pricing revisions and period report on this page do not exist there. Provider token-count validation (the *Provider usage* row) is in v1.18.2 and later. This page does not exist in v1.18.6; for that release read [cost governance by agent at v1.18.6](https://github.com/dativo-io/talon/blob/v1.18.6/docs/guides/cost-governance-by-agent.md).

Talon names every financial fact with one vocabulary. The source of truth is [`internal/economics/economics.yaml`](../../internal/economics/economics.yaml): developer-maintained, versioned and embedded in the binary. Operators cannot change what a term means. Its typed Go form is `internal/economics`, and a consistency test fails when the YAML and the Go definitions disagree.

The vocabulary follows the approach of the OpenTelemetry Semantic Conventions, and it uses FinOps FOCUS terms where one applies (`BilledCost`, `EffectiveCost`, `ChargeCategory`). Talon does not claim FOCUS compliance.

## Independent dimensions

The vocabulary places every evidence record in exactly one value of each record dimension below. No value encodes another dimension. For example, a failed provider attempt is `estimated_without_usage` (cost source), `not_recorded` (pricing) and `settled` (settlement) at the same time.

| Dimension | What it says | Values |
|---|---|---|
| `record_kind` | What the record is | `model_request`, `provider_attempt`, `tool_call`, `other` |
| `cost_source` | How the recorded amount was derived | `calculated_from_reported_usage`, `estimated_without_usage`, `unpriced`, `no_charge`; `invoice_confirmed` is defined but never emitted |
| `pricing` | Whether a price applied | `priced`, `priced_cache_at_input_rate`, `priced_cache_write_estimate` (the cache-write amount is an estimate: `pricing_basis` `cache_write_retention_estimate`, or `cache_fallback_and_write_retention_estimate` when cache tokens were also priced at the input rate), `explicit_zero_cost`, `not_recorded`, `unpriced`, `not_applicable` |
| `settlement` | Whether the amount is final | `settled`, `pending`, `adjustment` (a late reconciliation: the increment over a booked estimate, possibly zero), `not_applicable` |
| `attempt_outcome` | What Talon observed at its boundary | `answered`, `failed`, `refused`, `served_from_cache`, `delegated`, `not_observed`, `not_applicable` |
| `attempt_sequence` | Whether the caller declared a retry | `initial`, `declared_retry` (client-asserted) |

One classifier, `economics.Classify`, applies these rules. Every projection that splits amounts uses it. The evidence store's SQL predicates are derived from the same rules and tested against it.

`explicit_zero_cost` means free inference: the recorded rates are zero (a provider declared `models: {}`), or, before rates were recorded, a known price that charged nothing for real usage. A late reconciliation that adds nothing is a zero `adjustment` at real rates, never free inference.

A receipt's `pending_settlement` reason counts only the delegated decisions without a settlement record before the end of its window. A charged record without a recorded currency (native runs of v1.18.6 and earlier do not stamp one, whatever the pricing table's currency) is never attributed one: a receipt lists its amount apart (`unknown_currency`, unit unknown), outside every known-currency total, with the reason `currency_not_recorded`.

`pricing_known=false` is not the same as unpriced. Booked estimates, failed provider attempts, delegated decisions awaiting settlement and cache answers all record `pricing_known=false`. The recorded `pricing_basis` decides first.

## Pricing provenance

Each recorded amount is bound to the pricing it was calculated with: `execution.pricing_revision` (the declared revision), `execution.pricing_digest` (a `sha256:` digest of the effective prices) and, for an amount priced from usage, `execution.pricing_rates`. The `pricing_provenance` dimension reads them:

| Value | Meaning |
|---|---|
| `revision_recorded` | The record carries a revision and a digest |
| `digest_only` | The pricing file declared no revision; the digest identifies the prices |
| `unknown` | The record was written before pricing provenance; its pricing is unknown and it is never repriced |

How revisions are declared, checked at start and shown with `talon costs pricing` is described in the [provider registry](provider-registry.md#pricing-revisions-and-provenance).

## Answers from another model

Since v1.18.6; `pricing_rates` belongs to [pricing provenance](#pricing-provenance), which is on `main` only.

A provider can answer a request with another model than the requested one, if the request allows it ([every model a request names](configuration-gateway.md#every-model-a-request-names)), and it bills each attempt at the price of the model that made it.

- `execution.model_used` is the model that answered, `execution.original_model` the requested one, and `execution.tokens` are the counts of the answer.
- `execution.cost` covers everything Anthropic lists in `usage.iterations`: the answer, a model that declined, an advisor and a compaction, each at its own model's rates. A record whose cost adds up more than one entry carries no `pricing_rates`.
- Anthropic does not charge for every declined attempt, and which ones it charges for can change. Talon counts each as reported, so the amount can be above the invoice, never below it for this reason.
- A model without a price can only answer when the provider chose it and no model list applies. The amount then uses the requested model's rates and is an estimate (`pricing_known: false`).

## Figures, units and comparisons

| Term | Values |
|---|---|
| `amount_basis` | `talon_calculated` is the only basis Talon emits; `provider_billed` is defined for an independently evidenced bill |
| `cost_category` | `metered_inference` is the only category Talon records; `subscription`, `infrastructure`, `hypothetical_api_equivalent` and `off_path` are defined so that a report never adds them to metered inference |
| `economic_unit` | `session` (the default, not a business task), `application_defined` |
| `outcome_acceptance` | `accepted`, `rejected`, `unknown`, decided by an independent evaluator and never inferred from HTTP status or session completion |
| `comparison_class` | `observed_difference`, `matched_workload`, `controlled_experiment` |
| `comparability` | `comparable`, `not_comparable` |

The YAML also lists the completeness codes, which say why a receipt is incomplete, the not-comparable reasons, and the `unavailable` reasons, which say why a derived figure of a [period report](#period-report-645) is absent.

## Monetary precision

Talon keeps amounts as IEEE-754 double-precision numbers (float64) from calculation to every read projection. They are not decimal currency values, and no step rounds them.

| Step | What happens | Qualified bound |
|---|---|---|
| Pricing | One function, `pricing.ModelPricing.Price`, computes tokens × rate / 1,000,000 per category, including cache rates, the cache-at-input-rate fallback, and cache writes by retention class (standard and extended). No amount is rounded per attempt, request or session. | Within 1e-15 relative of the exact decimal result of the rates as written; measured worst 2.4e-16. Zero stays exactly zero, and a positive amount never becomes zero (the smallest, one token at 0.000001 per 1M tokens, is 1e-12). |
| Provider usage | A provider-reported token count is accepted only as a whole number from 0 to 1,000,000,000, judged as written and not as a float, and only when the counts agree with one another (cached and cache-write tokens within their prompt; an Anthropic `cache_creation` breakdown or an OpenAI `cache_write_tokens_details` breakdown adding up to its write total). One invalid count or relationship discards the whole usage block of the response: nothing is truncated, floored or clamped. | The record then carries no token count and the pre-request estimate as its cost (`records_cost_without_usage`). A native run applies the same bound to its two counts and books its own pre-run estimate (`pricing_basis: estimate_no_usage`). No count is negative; a sum of counts cannot leave the 64-bit range. A budget decision sums its window without records of earlier versions that carry a negative token count and the negative cost priced from it; reports show those records as recorded. |
| Storage | The amount is written into the signed evidence JSON and read back by `json_extract`, which every cost sum and cap read uses. | Bit-identical, from subnormal values to the largest float64. NaN and ±Inf cannot be written: the record is refused. |
| Accumulation | SQLite sums each group of records with compensated summation (bundled SQLite 3.45.1; added in 3.43). The receipt adds the group sums in a fixed order. | Within 1e-12 of the sum of the absolute amounts, against the exact sum of the stored amounts and of their decimal definitions, over 60,000 records with retries, failed attempts, adjustments of either sign, cache answers and amounts down to 1e-11. 100,000 amounts of 1e-7 after 1,000,000 are kept to within 1e-9; naive float64 summation would lose 7.6e-8. |
| Receipt JSON | Each number is written as the shortest decimal that reads back as the same float64. | Exact. Read amounts as double precision (a JavaScript `Number` is one); a single-precision or fixed-scale parser loses digits. |
| Exports | Per-record CSV and HTML exports (`talon costs export`, `talon audit export`) write six decimals when those hold the amount exactly, otherwise the shortest plain decimal that reads back as the same float64. | Exact. A positive amount never exports as `0.000000`. |
| Text | An amount is rounded for display only, and one shown with its currency never reads as zero when it is not ([currency of an amount](#currency-of-an-amount)). | Presentation only: no stored, receipt or exported amount is rounded. |

A native run whose answer Talon withholds is charged like one whose answer is delivered: the provider was called and bills it. See [Charge of a withheld native answer](#charge-of-a-withheld-native-answer) for what is recorded, and for the records of earlier versions, which lack it.

Limits: a float64 holds 15 to 17 significant decimal digits, so an amount of USD 1,000,000 is exact to about 1e-10. Talon never rounds to cents; a provider bills on its own rounding rules, which Talon does not reproduce (invoice reconciliation is deferred, D30). Rates are read from the pricing file as float64, so a rate with more than 15 significant digits is rounded once, at load. Budget enforcement reads the same stored amounts and sums them the same way (`CostTotal`).

*Backed by* `TestCost_MatchesExactDecimalReference` and `TestCost_SmallestPositiveAmountIsNotZero` (`internal/pricing`), `TestCost_StoredAmountRoundTripsExactly` (`internal/evidence`), `TestReceipt_AccumulationMatchesExactReference` and `TestReceipt_TinyIncrementsOnALargeTotalAreNotLost` (`internal/costs`), `TestFormatCostNumeric_ExportNeverLosesAnAmount` (`internal/cmd`).

### Canonical monetary representation

The receipt is the canonical, currency-neutral form of an amount in read projections:

- `currency` is the installation's accounting currency (ISO 4217). Every amount is keyed by its currency code in `amounts`; no field name carries a unit (no `_eur`).
- `total` is the amount in `currency`. It is absent, never zero, when records are in another currency or when every charged amount has no recorded currency.
- `unknown_currency` holds the amount of records without a recorded currency, a number without a unit. It is never added to a currency.
- A breakdown entry with no charge carries no amount key; a use case with records and no charge has `total: 0`.

`talon costs --json` and the Console cost read use this form since #645: the [period report](#period-report-645) replaced the fixed-window report and its `*_eur` fields ([mapping](#migration-from-the-fixed-window-report-645)). Budget utilization keeps `used_eur` and `limit_eur`, in `currency`; the gateway metrics API, `GET /v1/costs/report`, the event stream, the compliance report and signed evidence keep their field names.

### Currency of an amount

> **Unreleased:** on `main`, not in v1.18.6 or earlier. v1.18.6 prints `€` or `EUR` in the result of `talon run`, the audit HTML export and the compliance report, whatever the currency.

An amount is in the currency its record carries, which is that of the pricing file at the time. Talon converts nothing. What a person reads says so:

| Text | Meaning |
|---|---|
| `$0.001800`, `€0.001800`, `CHF 0.001800` | A calculated cost |
| `$< 0.0001`, `$0.0000004` | A small charge, never shown as zero |
| `$0.000000`, `$0.0000` | Nothing was charged: a free model, a cache answer or a refused request |
| `€0.001800 (estimate)` | The provider reported no usage, or the attempt failed: the pre-request estimate is booked |
| `unknown (no price for the model)` | The model was used and the pricing file has no price for it |
| `0.001800 (no currency, no pricing basis)` | The record says neither, as native runs of v1.18.6 and earlier do; none is guessed. A total shows `(no currency)` |
| `0.000000 (no pricing basis)` | The same for an amount of zero: a free model, or one without a price. The record does not say which |
| `€0.0018 + $0.0018`, `€0.0018 + 0.0018 (no currency)` | A total over records in two currencies, or partly without one. The parts are never added |
| `tracked spend 0.003600 (not all recorded in EUR)` | `talon session show`: the number the session cap is compared with, where the session has charges in another currency than the cap, or without one |

This covers `talon run`, `talon plan execute`, `talon audit show` and `list`, `talon session`, `talon report`, `talon metrics`, `talon events tail`, `talon memory audit`, the audit HTML export and the compliance HTML report. The notes on estimates and missing prices are in `talon run`, `talon audit show`, `talon memory audit` and the audit HTML export; the other outputs give the amount and its currency.

JSON totals over stored records are plain numbers. In a session summary (`talon session show`, `talon audit list` and `talon costs --session`, `sessions` of the metrics API), `total_cost` is an amount in `currency` only where `currency` is present; `cost_comparable` is `false` when the charges are in several currencies or only some carry one, and `currencies` counts the charges of each. `talon metrics --url "" --json` says on stderr when its costs are not in one known currency. A running server's metrics are in the currency of its pricing file, in which its caps are: after an upgrade from v1.18.6 their first 24 hours include charges recorded without a currency.

These state no currency. Read the amount in that of the pricing file:

- `talon monitor` (`cost_anomaly`) and policy reasons such as `Request would exceed daily budget: 0.0020/0.0015`;
- `cost` and `cost_saved` in the CSV of `talon audit export` and `POST /v1/evidence/export`;
- `GET /v1/costs`, `/v1/costs/budget`, `/v1/status` and `/v1/copaw/stats`.

An external graph runtime reports its own amounts, without a currency: they read `(no currency)`.

### Fields with `_eur` in their name

These machine-readable names are older than the currency of an amount. They are kept for the programs that read them. None of them means euros.

| Field | Where | Currency of the amount |
|---|---|---|
| `used_eur`, `limit_eur` | budgets in `talon costs --json` and `GET /console/v1/costs` | the report's `currency` |
| `total_cost_eur`, `cost_eur` | `GET /api/v1/metrics`, `talon metrics --json` | the snapshot's `currency`, which `talon metrics --json` does not print |
| `cost_eur` | `GET /api/v1/events/recent`, `/stream`, `talon events tail --json`, Console events | the event's `currency` (Unreleased); absent when the record carries none |
| `cost_eur` | CSV of `POST /v1/costs/export` | not stated in the file: its JSON format and `talon costs export` have `currency` per record |
| `total_eur` | `GET /v1/costs/report` | not stated, and a plain sum over all records: use `talon costs --json` |
| `total_cost_eur` | JSON of `talon compliance report`, `GET /v1/compliance/report` and `/coverage` | not stated, and a plain sum over all records: the HTML report shows it per currency |

`cost_usd` appears nowhere; `estimated_usd` in a record's `routing_decision` and the span attribute `talon.cost.estimated_usd` are likewise in the pricing file's currency.

In the CSV of `talon costs export`, `currency` reads `USD` for a record that carries none, the currency of the pricing file Talon ships. The JSON exports leave it out.

A later release can replace these names with `used`, `limit`, `total_cost` and `cost` beside a `currency`, the form `talon costs --json` already has. New programs should read amounts from there.

## Comparing receipts

Talon records the facts; it does not run experiments. There is no comparison command, API, page, configuration or stored experiment object. Each comparison class lives in one place:

| Class | Where | Rules |
|---|---|---|
| `observed_difference` | The existing cost views (#645): the current against the previous equal-length period | Not a saving and not a causal claim |
| `matched_workload` | Benchmark tooling outside the runtime, over two receipts of named runs (one session each) of the same task cohort | Same cohort, same conditions, no variable declared |
| `controlled_experiment` | The same tooling | Same cohort and criteria. Only declared variables may differ (model, provider, pricing revision, configuration). Independent quality is measured on both sides |

The tooling compares each metric on its own and keeps it when it is meaningful, even when the overall comparison is not comparable:

- **Amount:** compared only when both receipts have a `total` in the same currency, neither has `unknown_currency`, and neither lists `unpriced_usage`, `estimated_amounts` or `pending_settlement`. Otherwise the amount is unavailable with those reasons (`currency_mismatch`, `unpriced_usage`, `estimated_amounts`, `pending_settlement`), and never a zero difference.
- **Known and unknown currency together:** a receipt has both a `total` and `unknown_currency` when some records carry the currency and others none. The `total` is then only the known-currency part, so the complete workload amount is not comparable (`currency_mismatch`). The known-currency totals may be reported beside it as a separate observation labeled partial; it stays unavailable for the other amount reasons and is never the workload's cost.
- **Tokens:** input and output tokens are provider-reported observations and stay available. Cache tokens need a cache count on every record that reported usage (`incomplete_usage`); a record whose provider reported zero cache tokens (`cache_reported`) has one, and a record whose counts are a partial report (`cache_incomplete`) does not.
- **Latency** (Talon's boundary) and **quality** (an independent evaluator, never Talon) are reported separately. They are never combined into one score.
- **Deltas:** the absolute delta is candidate − baseline. The relative delta is defined only for a positive baseline; a zero baseline has none (`zero_baseline`).
- **Pricing identity** is `same` when both receipts list the same revision–digest pairs. It is `different` when they list other pairs (`undeclared_difference`, unless pricing revision is a declared variable). It is `unknown` when a record's identity predates provenance or is only a digest (`pricing_revision_unknown`). Talon never reprices, normalizes or simulates prices.
- **Overall:** `comparable` only when no reason applies. It adds `empty_side`, `cohort_mismatch`, `undeclared_difference` (a model or pricing difference not declared) and, for a controlled experiment, `quality_not_measured`.
- **No winner:** a comparison never names a winner or a saving. A cheaper candidate that fails quality is not an improvement.

The reproducible proof is `TestE2E_ReceiptComparison_MatchedWorkload` (`tests/e2e`). It sends two named runs of one six-task cohort through the real gateway and reads both receipts with `talon costs receipt --json`. The matched runs are comparable, with the same pricing identity and identical amounts and token counts. A run on another model is not a matched workload, but its measured amount and usage stay available. Declared as a controlled experiment, it is still not comparable without independent quality. `TestE2E_ReceiptComparison_Rules` covers each edge, and `TestE2E_ReceiptComparison_MixedKnownAndUnknownCurrency` the mixed-currency rule. Cost per independently accepted task is calculated the same way, outside Talon ([business outcomes and cost per accepted task](#business-outcomes-and-cost-per-accepted-task)).

### Facts for previous-period comparison (#645)

#645 compares a current period with the previous equal-length period in the existing views and structured CLI reporting. From one receipt per period, with identical scope, it takes:

- `scope` (tenant, use case, exact `[from, to)`, optional session) and `generated_at`: both periods must be read with the same scope and filters.
- `currency`, `total`, `amounts` and `unknown_currency`, under the representation rules above: a period without a `total` has no comparable amount, and a period with `unknown_currency` has no comparable complete amount (its `total`, when present, is the known-currency part only).
- `pricing` (revision, digest, provenance per identity): pricing identity `same`, `different` or `unknown` as defined above, shown where it matters, never repriced.
- `tokens`, `latency`, `records` and the breakdowns, each with its own `completeness` codes. A metric stays visible when another one is incomplete.
- Session attribution coverage: identified sessions' records and amounts against the use case's, from receipts read with and without `--session` ([session and request economics](#session-and-request-economics)).

Each receipt is read inside one snapshot. `generated_at` is a conservative read-time marker, not a transactional watermark: it is taken just before the snapshot opens, so every record committed before it is included and some committed shortly after may be too. Records carry no commit time, so a record timestamped before `generated_at` can still be missing when it committed later (a write in flight, a late reconciliation). A period read before it ended, or shortly after, is provisional; `generated_at` orders reads and tells which, and it does not prove completeness.

### Period report (#645)

`talon costs [--period today|7d|30d|month]` and `GET /console/v1/costs[?period=…]` return one projection (`report_version: 2`, `internal/costs.BuildPeriodReport`): the figures of a period, the same figures of the previous period, and how they differ. It is read inside one snapshot from the records the receipt reads, and classifies nothing itself. Without a period it covers the last seven days (`7d`). A period ends at the read time, rounded up to the whole second (`period.to`, exclusive): it holds every record written before the read, and a read in the last second of a UTC day still reports that day.

| Figure | Definition |
|---|---|
| Period | `[from, to)` in UTC, ending at the read time. `today`: the UTC day so far. `7d` and `30d`: today and the 6 or 29 days before it. `month`: the calendar month so far |
| Previous period | The same elapsed length, 1, 7 or 30 days earlier; for `month`, the previous month up to the same elapsed time. From the day a month has run for longer than the whole previous month, the previous period is that whole month, `previous_period.equal_length` is `false` and no difference is derived (`unequal_period_length`) |
| `current.receipt`, `previous.receipt` | The receipt of the scope and period: amounts per recorded currency, tokens, pricing identities, classifications and completeness. For one use case it is `talon costs receipt` of the same window |
| `change.*` | `absolute` is current − previous. `relative` exists for a positive baseline only (`zero_baseline` otherwise; the absolute difference stays). Spend is compared per currency. No value when a side holds unpriced usage, when a delegated settlement is outstanding or when the periods are of unequal length; `reasons` says which. An observed difference: not a saving and not a cause |
| `model_requests` | Model requests Talon admitted, including those answered from its cache. A refused request (`refused_requests`), a provider sub-attempt and the settlement record of a request already counted are not requests |
| `cost_per_request` | `request_cost` over `model_requests`: the cost of model requests with their failed-attempt, retry, settlement and reconciliation charges, each once. Cost on tool, action and other records is `other_cost`. A ratio of one cohort: the amount and the count must be of the same requests. Absent, with a reason, without an admitted request, with more than one currency, with unpriced usage, and when a settlement crosses an end of the period (`settlement_crosses_period`): `settlement.pending` counts requests of the period not settled yet (their cost is not in it), `settlement.carried_in` the settlement records in the period of requests admitted before it (their requests are not in it). The amounts stay as recorded; nothing is moved between periods and no settled-only ratio is estimated. The same holds for each breakdown row (the boundary is the scope's), for `change.cost_per_request` and for `drivers`. A settlement belongs to the request of its own tenant and AI use case: a correlation id that another use case also uses resolves nothing |
| `active_consumers` | Distinct authenticated consumers (`humans`, `services`) with a governed request of their own in the period, a refused one included. A provider attempt, a settlement record, a reviewer's or operator's action and the later lifecycle records of an action are not activity. The principal is scoped to its tenant. Counted from the consumer recorded at the time ([#644](authentication-and-key-scopes.md#consumer-principals)), not from the current mapping. Activity through an assigned credential is not proof that the person was present. `requests` is the governed requests the count was measured over and `unidentified_requests` those that identify no consumer (a shared key): when the two are equal nobody could be counted, which is not a count of zero, and `change.active_humans` is not derived (`consumer_unidentified`) when either period is in that state |
| `cache_economics` (and per provider and model in `cache_economics_by_model`) | The input side of the recorded cost, from provider prompt caching. `input_cost`: fresh, cache-read and cache-write tokens at the rates recorded with them. `input_cost_uncached_estimate`: the same tokens at the recorded fresh-input rate. `difference_estimate`: the estimate minus `input_cost`; negative when cache writes cost more than the reads returned. `effective_input_per_1m`: `input_cost` per million input tokens of any kind. Sums of tokens × recorded rate over the included records, through the one pricing calculation; no record is repriced and no rate is reconstructed. The estimate is a price-list counterfactual, not a measured baseline, and the difference is not a saving. `coverage` counts the records with usage, those included, and those left out because no rates were recorded with them (`records_rates_not_recorded`) or their cache-write amount is an estimate (`records_cache_write_estimated`, which includes a record that also had its cache reads priced at the input rate), or they are settlement adjustments (`records_settlement_adjustment`: a late reconciliation, whose amount is only the increment over an estimate booked earlier while its usage describes the whole execution, so its tokens at the recorded rates are not an amount of the period); excluded records keep their amounts in the spend. It also counts the included records that qualify the figures: no complete cache count (`records_cache_count_unknown`), cache tokens priced at the input rate (`records_cache_at_input_rate`), and rates recorded as the model's highest prompt-length tier (`records_prompt_tier_estimated`: every amount such a record enters is an upper estimate). The same counts are given for each model, and `talon costs` and the Console print them beside the amounts, so that one priced call of ten does not read like ten of ten. A delegated request's usage is in the period of its settlement record, as its amount is; a charge booked without usable usage is in the spend and in none of these figures. `input_cost` needs one currency and at least one included record (`no_single_currency`, `recorded_rates_insufficient`, `zero_denominator` with no usage at all or only settlement adjustments). The estimate and the difference also need a known cache count on every included record (`cache_counts_unknown`) and no included record whose cache tokens were priced at the input rate (`recorded_rates_insufficient`). The effective rate needs known cache counts, input tokens above zero, and no included record whose cache tokens were priced at the input rate (`recorded_rates_insufficient`): from a fallback price it would equal the input rate and read as a cache that achieved nothing. `cache_read_share` is cache-read tokens over all input tokens of the scope: fresh input, cache reads and cache writes, the extended-retention writes being a part of the writes and counted once; a token fact from which no amount is derived, absent when any record with usage has no complete cache count |
| `consumers.active_windows` | The same count for the UTC day, 7 days and 30 days ending at the read time. Three windows, not sums of one another |
| `consumers.by_type` | Records, model requests and spend of people, services and `unknown` (no consumer established). `attribution_coverage` is the attributed part of the amount: absent (`non_positive_amount`) when an adjustment makes the attributed or the unknown amount negative, so it never exceeds 100% and is never clamped to it |
| `trend`, `previous_trend` | One bucket per UTC day (per hour for `today`), empty ones included. Amounts, requests and tokens add up to the period; people do not. An amount keeps its sign: a bucket whose adjustments outweigh its charges is negative, and the Console then lists the series in its table instead of drawing bars from zero. `consumers_unidentified` marks a bucket with governed requests none of which identifies its consumer: its `active_humans` and `active_services` are not measured zeros. The bucket the read time falls in is `provisional` |
| `breakdown` | Rows of one `dimension`, each with its previous period and change. The rows partition the period's records. `breakdown.currency` is the one recorded currency the rows are ranked and shared in: the pricing table's unless the reader names another (`--currency EUR`, `currency=EUR`). Rows with an amount in it come first, highest first, and carry `share`; a row without one is listed after them and has no share. Nothing is converted, and every row keeps its amounts in every currency. No row has a share when the period's amount in that currency is not positive or any row's is negative. `active_humans` is on the rows of the dimensions that can count people (`application`, `consumer_department`, `consumer_team`, `application_team`), from the same read as the headline count; `consumers_unidentified` marks a row with governed requests none of which identifies its consumer (an application reached through shared keys only), where the count is not a measured zero. A count beside unknown-consumer requests is a floor, as for the period |
| `sessions` | `identified` (member records of identified sessions) and `ungrouped` add up to the period's amounts. `ungrouped` lists its parts: `request_only`, `external_correlation` (action and MCP records that name an id they were not verified against) and `ambiguous_identifier` (an id whose records disagree on the owner: not counted as a session and not divided into several). `cost_per_session` is the identified amount over the identified sessions, in the period only; `coverage` is the identified part of the period's amount. Without an identified session both are absent (`no_identified_sessions`), not zero. `cost_per_session` is also absent when identified usage is unpriced (`unpriced_usage`), when a request of the period awaits its settlement (`settlement_crosses_period`) or when the identified amount is negative; `coverage` is absent (`non_positive_amount`) when an adjustment makes the identified or the ungrouped amount negative (identified 100, ungrouped −20 is reported as those two amounts, not as 125%). With `--sessions` (`sessions=list` on the Console read) `list` holds the counted sessions, most recently active first and at most 200: owner principal and type as the member records name them (absent = unknown owner), the period's requests, denied and failed requests and recorded cost per currency, first and last activity in the period, and `began_earlier` when member records exist before the period, so the figures are a part of the session's life |
| `budget_denials` | Requests a spending cap denied before dispatch in the period, by code, with the newest signed record. They were not sent and cost nothing; no saving is derived from them |
| `budgets` | For one tenant or use case, when the reader resolves caps: spend against the effective daily and monthly cap, each over the cap's own window (the UTC day, the calendar month), whatever period is asked for. Absent utilization when a window's spend is not one amount in the report's currency |
| `drivers` | The change in spend split into contributions that add up to it: `request_volume`, `model_mix`, `recorded_prices` and `tokens_per_request` (only for models whose applied rates are recorded on both sides), `within_model_not_separated`, `other_activity` and `not_explained`. Arithmetic over recorded requests, tokens and rates: where the difference sits, not why. Absent, with a reason, without a comparable single-currency amount or a baseline request |

A reader that shows a part of the report asks for that part: `view=summary` (Console read) holds the figures of both periods, their change, the trends and `consumers.active_windows`; `view=sessions` holds `sessions` only. Both are computed by the same code from the same snapshot and say so in `view`; the parts outside the view are not computed and are not figures (a reader of `view=sessions` does not read `current`). Without `view` the report is complete.

Dimensions: `application`, `model`, `provider`, `consumer_department`, `consumer_team`, `consumer` (person or service) and `application_team`. `application_team` is the team configured on the AI use case (`talon costs --by-team`); `consumer_team` and `consumer_department` are who consumed. Records without an established consumer form their own row (`unknown_consumer`) in the consumer dimensions and are never folded into a principal, a department or a team. The consumer dimensions and `application_team` need one tenant.

*Backed by* `TestResolvePeriod`, `TestPeriodReport_FiguresAndChange`, `TestPeriodReport_Trend`, `TestPeriodReport_Breakdown`, `TestPeriodReport_Sessions`, `TestPeriodReport_Consumers`, `TestPeriodReport_Drivers`, `TestPeriodReport_CurrenciesAreNeverCombined`, `TestPeriodReport_UnequalMonthsAreNotCompared`, `TestPeriodReport_SettlementAcrossThePeriod`, `TestPeriodReport_NegativeAdjustmentsSuppressShares`, `TestPeriodReport_ConsumerAttribution`, `TestPeriodReport_BreakdownCurrency`, `TestPeriodReport_Views`, `TestPeriodReport_UnpricedUsageBlocksDerivedFigures`, `TestPeriodReport_ScopeIsTheReceiptOfTheSameWindow`, `TestPeriodReport_BudgetsAndDenials` and `TestPeriodReport_Scopes` (`internal/costs`), `TestActiveConsumers`, `TestIdentifiedSessions` and `TestSettlementBoundary` (`internal/evidence`), `TestCostsPeriodCLI_JSONIsTheSharedProjection` (`internal/cmd`).

### Migration from the fixed-window report (#645)

In v1.18.6 and earlier, `talon costs --json` and `GET /console/v1/costs` return a report of three fixed UTC windows (today, the last seven days, the calendar month) with amounts in `*_eur` fields. The period report replaces it: one period per read, amounts keyed by recorded currency. This is a breaking change of those two reads; nothing aliases the old names. Each old field and the query that now answers it:

| Fixed-window field | Query | Field |
|---|---|---|
| `today_eur` | `--period today` | `.current.receipt.amounts["<currency>"]` (`.current.receipt.total` when the period holds one currency) |
| `seven_days_eur` | no `--period`, or `--period 7d` | the same |
| `month_eur` | `--period month` | the same |
| `by_agent_eur`, `by_agent_month_eur` | `--period today`, `--period month` | `.breakdown.rows[]`: `key` is the AI use case, `spend.amounts` its amount per currency |
| `by_model_*`, `by_provider_*`, `by_team_*` | `--by model`, `--by provider`, `--by application_team` (or `--by-model`, `--by-provider`, `--by-team`) | `.breakdown.rows[]` |
| `by_use_case[]` (`--all-tenants`) | `--all-tenants` | `.breakdown.rows[]` with `tenant_id` and `key` |
| `tokens.day`, `.seven_days`, `.month` | the period | `.current.receipt.tokens` |
| `tokens_by_model_month`, `tokens_by_provider_month` | `--period month` | `.current.receipt.models[]` (provider, model, tokens, amounts) |
| `budget_denials.<window>` | the period | `.budget_denials` |
| `daily_budget`, `monthly_budget` | any period, one tenant or use case | `.budgets.daily`, `.budgets.monthly` (unchanged shape, each over the cap's own UTC day and month) |
| `daily[]` | `--period 7d`, `30d` or `month` | `.trend[]`: `start`, `amounts`, `model_requests`, `tokens` per UTC day |
| `currencies`, `currency_amounts` | the period | `.current.receipt.amounts` and `.current.receipt.unknown_currency` (`records`, `amount`) |
| `window` | the period | `.period` and `.previous_period` (`from`, `to`) |
| `unpriced_records` | the period | the `unpriced_usage` entry of `.current.receipt.completeness[]` (`records`); derived figures name `unpriced_usage` as the reason they are absent |
| `unavailable_fields`, `warnings` | the period | a figure that cannot be derived is absent and lists its reasons (`unavailable`, `reasons`); a period with two currencies has no `total` |
| `cache_7d`, `cache_30d` | not in `talon costs` | `talon report`, per currency of the records, and `cache_stats` of `GET /api/v1/metrics`. The period report states cache-read tokens (`tokens.cache_read`, `cache_read_share`) and derives no amount from Talon's own cache. `cache_economics` concerns provider prompt caching only |
| Console `breakdown=agents\|model\|provider\|team` | `dimension=application\|model\|provider\|application_team` | `breakdown` is answered `400` |
| `costs` on `GET /console/v1/use-cases/{name}` | `GET /console/v1/costs?agent=<name>` | the fleet row of the same response keeps `spend_day`, `spend_month`, `daily_cap` and `monthly_cap` |

The text output of `talon costs` changed with it: it prints the period, the four figures with their change, the ranked rows, sessions and budget utilization. Scripts should read `--json`.

Not changed: `talon costs --session`, `talon costs export`, `GET /v1/costs`, `GET /v1/costs/report`, `GET /v1/costs/budget`, `POST /v1/costs/export`, the gateway metrics API (`total_cost_eur`, `cost_eur`), the operational event stream and the compliance report. Stored evidence is untouched: records since the first release, v0.7.0, carry `execution.cost` and verify as signed. Sums still read `execution.cost_eur`, which only development builds before v0.7.0 wrote; such a record does not verify.

*Backed by* `TestCostsCLI_WithoutAPeriodIsTheLastSevenDays`, `TestCostsPeriodCLI_JSONIsTheSharedProjection`, `TestCostsCmd_TextNeverPrintsAMixedSum`, `TestConsoleParity_Costs` (`internal/cmd`), `TestRoutes_ServeTheDTOs` (`internal/console/httpapi`), `TestSpend_EveryProjectionReconcilesWithAnIndependentLedger` and `TestBudget_CapDecisionReconcilesWithTheCostReport` (`internal/gateway`).

## Session and request economics

A session groups related AI operations for cost attribution, governance and execution investigation. Applications can supply their own execution identifier. Talon provides request-level economics without session identifiers. Identified sessions enable session-level economics and applicable budget controls.

| Execution identity | How it arrives | `session_source` | Session economics and session cap |
|---|---|---|---|
| Caller-defined | `X-Talon-Session-ID`: the application's own execution or workflow run ID | `client_asserted` | Yes |
| Native runtime | A validated runtime header: Claude Code `X-Claude-Code-Session-Id`, Codex `Session-Id` (honored while the use case keeps `accept_client_metadata`) | `vendor_asserted` | Yes |
| None | Nothing to add | `synthetic`: a request-only ID, `sess_<correlation ID>`, kept in evidence | No. The request counts in the use case's economics and caps |

- **Request-only is decided by the source.** A request without a session header is request-only whatever its correlation ID is: no session row, no session cap. Its record is not part of an identified session whose ID equals its request-only ID (`sess_<correlation ID>`): session receipts and session views leave it out, the use case's receipt keeps it. The same holds for an action record whose session reference was not validated and for MCP adapter records: an identified session's receipt holds its members only. A request that asserts exactly its own request-only ID as its session is refused `400` (#644).
- **Scope.** A session ID is scoped to the authenticated tenant and use case. The same ID under another use case or tenant is a different session with its own budget, and no receipt joins them.
- **Choosing an ID.** Send one opaque ID with all the related calls and retries of one piece of work, and a new ID for independent work. Use a non-sensitive reference, never a name, an email address or other personal data.
- **Attribution only.** Session identity does not establish authorization, idempotency or business acceptance. A session cap bounds the activity that carries the ID; it is not a business-task budget. A missing or rotated ID never escapes the use case's caps, whether set on the use case or inherited from the company baseline. Each bounds that use case's own spend; the baseline is not a quota shared across use cases.
- **No inference.** Talon never groups requests into sessions, or infers business outcomes, from timing, IP address, prompts, user identity or inactivity.
- **Identified cohort.** Session economics cover identified sessions only. The use case's observed spend covers grouped and ungrouped activity: the identified sessions' amounts plus the request-only amounts reconcile, per currency, to the use case's receipt, with unknown currency and incomplete amounts explicit. Attribution coverage is the identified share of records and of amount, read from the same scoped receipts. #645 shows it wherever session economics appear.
- **Counts.** Identified sessions are the session store's rows (`talon session list`). A synthetic request-only ID never becomes one.

*Backed by* `TestE2E_SessionEconomics_RequestAndSessionAttribution` (`tests/e2e`), `TestBudget_MissingOrRotatedSessionIDs_CapsStillBind`, `TestBudget_ConcurrentSessions_AgentCapHardBound`, `TestSessionBudget_AgentAndTenantIsolation`, `TestSessionBudget_SyntheticSessionsCreateNoRows` and `TestResolveOrchestration_Precedence` (`internal/gateway`), `TestBuildReceipt_FailedAttemptAndRetryCountedOnce` (`internal/costs`) and `TestCostReceiptGroups_ScanIsBoundedByTheUseCase` (`internal/evidence`).

### Business outcomes and cost per accepted task

Business outcomes are defined and evaluated outside Talon. Community exposes execution economics for external analysis. Native production business-outcome reporting belongs exclusively to Enterprise.

External tooling calculates cost per accepted task from session receipts:

- **Mapping.** The application owns task identity and an explicit task-to-session mapping. In a one-job-per-session workflow, the job's ID is the session ID. Talon data never establishes the mapping.
- **Acceptance.** An independent evaluator decides acceptance against stated criteria. Record the criteria's revision and the evaluator's revision separately. Session completion, HTTP 200 or a signed record is not acceptance.
- **Numerator.** The cost of every charged attempt in the cohort's sessions, failed attempts, retries and duplicate runs included.
- **Denominator.** The cohort's independently accepted tasks. With none accepted, cost per accepted task is unavailable, never a division by zero.
- **Missing outcomes.** A task without an outcome is unknown: its cost stays in the numerator, and it stays out of the acceptance rate's denominator. Outcome coverage states how many tasks were evaluated.
- **Ambiguous mappings.** A session mapped to more than one task, such as a batch, keeps its cost in the cohort and is never split across tasks. A task→session pair listed twice counts once. A session claimed by tasks of two cohorts belongs to neither: its spend is reported apart, and both cohorts' costs are incomplete.
- **Incomplete costs.** Unpriced, estimated or pending amounts, amounts in another or an unknown currency, a session without records and a session without a receipt make the cohort's cost incomplete. Report the recorded amounts per currency with the reasons, and no cost per accepted task. Outcome counts and the acceptance rate stay valid.
- **Unallocated spend.** Sessions no task claims and requests without execution identity are outside every cohort. Together with the cohorts they reconcile to the use case's total.
- **Claims.** Latency is reported where measured. No saving or causal claim follows from a cost per accepted task.

The reproducible proof is `TestE2E_SessionEconomics_CostPerAcceptedTask` (`tests/e2e`). It runs the support, enquiry-classification and invoice-extraction cohorts of `experiments/n8n-live-fleet/datasets` through the real gateway with a scripted model. The evaluator adapts that experiment driver's rules: a support answer meets every check its case declares, a classification gives the expected urgency, and an extraction matches every invoice field within the stated tolerances and has a summary. It reads the urgency and the invoice fields from the answer itself, where the driver reads them from the workflow's output, and it never accepts an empty vendor. `TestSessionEconomics_*` (`tests/e2e`) cover incomplete costs, repeated and contested mappings, and the evaluator's positive and negative controls.

## Changing the vocabulary

Adding a value is additive. Changing the meaning of a value or removing one bumps `version`. A term that Talon defines but never derives carries `emitted: false`.

<a id="correction-in-v119"></a>

## Correction of `unpriced_records` (#583)

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

In v1.18.6 and earlier, `unpriced_records` in `talon costs --json` and on the Console Costs and AI Use Case pages count every allowed record with `pricing_known=false`. That includes delegated decisions awaiting settlement, booked estimates and cache answers, so the "amounts understate spend" warning was raised for them.

Unpriced usage is now only an allowed model call whose pricing is `unpriced` (`economics.IsUnpricedModelCall`); an allowed call to a model missing from the pricing table still is one. The count is the `unpriced_usage` entry of a receipt's `completeness`, and the period report withholds the figures it would understate ([mapping](#migration-from-the-fixed-window-report-645)).

## Charge of a withheld native answer

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

A provider bills an answer whether or not Talon delivers it. A native run (`talon run`, the run API, a schedule) whose answer Talon withholds after the provider answered books that charge once:

| Where | What is booked |
|---|---|
| The signed record | Model, tokens, cost, currency, pricing basis, the rates applied, and the revision and digest of the price list |
| The use case's spend | The cost. The daily and monthly limits count it for the next run |
| The session that Talon opened for the run | The cost and the tokens. `session_limits.max_cost` counts them for the next run of that session |

What the record says depends on why the answer was withheld:

| The answer is withheld because | Record | `talon costs` |
|---|---|---|
| It has personal data under `block_on_pii`; it could not be scanned; its redaction failed, left personal data or could not be verified | Refused: `block_on_output_pii` or `early_termination` | A refused request with a cost |
| It costs more than `cost_limits.per_request` | The decision the run was admitted under (`allow`), with status `blocked` and failure reason `cost_exceeded` | A request with a cost. It is not among the refused requests |

- **Amount.** The tokens the provider reports, at the rates of the price list. A model with a price for each prompt length is charged at the rates of the prompt the provider counted, which can be higher than those of the estimate the run was admitted at.
- **No usage is not no price.** An answer without usable token counts books the estimate the run was admitted at, with the basis `estimate_no_usage`. An answer of a model that the price list does not have books its tokens and no cost: it is unpriced usage. Neither is recorded as priced. A price of zero is a price: such an answer books its tokens and no cost, and is recorded as priced, with the zero rates that were applied.
- **Once.** One provider call has one charge. A run refused before its call costs nothing, and so does an answer from Talon's cache, delivered or withheld.
- **Not cached.** With the experimental semantic cache on (`cache.enabled`), only an answer that the run delivers is kept in it. The same prompt after a withheld answer is sent to the provider again, and its answer is charged and checked again.
- **After the caller is gone.** The charge is booked also when the caller hangs up, or the run is stopped, after the provider answered.
- **Asserted session IDs.** A session ID that the client sends with a native run (`X-Talon-Session-ID` on the run API) is correlation only. The record keeps it and the use case is charged. No session's total changes, also not that of a session that has this ID.

*Backed by* `TestRun_WithheldAnswerIsCharged`, `TestRun_WithheldAnswerInASession`, `TestRun_ChargeOfACancelledRunIsRecorded`, `TestRun_WithheldAnswerOfAnUnpricedModel`, `TestRun_CachedAnswerIsFree`, `TestRun_WithheldAnswerIsNotCached`, `TestRun_WithheldAnswerAtFreeRates`, `TestRun_TieredChargeOfAWithheldAnswerCountsInItsSession` and `TestRun_WithheldAnswerWithoutUsageIsNotUnpriced` (`internal/agent`), `TestE2E_NativeRun_WithheldAnswerCountsAgainstTheCap`, `TestE2E_NativeRun_TieredChargeOverThePerRequestLimitInEUR`, `TestE2E_NativeRun_TieredChargeOfAWithheldAnswerIsBookedToItsSession` and `TestE2E_NativeRun_WithheldAnswerIsKeptOutOfTheCacheAndTheFiles` (`tests/e2e`).

### Records of earlier versions

In v1.18.6 and earlier, these charges were booked in part or not at all:

| The answer was withheld because | What the earlier record has | What is missing |
|---|---|---|
| It has personal data under `block_on_pii`; it could not be scanned; its redaction failed, left personal data or could not be verified | No cost, no tokens, and mostly no model | The charge: in the record, in the use case's spend and in the session |
| It costs more than `cost_limits.per_request` | Cost, tokens and model | The charge in the session's total |
| The caller hung up, or the run was stopped, after the provider answered | No record | The charge, and the run |

A native run with an asserted session ID added its charge to the session of Talon's that has this ID, whoever it belongs to. The totals of such sessions (`talon session show`) include those charges.

Talon does not correct any of this. A signed record is never rewritten, completed or signed again, and no adjusting record is added for it: a record of an earlier version verifies as it did, and states what that version recorded. Session totals are left as they are too. It follows that:

- **Earlier periods understate spend.** Receipts, `talon costs`, exports and the Console show less than the provider charged for a period before the upgrade, by the withheld answers of that period. Talon cannot calculate what is missing, because the tokens were not recorded. The provider's usage export or invoice has it.
- **Earlier limits counted less.** The daily, monthly and session limits of that time were checked against the understated spend.
- **The upgrade shows as a rise.** A period that includes the upgrade has records of both kinds. For a use case whose answers are often withheld, higher spend after the upgrade can be this correction and not more usage. Check that its limits still fit.
- **Finding the records.** In `talon audit export`, they are the native runs with `policy_action` `block_on_output_pii`, or `early_termination` and a `policy_reasons` that starts with `output_`, and with `cost` 0, no tokens and `cache_hit` false: a withheld answer from the cache cost nothing then too. Their number is the number of missing charges, not an amount.
