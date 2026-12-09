# Financial semantics

Talon names every financial fact with one vocabulary. The source of truth is [`internal/economics/economics.yaml`](../../internal/economics/economics.yaml): developer-maintained, versioned and embedded in the binary. Operators cannot change what a term means. Its typed Go form is `internal/economics`, and a consistency test fails when the YAML and the Go definitions disagree.

The vocabulary follows the approach of the OpenTelemetry Semantic Conventions, and it uses FinOps FOCUS terms where one applies (`BilledCost`, `EffectiveCost`, `ChargeCategory`). Talon does not claim FOCUS compliance.

## Independent dimensions

The vocabulary places every evidence record in exactly one value of each record dimension below. No value encodes another dimension. For example, a failed provider attempt is `estimated_without_usage` (cost source), `not_recorded` (pricing) and `settled` (settlement) at the same time.

| Dimension | What it says | Values |
|---|---|---|
| `record_kind` | What the record is | `model_request`, `provider_attempt`, `tool_call`, `other` |
| `cost_source` | How the recorded amount was derived | `calculated_from_reported_usage`, `estimated_without_usage`, `unpriced`, `no_charge`; `invoice_confirmed` is defined but never emitted |
| `pricing` | Whether a price applied | `priced`, `priced_cache_at_input_rate`, `explicit_zero_cost`, `not_recorded`, `unpriced`, `not_applicable` |
| `settlement` | Whether the amount is final | `settled`, `pending`, `adjustment` (a late reconciliation: the increment over a booked estimate, possibly zero), `not_applicable` |
| `attempt_outcome` | What Talon observed at its boundary | `answered`, `failed`, `refused`, `served_from_cache`, `delegated`, `not_observed`, `not_applicable` |
| `attempt_sequence` | Whether the caller declared a retry | `initial`, `declared_retry` (client-asserted) |

One classifier, `economics.Classify`, applies these rules. Every projection that splits amounts uses it. The evidence store's SQL predicates are derived from the same rules and tested against it.

`explicit_zero_cost` means free inference: the recorded rates are zero (a provider declared `models: {}`), or, before rates were recorded, a known price that charged nothing for real usage. A late reconciliation that adds nothing is a zero `adjustment` at real rates, never free inference.

A receipt's `pending_settlement` reason counts only the delegated decisions without a settlement record before the end of its window. A charged record without a recorded currency (native runs before v1.19 did not stamp one, whatever the pricing table's currency) is never attributed one: a receipt lists its amount apart (`unknown_currency`, unit unknown), outside every known-currency total, with the reason `currency_not_recorded`.

`pricing_known=false` is not the same as unpriced. Booked estimates, failed provider attempts, delegated decisions awaiting settlement and cache answers all record `pricing_known=false`. The recorded `pricing_basis` decides first.

## Pricing provenance

Each recorded amount is bound to the pricing it was calculated with: `execution.pricing_revision` (the declared revision), `execution.pricing_digest` (a `sha256:` digest of the effective prices) and, for an amount priced from usage, `execution.pricing_rates`. The `pricing_provenance` dimension reads them:

| Value | Meaning |
|---|---|
| `revision_recorded` | The record carries a revision and a digest |
| `digest_only` | The pricing file declared no revision; the digest identifies the prices |
| `unknown` | The record was written before pricing provenance; its pricing is unknown and it is never repriced |

How revisions are declared, checked at start and shown with `talon costs pricing` is described in the [provider registry](provider-registry.md#pricing-revisions-and-provenance).

## Figures, units and comparisons

| Term | Values |
|---|---|
| `amount_basis` | `talon_calculated` is the only basis Talon emits; `provider_billed` is defined for an independently evidenced bill |
| `cost_category` | `metered_inference` is the only category Talon records; `subscription`, `infrastructure`, `hypothetical_api_equivalent` and `off_path` are defined so that a report never adds them to metered inference |
| `economic_unit` | `session` (the default, not a business task), `application_defined` |
| `outcome_acceptance` | `accepted`, `rejected`, `unknown`, decided by an independent evaluator and never inferred from HTTP status or session completion |
| `comparison_class` | `observed_difference`, `matched_workload`, `controlled_experiment` |
| `comparability` | `comparable`, `not_comparable` |

The YAML also lists the completeness codes, which say why a receipt is incomplete, and the not-comparable reasons.

## Changing the vocabulary

Adding a value is additive. Changing the meaning of a value or removing one bumps `version`. A term that Talon defines but never derives carries `emitted: false`.

## Correction in v1.19

`unpriced_records`, in `talon costs --json` and on the Console Costs and AI Use Case pages, counted every allowed record with `pricing_known=false` until v1.19. That included delegated decisions awaiting settlement, booked estimates and cache answers, so the "amounts understate spend" warning was raised for them.

It now counts only allowed model calls whose pricing is `unpriced` (`economics.IsUnpricedModelCall`). An allowed call to a model missing from the pricing table is still counted.
