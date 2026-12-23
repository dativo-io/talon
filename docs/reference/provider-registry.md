# Provider registry reference

Talon’s LLM router uses a **provider registry**: each provider implements the same interface, registers itself at startup, and is selected by the router using policy (tier, cost, and EU data sovereignty). This page describes the registry, the Provider interface, compliance metadata, and the `talon provider` CLI.

---

## Provider interface

All providers implement [internal/llm/provider.go](https://github.com/dativo-io/talon/blob/main/internal/llm/provider.go):

| Method | Purpose |
|--------|---------|
| `Name() string` | Canonical provider ID (e.g. `openai`, `anthropic`). |
| `Metadata() ProviderMetadata` | Static compliance and identity (jurisdiction, EU regions, wizard hint). |
| `Generate(ctx, req) (*Response, error)` | Send a completion request; return content and token counts. |
| `Stream(ctx, req, ch) error` | Stream completion; return `ErrNotImplemented` if not supported. |
| `EstimateCost(model, in, out) float64` | Estimated cost for the given model and token counts, in the pricing table's `currency` (`USD` in the shipped `pricing/models.yaml`). |
| `ValidateConfig() error` | Validate config at startup (no network). |
| `HealthCheck(ctx) error` | Optional liveness check. |
| `WithHTTPClient(*http.Client) Provider` | Return a copy with the given client (for tests). |

The router and CLI never depend on concrete provider types; they use this interface only.

---

## Compliance metadata

`ProviderMetadata` is used for:

- **EU routing** — OPA `routing.rego` allows or denies a provider by jurisdiction and region (see [EU data sovereignty](#eu-data-sovereignty)).
- **Evidence** — Traces and evidence can record provider jurisdiction and region.
- **Init wizard** — In a terminal, `talon init` runs an interactive wizard that uses `ListForWizard()` to show providers with `WizardHint` (display name, suffix, order, region options). Use `talon init --list-providers` to print the same list and exit.

| Field | Type | Meaning |
|-------|------|---------|
| `ID` | string | Same as `Name()`. |
| `DisplayName` | string | Human-readable name. |
| `Jurisdiction` | string | `EU`, `US`, `CN`, `CA`, or `LOCAL`. For a configured `azure-openai` it follows the region: `EU` in an EU region, else `US`. For `generic-openai` it is the declared one. |
| `DPAAvailable` | bool | Data Processing Agreement available. |
| `EURegions` | []string | EU region IDs (e.g. `westeurope`). |
| `GDPRCompliant` | bool | Self-declared / verified. |
| `AIActScope` | string | `in_scope`, `third_country`, or `exempt`. |
| `DataRetention` | string | Short summary. |
| `PricingAvailable` | bool | True when the pricing table has at least one model for this provider (set dynamically in `Metadata()`). |
| `Wizard` | WizardHint | Suffix, order, hidden, region list. |

---

## EU data sovereignty

When `talon.config.yaml` has an `llm.routing.data_sovereignty_mode` set to `eu_strict`, `eu_preferred`, or `global`, the router evaluates each candidate provider with the OPA policy in `internal/policy/rego/routing.rego`. Evidence records the selected provider and rejected candidates with reasons. See [Configuration reference](configuration.md#llm-block) for the `llm` block.

---

## Registered providers (built-in)

| ID | Jurisdiction | EU regions | Notes |
|----|--------------|------------|--------|
| openai | US | — | OpenAI API; custom base URL supported. |
| anthropic | US | — | Anthropic Messages API. |
| azure-openai | EU | westeurope, swedencentral, francecentral, uksouth | Azure OpenAI. |
| bedrock | US | eu-central-1, eu-west-1, eu-west-3 | AWS Bedrock. |
| mistral | EU | — | Mistral AI. |
| ollama | LOCAL | — | Local models. |
| vertex | US | europe-west1, europe-west4, europe-west9 | Google Vertex AI. |
| qwen | CN | — | Alibaba Cloud Qwen. |
| cohere | CA | — | Cohere. |
| generic-openai | US | — | User-declared jurisdiction; any OpenAI-compatible API. |

Which models, settings and keys native runs use for each: [Providers of native runs](configuration-installation.md#providers-of-native-runs). To add a provider, use the [contributor guide](../contributor/adding-a-provider.md).

---

## Cost estimation

Talon estimates per-request LLM costs using a static pricing table at `pricing/models.yaml`. This file ships with current prices for all bundled providers and is operator-editable without recompilation. The path is configurable via `llm.pricing_file` in `talon.config.yaml` (default: `pricing/models.yaml`).

Cost estimates appear in the evidence trail (`pre_request_estimate` and `post_request_cost` on the routing decision) and as OTel span attributes (`talon.cost.estimated_usd`, `talon.cost.pricing_known`, etc.). They are **not** used for routing decisions in this version.

To update pricing, edit `pricing/models.yaml` and restart Talon. Pricing is restart-required; hot-reload is not supported.

The table keys on the **gateway provider name**, and it distinguishes two explicit shapes from "unknown":

| Shape | Meaning | Example |
|---|---|---|
| `models: {}` | every model on this provider is **explicitly zero-cost** (self-hosted) | `ollama`, the product demo's `local-llama` (`inherit: ollama`) |
| `inherit: <catalog provider>` | an **aliased endpoint** priced as the catalog entry (an `openai-eu`, the OpenShell showcase's `openshell-mock`) | `my-endpoint: { inherit: openai }` |
| a model priced at `0` | that model is explicitly free | — |
| provider or model **absent** | **unknown**: the request cannot be priced | — |

A gateway agent always has a daily/monthly cap (the organization baseline), so an unknown provider or model is denied `pricing_unavailable` before dispatch ([error contract](error-contract.md)) — never estimated at a flat guess. `models: {}` is a declaration, not a placeholder: a commercial OpenAI-compatible endpoint (a `generic-openai` provider) must be populated with its real rates or inherit a catalog entry; the shipped table does not list it as free. `talon openshell prepare --provider-pricing <catalog provider>` writes the alias for the provider a sandbox dials. Run `talon init` (wizard or `talon init --scaffold`) to generate a project that includes `pricing/models.yaml` and `llm.pricing_file` in the config.

### Pricing revisions and provenance

> **Unreleased:** on `main`, not in v1.18.5 or earlier.

`version` is the schema of the file. `revision` names its prices, for example `revision: "2026-12-12.2"`: an opaque identifier of letters, digits and `. _ : + -`, at most 64 characters. Talon computes a `sha256:` semantic digest of the effective prices: the currency, every provider's resolved rates and cache rates (after `inherit:`), and which providers are declared zero-cost. Comments, formatting, key order and number spelling do not change the digest. Any price change does.

Every change of an effective price needs a new revision:

- At each start, `talon serve` records the pricing it actually loaded as a signed `pricing_activated` installation event: source (`embedded` or `file`), path, revision, digest and currency. `talon costs pricing [--json]` shows the file on disk next to the pricing the last start loaded, and says when an edit is not yet in effect.
- `talon serve` and `talon run` refuse to start when the revision has already named different prices in this installation (an earlier activation) or in the catalogue embedded in the binary, and when a declared revision is malformed. They never fall back to other prices in that case, so no cap or `pricing_unavailable` decision is made against prices the operator did not intend. Restoring the original prices or declaring a new revision resolves it.
- Every gateway record that carries a cost also carries `execution.pricing_revision` and `execution.pricing_digest`. A record priced from usage also carries that model's applied `execution.pricing_rates`, so the amount can be recomputed from the recorded tokens. A delegated request admitted under one pricing and settled after a restart with another is priced with the rates its admission recorded, and both records carry the admission's identity. Native `talon run` records carry the revision and digest.
- Recorded amounts are never repriced. Records written before pricing provenance read *pricing revision unknown* in a cost receipt.

Cache writes are priced by retention class (#584). `cache_write_per_1m` is the provider's standard write (Anthropic 5-minute, OpenAI 30-minute) and the optional `cache_write_extended_per_1m` its extended write (Anthropic 1-hour, OpenAI 12-hour). The gateway reads the classes from the provider's usage block: Anthropic's `cache_creation` breakdown, and for the provider named `openai` the Responses API's `cache_write_tokens_details` and the Chat Completions `cache_write_tokens` count (which that API writes in the standard class only). A cache-write count from any other OpenAI-compatible provider is not interpreted: those tokens stay input tokens at the input rate, as before. Two cases are an estimate, recorded as `pricing_basis: cache_write_retention_estimate` and never as an exact table price:

- extended writes for a model without `cache_write_extended_per_1m` are priced at the standard write rate, which may understate them;
- writes reported without their retention class are priced at the highest write rate the model declares. With an extended rate that is an upper estimate and may overstate them. Without one it is the standard write rate, which is not a bound: if the writes were extended, the amount is understated by a difference Talon has no rate for.

Neither amount is presented as exact or as conservative: the record, its pricing class (`priced_cache_write_estimate`) and the receipt (`cache_write_estimated`) say the cache-write amount is an estimate.

What each cache-write path rests on (provider documentation read 2026-12-12). A row is a parsing and pricing mechanism; it prices nothing until a pricing entry declares a write rate.

| Provider and API | What Talon reads | Basis in the provider's documentation | Shipped catalogue | Proof |
|---|---|---|---|---|
| Anthropic Messages | `cache_creation_input_tokens` and the `cache_creation` breakdown (5-minute, 1-hour) | usage fields and both write prices are documented | standard and extended write rates for every listed model with a published 1-hour price | fixtures (non-streaming, streaming, delegated); no live run is part of this change |
| OpenAI Responses | `input_tokens_details.cache_write_tokens` and `cache_write_tokens_details` (`ttl_30m_tokens`, `ttl_12h_tokens`) as parts of `input_tokens` | the prompt-caching guide gives the fields, an example (12,000 input = 4,000 read + 7,000 written + 1,000 ordinary) and states that the two classes do not overlap and add up to the write count | no model that charges for cache writes is listed (they are all priced by prompt length) | fixtures only, including the guide's example; **not run live** against a write-charged model |
| OpenAI Chat Completions | `prompt_tokens_details.cache_write_tokens` as a part of `prompt_tokens`, in the standard class | the API reference lists the field; it gives no example and does not state the relation to `prompt_tokens`. Talon relies on the guide's rule that an input token is charged at exactly one of the uncached, cached or cache-write rates, and on `prompt_cache_options.ttl` accepting only `30m` on this API | none, as above | fixtures only; **not run live** against a write-charged model |
| Any other OpenAI-format provider | nothing: a write count is not interpreted | not qualified | not applicable | a fixture proves the count stays input tokens |

A live run against models that do not charge for cache writes (the OpenAI models the catalogue lists) exercises cached reads only and is no evidence for the two OpenAI write rows. An operator who adds a write-charged OpenAI model supplies its rates for the prompt lengths of their own traffic and should compare the first records with the provider's usage page.

The shipped catalogue lists a price only where the provider publishes one flat standard-tier price for the model. It does not express prices by prompt length, batch, fast or priority tiers, or regional surcharges. Models priced by prompt length alone (for example `claude-haiku-5-5`, and every OpenAI model that charges for cache writes) are not listed: add them to your own table with the rates that apply to your traffic. `gpt-5.5`, `gpt-5.5-pro`, `gpt-5.4` and `gpt-5.4-pro` are the exception: the provider charges 2x input and 1.5x output for the whole request once the prompt exceeds 272K input tokens, and an entry holds one set of rates. They are listed at the rates of that highest tier and marked `highest_prompt_tier: true`.

`highest_prompt_tier` is a statement about an entry's rates, not a calculation: Talon does not pick a tier per request. An amount priced with such rates is an upper estimate for a shorter prompt (for these four models, twice the input and cached-input price and 1.5 times the output price of the tier below) and is never presented as the provider's charge:

- the admission estimate, the settled cost and every budget comparison use the listed rates, so a cap binds earlier than the provider's charge would;
- the signed record carries the statement with its rates (`execution.pricing_rates.highest_prompt_tier`), on gateway, delegated-settlement and native `talon run` records, and a delegated request settled after a restart keeps it;
- a cost receipt counts those records under the completeness reason `prompt_tier_estimated`.

A deployment whose prompts stay at or below the lower tier can list the lower rates in its own pricing file without the flag (`gpt-5.5`: 5.00 / 30.00 / 0.50 cached; `gpt-5.4`: 2.50 / 15.00 / 0.25 cached; the `-pro` models: 30.00 / 180.00); its amounts are then understated for any longer prompt, and nothing marks them. The flag covers prompt-length tiers of the standard price only: batch, fast and regional prices remain outside the table.

Every rate (`input_per_1m`, `output_per_1m`, `cache_read_per_1m`, `cache_write_per_1m`, `cache_write_extended_per_1m`) must be a finite, non-negative number; `highest_prompt_tier` is a boolean and part of the pricing digest when true. A NaN, infinite or negative rate makes the file invalid: the error names the rate, and the existing invalid-file behaviour applies (the embedded catalogue is used and the log says so).

History and concurrency:

- `talon run` and `talon plan execute` record the pricing they use (once per distinct pricing, as agent `talon-run`), so a revision means the same prices for `talon serve` and for native runs in one installation.
- The check and the record are one immediate SQLite transaction, so two processes starting at once cannot both claim one revision for different prices.
- Every history record is signature-verified before it is used. A record that fails verification (tampered, or written by another installation sharing the store) is never used: it neither proves nor hides a conflict, nor counts as recorded pricing. The start logs a warning, and `talon costs pricing` reports a failing last activation as unverified.
- Talon never deletes evidence, so the history is as long as the store. A store that is replaced, or restored from a backup, carries the history of that store.

Currency:

- A delegated request is settled in the currency its admission recorded, with the rates it recorded, also after a restart with pricing in another currency.
- When the admission's recorded pricing is missing or corrupt, the settlement books the admission estimate (`pricing_basis: estimate_pricing_unrecoverable`). It is never priced at today's rates.
- One accounting currency per installation. Talon never converts currencies, and a spending cap sums one unit. The first pricing activation establishes the installation's accounting currency; a later revision may change rates, never the currency. `talon serve`, `talon run` and `talon plan execute` refuse to start with pricing in another currency and name the accounting currency. Migrating an installation to another accounting currency, and FX conversion, are not supported (deferred).
- Upgrading an existing installation: on the first start of this release, the pricing table's currency becomes the accounting currency, unless this UTC month's charged records (the amounts still summed against a cap) are stamped in another currency; the start is then refused and names that currency. Older records in another currency do not decide it; receipts list them as foreign. Records without a recorded currency (native runs before this release) are never attributed one: the start reports them, receipts list their amounts apart, and spending caps keep counting them until their month ends. The settlement ledger of an earlier release is migrated when the gateway starts; the pricing check does not read it.
- A pricing file whose stored delegated rates are incomplete, null, missing a field or otherwise corrupt is never treated as free pricing. Only four explicit zero rates (a provider declared `models: {}`) are.
- Cost receipts and reports never add the two currencies.

A pricing file without `revision` still loads (upgrade path). Its records carry the digest only, `talon serve` logs a warning, and receipts report `pricing_revision_not_declared`. The shipped catalogue declares its revision; a verbatim copy of it, such as `talon init` writes, has the same digest. To change prices in a copied catalogue, declare your own revision (for example `acme-2026-12-08`), because reusing the shipped revision with other prices is refused.

---

## talon provider CLI

| Command | Purpose |
|---------|---------|
| `talon provider list` | Table of all registered providers with ID, jurisdiction, GDPR, EU regions, DPA. |
| `talon provider info <type>` | Detailed compliance info for one provider (includes pricing status: available models or not configured). |
| `talon provider allowed` | List providers and whether they are allowed under the current `data_sovereignty_mode` (from config). |

Example:

```bash
talon provider list
talon provider info openai
talon provider allowed
```

---

## Makefile targets

| Target | Usage | Purpose |
|--------|--------|---------|
| `make provider-list` | — | Build and run `talon provider list`. |
| `make provider-new NAME=<name>` | e.g. `NAME=groq` | Copy `_scaffold` to `internal/llm/providers/<name>`. |
| `make test-provider PROVIDER=<name>` | e.g. `PROVIDER=openai` | Run tests for one provider. |
| `make test-provider-compliance` | — | Run metadata completeness checks for all providers. |
| `make opa-test` | — | Run OPA policy tests (e.g. routing.rego). |
