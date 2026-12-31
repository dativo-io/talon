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

Talon calculates every cost from its **price list** and applies every spending cap with it. The amounts are in the evidence trail (`pre_request_estimate` and `post_request_cost` on the routing decision) and in OTel span attributes (`talon.cost.estimated_usd`, `talon.cost.pricing_known`, etc.). They are **not** used for routing decisions in this version.

### The price list

- **Where it is.** `pricing/models.yaml`, or the file `llm.pricing_file` in `talon.config.yaml` names. A relative path starts where `talon serve` starts it: the working directory with `agents_dir`, else the folder of `default_policy`. Every command that reads, shows or changes the list means that same file. `talon init` writes it next to `talon.config.yaml` and never replaces one that exists. In v1.18.6 and earlier, `talon init --gateway` and the fleet quickstart write no list.
- **Without the file** Talon uses the same list, built into the program. `talon doctor` (`price_list`) and `talon costs pricing` say which one is in use.
- **The file replaces the built-in list, it does not add to it.** A file with one model leaves every other model without a price. An invalid file is not used: Talon logs it and uses the built-in list.
- **Prices are read when Talon starts.** After a change: give `revision` a new name ([below](#pricing-revisions-and-provenance)), run `talon doctor`, restart `talon serve`.

The list keys on the **gateway provider name**. Free is only what the list says is free:

| Entry | Meaning | Example |
|---|---|---|
| a model with `input_per_1m` and `output_per_1m` | it has these prices; `0` is free | `gpt-4o-mini: { input_per_1m: 0.15, output_per_1m: 0.60 }` |
| a model with `prompt_tiers` as well | a longer prompt costs more: [models priced by prompt length](#models-priced-by-prompt-length) | `gemini-2.5-pro` |
| `models: {}` | every model of this provider is **free** (self-hosted) | `ollama` |
| `inherit: <listed provider>` | another endpoint, priced like the entry it names (an `openai-eu`, the OpenShell showcase's `openshell-mock`). Name the entry that lists the prices, not another one with `inherit` | `my-endpoint: { inherit: openai }` |
| a provider or model that is not listed | **no price** | — |
| an entry that states no price: no `models:` key, an empty `models:` or `inherit:`, an `inherit` of an entry that has `inherit` itself, or a model without either price (a misspelled or empty field, for example) | **no price**, and Talon reports the entry. It hides the price it was written to replace: a misspelled `gpt-4o-2024-08-06` is not priced as `gpt-4o`, nor a misspelled model next to `inherit` as in the inherited entry. v1.18.6 and earlier read it as free | `openai: { gpt-4o: … }` |

**The price list is not an access rule. `allowed_models` is.** Where no provider, company or use-case list limits the models, the missing price is all that stops one. There, every new price also opens a model: one you add, one that `talon costs pricing update` adds, or one of a newer built-in list. Set `allowed_models` ([providers](configuration-gateway.md#providers)) where not every model of a provider is acceptable, for example because the provider keeps the prompts of some models longer.

An entry can also say when someone last compared its prices with the provider's page: `verified: "2026-12-30"`, next to `models:` ([keep the list current](#keep-the-list-current)).

A model ID with a date or version suffix has the price of its model unless it has an entry of its own: `gpt-4o-2024-08-06` is priced as `gpt-4o`, `claude-haiku-4-5@20251001` as `claude-haiku-4-5`. `models: {}` is a declaration, not a placeholder: list the real prices of a commercial OpenAI-compatible endpoint, or let it inherit an entry. `talon openshell prepare --provider-pricing <listed provider>` writes the alias for the provider a sandbox dials.

### Two workspaces at one provider

Some arrangements belong to a workspace or an account at the provider, not to a request. Data retention at Anthropic is one ([Anthropic's documentation](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention)). The provider key decides which workspace receives a request, so a company with two arrangements needs one gateway provider for each, with its own key and its own `allowed_models`:

```yaml
# talon.config.yaml
gateway:
  providers:
    anthropic-zdr:                      # the workspace with zero data retention
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: "anthropic-zdr-key"
      allowed_models: ["claude-opus-5-5"]
    anthropic-30d:                      # the workspace that keeps prompts for 30 days
      enabled: true
      api_family: anthropic
      base_url: "https://api.anthropic.com"
      secret_name: "anthropic-30d-key"
      allowed_models: ["claude-opus-5-5", "claude-opus-5-6"]
```

Every use case may call both until its agent file says otherwise. [`policies.allowed_providers`](configuration-agent.md) keeps one on its workspace: `allowed_providers: ["anthropic-zdr"]`.

The price list keys on these names. Both are priced like `anthropic`, whose entry holds the prices:

```yaml
# pricing/models.yaml
providers:
  anthropic:
    models:
      claude-opus-5-5: { input_per_1m: 4.00, output_per_1m: 20.00 }
      claude-opus-5-6: { input_per_1m: 4.00, output_per_1m: 20.00 }
      # ... the other models of the list
  anthropic-zdr: { inherit: anthropic }
  anthropic-30d: { inherit: anthropic }
```

Keep the `anthropic` entry, although no gateway provider has that name: a list with only the two `inherit` lines is invalid, and Talon would use the built-in one, in which neither name has a price. Talon does not read a workspace's settings at the provider. That each key belongs to the workspace its provider is named after is yours to check.

### A model without a price

A spending cap cannot count a cost it does not know, and a gateway request always runs under one (the organization baseline). So the gateway refuses the request, `403 pricing_unavailable`, before anything is sent ([error contract](error-contract.md)). It never uses a flat guess.

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

A native `talon run` refuses the model too while the agent file sets a spending cap, and takes the next one of a `fallback_chain`. Up to v1.18.6 the run went ahead at cost 0 and no cap counted it.

A model that a rule blocks needs no price: with or without one, the answer is `403 model_not_allowed`. A request that names no model is told that, with `400 model_required_for_policy_evaluation`. Every model that the gateway or an agent is configured with does need a price, and Talon says which one has none before the first request:

| Where | What it says |
|---|---|
| `talon serve` | one warning per model when it starts, and when a reloaded agent file adds one. It serves; only requests for those models are refused |
| `talon validate` | one warning per model, with the fix; `--strict` fails |
| `talon doctor` | `model_prices` warns with the models; `price_list` fails when `talon serve` would not use the file, or would refuse to start on the prices because of their revision or currency, and warns when the history that decides this cannot be read or verified; `price_list_entry` warns about an entry that states no price; `price_dates` and `price_region` warn about prices that may no longer be the provider's, or are those of another region ([keep the list current](#keep-the-list-current)) |
| Operations Console | *Model prices* on Overview and System, also when prices on disk are not loaded yet or would be refused at the next start; and on a use case, the requests refused today for a missing price, until a verified later start has loaded one or a rule blocks the model |

These name the same models, because they run one check over the files: the models listed in the provider, company and use-case rules (`allowed_models`, `policies.models.allowed`), the targets of a provider's `fallback`, and the models of `model_routing` and `cost_limits.degradation` in an agent file. Where no rule lists the allowed models, an application may ask for any model, and only a refused request shows that one has no price.

The fix names the line to add. For a gateway provider that the list does not have, at the address of one that it prices, that is `<name>: { inherit: <listed provider> }`. Talon knows the addresses of OpenAI, Anthropic, Mistral and Cohere for this, not their regional ones or a proxy, and it never adds the line itself.

### Keep the list current

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

An upgrade does not touch your file, so the models a new release prices are missing from it:

```bash
talon costs pricing update --dry-run   # what would be added
talon costs pricing update             # add it; then restart talon serve
```

The command adds the models and providers that the built-in list prices and yours does not, and gives the result a new revision, which it prints, also for a file that had none. It changes nothing you wrote: not a price, an alias, a free provider or an entry that states no price. It reads its result back before it writes the file, and refuses, leaving the file as it was:

- a list in another currency, because Talon does not convert prices;
- a list whose `revision` is malformed: correct it first;
- a list whose YAML anchors or merge keys would carry an added entry to another place.

It names the enabled gateway providers without a model list at which it added prices: after the restart, applications can call those models. It also prints what is left for you: entries whose prices differ from the built-in ones, entries that state no price, and models it did not add, for example at a provider that inherits from an entry of your own. Where a warning or a refusal names this command, it gives that model a price; otherwise the warning names the entry to correct or add. Without a file the command writes the built-in list.

A comment above a model in the built-in list says when its provider shuts it down: [replace such a model](../guides/operate-ai-use-cases.md#how-do-i-replace-a-model-that-its-provider-shuts-down).

**How old the prices are.** Talon never fetches prices. Each provider in the built-in list says on which day its prices were compared with the provider's own page (`verified`), and `talon doctor` compares that day with today, for the providers your configuration calls:

| Check | It warns | It does not warn |
|---|---|---|
| `price_dates` | when the day is more than 90 days ago, or still to come | about an entry without `verified`, which it names, and about a free or unlisted provider |
| `price_region` | when a provider is called at an address whose prices differ from those of the built-in entry: a regional OpenAI host, a Vertex AI location other than `global`, a Qwen address outside Alibaba's International scope | about input or output prices you wrote yourself, or an OpenAI entry limited to models that cost the same everywhere |

A warning changes no amount and refuses no request. After you compared an entry with the provider's page, set `verified` to that day. It is not part of the pricing digest, so it needs no new `revision`; a changed price does.

### What the list cannot express

The built-in list holds the providers' standard prices for a request that runs at once. Some charges depend on something an entry cannot state. Talon then records the standard price, and nothing on the record says that the provider charged another one:

| Charge | Effect on Talon's amount | What you can do |
|---|---|---|
| Batch and flex processing | too high, about twice at most providers | a provider entry of its own with the lower prices, if a separate key or address serves that traffic |
| Fast and priority processing | too low | the same |
| Regional processing: OpenAI's regional hosts and Vertex AI locations 10% more, Anthropic's US-only inference 1.1 times, Qwen a list for each region | too low, or too high for Qwen in Beijing | your region's prices in your file; `price_region` warns where the address shows it |
| `qwen-plus` in thinking mode, whose output costs more than the listed non-thinking output | too low | the thinking price in your file, if your applications turn it on |
| Alibaba's explicit cache creation | too low: those tokens count as input | — |
| Audio, image and video tokens at a price of their own | priced as text | do not allow such models under a cap that must be exact |
| A fee per call, page or stored hour (search, rerank, cache storage), also for a tool that the provider runs, such as web search | not counted | such models are not in the list; for a listed model, the fee comes on top |
| A long-prompt tier, when the model ran several times for one answer and the provider reports only the sum | too high, if only the sum passes the length | — |
| Amazon Bedrock in GovCloud, provisioned throughput, contract discounts | another price | your prices in your file |

Bedrock entries are the exception: AWS prices a model by its inference profile, and the list has each ID with its own price (`global.` the maker's price, a geographic or in-region ID 10% more where AWS says so).

### Pricing revisions and provenance

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

`version` is the schema of the file. `revision` names its prices, for example `revision: "2026-12-30.1"`: an opaque identifier of letters, digits and `. _ : + -`, at most 64 characters. Talon computes a `sha256:` semantic digest of the effective prices: the currency, every provider's resolved rates and cache rates (after `inherit:`), and which providers are declared zero-cost. Comments, formatting, key order and number spelling do not change the digest. Any price change does. So does an entry that states no price where another one would have given it (a dated ID, a model next to `inherit`): such a list refuses requests that the corrected one serves. Its digest uses a second canonical form (`talon.pricing.digest/v2`), and every other list keeps the digest it had.

Every change of an effective price needs a new revision:

- At each start, `talon serve` records the pricing it actually loaded as a signed `pricing_activated` installation event: source (`embedded` or `file`), path, revision, digest and currency. `talon costs pricing [--json]` shows the file on disk next to the pricing the last start loaded, and says when an edit is not yet in effect.
- `talon serve` and `talon run` refuse to start when the revision has already named different prices in this installation (an earlier activation) or in the catalogue embedded in the binary, and when a declared revision is malformed. They never fall back to other prices in that case, so no cap or `pricing_unavailable` decision is made against prices the operator did not intend. Restoring the original prices or declaring a new revision resolves it.
- Every gateway record that carries a cost also carries `execution.pricing_revision` and `execution.pricing_digest`. A record priced from usage also carries that model's applied `execution.pricing_rates`, so the amount can be recomputed from the recorded tokens. A delegated request admitted under one pricing and settled after a restart with another is priced with the rates its admission recorded, and both records carry the admission's identity. Native `talon run` records carry the revision and digest.
- Recorded amounts are never repriced. Records written before pricing provenance read *pricing revision unknown* in a cost receipt.

Cache writes are priced by retention class (#584). `cache_write_per_1m` is the provider's standard write (Anthropic 5-minute, OpenAI 30-minute) and the optional `cache_write_extended_per_1m` its extended write (Anthropic 1-hour, OpenAI 12-hour). The gateway reads the classes from the provider's usage block: Anthropic's `cache_creation` breakdown, and for the provider named `openai` the Responses API's `cache_write_tokens_details` and the Chat Completions `cache_write_tokens` count (which that API writes in the standard class only). A cache-write count from any other OpenAI-compatible provider is not interpreted: those tokens stay input tokens at the input rate, as before. Two cases are an estimate, recorded as `pricing_basis: cache_write_retention_estimate` and never as an exact table price:

- extended writes for a model without `cache_write_extended_per_1m` are priced at the standard write rate, which may understate them;
- writes reported without their retention class are priced at the highest write rate the model declares. With an extended rate that is an upper estimate and may overstate them. Without one it is the standard write rate, which is not a bound: if the writes were extended, the amount is understated by a difference Talon has no rate for.

Neither amount is presented as exact or as conservative: the record, its pricing class (`priced_cache_write_estimate`) and the receipt (`cache_write_estimated`) say the cache-write amount is an estimate.

What each cache-write path rests on (provider documentation read 2026-12-12, prices 2026-12-30). A row is a parsing and pricing mechanism; it prices nothing until a pricing entry declares a write rate.

| Provider and API | What Talon reads | Basis in the provider's documentation | Shipped catalogue | Proof |
|---|---|---|---|---|
| Anthropic Messages | `cache_creation_input_tokens` and the `cache_creation` breakdown (5-minute, 1-hour) | usage fields and both write prices are documented | standard and extended write rates for every listed model with a published 1-hour price | fixtures (non-streaming, streaming, delegated); no live run is part of this change |
| OpenAI Responses | `input_tokens_details.cache_write_tokens` and `cache_write_tokens_details` (`ttl_30m_tokens`, `ttl_12h_tokens`) as parts of `input_tokens` | the prompt-caching guide gives the fields, an example (12,000 input = 4,000 read + 7,000 written + 1,000 ordinary) and states that the two classes do not overlap and add up to the write count | the GPT-5.6 and GPT-6 models, with a rate for each prompt tier | fixtures only, including the guide's example; **not run live** against a write-charged model |
| OpenAI Chat Completions | `prompt_tokens_details.cache_write_tokens` as a part of `prompt_tokens`, in the standard class | the API reference lists the field; it gives no example and does not state the relation to `prompt_tokens`. Talon relies on the guide's rule that an input token is charged at exactly one of the uncached, cached or cache-write rates, and on `prompt_cache_options.ttl` accepting only `30m` on this API | as above | fixtures only; **not run live** against a write-charged model |
| Any other OpenAI-format provider | nothing: a write count is not interpreted | not qualified | not applicable | a fixture proves the count stays input tokens |

A live run against models that do not charge for cache writes exercises cached reads only and is no evidence for the two OpenAI write rows. An operator who uses a write-charged OpenAI model should compare the first records with the provider's usage page.

#### Models priced by prompt length

Some providers charge the whole request at higher rates once its prompt passes a length: OpenAI above 272,000 input tokens (GPT-5.4 to GPT-6.3), Google above 200,000 (`gemini-3.1-pro-preview`, `gemini-2.5-pro`), Anthropic above 100,000 (`claude-haiku-5-5`), Alibaba at up to three lengths. The entry states the rates of the shortest prompts, and each longer tier in `prompt_tiers`:

```yaml
gemini-2.5-pro:
  input_per_1m: 1.25
  output_per_1m: 10.00
  cache_read_per_1m: 0.125
  prompt_tiers:
    - above_input_tokens: 200000
      input_per_1m: 2.50
      output_per_1m: 15.00
      cache_read_per_1m: 0.25
```

Talon selects the tier from the usage the provider reports, when it settles the cost:

- **The length** is every input token of the request: fresh ones, those read from the provider's cache and those written to it. A prompt of exactly `above_input_tokens` still has the lower rates. One token more, and all tokens of the request have the higher ones, output included.
- **An answer that took several runs of the model** (Anthropic's `usage.iterations`) is priced run by run, streamed or not, because its totals are sums and longer than any prompt that was sent.
- **The signed record** carries the rates that were applied (`execution.pricing_rates`), so the amount can be recomputed from the record alone. Where two runs of one answer had different rates, no single set gives the amount and the record carries none.
- **A delegated request** keeps every tier with its admission, and is settled from those after a restart, also when the price list has changed since.
- **A cache rate that a tier does not state** has the meaning it has in an entry: cached tokens cost that tier's input rate. It is never taken from another tier.

A tier without its length, input or output price, or tiers out of order, leave the model without a price: `price_list_entry` names the mistake.

**Admission is an estimate, and not a bound.** The length is not known before the provider answers. Admission reserves a flat 500 input and 500 output tokens at the rates of the shortest prompts, so a long request can cost many times its reservation and pass a cap; the settled cost then counts in full against the next request. The same estimate is what a record carries when the provider reports no usage.

For a model with one set of rates nothing changes. `highest_prompt_tier: true` marks an entry whose one set of rates is that of the longest prompts: its amounts are upper estimates, recorded as such (`execution.pricing_rates.highest_prompt_tier`, receipt reason `prompt_tier_estimated`). Lists written by earlier builds of `main` have it and keep working; `talon costs pricing update` shows how they differ from the built-in tiers. An entry cannot have both.

Every rate (`input_per_1m`, `output_per_1m`, `cache_read_per_1m`, `cache_write_per_1m`, `cache_write_extended_per_1m`), also in a tier, must be a finite, non-negative number. `prompt_tiers`, and `highest_prompt_tier` when true, are part of the pricing digest. A NaN, infinite or negative rate makes the file invalid: the error names the rate, and the existing invalid-file behaviour applies (the embedded catalogue is used and the log says so).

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
