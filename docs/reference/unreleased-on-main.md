# What `main` has that v1.18.6 does not

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Documentation on `main` describes the next release. This page lists, by area, the behaviour that is on `main` and not in the latest published release, **v1.18.6**, so you can tell which documented feature your installation has. Each row names what v1.18.6 does instead and the documentation section that describes the `main` behaviour; those sections carry the Unreleased label. Run `talon version` to see which release you have, and read the documentation at its tag (`https://github.com/dativo-io/talon/tree/v1.18.6/docs`).

v1.18.1 to v1.18.6 were cut from the `fix/v1.18.x` maintenance branch, so `main` and v1.18.6 have diverged. Everything those releases ship is also on `main`, not only in the [CHANGELOG](../../CHANGELOG.md): v1.18.1 is an ancestor of `main`; every test the v1.18.2 provider-usage fixes added exists on `main` and passes there; `main` builds with Go 1.26.12 and `golang.org/x/net` v0.64.0 (v1.18.3); the v1.18.4 fixes are backports of pull requests merged to `main` first (#737, #738, #739, #741 and #734); the v1.18.5 fix is a backport of #754, without its record field `context_mounts`; and the v1.18.6 fixes are on `main` with #776 (#775 is their backport). The facts below come from the code at the `v1.18.6` tag and on `main`.

## Cost reporting and financial semantics

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| `talon costs` reports one period (`--period today\|7d\|30d\|month`, default the last 7 days) against the previous period, ranked with `--by`, with `--sessions` and `--currency` | `talon costs` prints fixed windows (today, last 7 days, month), with `--tenant`, `--agent`, `--session`, `--by-provider`, `--by-model`, `--by-team`, `--all-tenants`, `--json` and `--url` | [Cost governance §4](../guides/cost-governance-by-agent.md#4-verify-with-cli-and-api) |
| **Breaking for scripts:** `talon costs --json` and `GET /console/v1/costs` return the period report; the fixed-window report and its `*_eur` fields are gone, and `breakdown=` is refused with 400 | the fixed-window report, `*_eur` fields, `breakdown=agents\|model\|provider\|team` | [Migration from the fixed-window report](financial-semantics.md#migration-from-the-fixed-window-report-645) |
| `talon costs receipt` (workload cost receipt) and `talon costs pricing` | neither command exists | [Workload cost receipts](../guides/cost-governance-by-agent.md#workload-cost-receipts) |
| One financial vocabulary (`internal/economics`), receipt completeness, the `unpriced_records` correction | no shared vocabulary; `unpriced_records` counts every allowed record with `pricing_known=false` | [Financial semantics](financial-semantics.md) |
| Pricing revision and digest on every cost record, a signed `pricing_activated` event, refusal to start when a revision names other prices, one accounting currency per installation | a pricing file's `revision:` key is ignored; no provenance on records | [Pricing revisions and provenance](provider-registry.md#pricing-revisions-and-provenance) |
| Every `talon init` path writes `pricing/models.yaml` and none replaces one | `talon init --gateway` and the fleet quickstart write none; `talon init --scaffold --force` replaces it | [The price list](provider-registry.md#the-price-list) |
| `talon serve`, `talon validate`, `talon doctor` and the Operations Console name configured models without a price; the refusal names the fix | only the refused request (403 `pricing_unavailable`) shows it | [A model without a price](provider-registry.md#a-model-without-a-price) |
| A model that a rule blocks is refused as `model_not_allowed` also when it has no price; a request without a model gets `400 model_required_for_policy_evaluation` | `403 pricing_unavailable` for both; at a free provider with an allow list, `403 model_not_allowed` for the request without a model | [Error contract](error-contract.md) |
| **Stricter:** a price entry that states no price (no `models:` key, or a model without either price) is reported and has no price, so requests are refused | such an entry is read as free and its requests cost 0 | [The price list](provider-registry.md#the-price-list) |
| `talon costs pricing update` adds the models a newer Talon prices to an existing list; the built-in list prices the GPT-5.6 and GPT-6 models, Claude 5.6 and Haiku 5.5, Gemini 3 and 4, the current Bedrock and Qwen models, embeddings and more | no such command; the built-in list ends at `gpt-5.5` and has none of these | [Keep the list current](provider-registry.md#keep-the-list-current) |
| A model can state a price for each prompt length (`prompt_tiers`); the tier is selected from the reported usage | the key is ignored: every prompt costs the rates of the shortest ones, so a long prompt is recorded too low | [Models priced by prompt length](provider-registry.md#models-priced-by-prompt-length) |
| `talon doctor` says when the prices were last compared with the provider's page (`price_dates`) and when a provider is called in a region with other prices (`price_region`) | neither check exists | [Keep the list current](provider-registry.md#keep-the-list-current) |
| Cache writes priced by retention class (`cache_write_extended_per_1m`), the uncached-input comparison (`cache_economics`) | cache-read and cache-write tokens are recorded and priced; those pricing keys are ignored | [Provider prompt caching](../guides/cost-governance-by-agent.md#provider-prompt-caching) |
| Costs in text and HTML are in the currency their record carries; an estimate, a missing price and a missing currency are said; amounts of several currencies, or partly without one, are shown apart, and `cost_comparable` is `false` for such a session | `talon run`, the audit HTML export and the compliance report print `€` or `EUR` for every currency; small amounts can read as zero | [Currency of an amount](financial-semantics.md#currency-of-an-amount) |
| Native `talon run` records carry currency, pricing basis (including `estimate_no_usage`) and pricing provenance | native records carry no currency or pricing basis | [Financial semantics](financial-semantics.md#independent-dimensions) |
| Native `talon run` daily and monthly caps read the use case's own spend; the budget alert webhook payload carries `agent_id` | the caps read the spend of the whole tenant | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| A native run whose answer Talon withholds records its charge, which counts against the caps and in the session; the step in the run's trace has the answer only as it was delivered | such a run is recorded without cost or tokens; the step has the start of the answer as the provider sent it | [Charge of a withheld native answer](financial-semantics.md#charge-of-a-withheld-native-answer), [Step-level evidence](../AGENT_PLANNING.md#step-level-evidence) |
| With entries under `llm.providers`, native runs use only the enabled providers | the section is ignored: the model's name decides, so an Azure installation's `gpt-` models go to OpenAI | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| Native runs call Azure OpenAI, Vertex AI, Mistral, Cohere, Qwen and OpenAI-compatible endpoints | they call OpenAI, Anthropic, Ollama and Bedrock | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| Native runs know Bedrock's inference profiles, `talon init --provider bedrock` writes current ones, and `eu_strict` refuses those that can leave the EU | a name such as `eu.anthropic.claude-haiku-5-5` is an unknown model; `talon init` writes models that AWS has withdrawn | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| Native runs work with OpenAI's `gpt-5…` and later models, and a 5xx answer from OpenAI moves on to the next model of the tier | such a run fails: OpenAI refuses the `max_tokens` it sends; a 5xx ends the run | [Provider fallback chains](configuration-gateway.md#provider-fallback-chains-error-driven-failover) |
| `talon init`, `talon openshell prepare` and quickstart mode name OpenAI models that stay after 2027-01-14: `gpt-6-luna`, `gpt-6.2-sol`, `gpt-5.4-mini` | they name `gpt-4o` and `gpt-4o-mini`, which OpenAI shuts down on that day | [Replace a model](../guides/operate-ai-use-cases.md#how-do-i-replace-a-model-that-its-provider-shuts-down) |
| Native runs work with Claude 4.7 and later, and a 5xx or 529 answer from Anthropic moves on to the next model of the tier | such a run fails: Anthropic refuses the `temperature` it sends; a 5xx ends the run | [Provider fallback chains](configuration-gateway.md#provider-fallback-chains-error-driven-failover) |
| Native runs give a model that thinks first 6,000 more output tokens and three minutes, mark an incomplete answer (`finish_reason`, a line in `talon run`) and do not cache it | 2,000 output tokens with the thinking, one minute; an incomplete answer reads as complete and is cached | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| Native `talon run` refuses a model without a price while a spending cap applies | it runs at cost 0, and no cap counts it | [A model without a price](provider-registry.md#a-model-without-a-price) |
| Native `talon run` evaluates `session_limits.max_cost` against the joined session's total plus the run's estimate, before dispatch | the native session cap is not evaluated | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| Budget decisions ignore a historical record with a negative token count | such a record still lowers the spend a cap is checked against | [CHANGELOG, Unreleased](../../CHANGELOG.md) |
| The admission estimate prices the input side at the model's highest input-side rate | the admission estimate prices the input side at the input rate | [Data inventory](data-inventory.md) |
| The `talon.cost.request` metric has unit `{currency}`, a `currency` attribute and a description naming the pricing table's currency | unit `eur` and an EUR description for the same pricing-table amounts | [Observability](../OBSERVABILITY.md#llm--genai) |
| `talon costs` says on stderr when the default `--url` probe finds no server, and whether the caps were resolved locally or are unavailable; the fleet quickstart prints `talon costs --url` for its gateway | the fallback to local caps is silent | [Gateway metrics API](gateway-metrics-api.md#get-v1costsbudget-per-agent-budget-endpoint) |

In both: provider token counts are validated before they become cost (v1.18.2 and later).

## Consumer principals and authentication

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| `principals_file` / `TALON_PRINCIPALS_FILE` (the only new `talon.config.yaml` key): further credentials per use case, each bound to one person or service | the key is ignored; a principal's credential is an unknown key (401) | [Consumer principals](authentication-and-key-scopes.md#consumer-principals) |
| A `consumer` block on signed records; session ownership; evidence reads for usage credentials without `consumer` and `signature` | none of these | [Consumer principals](authentication-and-key-scopes.md#consumer-principals), [LIMITATIONS §12](../../LIMITATIONS.md#12-consumer-identity-boundary-644--optional-principal-mapping-on-main-these-edges-remain) |
| Action Gateway and `/mcp`: one consumer per operation, verify-only session association | neither | [Action Gateway](action-gateway.md#binding-and-identity) |

## Error contract

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| `409 session_owner_conflict` | the code does not exist | [Error contract](error-contract.md#contract-table) |
| `403 egress_provider_retention_disallowed`: a retention limit refuses the provider entry. Only an installation that sets a limit can get it | the code does not exist | [Provider retention limit](configuration.md#provider-retention-limit) |
| 400 for a session id equal to the request's own request-only id | accepted | [Error contract](error-contract.md#contract-table) |
| a native run refused by a provider, model, egress or data tier rule reports `model_not_allowed`, `provider_not_allowed`, an `egress_*` code or `data_tier_exceeded` | native runs are not judged by these rules | [Error contract](error-contract.md#contract-table) |

## Operations Console read contract

The routes are the same. Four response shapes and one status differ:

| On `main` | In v1.18.6 |
|---|---|
| `costs` returns `period` (the period report) with `period`, `dimension`, `currency`, `view` and `sessions` | `costs` returns `report` (the fixed-window report) with `breakdown` and `scope=all_tenants` |
| `sessions/{id}` adds `period`, `owner` and `in_period` | none of these fields |
| `use-cases/{name}` no longer carries `costs` | the detail carries `costs`, the fixed-window report |
| `configuration`: `organization` no longer carries `log_prompts` and `log_responses`; `unenforced_settings` names the gateway keys the file sets that have no effect, and `semantic_cache` says what the file sets for the optional semantic cache; the page says that gateway evidence holds no prompt or response text, and shows the cache as on, off or unknown in the file | `organization.log_prompts` and `log_responses` repeat the file's values, and the page shows them as "Prompt / response logging" |
| `statuses.items[].code` can be `awaiting_traffic` (*Policy active · Awaiting traffic*, `next.code` `send_check_request`) after a loaded policy change; a pending gateway config, a rejected change and a stopped runtime each get their own step. A gateway config saved and not loaded reads `needs_attention` with `restart_runtime` also when the newest request matches the files, or when none was sent. `talon agents show` prints the same ([after a policy change](../guides/operate-ai-use-cases.md#after-a-policy-change)) | a differing record reads `needs_attention` with `send_new_request` in all of these; a pending gateway config with a matching record reads `working` |

`main` reports contract version `2`, v1.18.6 reports `1`. Described in the [console read contract](console-read-contract.md).

## Evidence specification

| On `main` | In v1.18.6 |
|---|---|
| records follow spec 1.17: 1.13 adds pricing provenance and `pricing_activation`, 1.14 adds `consumer` and `session_association`, 1.15 adds the cache retention fields and two pricing-basis values, 1.16 adds `context_mounts`, 1.17 adds `egress_decision.retention` | records follow spec 1.12 |

Verification works in one direction only:

- **Newer verifier, older records: yes.** A `main` build verifies records written by v1.18.6 and earlier: a field a record does not carry adds no bytes to its canonical form. Tested from source on every pull request: `TestE2E_UpgradeFromPreviousStable` upgrades an installation written by the preceding stable release and verifies its records, and `TestPricingProvenance_SignedAndLegacyRecordsVerify`, `TestConsumer_SignedAndLegacyRecordsVerify` and `TestCacheFacts_SignedAndLegacyRecordsVerify` verify records written without the 1.13–1.15 fields.
- **Older verifier, newer records: no.** v1.18.6 verifies a record by re-serializing it with its own field set, so it rejects a record that carries a 1.13 or later field, although the record is intact. On `main` every gateway cost record carries `pricing_digest`. Verify records written by `main` with a `main` build, and keep a downgrade to restoring the pre-upgrade backup. Described in the [evidence integrity specification](evidence-integrity-spec.md#8-changelog); the 1.12 specification is [the v1.18.6 copy](https://github.com/dativo-io/talon/blob/v1.18.6/docs/reference/evidence-integrity-spec.md).

## Gateway fallback chains

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| **Stricter:** a transient failure moves only self-contained chat and text requests (`/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/messages`) to a fallback entry. Embeddings, every other operation and a request that names a previous response, an uploaded file or other stored state stay on the entry that was asked; the client gets that entry's error and the signed record says why | every request moves to the next entry of the chain, so an embeddings request can be answered by another model, and a request that names stored state reaches an entry that does not hold it | [Portable requests](configuration-gateway.md#portable-requests) |
| A fallback answer without usable usage is booked at the estimate of the entry that gave it (`estimate_no_usage`) | it is booked at the estimate of the entry that was asked, so a paid backup behind a free entry costs nothing | [Provider fallback chains](configuration-gateway.md#provider-fallback-chains-error-driven-failover) |

## Installation

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| `talon init --provider qwen --region ap-southeast-1`, and the wizard's region question, give a Qwen installation the address of Alibaba's International scope; any region but this one and `cn-beijing` is refused | every region gets the address in Beijing | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| `talon agents`, `talon agents show`, `talon audit list\|show\|verify\|export` and `talon secrets list` open the stores read-only: they create no data directory, store, vault or `-wal`/`-shm` file and migrate nothing; without a store they print `no data yet`. `talon agents` works right after `talon init --gateway` | `talon agents` fails before the first `talon serve` and otherwise creates session tables and migrates an older store; the `audit` commands and `talon secrets list` create the data directory and an empty store or vault | [Working with AI coding agents](../guides/working-with-ai-coding-agents.md#2-inspect-before-changing-anything) |
| `talon agents add` prints the base URL by the entry's API family: without `/v1` for an Anthropic entry, naming the Anthropic SDK; with both families enabled it says which SDK takes which address | every address ends in `/v1`; the Anthropic SDK then asks the provider for `/v1/v1/messages` | [Point the application at Talon](../guides/add-talon-to-existing-app.md#4-point-the-application-at-talon) |
| `talon doctor` counts, for each provider key, only the use cases whose policy allows the provider and whose retention limit does not refuse the entry: a key limited to them passes, and a use case that may use the provider but cannot read its key still fails | every use case is counted, so a correctly limited key fails and the advice is to correct its ACL | [Diagnose with talon doctor](../guides/credentials-and-remote-access.md#diagnose-with-talon-doctor) |
| `talon init --pack` and `--scaffold` refuse the flags they cannot apply: `--provider`, `--region`, `--data-sovereignty`, `--features`, `--agent-output`, `--infra-output`, `--dry-run` | the flags are ignored, and `--dry-run` writes the files | [How the files are created](configuration-installation.md#how-the-files-are-created-talon-init) |

## Fleet quickstart

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| The fleet quickstart's step 6 is a check: a failing `talon agents` or `talon agents show --effective` fails the run with its error, and the effective `pii_action` and `allowed_models` of `document-processing` are checked | step 6 discards both commands' errors and exit status; the run passes without them | [Quick Start, step 6](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker) |

## Configuration

The new keys are `principals_file` in `talon.config.yaml` and the three keys of the [provider retention limit](configuration.md#provider-retention-limit): `gateway.providers.<name>.provider_retention_days`, `max_provider_retention_days` in the company's egress block and the same key under `policies.egress` of the agent policy schema (`agent.talon.yaml`). v1.18.6 refuses a file that sets one of the three. Nothing else of the two schemas changed. The pricing file gains `revision`, `cache_write_extended_per_1m`, `prompt_tiers`, `highest_prompt_tier` and `verified`, which v1.18.6 ignores. Configuration that is accepted but has no effect is the same in both: see [LIMITATIONS](../../LIMITATIONS.md#3-tool-governance-boundary) and the [configuration reference](configuration.md). Both warn when a file sets `tool_policies`, `tool_governance`, `copaw`, `gateway.response_scanning` or `gateway.network_interception`: `talon validate`, `talon doctor` and `talon serve`, and `talon run` and `talon plan execute` for the agent keys of the policy they run under (since v1.18.4). `main` also warns when `gateway.organization_policy` sets `log_prompts`, `log_responses` or `log_response_preview_chars`, with any value: the keys have no effect in either, and v1.18.6 says nothing about them. On `main`, `talon init`, the packs and the examples no longer write them, and the Console states that gateway evidence holds no prompt or response text, with what the file sets for the semantic cache, where v1.18.6 shows the keys' values.

`gateway.listen_prefix` accepts only `/v1/proxy` on `main` (an omitted key and `/v1/proxy/` load); any other value is refused at load. v1.18.6 loads any value, and every gateway request then fails unless it is `/v1/proxy`.

| On `main` | In v1.18.6 | Described in |
|---|---|---|
| **Can stop a native run that v1.18.6 sends:** the company's and the use case's provider lists, model lists, egress rules and data tier caps (`max_data_tier`) bind `talon run`, the run API, triggers and approved plans, for the first choice, every fallback and the budget fallback | these rules bind gateway requests only | [Destination rules of native runs](configuration-agent.md#destination-rules-of-native-runs), [check before upgrading](../guides/policy-cookbook.md#check-what-destination-rules-do-to-native-runs) |
| `talon run --dry-run` selects and judges the destination: `ALLOWED` with the destination, `DENIED` or `UNRESOLVED`; the run API adds `dry_run` and answers `409` when unresolved | a dry run stops before the model is selected and reports `ALLOWED` for a prompt whose run is refused | [Destination rules of native runs](configuration-agent.md#destination-rules-of-native-runs) |
| **Can start to apply a company policy that was not read:** `talon serve` without the gateway, `talon run`, `talon plan execute` and the offline commands read the company rules from the operator config they read (`--config`, `~/.talon/talon.config.yaml`) | they look in `TALON_GATEWAY_CONFIG` and `./talon.config.yaml` only, and find no company policy when started elsewhere | [Environment variables](configuration-installation.md#environment-variables) |
| `talon validate` and `talon init` warn about each data tier no native run can be sent for | no such check | [Destination rules of native runs](configuration-agent.md#destination-rules-of-native-runs), [tier 2 under a mode](configuration-installation.md#sovereignty-block-data-residency--air-gap) |
| **A use case can be held to provider entries declared to keep data no longer than a number of days**, for its own requests and for every fallback. The declaration is the operator's and is not verified. A limit refuses every native run | no such limit | [Provider retention limit](configuration.md#provider-retention-limit) |
| a native run records `egress_decision` and names the same configured entry and region in `data_flow` and its failover records; a refused one names the refused destination under `routing_decision.rejected_candidates` (no new field) | `egress_decision` is on gateway records only; `data_flow` names the provider type | [Evidence integrity spec](evidence-integrity-spec.md) |

## Keeping this page current

Add a row when a change to `main` alters behaviour that a published release has. At each release, remove the rows the release ships and change "v1.18.6" to the new release; [the documentation authoring contract](../contributor/documentation.md#versions-and-releases) describes the label.
