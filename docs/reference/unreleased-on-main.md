# What `main` has that v1.18.5 does not

> **Unreleased:** on `main`, not in v1.18.5 or earlier.

Documentation on `main` describes the next release. This page lists, by area, the behaviour that is on `main` and not in the latest published release, **v1.18.5**, so you can tell which documented feature your installation has. Each row names what v1.18.5 does instead and the documentation section that describes the `main` behaviour; those sections carry the Unreleased label. Run `talon version` to see which release you have, and read the documentation at its tag (`https://github.com/dativo-io/talon/tree/v1.18.5/docs`).

v1.18.1 to v1.18.5 were cut from the `fix/v1.18.x` maintenance branch, so `main` and v1.18.5 have diverged. Everything those releases ship is also on `main`, not only in the [CHANGELOG](../../CHANGELOG.md): v1.18.1 is an ancestor of `main`; every test the v1.18.2 provider-usage fixes added exists on `main` and passes there; `main` builds with Go 1.26.12 and `golang.org/x/net` v0.64.0 (v1.18.3); the v1.18.4 fixes are backports of pull requests merged to `main` first (#737, #738, #739, #741 and #734); and the v1.18.5 fix is a backport of #754, without its record field `context_mounts`. The facts below come from the code at the `v1.18.5` tag and on `main`.

## Cost reporting and financial semantics

| On `main` | In v1.18.5 | Described in |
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
| `talon costs pricing update` adds the models a newer Talon prices to an existing list; the built-in list prices the GPT-5.6 and GPT-6 models, Claude 5.6 and Haiku 5.5, Gemini 3 and 4, embeddings and more | no such command; the built-in list ends at `gpt-5.5` and has none of these | [Keep the list current](provider-registry.md#keep-the-list-current) |
| Cache writes priced by retention class (`cache_write_extended_per_1m`, `highest_prompt_tier`), the uncached-input comparison (`cache_economics`) | cache-read and cache-write tokens are recorded and priced; those pricing keys are ignored | [Provider prompt caching](../guides/cost-governance-by-agent.md#provider-prompt-caching) |
| Native `talon run` records carry currency, pricing basis (including `estimate_no_usage`) and pricing provenance | native records carry no currency or pricing basis | [Financial semantics](financial-semantics.md#independent-dimensions) |
| Native `talon run` daily and monthly caps read the use case's own spend; the budget alert webhook payload carries `agent_id` | the caps read the spend of the whole tenant | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| With entries under `llm.providers`, native runs use only the enabled providers | the section is ignored: the model's name decides, so an Azure installation's `gpt-` models go to OpenAI | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| Native runs call Azure OpenAI, Vertex AI, Mistral, Cohere, Qwen and OpenAI-compatible endpoints | they call OpenAI, Anthropic, Ollama and Bedrock | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| Native runs know Bedrock's inference profiles, `talon init --provider bedrock` writes current ones, and `eu_strict` refuses those that can leave the EU | a name such as `eu.anthropic.claude-haiku-5-5` is an unknown model; `talon init` writes models that AWS has withdrawn | [Providers of native runs](configuration-installation.md#providers-of-native-runs) |
| Native runs work with OpenAI's `gpt-5…` and later models, and a 5xx answer from OpenAI moves on to the next model of the tier | such a run fails: OpenAI refuses the `max_tokens` it sends; a 5xx ends the run | [Provider fallback chains](configuration-gateway.md#provider-fallback-chains-error-driven-failover) |
| `talon init`, `talon openshell prepare` and quickstart mode name OpenAI models that stay after 2027-01-14: `gpt-6-luna`, `gpt-6.2-sol`, `gpt-5.4-mini` | they name `gpt-4o` and `gpt-4o-mini`, which OpenAI shuts down on that day | [Replace a model](../guides/operate-ai-use-cases.md#how-do-i-replace-a-model-that-its-provider-shuts-down) |
| Native runs work with Claude 4.7 and later, and a 5xx or 529 answer from Anthropic moves on to the next model of the tier | such a run fails: Anthropic refuses the `temperature` it sends; a 5xx ends the run | [Provider fallback chains](configuration-gateway.md#provider-fallback-chains-error-driven-failover) |
| Native runs give a model that thinks first 6,000 more output tokens and three minutes, mark an incomplete answer (`finish_reason`, a line in `talon run`) and do not cache it | 2,000 output tokens with the thinking, one minute; an incomplete answer reads as complete and is cached | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| Native `talon run` refuses a model without a price while a spending cap applies | it runs at cost 0, and no cap counts it | [A model without a price](provider-registry.md#a-model-without-a-price) |
| Native `talon run` evaluates `session_limits.max_cost` against the joined session's total plus the run's estimate, before dispatch | the native session cap is not evaluated | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| Triggers and approved plans are routed under the sovereignty mode, like `talon run` and the run API | they skip the routing policy, also for tier 2 data | [Sovereignty block](configuration-installation.md#sovereignty-block-data-residency--air-gap) |
| The fallback model of `cost_limits.degradation` must pass the routing policy of the sovereignty mode; when it does not, the run keeps its primary | the fallback is used without that check, also for tier 2 data | [Budget enforcement](configuration-agent.md#budget-enforcement) |
| A native run at Bedrock sends the system message, which says that the text of an attachment is data | the Bedrock client leaves it out | [CHANGELOG, Unreleased](../../CHANGELOG.md) |
| Budget decisions ignore a historical record with a negative token count | such a record still lowers the spend a cap is checked against | [CHANGELOG, Unreleased](../../CHANGELOG.md) |
| The admission estimate prices the input side at the model's highest input-side rate | the admission estimate prices the input side at the input rate | [Data inventory](data-inventory.md) |
| The `talon.cost.request` metric has unit `{currency}`, a `currency` attribute and a description naming the pricing table's currency | unit `eur` and an EUR description for the same pricing-table amounts | [Observability](../OBSERVABILITY.md#llm--genai) |
| `talon costs` says on stderr when the default `--url` probe finds no server, and whether the caps were resolved locally or are unavailable; the fleet quickstart prints `talon costs --url` for its gateway | the fallback to local caps is silent | [Gateway metrics API](gateway-metrics-api.md#get-v1costsbudget-per-agent-budget-endpoint) |

In both: provider token counts are validated before they become cost (v1.18.2 and later).

## Consumer principals and authentication

| On `main` | In v1.18.5 | Described in |
|---|---|---|
| `principals_file` / `TALON_PRINCIPALS_FILE` (the only new `talon.config.yaml` key): further credentials per use case, each bound to one person or service | the key is ignored; a principal's credential is an unknown key (401) | [Consumer principals](authentication-and-key-scopes.md#consumer-principals) |
| A `consumer` block on signed records; session ownership; evidence reads for usage credentials without `consumer` and `signature` | none of these | [Consumer principals](authentication-and-key-scopes.md#consumer-principals), [LIMITATIONS §12](../../LIMITATIONS.md#12-consumer-identity-boundary-644--optional-principal-mapping-on-main-these-edges-remain) |
| Action Gateway and `/mcp`: one consumer per operation, verify-only session association | neither | [Action Gateway](action-gateway.md#binding-and-identity) |
| A server started without `TALON_ADMIN_KEY` answers `401` on the admin-only and operational routes, and without an agent key either also on the tenant routes | those routes answer a request without a credential ("development mode"), the admin routes also when agent keys exist | [Practical rules](authentication-and-key-scopes.md#practical-rules) |

## Error contract

| On `main` | In v1.18.5 | Described in |
|---|---|---|
| `409 session_owner_conflict` (the only new machine code) | the code does not exist | [Error contract](error-contract.md#contract-table) |
| 400 for a session id equal to the request's own request-only id | accepted | [Error contract](error-contract.md#contract-table) |
| 403 `model_not_allowed` and `pricing_unavailable` also for the other models a request names (`fallbacks`, `models`, a tool's `model`), and `model_not_allowed` for `fallbacks: "default"` under a model list | only `model` is checked, and the record names it whichever model answered | [Every model a request names](configuration-gateway.md#every-model-a-request-names) |
| `allowed_tools` and `forbidden_tools` hold for every tool a request offers: built-in tools without a name go by their type, and `functions`, `web_search_options`, Qwen's `enable_search` and `enable_code_interpreter`, `mcp_servers` and tools added in a conversation count | only named tools in `tools` are judged; the others reach the provider | [Tool governance](../explanation/what-talon-does-to-your-request.md#step-8-tool-governance) |
| 400 for a request that repeats a field rules read, or writes it in another letter case (`messages`, `content`, `tools` and others) | the last one is checked and the whole body is sent | [Extract model and text](../explanation/what-talon-does-to-your-request.md#step-4-extract-model-and-text) |
| 400 with a record for `messages` that is not a list of objects | sent without a scan (OpenAI format); 400 without a record (Anthropic format) | [Extract model and text](../explanation/what-talon-does-to-your-request.md#step-4-extract-model-and-text) |
| The gateway counts a Bedrock inference profile of another geography than `eu.` as processed there, for `eu_strict`, egress rules and the record | only the `region` of the provider entry counts | [Providers](configuration-gateway.md#providers) |
| Only chat completions and `/v1/messages` read or fill the experimental semantic cache | every endpoint does, and can get an answer in the form of a chat completion | [CHANGELOG, Unreleased](../../CHANGELOG.md) |

## Operations Console read contract

The routes are the same. Three response shapes and one status differ:

| On `main` | In v1.18.5 |
|---|---|
| `costs` returns `period` (the period report) with `period`, `dimension`, `currency`, `view` and `sessions` | `costs` returns `report` (the fixed-window report) with `breakdown` and `scope=all_tenants` |
| `sessions/{id}` adds `period`, `owner` and `in_period` | none of these fields |
| `use-cases/{name}` no longer carries `costs` | the detail carries `costs`, the fixed-window report |
| `statuses.items[].code` can be `awaiting_traffic` (*Policy active · Awaiting traffic*, `next.code` `send_check_request`) after a loaded policy change; a pending gateway config, a rejected change and a stopped runtime each get their own step. A gateway config saved and not loaded reads `needs_attention` with `restart_runtime` also when the newest request matches the files, or when none was sent. `talon agents show` prints the same ([after a policy change](../guides/operate-ai-use-cases.md#after-a-policy-change)) | a differing record reads `needs_attention` with `send_new_request` in all of these; a pending gateway config with a matching record reads `working` |

`main` reports contract version `2`, v1.18.5 reports `1`. Described in the [console read contract](console-read-contract.md).

## Evidence specification

| On `main` | In v1.18.5 |
|---|---|
| records follow spec 1.16: 1.13 adds pricing provenance and `pricing_activation`, 1.14 adds `consumer` and `session_association`, 1.15 adds the cache retention fields and two pricing-basis values, 1.16 adds `context_mounts` | records follow spec 1.12 |

Verification works in one direction only:

- **Newer verifier, older records: yes.** A `main` build verifies records written by v1.18.5 and earlier: a field a record does not carry adds no bytes to its canonical form. Tested from source on every pull request: `TestE2E_UpgradeFromPreviousStable` upgrades an installation written by the preceding stable release and verifies its records, and `TestPricingProvenance_SignedAndLegacyRecordsVerify`, `TestConsumer_SignedAndLegacyRecordsVerify` and `TestCacheFacts_SignedAndLegacyRecordsVerify` verify records written without the 1.13–1.15 fields.
- **Older verifier, newer records: no.** v1.18.5 verifies a record by re-serializing it with its own field set, so it rejects a record that carries a 1.13 or later field, although the record is intact. On `main` every gateway cost record carries `pricing_digest`. Verify records written by `main` with a `main` build, and keep a downgrade to restoring the pre-upgrade backup. Described in the [evidence integrity specification](evidence-integrity-spec.md#8-changelog); the 1.12 specification is [the v1.18.5 copy](https://github.com/dativo-io/talon/blob/v1.18.5/docs/reference/evidence-integrity-spec.md).

## Installation

| On `main` | In v1.18.5 | Described in |
|---|---|---|
| `talon agents`, `talon agents show`, `talon audit list\|show\|verify\|export` and `talon secrets list` open the stores read-only: they create no data directory, store, vault or `-wal`/`-shm` file and migrate nothing; without a store they print `no data yet`. `talon agents` works right after `talon init --gateway` | `talon agents` fails before the first `talon serve` and otherwise creates session tables and migrates an older store; the `audit` commands and `talon secrets list` create the data directory and an empty store or vault | [Working with AI coding agents](../guides/working-with-ai-coding-agents.md#2-inspect-before-changing-anything) |
| `talon init --pack` and `--scaffold` refuse the flags they cannot apply: `--provider`, `--region`, `--data-sovereignty`, `--features`, `--agent-output`, `--infra-output`, `--dry-run` | the flags are ignored, and `--dry-run` writes the files | [How the files are created](configuration-installation.md#how-the-files-are-created-talon-init) |

## Fleet quickstart

| On `main` | In v1.18.5 | Described in |
|---|---|---|
| The fleet quickstart's step 6 is a check: a failing `talon agents` or `talon agents show --effective` fails the run with its error, and the effective `pii_action` and `allowed_models` of `document-processing` are checked | step 6 discards both commands' errors and exit status; the run passes without them | [Quick Start, step 6](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker) |

## Configuration

`principals_file` is the only new key in `talon.config.yaml`. The agent policy schema (`agent.talon.yaml`) and the gateway configuration are unchanged. The pricing file gains `revision`, `cache_write_extended_per_1m` and `highest_prompt_tier`, which v1.18.5 ignores. Configuration that is accepted but has no effect is the same in both: see [LIMITATIONS](../../LIMITATIONS.md#3-tool-governance-boundary) and the [configuration reference](configuration.md). On `main`, `talon validate`, `talon doctor` and `talon serve` warn when a file sets `tool_policies`, `tool_governance`, `copaw`, `gateway.response_scanning` or `gateway.network_interception`, and `talon run` and `talon plan execute` warn for the agent keys of the policy they run under; v1.18.5 accepts them silently.

`gateway.listen_prefix` accepts only `/v1/proxy` on `main` (an omitted key and `/v1/proxy/` load); any other value is refused at load. v1.18.5 loads any value, and every gateway request then fails unless it is `/v1/proxy`.

The request PII scan on `main` reads every text in the fields of a prompt, whatever block holds it: a document sent as text, its title, a search result, a value split between two text parts. On the OpenAI format it also reads lists of texts in `input`, `prompt`, `suffix`, `system`, `prediction` and `documents` (embeddings, completions, moderations). A request without any of these fields, such as a rerank request, is scanned whole. Text sent as token numbers is refused under `block` and `redact`. v1.18.5 sends all of them unscanned, whatever `pii_action` says. See [Extract model and text](../explanation/what-talon-does-to-your-request.md#step-4-extract-model-and-text).

## Keeping this page current

Add a row when a change to `main` alters behaviour that a published release has. At each release, remove the rows the release ships and change "v1.18.5" to the new release; [the documentation authoring contract](../contributor/documentation.md#4-versions-and-releases) describes the label.
