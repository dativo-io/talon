# Configuration reference

**Credential handling:** For provider examples, use the environment variable named by the provider configuration (for example `OPENAI_API_KEY`). Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](../guides/add-talon-to-existing-app.md).

Talon uses **two configuration files** with distinct owners: governance policy per AI use case, and infrastructure for the installation.

## Two configuration files

| | `agent.talon.yaml` | `talon.config.yaml` |
|---|---|---|
| **Purpose** | Agent policy — what the agent is allowed to do | Infrastructure config — how Talon runs |
| **Owner** | AI governance / compliance team | DevOps / platform team |
| **Contains** | Agent identity (name, tenant, vault-bound traffic key), capabilities (allowed tools, forbidden patterns), memory governance, triggers (cron + webhooks), secrets ACL, attachment handling, compliance framework declarations, cost limits, audit settings | LLM provider connections (endpoint, key env var, region, timeout), gateway settings (providers, organization baseline policy, rate limits), data directory, secrets encryption key, evidence storage path, observability |
| **Schema** | `schemas/agent.talon.schema.json` | `schemas/talon.config.schema.json` |
| **Created by** | `talon init` (wizard or `--scaffold` / `--pack`) | `talon init` (wizard, `--scaffold`, `--pack` or `--gateway`) |
| **Loaded by** | `policy.LoadPolicy()` | `config.Load()` (Viper) + `gateway.LoadGatewayConfig()` |
| **CLI override** | `--policy <path>` | `--config <path>`, `--gateway-config <path>` |

**Rule of thumb:** if a change affects *what an agent may do*, edit `agent.talon.yaml`. If it affects *where traffic goes or how the platform is wired*, edit `talon.config.yaml`.

**Validation:** `talon validate` checks agent policy; `talon doctor` checks infrastructure config (cache, evidence path, gateway and more). On `main`, both name configured models [without a price](provider-registry.md#a-model-without-a-price). How the files are created: [`talon init`](configuration-installation.md#how-the-files-are-created-talon-init).

## Where each key is documented

| Keys | Page |
|---|---|
| `agent`, `capabilities`, `policies`, `memory`, `audit`, `compliance`, `triggers`, `actions`, `tool_policies`, `secrets`, `attachment_handling`, `metadata` | [Agent policy](configuration-agent.md) |
| `gateway.*`: providers, organization policy, rate limits, timeouts, egress, fallback, response PII, OpenShell, removed keys | [Gateway](configuration-gateway.md) |
| `agents_dir`, `default_policy`, `principals_file`, `agents_reload_interval`, `orphan_retention_days`; `talon agents add`, `enable`, `disable` | [Fleet membership, reload and registration](configuration-fleet.md) |
| `data_dir`, keys and `credentials_file`, `serve`, `llm`, `sovereignty`, `cache`, `scanner`, `compliance.controller`, logging, observability, environment variables | [Installation](configuration-installation.md) |

## Precedence

- **`talon.config.yaml`:** a set command-line flag wins over a `TALON_<KEY>` environment variable, which wins over the file; only top-level scalar keys have a variable ([environment variables](configuration-installation.md#environment-variables)).
- **Policy:** the organization policy in `gateway.organization_policy` is the baseline; each agent file is that agent's one override; provider entries add destination constraints. The contract is below.

## Identity resolution and effective policy

Every request to the proxy presents an agent key (`Authorization: Bearer <key>` or `x-api-key: <key>`). The gateway matches it against the identity registry in constant time; an unknown or missing key is rejected with `401 Invalid or missing agent key`. There is no source-IP identity and no anonymous fallback — the only non-key path is the explicit synthetic identity injected in-process by `talon serve --proxy-quickstart`.

```
presented key ──► known agent? ──yes──► agent identity ─► org baseline + agent override ─► effective policy
                        │ no
                        ▼
                     reject      (only exception: explicit quickstart synthetic identity)
```

The effective policy for one request is: **organization baseline (`organization_policy.defaults`) → the agent's one override → provider destination constraints**. Provider constraints (`allowed_models` / `blocked_models`, `forbidden_tools`, `tool_policy_action` on the provider entry) are hard constraints applied to the already-resolved policy — not a second override layer. The organization additionally declares its own hard constraints (`organization_policy.constraints`: `allowed_providers`, `allowed_models` / `blocked_models`, `allowed_tools`, `forbidden_tools`, budget ceilings, `max_data_tier`, `egress`) that bind every agent regardless of its override. One function (`ResolveEffectivePolicy`, `internal/gateway/effective.go`) computes this for enforcement, failover candidate checks, `talon costs`, and the `/v1/costs/budget` endpoint; nothing re-derives baseline + override independently. The agent-file fields of each override: [gateway policy overrides](configuration-agent.md#gateway-policy-overrides-one-agent-one-override).

Per-field contract (mirrors `internal/gateway/effective.go`; the code and this table are kept in sync):

| Field | Contract |
|---|---|
| `defaults.daily_cost` / `defaults.monthly_cost` | override replaces when > 0 |
| `defaults.session_cost` | override replaces when > 0 (#283) |
| `constraints.max_daily_cost` / `max_monthly_cost` / `max_session_cost` | org budget **ceilings**: enforced by their own Rego rules alongside the resolved per-agent cap; an override can never raise them; deny reasons name the organization (#287/#283); 0 = no ceiling |
| `defaults.pii_action` | monotonic: the baseline is a floor and the override applies only when **stricter** (`block` > `redact` > `warn` > `allow`); a weaker override is ignored |
| `defaults.response_pii_action` | baseline level: falls back to `defaults.pii_action`; override level: same monotonic tighten-only rule — and the override's **input** `pii_action` does **not** cascade to the response action. Streaming semantics per action: see [response PII actions](configuration-gateway.md#response-pii-actions-and-streaming) |
| allowed / blocked models | override replaces when non-empty; organization lists (`constraints.allowed_models` / `.blocked_models`) and provider lists are hard constraints the override never escapes |
| `constraints.allowed_providers` | agent list narrows within the organization hard constraint; empty = unrestricted at that level; a provider must pass **both** lists |
| `constraints.max_data_tier` | organization cap is a ceiling; the agent override applies only when **lower** (tighter) |
| `allowed_tools` | most-specific non-empty list wins; `constraints.allowed_tools` is a **hard** org allowlist checked in addition — a tool must pass both (#282). Since v1.18.6 a built-in tool without a name goes by its type, such as `web_search` or `mcp` ([every tool a request offers](../explanation/what-talon-does-to-your-request.md#step-8-tool-governance)) |
| `constraints.forbidden_tools` | union of org ∪ provider ∪ override, glob patterns (`*`, `delete_*`; a malformed glob or a pattern containing a comma or a control character is a load error); for **catalogued actions** the organization entries are the company DENY no use case can lift (#425) |
| `constraints.action_approvals` | company approval requirements for catalogued actions (`rules.<id>.actions` + `approver_groups`; `argument_rules.<id>` — `actions`, `argument`, `type`, `operator`, `value`, `effect`, `approver_groups`: typed conditions on one argument that require approval or deny, which a use case can add to but never lift, #205, see [Action Gateway](action-gateway.md#argument-rules-205)), compiled with each use case's `policies.approvals.rules` into one effective action policy; a use case may add rules but a rule matching a company-governed action must name the same approver groups (#425); group names follow the approver store's grammar (`[a-z0-9][a-z0-9_-]{0,63}`). Not a gateway-traffic control: it governs the Action Gateway on both serving modes |
| `defaults.tool_policy_action` | operator layers merge most-specific (provider > org default); the agent layer is monotonic — an agent can tighten `filter` → `block` but never loosen `block` → `filter` (#287) |
| `defaults.attachment_policy` | baseline only (#266) |
| `constraints.egress` | logical intersection: the organization egress and the agent egress are both evaluated and a destination must pass **both** — the agent narrows within the org boundary, never widens or replaces it |
| `constraints.egress.max_provider_retention_days` | the lower of the organization's and the agent's limit is in force; an agent can lower the limit, never raise it ([provider retention limit](#provider-retention-limit); on `main` only) |

## Provider retention limit

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

A use case can be held to provider accounts that keep request data no longer than a number of days. The period of an account is **what you declare** for its provider entry. Talon does not read a provider's settings, cannot verify a retention practice or a zero-data-retention agreement, and infers nothing from a vendor, a model or an API family.

| Key | File | Contract |
|---|---|---|
| `gateway.providers.<name>.provider_retention_days` | `talon.config.yaml` | Whole number of days, `0` or more, default unset. How long the provider account behind this entry keeps the data of a request, as you declare it. Unset declares nothing, which is not `0`. Two entries of one vendor, each with its own `secret_name`, declare separately |
| `gateway.organization_policy.constraints.egress.max_provider_retention_days` | `talon.config.yaml` | Whole number of days, `0` or more, default unset: no company limit. Binds every use case |
| `policies.egress.max_provider_retention_days` | `agent.talon.yaml` | Whole number of days, `0` or more, default unset: no limit of the use case's own |

- **Limit in force:** the lower of the two limits. Either can be set alone, with or without egress `rules`. With neither set, no entry is refused for its retention and no record carries the fact.
- **Decision:** an entry passes when its declared days are at most the limit. An entry that declares none never passes; under a limit of `0` only a declared `0` passes. The check is one more condition of the [egress decision](configuration-gateway.md#egress-rules-destination--data-classification): it applies to every data tier and under `default_action: allow`, and no provider list, region rule or `"*"` satisfies it.
- **Which entry:** the entry in the request URL, by its own declaration. Another entry of the same vendor is judged by its own. Every [fallback](configuration-gateway.md#provider-fallback-chains-error-driven-failover) candidate is judged before it is tried: a refused candidate is skipped with a signed record and no provider call. A request refused at its own entry is never moved to another one.
- **Not a routing rule:** one limit for every data tier, and Talon never chooses an entry by what a request contains. To keep requests with detected personal data on one account while others use another, name that account in the [tier rules](configuration-gateway.md#egress-rules-destination--data-classification): at any other entry such a request is refused `egress_tier_destination_disallowed` and not sent on, also on failover; the application addresses the permitted entry itself. Personal data the scanner does not detect is tier `public` ([recipe](../guides/policy-cookbook.md#keep-a-use-case-on-zero-retention-provider-accounts)).
- **Refusal:** `403` with [`egress_provider_retention_disallowed`](error-contract.md#contract-table), decided before the response cache, the provider credential and the provider are reached. The limit is judged in the request's policy evaluation, with the other egress rules; admission order is unchanged, so the request's estimate is held against the use case's spending caps (daily, monthly, session) before that judgement, as for any request. A refusal releases the holds: a refused destination is charged nothing and holds nothing once the request has completed. When a fallback candidate is refused, what an earlier attempt that may have reached its provider was charged stays accounted. The entry's model list (`GET …/v1/models`) is refused the same way.
- **Responses API `store`:** each entry's [`responses_store_mode`](configuration-gateway.md#providers) applies to what that entry is sent, the asked entry and every fallback candidate alike. A candidate gets its own mode on the governed request (redacted, tools filtered), never the `store` value another entry's mode wrote, and `responses_store_overridden` is on the record of the attempt whose entry reversed the client's value: a failed attempt's own record, or the request's record for the entry that answered. A declaration is your statement about the account, not an instruction to Talon: under `preserve`, an entry declared at `0` is sent the `store: true` a client wrote.
- **Evidence:** `egress_decision.retention` in the signed record: the declared days, the limit, the layer that set it and the outcome ([evidence specification](evidence-integrity-spec.md#8-changelog)).
- **Values that fail load:** a negative number, a fraction, text, an empty value; and `provider_retention_days: 0` on an entry whose [`responses_store_mode`](configuration-gateway.md#providers) is `force_if_absent` or `force_true`, which makes the provider store responses. Both are checked on an entry with `enabled: false` too; such an entry stays exempt from what only a request needs (address, key, auth mode).
- **Native runs** (`talon run`, the run API, triggers) are refused under any limit: only an entry of `gateway.providers` can carry a declaration. `talon validate` says so for the use case.
- **OpenShell delegated path:** the entry bound to the destination host is judged. A host that two entries share is refused `destination_not_governed`, as without a limit.
- **Diagnostics:** `talon validate` warns about a use case whose limit leaves it no provider entry, and `talon doctor` fails for it (`gateway_retention`). Doctor also asks for a provider key (`gateway_secrets_<provider>`) only on behalf of the use cases the limit lets reach that entry: a key kept from a use case that the limit refuses there passes, and one kept from a use case the limit allows fails. A use case whose provider lists (`allowed_providers` of the company and its own) have no enabled entry in common is not the limit's finding: the limit refuses nothing of it, and doctor's passing line names it and does not count it among the use cases that can use an entry. The Configuration page of the Operations Console shows the declarations, the limits and that use case.
- **Taking effect:** a limit in an agent file from the next [re-scan](configuration-fleet.md#hot-vs-restart-required); the two keys of `talon.config.yaml` at restart.
- **Downgrade:** v1.18.6 and earlier refuse a file that sets any of the three keys. Remove them before going back.

A worked installation with two workspaces of one provider: [`examples/provider-retention`](../../examples/provider-retention/README.md).

## Moved sections

Sections of earlier versions of this page, and where they are now.

| Former section | Now |
|---|---|
| <a id="how-the-files-are-created-talon-init"></a>How the files are created | [Installation](configuration-installation.md#how-the-files-are-created-talon-init) |
| <a id="agenttalonyaml-agent-policy"></a>agent.talon.yaml (Agent Policy) | [Agent policy](configuration-agent.md) |
| <a id="agent-identity-and-key-binding"></a>Agent identity and key binding | [Agent policy](configuration-agent.md#agent-identity-and-key-binding) |
| <a id="triggers-cron-and-webhooks"></a>Triggers | [Agent policy](configuration-agent.md#triggers-cron-and-webhooks) |
| <a id="gateway-policy-overrides-one-agent-one-override"></a>Gateway policy overrides | [Agent policy](configuration-agent.md#gateway-policy-overrides-one-agent-one-override) |
| <a id="pii-recognizer-layers-and-validation"></a>PII recognizer layers | [Agent policy](configuration-agent.md#pii-recognizer-layers-and-validation) |
| <a id="audit-configuration"></a>Audit configuration | [Agent policy](configuration-agent.md#audit-configuration) |
| <a id="compliance-declarations-auditor-exports"></a>Compliance declarations | [Agent policy](configuration-agent.md#compliance-declarations-auditor-exports) |
| <a id="action-catalog-and-approvals-agenttalonyaml"></a>Action catalog and approvals | [Agent policy](configuration-agent.md#action-catalog-and-approvals) |
| <a id="talonconfigyaml-infrastructure-config"></a>talon.config.yaml (Infrastructure Config) | [Installation](configuration-installation.md) |
| <a id="environment-variables"></a>Environment variables | [Installation](configuration-installation.md#environment-variables) |
| <a id="crypto-keys"></a>Crypto keys | [Installation](configuration-installation.md#crypto-keys) |
| <a id="llm-block"></a>LLM block | [Installation](configuration-installation.md#llm-block) |
| <a id="sovereignty-block-data-residency--air-gap"></a>Sovereignty block | [Installation](configuration-installation.md#sovereignty-block-data-residency--air-gap) |
| <a id="cache-block"></a>Cache block | [Installation](configuration-installation.md#cache-block) |
| <a id="scanner-block-external-pii-engines"></a>Scanner block | [Installation](configuration-installation.md#scanner-block-external-pii-engines) |
| <a id="compliance-block-controller-identity"></a>Compliance block | [Installation](configuration-installation.md#compliance-block-controller-identity) |
| <a id="serve-block-listen-address-since-v118"></a>Serve block | [Installation](configuration-installation.md#serve-block-listen-address-since-v118) |
| <a id="observability"></a>Observability | [Installation](configuration-installation.md#observability) |
| <a id="gateway-block"></a>Gateway block | [Gateway](configuration-gateway.md#gateway-block); fleet membership, reload and `talon agents`: [Fleet](configuration-fleet.md) |
| <a id="egress-rules-destination--data-classification"></a>Egress rules | [Gateway](configuration-gateway.md#egress-rules-destination--data-classification) |
| <a id="provider-fallback-chains-error-driven-failover"></a>Provider fallback chains | [Gateway](configuration-gateway.md#provider-fallback-chains-error-driven-failover) |
| <a id="response-pii-actions-and-streaming"></a>Response PII actions and streaming | [Gateway](configuration-gateway.md#response-pii-actions-and-streaming) |
| <a id="openshell-delegated-boundary-gatewayopenshell"></a>OpenShell delegated boundary | [Gateway](configuration-gateway.md#openshell-delegated-boundary-gatewayopenshell) |
| <a id="gateway-metrics-api"></a>Gateway metrics API | [Gateway](configuration-gateway.md#gateway-metrics-api) |
| <a id="server-and-api"></a>Server and API | [Gateway](configuration-gateway.md#server-and-api) |
| <a id="tool-approval-remediation-hook"></a>Tool approval remediation hook | [Gateway](configuration-gateway.md#tool-approval-remediation-hook) |
