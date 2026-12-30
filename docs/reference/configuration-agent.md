# Configuration reference: agent policy (`agent.talon.yaml`)

One `agent.talon.yaml` defines one AI use case (`agent` in the CLI and configuration): its identity, its traffic key binding and its policy, which is the use case's one override on top of the organization policy. File layout, precedence and the override model: [Configuration reference](configuration.md). Copy-paste snippets: [Policy cookbook](../guides/policy-cookbook.md).

**Schema.** `schemas/agent.talon.schema.json` is a synced copy of the canonical schema embedded in the binary (`internal/policy/agent.talon.schema.json`), which `talon validate` and every loader enforce; a test guards that the two cannot drift. The schema requires `agent` (with `agent.name` and `agent.version`) and `policies`. Passing the schema is not enforcement: a section marked *accepted and not enforced* below validates and does nothing.

## Sections

| Section | Contents |
|---------|---------|
| `agent` | Identity: `name` (unique per installation), `tenant_id`, `key.secret_name` (vault-bound traffic key), description, version, model tier, `accept_client_metadata` ([below](#agent-identity-and-key-binding)) |
| `capabilities` | Allowed tools, forbidden tools, `tool_policy_action`, data sources, forbidden patterns |
| `policies` | Cost limits, session limits, rate limits, model routing (runner-side), gateway model lists (`models.allowed` / `models.blocked`), `allowed_providers`, `egress`, data classification (`redact_input`, `redact_output`, `block_on_pii`, `max_data_tier`), time restrictions, resource limits (`require_approval` for tool approval gates), `approvals` |
| `memory` | Governed self-improvement (categories, retention, dedup) ([below](#memory)) |
| `context` | `shared_mounts`: a list of `name`, `path`, `classification` (`tier_0`, `tier_1`, `tier_2`) and optional `description`. Native runs only (`talon run`, `talon serve` native routes and triggers); the gateway and governed MCP ignore it. Each run reads every mount (a file, or a directory's `.md`, `.txt`, `.yaml` and `.yml` files; a relative path resolves inside the agent's directory) and adds its content to the prompt. See [Context mounts](#context-mounts) |
| `copaw` | **Accepted and has no effect.** `skills` and `memory.forbidden_phrases` pass the schema and are read by no request path (gateway, governed MCP, native). `talon validate`, `talon doctor`, `talon serve`, `talon run` and `talon plan execute` warn when it is set; loading is unchanged |
| `tool_policies`, `tool_governance` | **Accepted and not enforced** on the gateway, governed MCP or native runs: `talon validate` passes them, but no request path applies the per-tool PII actions, timeouts or idempotency settings; row-count, dry-run and forbidden-value rules are evaluated only for graph `tool_call` events ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)). Do not rely on them as a control. `talon validate`, `talon doctor`, `talon serve`, `talon run` and `talon plan execute` warn once per use case that sets either key (or `copaw`); loading is unchanged |
| `triggers` | Cron schedules and webhooks. Native-only: refused when a gateway is served ([below](#triggers-cron-and-webhooks)) |
| `actions` | Governed consequential actions and their MCP sources ([below](#action-catalog-and-approvals)) |
| `secrets` | Allowed/forbidden secret names for this agent |
| `attachment_handling` | Prompt injection scanning, sandboxing mode. When the section is omitted, the runtime default is `mode: permissive` with content wrapping enabled; production templates set `strict` |
| `audit` | Log level, retention, prompt/response inclusion, data minimization ([below](#audit-configuration)) |
| `compliance` | Frameworks (GDPR, EU AI Act, ISO 27001, NIS2, DORA), data residency, risk level, declarations ([below](#compliance-declarations-auditor-exports)) |
| `metadata` | Department, owner, `team` (cost/evidence attribution), `tags` (telemetry classification) |

## Agent identity and key binding

**One `agent.talon.yaml` = one AI use case = one Talon traffic identity = one active vault-bound key.**

```yaml
agent:
  name: support-triage            # unique per installation
  tenant_id: acme                 # optional; omitted = "default"
  key:
    secret_name: support-triage-talon-key   # Talon vault reference — never a raw key
```

| Key | Type | Required | Default | Contract |
|---|---|---|---|---|
| `agent.name` | string | yes | — | The operational identity. Duplicate names, or two agents resolving to the same key, fail the identity-registry build with an error naming the files |
| `agent.tenant_id` | string | no | `"default"` | The tenant is always derived key → agent → `tenant_id`: the only tenant derivation, authoritative for gateway traffic **and** native runs. `talon run --tenant` errors when the flag conflicts with the file |
| `agent.key.secret_name` | vault secret name | gateway: yes; native-only: no | — | The vault secret holding the agent's one active traffic key. The schema accepts only a name, so a raw key cannot be inlined and the file is safe to commit. A missing binding for an agent loaded into the gateway is a startup error |
| `agent.enabled` | boolean | no | enabled | `false` denies new work; set by `talon agents enable\|disable` ([fleet](configuration-fleet.md#talon-agents-enabledisable-name-268)) |

Mint the key that clients of this agent present to the gateway:

```bash
SUPPORT_TRIAGE_TALON_KEY="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$SUPPORT_TRIAGE_TALON_KEY" | talon secrets set support-triage-talon-key
```

**Rotation:** write a new value to the same secret name (the stdin-based `talon secrets set support-triage-talon-key` above) and restart `talon serve`. A secret-only change is not digest-detected, so rotation needs a restart, or a change to the agent file's content, even with periodic reload running; an mtime-only `touch` is not a change. There is never a window with two active keys.

## Gateway policy overrides (one agent, one override)

The agent file is the agent's **one** override on top of `gateway.organization_policy`, in the file's own vocabulary. The organization-side contract per field is the [effective-policy table](configuration.md#identity-resolution-and-effective-policy).

| Agent-file field | Effective-policy semantic |
|---|---|
| `policies.cost_limits.daily` / `.monthly` | Replaces `organization_policy.defaults.daily_cost` / `.monthly_cost` when > 0; the org ceilings `constraints.max_daily_cost` / `.max_monthly_cost` are enforced in addition and can never be raised (#287). Enforcement: [budgets](#budget-enforcement) |
| `policies.session_limits.max_cost` | Replaces `organization_policy.defaults.session_cost` when > 0; the org ceiling `constraints.max_session_cost` is enforced in addition (#283). Native `talon run`: [budget enforcement](#budget-enforcement) |
| `policies.data_classification` input booleans | `block_on_pii` → block; `input_scan` + `redact_input` (or `redact_pii`) → redact; `input_scan` alone → scan only, no action override (the baseline applies) |
| `policies.data_classification` output booleans | Response action: `output_scan` + `block_on_pii` → block; `output_scan` + `redact_output` (or `redact_pii`) → redact; `output_scan` alone → scan only, no override |
| `policies.data_classification.max_data_tier` | Caps the data classification tier of a gateway request and, on `main`, of a [native run](#destination-rules-of-native-runs) when present; numbers or the aliases `public`, `internal`, `confidential` ([egress](configuration-gateway.md#egress-rules-destination--data-classification)) |
| `policies.models.allowed` / `.blocked` | Flat model lists; replace the baseline when non-empty. They bind gateway requests and, on `main`, [native runs](#destination-rules-of-native-runs). `model_routing` chooses the model of a native run; these lists say whether it may be used |
| `policies.allowed_providers` | Restricts which provider entries this agent may reach (empty = all): gateway requests and, on `main`, [native runs](#destination-rules-of-native-runs) |
| `policies.egress` | A destination must pass **both** the organization's egress block and this one. Gateway requests and, on `main`, [native runs](#destination-rules-of-native-runs) and `max_provider_retention_days` ([retention limit](configuration.md#provider-retention-limit)) |
| `capabilities.allowed_tools` | Most-specific non-empty list wins; a tool must also pass the org hard allowlist `constraints.allowed_tools` when set (#282). Since v1.18.6, list a built-in tool without a name by its type, such as `web_search` or `mcp` ([every tool a request offers](../explanation/what-talon-does-to-your-request.md#step-8-tool-governance)) |
| `capabilities.forbidden_tools` | Unioned with the org and provider lists for gateway tools; also the use case's DENY for its **catalogued actions** (#425). Glob patterns (`*`, `delete_*`, case-insensitive); a malformed glob or a pattern containing a comma or a control character is a load error |
| `capabilities.tool_policy_action` | `filter` or `block`; an agent can tighten `filter` → `block` but never loosen `block` → `filter` (#287) |
| `metadata.team` | Attributes spend and evidence to a team (`talon costs --by-team`) |
| `metadata.tags` | Telemetry classification (e.g. `copaw` drives OTel views and `/v1/copaw/*` stats) |

PII actions are **monotonic**: the organization baseline is a floor, and an override applies only when *stricter* (`block` > `redact` > `warn` > `allow`). Nothing an agent file says, including bare scan flags, weakens the org floor.

### Budget enforcement

- **LLM gateway:** caps are enforced before dispatch on the pre-request estimate; in-flight estimates count against the cap until settled (concurrency-safe). When the cap's state (or, for the session cap, the session store) cannot be read, the request is denied `budget_unavailable` (fail-closed). A provider or model absent from `pricing/models.yaml` is denied `pricing_unavailable`; `models: {}` declares a self-hosted provider zero-cost and `inherit:` prices an aliased endpoint as a catalog entry ([error contract](error-contract.md), [provider registry](provider-registry.md#cost-estimation)).

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

**Native `talon run`** checks the daily and monthly caps against the use case's own settled spend, without the gateway's in-flight ledger, so concurrent runs can each be admitted past a cap ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)). Deny reasons and the `budget_alert_webhook` payload (which names the use case in `agent_id`) quote the use case's figures. `policies.session_limits.max_cost` binds native runs too: the total of the session the run joins (0 for a new session, and for a client-asserted session ID, which is not joined) plus the run's estimate must fit, or the run is denied before dispatch (`Request would exceed session budget: …`). The organization's session default and ceiling apply on the LLM gateway only. When a cap binds and the spend or session total it is checked against cannot be read, the run is denied before dispatch with the reason `budget_unavailable: …`; when `requests_per_minute` or `per_agent_requests_per_minute` is set and the request count cannot be read, with `store_unavailable: …`. While any cap applies, a model without a price is refused with `pricing_unavailable: …`, or left out of a `fallback_chain`, because no cap can count its cost ([a model without a price](provider-registry.md#a-model-without-a-price)). In all three cases the provider is not called and the denial is signed. The HTTP API answers 403 `policy_denied` with that reason. A failed read no configured limit depends on is logged (`native_admission_state_unreadable`) and the run proceeds.

**Output limit of a native run.** **Unreleased:** on `main`, not in v1.18.6 or earlier. A run asks for at most 2,000 output tokens and waits one minute for them. A model that can think before it answers ([by its name](configuration-installation.md#providers-of-native-runs)) gets 6,000 tokens more for that, and three minutes. The pre-run estimate assumes 300 output tokens, so a run can cost more than the estimate its caps were checked with. An answer that reached the limit, or that the provider withheld, is returned and marked: `finish_reason` is `length` or `content_filter` in the HTTP API, and `talon run` prints a line. The semantic cache does not store it.

**Cheaper model near the daily cap:** `policies.cost_limits.degradation` (`enabled`, `threshold_percent`, `fallback_model`) moves native runs to `fallback_model` once the day's spend reaches that share of `daily`. With a [sovereignty mode](configuration-installation.md#sovereignty-block-data-residency--air-gap) set, the fallback must pass the routing policy that the tier's own models pass, so tier 2 data stays with a local provider, and under `eu_strict` a Bedrock profile of another geography than `eu.` is not used: a run whose fallback is refused keeps its primary, and its record lists the refusal under the rejected candidates. v1.18.5 and earlier do not check the fallback. Without a sovereignty mode no routing policy applies, and the fallback replaces the primary of every tier, `tier_2` included.

Error-driven failover for agent runs (`policies.model_routing.<tier>.fallback_chain`): [provider fallback chains](configuration-gateway.md#provider-fallback-chains-error-driven-failover).

## Destination rules of native runs

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

A native run (`talon run`, `POST /v1/agents/run`, a trigger, an approved plan, `talon run --policy <file>`) is held to the provider, model, egress and data tier rules that a gateway request of the same use case is held to. In v1.18.6 and earlier these rules bind gateway requests only, and a native run reaches every model its `model_routing` names.

| Rule | Company: `gateway.organization_policy.constraints` in `talon.config.yaml` | Use case: `policies` in the agent file |
|---|---|---|
| Provider entries | `allowed_providers` | `allowed_providers` |
| Models | `allowed_models`, `blocked_models` | `models.allowed`, `models.blocked` |
| Data tier × destination | [`egress`](configuration-gateway.md#egress-rules-destination--data-classification) | `egress` |
| Data tier cap | `max_data_tier` | `data_classification.max_data_tier` |

The model lists of the provider entry itself (`gateway.providers.<name>.allowed_models` / `.blocked_models`) bind too. A destination must pass every list and both `egress` blocks; a [retention limit](configuration.md#provider-retention-limit) refuses every run. Data above a `max_data_tier` has no destination: the run is refused with `data_tier_exceeded`, which names the layer whose cap it exceeds. A configuration that sets none of these behaves as before.

- **What chooses the model.** `policies.model_routing` and the [sovereignty mode](configuration-installation.md#sovereignty-block-data-residency--air-gap) choose the model of a native run, and an application chooses the model of a gateway request. The rules say whether that destination may be used. Talon does not move a refused run to another model.
- **What is judged.** The destination the routing selects, each model of the tier's `fallback_chain` before it is tried, and `cost_limits.degradation.fallback_model` before it replaces the tier's model. A refused first choice ends the run: its fallback is not tried in its place. After a provider failure, a refused fallback is skipped without a call (`failover.skipped_candidates`, filter `destination_policy` or the provider list that refused it). A refused budget fallback leaves the run on the tier's own model while that model passes every rule and cap.
- **Which provider entry.** A rule names a provider entry by its configured name. A native run's entry is the `llm.providers.<name>` it calls, or, without `llm.providers`, the provider's type (`openai`, `anthropic`, `bedrock`, `ollama`). `gateway.providers.<same name>` supplies its model lists and, when the native entry sends to that entry's address, its `region`. Only the name binds the two sections: never the model, the vendor or the API family. The address is the one the native provider sends to: its `base_url`, else its default, an Azure resource or a Vertex project and location. It is the gateway entry's when scheme, host and port are equal and its path starts with that `base_url`'s path. Another address, or one Talon cannot read (Amazon Bedrock, which the AWS SDK addresses), keeps the provider's own region and is refused wherever a provider or region rule applies to the tier (`provider_not_allowed`, naming both addresses): give the two entries different names or the same address.
- **Which region, without such a gateway entry.** The region is a fact about an address, not about a vendor. `openai`, `anthropic`, `mistral`, `cohere` and `qwen` have their vendor's registry region only at the vendor's own address; with a `base_url` of their own (a proxy, a regional endpoint, another deployment) the region is `unknown`, which satisfies no `allowed_regions` rule and is what the signed record states. To send a region-bound tier there, add a `gateway.providers` entry of the same name and address with its `region`. `ollama` is `LOCAL` wherever it listens. `azure-openai`, `vertex`, `bedrock` and `generic-openai` state the region or `jurisdiction` of their own settings.
- **Tier.** The tier the input scan finds in the prompt, attachments and [context mounts](#context-mounts), before redaction. Tier 0, the lowest, means that the scanner found nothing: it does not show that the text holds no personal data ([detector limits](../../LIMITATIONS.md#the-built-in-detector-is-pattern-based-undetected-data-passes)).
- **Refusal.** No provider is called and nothing is charged. `talon run` prints `✗ Policy check: DENIED` and the reason; the run API answers `403` with `policy_denied` and the reason in `message`. The reason starts with the machine code a gateway request gets (`model_not_allowed`, `provider_not_allowed`, `egress_tier_destination_disallowed`, `egress_destination_disallowed`, `egress_provider_retention_disallowed`: [error contract](error-contract.md#contract-table)). The signed record carries the reason, names the refused destination as the last entry of `routing_decision.rejected_candidates` and, when an egress rule decided, the tier, layer and rule in `egress_decision`. A run that is sent records `egress_decision` for the destination that answered; its `data_flow` and failover records name the same entry and region, and `routing_decision` keeps the provider type, which prices are keyed by. A refusal neither counts toward the use case's circuit breaker nor closes a half-open one. `block_on_pii` is checked first and keeps its own reason.
- **Where the company rules are read.** `talon serve --gateway` reads them from the gateway configuration it serves (`--gateway-config`, default `./talon.config.yaml`). `talon serve` without the gateway, `talon run` and `talon plan execute` read them from the first of: the file `TALON_GATEWAY_CONFIG` names; `--gateway-config`, when it is passed to `talon serve`; the operator config the command read (`--config`, `./talon.config.yaml` or `~/.talon/talon.config.yaml`); `./talon.config.yaml`. The working directory does not decide: a run started elsewhere with `--config`, or with the operator config in `~/.talon`, is held to the rules of that file. `talon serve` reads them once at startup, so a change needs a restart; `talon run` and `talon plan execute` read them on each invocation. A file that is present and does not load stops the command; without a file there is no company rule. The use case's own rules follow its agent file and a reload.

**Check without a call.** `talon run --dry-run "<prompt>"` makes the selection and the decision of a run and calls no provider:

| Output | Meaning |
|---|---|
| `✓ Policy check: ALLOWED (dry run, no LLM call)`, then `Destination: <entry> / <model> (input tier N)` | A run of this prompt is sent there |
| `✗ Policy check: DENIED`, then the reason | A run is refused: by a rule above, a spending cap, a missing price or the sovereignty routing |
| `? Policy check: UNRESOLVED (dry run, no LLM call)`, then `Not resolved: …` | Talon could not establish the destination, for example because no configured provider serves the model, with or without a sovereignty mode. The check neither passed nor failed |

Each answer ends with the file the company rules came from, `Company rules: read from <file>`, or with `Company rules: none, no file at <path>`. A dry run does not read stored memory, which a run adds to the prompt and which can raise the tier; with memory active the output says `Not checked: stored memory`. Over the run API (`"dry_run": true`) the answer gains a `dry_run` object (`provider`, `model`, `input_tier`, `degraded`, `memory_not_read`), and an unresolved destination is `409 conflict`. In v1.18.6 and earlier a dry run stops before the model is selected and reports `ALLOWED` for a prompt whose run is refused there.

`talon validate` and `talon init` warn, per use case, about each data tier that no native run can be sent for, and name the setting to change. The warning does not fail validation: a rule that keeps a tier from every destination can be intended.

Before an upgrade from v1.18.6 or earlier: [check what the rules do to native runs](../guides/policy-cookbook.md#check-what-destination-rules-do-to-native-runs).

## PII recognizer layers and validation

Recognizer precedence is **built-in < global < per-agent**: built-in recognizers ship in Talon's default patterns; global ones come from a process-level pattern file (when configured); per-agent ones from `policies.data_classification.custom_recognizers`.

Validation is fail-fast in `talon validate` and at startup:

- Duplicate recognizer names within one layer fail validation.
- Cross-layer overrides are allowed and deterministic (later layer wins).
- Invalid regex patterns fail validation.
- Pattern scores must be in `[0,1]`.
- Unsupported fields in recognizer YAML/custom recognizer objects fail validation.
- Unknown `supported_entity` values fail for built-in recognizers; custom entity names are allowed for the global and per-agent layers.

## Audit configuration

| Key | Type | Default | Purpose |
|-----|------|---------|---------|
| `audit.log_level` | `string` | `"detailed"` | Evidence detail: `minimal`, `detailed`, or `full`. |
| `audit.retention_days` | `int` | `2555` | Days after its last update that a **session row** of this agent (with its stage counts) is deleted by `talon serve`'s daily sweep. It does **not** apply to evidence: Talon never deletes signed evidence records ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)). |
| `audit.include_prompts` | `bool` | `false` | Persist prompt text in the prompt version store and step evidence summaries. |
| `audit.include_responses` | `bool` | `false` | Persist LLM response text in step evidence summaries. |
| `audit.include_original_prompts` | `bool` | `false` | When `true` **and** input redaction is active (`redact_input: true`), also persist the original pre-redaction prompt. The default supports GDPR Art. 5(1)(c) data minimization; enable only for forensic/legal-hold cases ([ADR-002](../contributor/adr/ADR-002-prompt-storage-data-minimization.md)). |

Each omitted field takes its default, whether or not the file declares an `audit` section. In v1.18.3 and earlier the defaults applied only without the section: a declared section without `retention_days` left it 0, the daily sweep skipped the use case and kept its session rows without limit. On those releases, set `retention_days` whenever the section is present.

The 90-day `orphan_retention_days` floor ([fleet](configuration-fleet.md#removed-agent-data-lifecycle-orphan_retention_days)) covers only use cases that have left the catalog ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)).

**Removed in #442:** `audit.observation_only` and `tool_policies.*.schema_validation`. A policy denial is always enforced for native runs and tool argument schemas are always validated when a tool declares one; a file that still sets either key fails at load with the key name. To check a policy without live traffic use `talon validate` (agent policy) and `talon run --dry-run` (native policy evaluation, no provider call).

## Memory

Full reference: [Memory governance](../MEMORY_GOVERNANCE.md).

| Key | Purpose |
|-----|---------|
| `memory.enabled` | Turn memory on or off. Omitting the whole `memory` section disables memory. |
| `memory.mode` | `active` (persist + inject), `shadow` (log only, no persist), or `disabled`. Defaults to `active` when memory is enabled and `mode` is omitted. |
| `memory.allowed_categories` | Categories the agent may write (e.g. `domain_knowledge`, `factual_corrections`, `user_preferences`, `procedure_improvements`). |
| `memory.prompt_categories` | Categories to inject into prompts (empty = all allowed). |
| `memory.max_prompt_tokens` | Cap on memory tokens injected. With a run prompt, retrieval is relevance-scored; otherwise timestamp-ordered. Injected order is by trust (highest first). |
| `memory.governance.dedup_window_minutes` | When > 0, the same input within the window does not create a new entry. 0 = disabled. |

## Context mounts

A native run reads and PII-scans its `context.shared_mounts` before any decision. A mount's tier is the highest of its `classification`, its `<classified:tier_N>` tags and the PII found in it. That tier and PII count for `block_on_pii`, input redaction, the policy decision, plan review and routing.

- `<private>` sections reach the provider, routed by that tier, and are left out of prompt versions, step summaries and memory. A run with private mount text skips the semantic cache. Verbatim repeats of private text in stored step output, error and memory text become `[private]`; the caller's response is unchanged.
- A mount that cannot be read or scanned, or whose `<private>` tags do not pair up (unclosed or nested), refuses the run with `context_mount_unavailable` and a signed record naming the mount.
- **Unreleased:** on `main`, not in v1.18.6 or earlier. Records list the mounts in `context_mounts` ([evidence spec 1.16](evidence-integrity-spec.md#8-changelog)): name, tier, PII types and the number of private sections, never mount text. In v1.18.6 the refusal record names the mount in its reason only.
- A plan approved under plan review reads its mounts again when it is dispatched.

In v1.18.4 and earlier, mounts are read after those decisions and not scanned for PII, stored prompt versions and the step's prompt excerpt can include `<private>` content, and a mount that cannot be read is skipped with a warning.

## Compliance declarations (auditor exports)

The optional `compliance.declarations` block holds per-agent **declared facts** for auditor exports (`talon compliance ropa`, `talon compliance annex-iv`): statements that cannot be derived from runtime evidence, such as why data is processed, how long it is retained and what the system is for. Runtime facts (PII observed, destinations, decisions) always come from the signed evidence store. Missing declarations render as flagged placeholders, never failures.

```yaml
compliance:
  frameworks: [gdpr, eu-ai-act]
  data_residency: eu
  declarations:
    processing:                      # GDPR Art. 30(1) processing-record facts
      purposes: ["customer support triage"]
      data_subject_categories: ["customers"]
      personal_data_categories: ["contact details"]
      retention_period: "90 days"
      safeguards: "access restricted to support team"
      legal_basis: "contract"
    system:                          # EU AI Act Annex IV facts
      system_description: "LLM assistant for support ticket triage"
      intended_purpose: "Summarize and route inbound support tickets"
      oversight_description: "Support lead reviews flagged tickets daily"
```

Fill these in with your DPO. The exports are supporting records for GDPR Art. 30 and EU AI Act Annex IV review, not a completed legal filing. The org-level controller identity lives in `talon.config.yaml` ([compliance block](configuration-installation.md#compliance-block-controller-identity)). Clearing flagged sections: [RoPA declarations](../guides/ropa-declarations.md).

**`compliance.data_residency` is a declaration, not an enforcement setting:** it is stamped into evidence and used by auditor exports. With `data_residency: eu` but `data_sovereignty_mode: eu_preferred` or `global`, non-EU providers remain reachable and `talon compliance ropa` adds a `consistency:` warning when non-EU destinations appear in the data-flow evidence. To make enforcement match, set `data_sovereignty_mode: eu_strict` ([sovereignty](configuration-installation.md#sovereignty-block-data-residency--air-gap)) and configure an EU or local provider.

## Triggers (cron and webhooks)

```yaml
triggers:
  schedule:
    - cron: "0 9 * * 1-5"
      prompt: "Summarize yesterday's open tickets"
  webhooks:
    - name: support-incoming             # POST /v1/triggers/support-incoming
      source: zendesk                    # descriptive metadata only
      secret_name: support-incoming-webhook   # vault reference — never the value
      prompt_template: "Summarize this ticket and suggest a reply: {{.payload.description}}"
```

**`triggers.webhooks[].secret_name`** (required, #479) names a vault entry whose value the sender presents as `Authorization: Bearer <value>`. Generate a random value, keep it in the intended secret manager and store it with `talon secrets set` on stdin.

- The value must be at least 32 bytes, or serve refuses to start: the route has no per-webhook rate limit, so length is what makes online guessing infeasible. Never use a chosen password.
- No other credential opens a webhook: agent keys and the admin key get `401 unauthorized`. A denied request is never parsed, never runs and writes no evidence.
- The body is read whole, bounded at 512 KiB, and must be exactly one JSON value (trailing data is `400`).
- Zendesk ("Bearer token" webhook authentication) and Freshdesk (custom `Authorization` header) can send this directly; senders that only sign the body (GitHub, Slack) are not supported ([authentication matrix](authentication-and-key-scopes.md)).

Rules:

- **Native-only execution.** A trigger run goes through the native runner under the agent's own policy, without `gateway.organization_policy`, provider constraints or the effective policy. One exception on `main`: the company's `allowed_providers`, `allowed_models` / `blocked_models` and `egress` constraints and the provider entry's model lists bind it ([destination rules of native runs](#destination-rules-of-native-runs)). `talon serve --gateway` (and `--proxy-quickstart`) refuse to start while any discovered agent declares a schedule or webhook, and a reload that introduces one is rejected (last-known-good keeps serving). Run trigger-driven agents in a native-only serve; applying the organization baseline to trigger runs is a follow-up to #479.
- **`require_approval` is refused.** Talon has no queue for held trigger events (earlier versions answered `202 pending_approval` and dropped the event). Gate side effects with the Action Gateway approval policy instead.
- **Where the rules run.** `talon serve` applies them at startup and on every reload, and resolves every webhook secret from the vault (a missing secret is a startup error naming the `talon secrets set` command). `talon validate` applies the definition rules always, and the gateway rule when it finds an enabled gateway config (`TALON_GATEWAY_CONFIG`, default `talon.config.yaml`). `talon doctor` reports `triggers_serveable` for the fleet, applying the gateway rule exactly when checking a gateway config. Neither offline command reads the vault.
- **Rotation is a restart.** The secret is resolved once at registration, like every trigger definition (#297): `talon secrets set <name>` (new value on stdin), then restart.

## Action catalog and approvals

Governed consequential actions (#458/#427) are declared per AI use case. Full contract, discovery rules and endpoints: [Action Gateway](action-gateway.md).

| Key | Contract |
|---|---|
| `actions.definitions.<name>` | The canonical name is the only callable identity. Explicit: JSON Schema input, reviewer projection, http destination. Discovered: `source` + `upstream_name` (default: the canonical name) + reviewer projection (`review.fields`, `review.non_material`). `read_only: true` (MCP-sourced only) is a trusted overlay: no business side effect, so an allowed call on `POST /mcp` executes in one step (#431); policy still decides |
| `actions.sources.<id>` | Trusted MCP source: `type: mcp`; `url` (https, or http for loopback; redirects never followed); `auth.secret_name` (vault entry; `header` / `scheme` optional, default `Authorization` / `Bearer`; the header may not be a protocol-owned name: `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`, `Content-Type`, `Accept`); `timeout` (discovery deadline, default `15s`, max `2m`) |
| `policies.approvals` | `expires_after`; `rules` with `actions` and `approver_groups`; `argument_rules`: a typed condition on one top-level argument (`integer`, `decimal`, `string`, `boolean`) that requires approval or denies (#205, [argument rules](action-gateway.md#argument-rules-205)) |
| `capabilities.forbidden_tools` | The use case's DENY source |

The **company** action policy (`gateway.organization_policy.constraints.forbidden_tools` and `.action_approvals.rules`, #425) is composed with every use case's rules into one effective policy (`DENY > REQUIRE_APPROVAL > ALLOW`): a use case may add restrictions, never weaken a company one; overlapping approval rules with different approver groups are refused at load. The catalog is compiled into each runtime generation: agent-file edits activate on `agents_reload_interval`, discovered sources are re-read when their `ttlMs` expires, and a failed discovery keeps last-known-good serving.

```yaml
actions:
  sources:
    refunds:
      type: mcp
      url: https://refunds.internal/mcp
      auth:
        secret_name: refunds-mcp-key
      timeout: 15s
  definitions:
    create_refund_request:
      source: refunds
      upstream_name: refund.create
      review:
        fields: [ticket_id, amount, currency]
        non_material: [note]
    lookup_ticket:
      source: refunds
      upstream_name: ticket.lookup
      read_only: true
      review:
        fields: [ticket_id]
```

An MCP-sourced definition is executed by the MCP dispatcher as one `tools/call` to its source, over `POST /v1/action-operations` or the governed MCP endpoint `POST /mcp` ([governed MCP tools](../guides/mcp-governed-tools.md)).

Inspect what compiles with `talon actions list --agent <name>`, `talon actions show --agent <name> <action>` and `talon actions validate --agent <name> --action <name> --input <file>` (a candidate compiled by the CLI; the running server's active generation is reported by `GET /v1/agents/fleet`).
