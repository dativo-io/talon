# Configuration reference

**Credential handling:** For provider examples, use the environment variable named by the provider configuration (for example `OPENAI_API_KEY`). Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](../guides/add-talon-to-existing-app.md).

Talon uses **two configuration files** with distinct ownership and purpose. Understanding which file controls what is critical for clean separation between governance policy and infrastructure operations.

---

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

**Validation:** Agent policy (`agent.talon.yaml`) is validated by `talon validate`. Infrastructure config (`talon.config.yaml`), including the optional cache section, is checked by `talon doctor` — run `talon doctor` to verify infrastructure settings (e.g. cache, evidence path, gateway).

### How the files are created (`talon init`)

- **In a terminal (TTY):** `talon init` runs an interactive wizard: you choose workload type, framework pack (e.g. OpenClaw), LLM provider, data residency (EU strict / preferred / global), compliance features, and optional EU compliance policy packs (GDPR, NIS2, DORA, EU AI Act). The wizard writes both `agent.talon.yaml` and `talon.config.yaml` and prints vault-first next steps.
- **Non-interactive:** Use `talon init --scaffold` for default templates, or `talon init --pack <id>` for a starter pack (e.g. `openclaw`, `fintech-eu`). For scripts you can also use `talon init --provider openai --name my-agent` (and optional `--data-sovereignty`, `--features`).
- **Connect existing applications through the gateway (since v1.18):** `talon init --gateway` creates, in the current directory, `talon.env` (the installation's `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` and `TALON_ADMIN_KEY`: random 256-bit values, mode `0600`, never printed), `talon.config.yaml` (`credentials_file: talon.env`, `agents_dir: ./agents`, `serve.host: 127.0.0.1`, the OpenAI provider and a company policy in `gateway.organization_policy`) and `agents/`, then prints the next steps. Every command run with that configuration loads the keys from `talon.env` ([crypto keys](#crypto-keys)). It never overwrites or edits an existing file (a repeated run changes nothing; an interrupted one is completed by the next), takes no other `init` flag, and writes nothing when an existing `talon.env` is open to other users or lacks a key, or when the data directory already holds a vault or evidence that new keys could not open. It writes no `agent.talon.yaml`: use cases are registered with `talon agents add`. See [connect an existing application](../guides/add-talon-to-existing-app.md).
- **Try a fleet with a synthetic provider:** `talon init --pack fleet-quickstart` creates the same kind of installation as `talon init --gateway`, the same way (generated keys in `talon.env`, nothing replaced, a directory that holds another installation refused), with `data_dir: .talon`, one provider that points at a synthetic provider on `127.0.0.1`, a company policy, and `quickstart.sh`, which registers three example use cases and runs them. It takes no other init flag. See [Quick Start](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker).
- **Compliance policy packs:** `--compliance gdpr,nis2` (or `all`) merges curated EU policy packs into the generated `agent.talon.yaml` on every init path (wizard, `--pack`, `--scaffold`, scripted). Each applied pack annotates the output with the articles it supports, linked to `internal/compliance/mapping.go`. See the [Policy packs guide](../guides/policy-packs.md).
- **List options:** `talon init --list-providers`, `talon init --list-packs`, `talon init --list-features`, `talon init --list-compliance`.

---

## agent.talon.yaml (Agent Policy)

Defines governance rules for an individual agent. See the [Policy cookbook](../guides/policy-cookbook.md) for copy-paste snippets and the JSON schema (`schemas/agent.talon.schema.json`) for the full structure. That file is a synced copy of the canonical schema embedded in the binary (`internal/policy/agent.talon.schema.json`), which is what `talon validate` enforces — the two cannot drift (guarded by a test).

Key top-level sections:

| Section | Purpose |
|---------|---------|
| `agent` | Identity: `name` (unique per installation), `tenant_id`, `key.secret_name` (vault-bound traffic key), description, version, model tier, `accept_client_metadata` |
| `capabilities` | Allowed tools, forbidden tools, `tool_policy_action`, data sources, forbidden patterns |
| `policies` | Cost limits, session limits, rate limits, model routing (runner-side), gateway model lists (`models.allowed` / `models.blocked`), `allowed_providers`, `egress`, data classification (`redact_input`, `redact_output`, `block_on_pii`, `max_data_tier`), time restrictions, resource limits (`require_approval` for tool approval gates) |
| `memory` | Governed self-improvement (categories, retention, dedup) |
| `tool_policies`, `tool_governance` | **Accepted and not enforced** on the gateway, governed MCP or native runs: `talon validate` passes them, but no request path applies the per-tool PII actions, timeouts or idempotency settings; row-count, dry-run and forbidden-value rules are evaluated only for graph `tool_call` events ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)). Do not rely on them as a control |
| `triggers` | Cron schedules and webhook definitions; every webhook names a vault-bound `secret_name` its sender presents as a bearer token (#479). Native-only: refused when a gateway is served |
| `secrets` | Allowed/forbidden secret names for this agent |
| `attachment_handling` | Prompt injection scanning, sandboxing mode. When the section is omitted, the runtime default is `mode: permissive` with content wrapping enabled; production templates set `strict`. |
| `audit` | Log level, retention, prompt/response inclusion, data minimization |
| `compliance` | Frameworks (GDPR, EU AI Act, ISO 27001, NIS2, DORA), data residency, risk level |
| `metadata` | Department, owner, `team` (cost/evidence attribution), `tags` (telemetry classification) |

### Agent identity and key binding

**One `agent.talon.yaml` = one AI use case = one Talon traffic identity = one active vault-bound key.**

```yaml
agent:
  name: support-triage            # unique per installation
  tenant_id: acme                 # optional; omitted = "default"
  key:
    secret_name: support-triage-talon-key   # Talon vault reference — never a raw key
```

- `agent.name` — the agent's operational identity. Duplicate names (or two agents resolving to the same key) fail the identity-registry build with an error naming the offending files.
- `agent.tenant_id` — the tenant the agent belongs to (default `"default"`). The tenant is always derived `key → agent → tenant_id`; this is the only tenant derivation, authoritative for gateway traffic **and** native runs — `talon run --tenant` errors when the flag conflicts with the file.
- `agent.key.secret_name` — the vault secret holding the agent's one active traffic key. The schema accepts only a secret **name**, so raw inline key values are impossible and policy files stay safe to commit. Required for every agent loaded into the gateway (missing binding is a startup error); optional for native-only, non-traffic-bound runs.

Mint the key that clients of this agent will present to the gateway:

```bash
SUPPORT_TRIAGE_TALON_KEY="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$SUPPORT_TRIAGE_TALON_KEY" | talon secrets set support-triage-talon-key
```

**Rotation:** write a new value to the same secret name (the stdin-based `talon secrets set support-triage-talon-key` procedure) and restart `talon serve` (a secret-only change is not digest-detected, so rotation still needs a restart, or a change to the agent file's content, even with periodic reload running; an mtime-only `touch` is not a change). There is never a window with two concurrently-active keys — one agent, one key.

### Triggers (cron and webhooks)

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

- **Webhooks are authenticated by their own secret (#479).** `secret_name` is required; it names a vault entry (`support-incoming-webhook` vault entry; generate a random value, retain it in the intended secret manager and supply it via stdin), and the sender presents that value as `Authorization: Bearer <value>`. The value must be at least 32 bytes (serve refuses to start otherwise): the route has no per-webhook rate limit, so the secret's length is what makes online guessing infeasible — use the mint above, never a chosen password. No other credential opens a webhook: agent keys and the admin key get `401 unauthorized`, and there is no dev-open rule. A denied request is never parsed, never runs, and writes no evidence. The body is read whole, bounded at 512 KiB, and must be exactly one JSON value (trailing data is `400`). Zendesk ("Bearer token" webhook authentication) and Freshdesk (custom `Authorization` header on the trigger-webhook action) can send this directly; senders that only sign the body (GitHub, Slack) are not supported — see the [authentication matrix](authentication-and-key-scopes.md).
- **Triggers are native-only execution.** A trigger run goes through the native runner under the agent's own policy, without `gateway.organization_policy`, provider constraints or the effective policy. `talon serve --gateway` (and `--proxy-quickstart`) therefore refuse to start while any discovered agent declares a schedule or webhook, and a reload that introduces one is rejected (last-known-good keeps serving). Run trigger-driven agents in a native-only serve; applying the organization baseline to trigger runs is a follow-up to #479.
- **`require_approval` is refused.** Talon has no queue for held trigger events; earlier versions acknowledged such a webhook with `202 pending_approval` and dropped the event. Gate the agent's side effects with the Action Gateway approval policy instead.
- **Where the rules run.** `talon serve` applies them at startup (and resolves every webhook secret from the vault — a missing secret is a startup error naming the `talon secrets set` command) and on every reload. `talon validate` applies the definition rules always and the gateway rule when it finds an enabled gateway config (`TALON_GATEWAY_CONFIG`, default `talon.config.yaml`); without one it cannot know whether serve will run with `--gateway`. `talon doctor` reports `triggers_serveable` for the fleet under `agents_dir` (or the default file), applying the gateway rule exactly when it is checking a gateway config. Neither offline command reads the vault; whether each secret exists is established by serve.
- **Rotation is a restart.** The secret is resolved once at registration, like every trigger definition (#297): `talon secrets set <name>` (the new value on stdin) followed by a restart.

### Gateway policy overrides (one agent, one override)

The agent file is also the agent's **one** policy override on top of the gateway's organization baseline (`gateway.organization_policy`). Overrides use the file's existing vocabulary — one semantic, one field:

| Agent-file field | Effective-policy semantic |
|---|---|
| `policies.cost_limits.daily` / `.monthly` | Replaces the baseline cap (`organization_policy.defaults.daily_cost` / `.monthly_cost`) when > 0; the org ceilings `constraints.max_daily_cost` / `.max_monthly_cost` are enforced in addition and can never be raised (#287). Enforced before dispatch on the pre-request estimate; in-flight estimates count against the cap until settled (concurrency-safe); when the cap's state cannot be read the request is denied `budget_unavailable` (fail-closed; this describes the LLM gateway — **native `talon run` differs**: spend is summed across the tenant, and a failed spend read counts as zero, so the run is admitted; see [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)), and a provider or model absent from `pricing/models.yaml` is denied `pricing_unavailable` (`models: {}` declares a self-hosted provider zero-cost, `inherit:` prices an aliased endpoint as a catalog entry — see [error contract](error-contract.md) and [provider registry](provider-registry.md#cost-estimation)) |
| `policies.session_limits.max_cost` | Replaces the per-session baseline (`organization_policy.defaults.session_cost`) when > 0; the org ceiling `constraints.max_session_cost` is enforced in addition (#283). Same fail-closed contract: a session-store failure while this cap binds denies `budget_unavailable`. LLM gateway only: **native `talon run` does not evaluate this cap** ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)) |
| `policies.data_classification` input booleans | Input PII action: `block_on_pii` → block; `input_scan` + `redact_input` (or `redact_pii`) → redact; `input_scan` alone → scan only, no action override (the baseline applies) |
| `policies.data_classification` output booleans | Response PII action: `output_scan` + `block_on_pii` → block; `output_scan` + `redact_output` (or `redact_pii`) → redact; `output_scan` alone → scan only, no action override (the baseline applies) |
| `policies.data_classification.max_data_tier` | Caps the request's data classification tier when present |
| `policies.models.allowed` / `.blocked` | Flat gateway model lists; replace the baseline when non-empty (`model_routing` remains runner-side routing, not a gateway list) |
| `policies.allowed_providers` | Restricts which gateway providers this agent may reach (empty = all) |
| `policies.egress` | A second egress boundary evaluated alongside the organization's — a destination must pass **both** (logical intersection); the agent narrows within the org boundary, never widens or replaces it |
| `capabilities.allowed_tools` | Most-specific non-empty list wins; a tool must additionally pass the org hard allowlist `constraints.allowed_tools` when one is set (#282) |
| `capabilities.forbidden_tools` | Unioned with the org and provider lists for gateway tools; also the use case's DENY for its **catalogued actions** (#425). Glob patterns with the gateway vocabulary (`*`, `delete_*`, case-insensitive); a malformed glob or a pattern containing a comma or a control character is a load error |
| `capabilities.tool_policy_action` | `filter` or `block`; monotonic at the agent layer — an agent can tighten `filter` → `block` but never loosen `block` → `filter` (#287) |
| `metadata.team` | Attributes spend and evidence to a team (`talon costs --by-team`) |
| `metadata.tags` | Telemetry classification (e.g. `copaw` drives OTel views and `/v1/copaw/*` stats) |

PII actions are **monotonic**: the organization baseline is a floor, and a per-agent override only takes effect when it is *stricter* (`block` > `redact` > `warn` > `allow`). An agent can tighten `warn` to `redact` or `block`, but nothing an agent file says — including turning on bare scan flags — can weaken the org floor. See [Identity resolution and effective policy](#identity-resolution-and-effective-policy) for the exact replace-vs-merge rules.

### PII recognizer layers and validation

Recognizer loading follows a fixed precedence: **built-in < global < per-agent**.

- **Built-in** recognizers ship in Talon default patterns.
- **Global** recognizers come from a process-level pattern file (when configured).
- **Per-agent** recognizers come from `policies.data_classification.custom_recognizers` in `agent.talon.yaml`.

Validation is fail-fast in `talon validate` and at startup:

- Duplicate recognizer names within one layer fail validation.
- Cross-layer overrides are allowed and deterministic (later layer wins).
- Invalid regex patterns fail validation.
- Pattern scores must be in `[0,1]`.
- Unsupported fields in recognizer YAML/custom recognizer objects fail validation.
- Unknown `supported_entity` values fail for built-in recognizers. Custom entity names are allowed for global/per-agent layers.

### Audit configuration

| Key | Type | Default | Purpose |
|-----|------|---------|---------|
| `audit.log_level` | `string` | `"detailed"` (only when the whole `audit` section is omitted) | Evidence detail: `minimal`, `detailed`, or `full`. |
| `audit.retention_days` | `int` | `2555` (only when the whole `audit` section is omitted) | Days after its last update that a **session row** of this agent is deleted by `talon serve`'s daily sweep. It does **not** apply to evidence: signed evidence records are never deleted by Talon (see [LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)). |
| `audit.include_prompts` | `bool` | `false` | Persist prompt text in the prompt version store and step evidence summaries. |
| `audit.include_responses` | `bool` | `false` | Persist LLM response text in step evidence summaries. |
| `audit.include_original_prompts` | `bool` | `false` | When `true` **and** input PII redaction is active (`redact_input: true`), also persist the original pre-redaction prompt alongside the redacted version. Default `false` aligns with GDPR Art. 5(1)(c) data minimization. Enable only for forensic/legal-hold scenarios. See [ADR-002](../contributor/adr/ADR-002-prompt-storage-data-minimization.md). |

**The audit defaults apply only when the agent file has no `audit` section.** If you write an `audit` section, fields you leave out are not defaulted: without `retention_days` it is 0, and `talon serve`'s daily session sweep skips this use case, so its session rows are kept without limit (not for 2555 days). `talon validate` does not warn about it. The safe configuration is to set `retention_days` explicitly whenever the section is present:

```yaml
audit:
  retention_days: 365     # always set it when you declare audit:
  include_prompts: false
```

The 90-day `orphan_retention_days` floor ([gateway block](#gateway-block)) covers only use cases that have left the catalog. See [LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary).

**Removed in #442:** `audit.observation_only` (and `tool_policies.*.schema_validation`). A policy denial is always enforced for native runs and tool argument schemas are always validated when a tool declares one; a file that still sets either key fails at load with the key name. To check a policy without live traffic use `talon validate` (agent policy) and `talon run --dry-run` (native policy evaluation, no provider call).

### Compliance declarations (auditor exports)

The optional `compliance.declarations` block holds per-agent **declared facts** used to populate auditor exports (`talon compliance ropa`, `talon compliance annex-iv`). These are business statements that cannot be derived from runtime evidence — why data is processed, how long it is retained, what the system is for. Runtime facts (PII observed, destinations, decisions) always come from the signed evidence store. Missing declarations render as flagged placeholders in exports, never failures.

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

Fill these in together with your DPO. The exports are supporting records for GDPR Art. 30 and EU AI Act Annex IV review — not a completed legal filing. The org-level controller identity lives in `talon.config.yaml` (see [Compliance block](#compliance-block-controller-identity)). Step-by-step help for clearing flagged sections: [How to clear DECLARATION MISSING blocks in RoPA exports](../guides/ropa-declarations.md).

See [Memory governance](../MEMORY_GOVERNANCE.md) for the full memory reference. Key memory options:

| Key | Purpose |
|-----|---------|
| `memory.enabled` | Turn memory on or off. Omitting the whole `memory` section disables memory. |
| `memory.mode` | `active` (persist + inject), `shadow` (log only, no persist), or `disabled`. Defaults to `active` when memory is enabled and `mode` is omitted. |
| `memory.allowed_categories` | Categories the agent may write (e.g. `domain_knowledge`, `factual_corrections`, `user_preferences`, `procedure_improvements`). |
| `memory.prompt_categories` | Categories to inject into prompts (empty = all allowed). |
| `memory.max_prompt_tokens` | Cap on memory tokens injected. With a run prompt, retrieval is relevance-scored; otherwise timestamp-ordered. Injected order is by trust (highest first). |
| `memory.governance.dedup_window_minutes` | When > 0, same input within the window does not create a new entry. 0 = disabled. |

---

## talon.config.yaml (Infrastructure Config)

Controls how Talon connects to providers, stores data, and serves requests. Read by Viper (merges env vars, config file, and defaults).

### Environment variables

The **top-level** scalar keys of `talon.config.yaml` can be set as `TALON_<KEY>` (upper case): `data_dir` → `TALON_DATA_DIR`, `agents_dir` → `TALON_AGENTS_DIR`, and so on. An environment variable takes precedence over the config file; a command-line flag that is set takes precedence over both. Nested keys (anything under `gateway:`, `llm:`, `cache:`, `scanner:` …) have no environment variable.

Not every `TALON_*` variable is a config field. `TALON_GATEWAY_CONFIG`, `TALON_ADMIN_KEY`, `TALON_MCP_ALLOWED_ORIGINS`, `TALON_APPROVER_KEY`, `TALON_OPERATOR`, `TALON_OTEL_ENABLED` and `TALON_METRICS_RECONCILE_*` are read directly by the commands that use them and have no `talon.config.yaml` key. `credentials_file` is the opposite: it is read from the config file only, and setting `TALON_CREDENTIALS_FILE` while the config names a key file is an error ([crypto keys](#crypto-keys)).

| Variable | Purpose | Default |
|----------|---------|---------|
| `TALON_DATA_DIR` | Base directory for state (vault, evidence, memory DBs). For project-scoped evaluation use `TALON_DATA_DIR=$(pwd)/.talon`. | `~/.talon` |
| `TALON_SECRETS_KEY` | AES-256 key: 32 raw bytes or 64 hex chars (256 bits). | Derived from the data-directory path (not secret; development only) |
| `TALON_SIGNING_KEY` | HMAC key: >=32 raw bytes or 64+ hex chars (>=256 bits). | Derived from the data-directory path (not secret; development only) |
| `TALON_DEFAULT_POLICY` | Filename of the agent policy file. | `agent.talon.yaml` |
| `TALON_GATEWAY_CONFIG` | Gateway config file read by native-only `talon serve` and the offline commands (`talon validate`, `talon actions`, `talon agents`, `talon costs`) for the organization baseline and the company action policy (#425). An absent file means no company policy; a present but invalid file is an error for every one of them. | `talon.config.yaml` |
| `TALON_MAX_ATTACHMENT_MB` | Max attachment size in MB. | `10` |
| `TALON_OLLAMA_BASE_URL` | Ollama endpoint. | `http://localhost:11434` |
| `TALON_ADMIN_KEY` | Admin key for control-plane and metrics endpoints (serve only). Loaded from the key file when the config names one ([crypto keys](#crypto-keys)). | — |
| `TALON_MCP_ALLOWED_ORIGINS` | Comma-separated browser origins allowed on `/mcp` in addition to absent, loopback and same-host `Origin` (DNS-rebinding guard, #447). `*` is ignored; the CORS wildcard never applies to MCP. | — |
| `TALON_AGENTS_DIR` | `agents_dir`: fleet directory scanned for `agent.talon.yaml` files ([gateway block](#gateway-block)). | unset (single-file mode) |
| `TALON_AGENTS_RELOAD_INTERVAL` | `agents_reload_interval`: how often `talon serve` re-scans the agent source; `0` disables. | `2s` |
| `TALON_ORPHAN_RETENTION_DAYS` | `orphan_retention_days`: retention of memory and session rows of agents that left the catalog. | `90` |
| `TALON_PRINCIPALS_FILE` | `principals_file`: consumer principal mapping. **Unreleased:** on `main`, not in v1.18.3 or earlier. | unset |
| `TALON_OLLAMA_MAX_NUM_PREDICT` | `ollama_max_num_predict`: output-token ceiling for the native Ollama provider (`talon run`); unset or `0` leaves the caller's `max_tokens` unchanged. | unset |
| `TALON_LOG_LEVEL`, `TALON_LOG_FORMAT` | `log_level` (`debug`, `info`, `warn`, `error`) and `log_format` (`console`, `json`); the `--log-level` / `--log-format` flags win when set. | `info`, `console` |
| `TALON_APPROVER_KEY` | Approver credential for `talon approvals` (read from the environment only, never a flag). | — |
| `TALON_OPERATOR` | Operator name recorded in the evidence of operator commands (`talon agents add`, `enable`, `disable`, `talon backup resume`, `talon audit import-external`). | `$USER`, else `cli` |
| `TALON_METRICS_RECONCILE_INTERVAL`, `TALON_METRICS_RECONCILE_WINDOW` | `talon serve --gateway`: interval and look-back window of the metrics reconciliation with the evidence store (Go durations; an unparsable value is ignored). | `30s`, `24h` |
| `TALON_OTEL_ENABLED` | See [Observability](#observability). | `false` |
| `OPENAI_API_KEY` | OpenAI key (dev fallback when not in vault). | -- |
| `OPENAI_BASE_URL` | OpenAI-compatible API base URL (e.g. for tests). | -- |
| `ANTHROPIC_API_KEY` | Anthropic key (dev fallback). | -- |
| `AWS_REGION` | AWS region for Bedrock. | -- |

### Crypto keys

On first run with no keys configured, Talon derives deterministic keys from the data directory path. The path is the only input, so anyone who knows it (for example `/home/talon/.talon` in the container image) can compute both keys, decrypt the vault and sign evidence that verifies. This is fine for local development but **not for production**. Set explicit keys with full AES-256 / HMAC strength (256 bits). Keys may be given as **hex**: 64 hex characters decode to 32 bytes.

```bash
export TALON_SECRETS_KEY=$(openssl rand -hex 32)
export TALON_SIGNING_KEY=$(openssl rand -hex 32)
```

**Installation key file (`credentials_file`, since v1.18).** A config file may name the file that holds its installation's keys; `talon init --gateway` writes `credentials_file: talon.env`. Every command that reads this config file then loads `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` and `TALON_ADMIN_KEY` from that file into its own environment, so nothing is sourced into the shell:

| Rule | What happens |
|---|---|
| Location | A bare file name, resolved in the config file's own directory. A path, `..` or a non-string value is an error; an empty value names no key file. No other directory is searched, and `TALON_CREDENTIALS_FILE` set in the environment is an error |
| Format | Read as data, never as shell: `NAME=value` lines for exactly the three keys (each once, all three), `#` comment lines and blank lines. Any other name, `export`, quotes, spaces, `$`, backticks or a duplicate is an error. Values are letters, digits and `+/=_.-`; `TALON_SECRETS_KEY` and `TALON_SIGNING_KEY` must be valid keys, `TALON_ADMIN_KEY` at least 32 characters |
| Trust | The key file is opened without following a symbolic link and must be a regular file of the current user that gives other users no access at all (`0600`). The config file naming it is checked the same way after it was read (others may read it, not change it). Linux and macOS only |
| Precedence | A key variable already set (non-empty) in the environment must equal the file's value; a different value stops the command and names the variable. The config file must not also set `secrets_key` or `signing_key`. An empty variable counts as unset |
| Failure | A named file that is missing, malformed, untrusted or unreadable stops every command that loads the config, also when the three keys are in the environment (`talon doctor` reports it as `credentials_file`). Talon never falls back to generated keys for it |
| Output | No value is printed; errors name the file, the line and the variable |

A config file without `credentials_file` behaves as before: keys from the environment (or the config file), else derived ones. That is the shape of a service-managed deployment: the service manager injects the three keys (systemd `EnvironmentFile`, a secret manager) and the config names no key file; alternatively the service user owns the key file, and talon commands run as that user. In an installation whose config names its key file, `talon secrets set`, `delete`, `rotate` and the key write of `talon agents add` refuse a `TALON_SECRETS_KEY` that decrypts none of the existing vault entries, instead of writing or deleting under a second key. A replaced `TALON_SIGNING_KEY` is a rotation ([threat model](threat-model.md)): new records are signed with it.

### LLM block

Optional. When present, the `llm:` block configures the provider registry and data sovereignty routing used by `talon run` and the agent runner.

| Section | Purpose |
|---------|---------|
| `llm.providers` | Map of provider IDs to `type`, `config`, and `enabled`. Used when building providers from config instead of env vars only. |
| `llm.routing.data_sovereignty_mode` | `eu_strict`, `eu_preferred`, or `global`. When set, the router evaluates each candidate with OPA `routing.rego` and records the selected provider and rejected candidates in evidence. **Superseded by the top-level [`sovereignty.mode`](#sovereignty-block-data-residency--air-gap)** — when `sovereignty.mode` is set it is the source of truth and overrides this value (with a warning). |
| `llm.pricing_file` | Path to the LLM pricing table (default: `pricing/models.yaml`). Used for cost estimation in evidence and OTel; see [Provider registry — Cost estimation](provider-registry.md#cost-estimation). |

Example:

```yaml
llm:
  pricing_file: "pricing/models.yaml"
  routing:
    data_sovereignty_mode: eu_strict
  providers:
    openai:
      type: openai
      enabled: true
```

See [Provider registry](provider-registry.md) for the full reference.

---

### Sovereignty block (data residency & air-gap)

Optional. The top-level `sovereignty:` block is the **single source of truth** for
your data-sovereignty posture. When `sovereignty.mode` is set it supersedes
`llm.routing.data_sovereignty_mode` (a conflicting routing value is overridden
with a warning) and applies to **both** the `talon run` agent path and the
gateway. This is the recommended way to declare sovereignty — set it once here
rather than mirroring it under `llm.routing`.

| Field | Values | Purpose |
|-------|--------|---------|
| `sovereignty.mode` | `eu_strict`, `eu_preferred`, `global` | Data-sovereignty posture (source of truth). Under `eu_strict`, declared non-EU/LOCAL providers are **excluded from routing** (ERROR log at startup) and **denied at the gateway** (HTTP 403 + audit evidence). The process continues unless `deployment_mode: air_gap` is set without explicit crypto keys. Covers operator-keyed providers (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`), `llm.providers` entries, and enabled gateway upstreams. Region-aware providers (Bedrock, Azure OpenAI, Vertex) are gated on their **configured region**, not just metadata: e.g. `AWS_REGION=us-east-1` excludes Bedrock, while `AWS_REGION=eu-central-1` keeps it routable. Non-declared registry defaults are filtered silently. `eu_preferred` and `global` impose no hard gate. |
| `sovereignty.deployment_mode` | `standard`, `air_gap` | `air_gap` is a stricter sub-mode that **implies `eu_strict`** (a looser `mode` is rejected). It adds deny-by-default EU/LOCAL gateway egress, a transport-level egress allowlist guard, and rejects generated default crypto keys. See the [air-gapped deployment guide](../guides/air-gapped-deployment.md). |
| `sovereignty.allowed_egress_hosts` | list of host or URL strings | Optional extension to the air-gap transport allowlist (in addition to `ollama_base_url`, enabled gateway `base_url`s, and loopback). |

Precedence: `sovereignty.mode` (and `deployment_mode: air_gap`, which forces
`eu_strict`) wins over `llm.routing.data_sovereignty_mode`. When a `sovereignty`
block is present in a `--gateway-config` file, it is merged with the operator
config fail-safe (the stronger posture wins) before validation.

Example:

```yaml
sovereignty:
  mode: eu_strict                 # source of truth; excludes non-EU providers
  deployment_mode: air_gap        # optional: implies eu_strict + egress hardening
  allowed_egress_hosts:           # optional extra private EU endpoints
    - "llm.internal.example"
```

Validated by `talon doctor` (`sovereignty_providers` warns when exclusions exist but compliant providers remain; fails only when nothing EU/LOCAL is routable. Gateway and native routability are checked **independently** — with `--gateway-config`, the gateway must have at least one compliant enabled provider, and a compliant native/LLM provider does not mask an all-excluded gateway. `air_gap_crypto_keys` fails on default keys; `air_gap_egress_guard` transport probe). See the [air-gapped deployment guide](../guides/air-gapped-deployment.md).

---

### Cache block

Optional governed semantic cache (off by default). Validated by `talon doctor`.

| Key | Default | Purpose |
|-----|---------|---------|
| `cache.enabled` | `false` | Turn the semantic cache on. |
| `cache.default_ttl` | `3600` | Entry TTL in seconds. |
| `cache.ttl_by_tier` | — | Optional per-tier TTL overrides in seconds, keyed by `public`, `internal`, `confidential`; tiers not listed fall back to `default_ttl`. |
| `cache.similarity_threshold` | `0.92` | Match strictness (0–1; higher = stricter). |
| `cache.max_entries_per_tenant` | `10000` | Cap per tenant. |

```yaml
cache:
  enabled: true
  default_ttl: 3600
  ttl_by_tier:
    public: 3600
    internal: 900
  similarity_threshold: 0.92
  max_entries_per_tenant: 10000
```

Confidential-tier and high-severity-PII requests are not cached (OPA cache policy). See the [Policy cookbook](../guides/policy-cookbook.md#experimental-governed-semantic-cache-not-verified-end-to-end).

---

### Scanner block (external PII engines)

Optional. Selects **one** globally active PII scanner engine per Talon
instance. When absent, the built-in regex scanner is used — zero config, no
runtime dependency. An external engine **replaces** the built-in scanner (no
result merging) and is **fail-closed**: a scan timeout or error blocks egress
wherever the declared rule action gates (`redact`/`block`); `warn` never gates.

| Key | Default | Purpose |
|-----|---------|---------|
| `scanner.type` | `regex` | `regex` (built-in), `presidio` (Presidio analyzer REST sidecar), `http` (custom engine speaking the Presidio wire format), or `llm` (OpenAI-compatible endpoint prompted for NER, e.g. Ollama). |
| `scanner.endpoint` | — | `http(s)://host:port` or `unix:///path/to.sock`. Required for `presidio`/`http`; defaults to `ollama_base_url` + `/v1` for `llm`. |
| `scanner.timeout` | `10s` | Per-scan deadline. No retries — a timeout is an engine failure and blocks under gating rule actions (`redact`/`block`). |
| `scanner.min_score` | `0.5` | Entities below this confidence are discarded. |
| `scanner.language` | `en` | Forwarded in Presidio `/analyze` requests. |
| `scanner.offset_encoding` | per type | Override the offset encoding the engine reports: `byte` or `rune`. Defaults: `presidio` → `rune` (stock Presidio reports codepoint offsets), `http` → `byte`. |
| `scanner.name` | engine type | Detector identity recorded in evidence. |
| `scanner.engine_version` | — | Operator-declared version recorded in evidence. |
| `scanner.entities` | — | Optional entity-type list. presidio/http: forwarded in each `/analyze` request. llm: replaces the policy-derived list in the NER prompt — the lever for shrinking prompt size (and CPU scan latency) to just the types you govern. |
| `scanner.health_check` | `true` | Eager startup probe; Talon refuses to start when the engine is unreachable. |
| `scanner.llm.model` | — | Model id for `type: llm` (required), e.g. `llama3.1:8b`. |
| `scanner.llm.confidence` | `0.8` | Confidence assigned to LLM-detected entities. |

```yaml
scanner:
  type: presidio
  endpoint: "http://localhost:5002"
  timeout: "10s"
  name: "presidio-prod"
  engine_version: "2.2.354"
```

Under `sovereignty.deployment_mode: air_gap`, only provably local endpoints
are accepted (unix sockets, loopback, private/link-local addresses). See
[External scanner engines](external-scanners.md) for the wire protocol,
fail-closed semantics, and deployment patterns.

---

### Compliance block (controller identity)

Optional. Org-level declared facts for auditor exports, owned by the platform team together with the DPO. The controller identity populates GDPR Art. 30(1)(a) in the RoPA export; per-agent processing declarations live in `agent.talon.yaml` (see above).

```yaml
compliance:
  controller:
    name: "Example GmbH"
    contact: "privacy@example.eu"
    dpo_contact: "dpo@example.eu"
    address: "Examplestr. 1, 10115 Berlin, Germany"
    # representative: "Example EU Rep B.V."   # where applicable (GDPR Art. 27)
```

---

### Action catalog and approvals (`agent.talon.yaml`)

Governed consequential actions (#458/#427) are declared per AI use case: `actions.definitions` (explicit: JSON Schema input, reviewer projection, http destination; or discovered: `source` + `upstream_name` + reviewer projection), `actions.sources` (trusted MCP sources: `type: mcp`, `url`, vault-backed `auth.secret_name`, optional `timeout`) and `policies.approvals` (`expires_after`, `rules` with `actions` and `approver_groups`, `argument_rules`: a typed condition on one top-level argument (`integer`, `decimal`, `string`, `boolean`) that requires approval or denies, #205, see [Action Gateway](action-gateway.md#argument-rules-205)); `capabilities.forbidden_tools` is the use case's DENY source. The **company** action policy — `gateway.organization_policy.constraints.forbidden_tools` and `.action_approvals.rules` in `talon.config.yaml` (#425) — is composed with every use case's rules into one effective policy (`DENY > REQUIRE_APPROVAL > ALLOW`): a use case may add restrictions, never weaken a company one; overlapping approval rules with different approver groups are refused at load. Full contract, discovery rules and endpoints: [Action Gateway](action-gateway.md). The catalog is compiled into each runtime generation: agent-file edits activate on `agents_reload_interval`, discovered sources are re-read when their `ttlMs` expires, and a failed discovery keeps last-known-good serving.

```yaml
actions:
  sources:
    refunds:
      type: mcp
      url: https://refunds.internal/mcp      # https, or http for loopback; redirects never followed
      auth:
        secret_name: refunds-mcp-key         # vault entry; header/scheme optional (Authorization / Bearer); the header may not be a protocol-owned name (MCP-Protocol-Version, Mcp-Method, Mcp-Name, Mcp-Param-*, Content-Type, Accept)
      timeout: 15s                           # discovery deadline (default 15s, max 2m)
  definitions:
    create_refund_request:                   # canonical name — the only callable identity
      source: refunds
      upstream_name: refund.create           # tool name at the source (default: the canonical name)
      review:
        fields: [ticket_id, amount, currency]
        non_material: [note]
    lookup_ticket:
      source: refunds
      upstream_name: ticket.lookup
      read_only: true                        # trusted overlay (MCP-sourced only): no business side effect, so an
                                             # allowed call on POST /mcp executes in one step (#431); policy still decides
      review:
        fields: [ticket_id]
```

An MCP-sourced definition is executed by the MCP dispatcher as one `tools/call` to its source, over `POST /v1/action-operations` or the governed MCP endpoint `POST /mcp` ([governed MCP tools](../guides/mcp-governed-tools.md)).

Inspect what compiles with `talon actions list --agent <name>`, `talon actions show --agent <name> <action>` and `talon actions validate --agent <name> --action <name> --input <file>` (a candidate compiled by the CLI; the running server's active generation is reported by `GET /v1/agents/fleet`).

### Serve block (listen address, since v1.18)

```yaml
serve:
  host: 127.0.0.1   # this machine only; other machines go through a TLS proxy
```

| Key | Default | Purpose |
|-----|---------|---------|
| `serve.host` | unset: every interface | The address `talon serve` listens on when `--host` is not given |

An explicit `--host` wins; without the block nothing changes (container images rely on the every-interface default). `talon init --gateway` writes `127.0.0.1`. A running server publishes the address it listens on in its runtime record; `talon doctor` (Running Talon) states it and sends one administrative request without a credential. For an installation whose config names its key file, an answer (development mode) or an address other than `serve.host` fails; for any other installation both are warnings. Changing the block needs a restart.

### Gateway block

When `talon serve --gateway` is used, the `gateway:` block in `talon.config.yaml` configures the LLM API proxy. Active policy is always enforced: how permissive the gateway is follows from the rule actions you declare (`pii_action: warn|redact|block`, allowlists, budgets, egress), not from a runtime posture.

**Removed in #442 — live non-enforcing postures.** The following keys no longer exist, and a config that still contains one fails at load with an error naming the key, "#442", and the non-live alternatives:

- `gateway.mode` (`enforce|shadow|log_only`) (#442)
- MCP `proxy.mode` (`intercept|passthrough|shadow`) (#442) — the MCP proxy itself was later removed (#431); governed MCP calls are Action Gateway operations
- `audit.observation_only` (agent policy) (#442)
- `tool_policies.*.schema_validation` (agent policy) (#442)

Also removed: `talon serve --gateway-mode`, the `TALON_QUICKSTART_MODE` environment variable (a non-empty value is rejected at startup), and the `talon enforce status|report|enable|disable` commands. To check configuration without live traffic: `talon doctor` (infrastructure config), `talon validate` (agent policies), `talon run --dry-run` (native policy evaluation, no provider call), and the admin-only `POST /v1/policies/evaluate` (OPA input only). A side-effect-free policy-impact preview is tracked in #459. Feature-local vocabularies are unaffected: `memory.mode: shadow`, `semantic_enrichment.mode: shadow`, and `attachment_handling.scanning.action_on_detection: warn|log_only` keep their meanings. <!-- docs-cli: removed "talon serve --gateway-mode", "talon enforce": removed posture flag and commands -->

Key sections:

| Section | Purpose |
|---------|---------|
| `gateway.providers` | LLM provider connections (base URL, secret name, region, allowed/blocked models — destination constraints) |
| `gateway.organization_policy` | The organization policy every agent inherits, split into two explicit classes (#287): `defaults:` — per-agent starting values with field-specific precedence (positive budget overrides replace defaults; PII and tool-policy action overrides can only tighten; attachment policy is company-owned) — and `constraints:` — organization-wide **hard bounds** an agent may only tighten within, never escape (`allowed_providers`, `allowed_models` / `blocked_models`, `allowed_tools`, `forbidden_tools`, `action_approvals` — the company action policy for catalogued actions, #425, see [Action Gateway](action-gateway.md#company-action-policy-talonconfigyaml-425) — `max_daily_cost` / `max_monthly_cost` / `max_session_cost`, `max_data_tier`, `egress`). Org-owned observability scalars stay top-level: `log_prompts` / `log_responses` / `log_response_preview_chars`, `scan_tool_content`. Renamed from `default_policy` (#266). |
| `gateway.rate_limits` | `global_requests_per_min` (default 300) and `per_agent_requests_per_min` (default 60). A request over a limit is answered `429 rate_limited`. The per-use-case default is one request per second sustained: set both deliberately for a pilot |
| `gateway.organization_policy.scan_tool_content` | Observation-only PII scan of tool-related request content: `evidence_only` (default) records findings in signed evidence (`classification.tool_content`) without influencing enforcement; `off` disables it. A top-level `organization_policy` key (not under `defaults:`/`constraints:` — it is org-owned observability with no agent interaction). Enforcement on tool content is not offered until per-block-type tool redaction exists (#212). |
| `gateway.timeouts` | Upstream timeout budgets, one per request phase (see below) |
| `gateway.response_scanning.enabled` | **Accepted and has no effect.** Nothing reads it; `true` does not enable response scanning and `false` does not disable it. Response PII handling is `organization_policy.defaults.response_pii_action` ([below](#response-pii-actions-and-streaming)) |
| `gateway.network_interception` | **Accepted and has no effect.** `enabled`, `intercept_hosts` and `tls` are parsed and read nowhere: there is no DNS/TLS interception. A client is governed only when it is configured with Talon's URL and a use-case key ([LIMITATIONS §6](../../LIMITATIONS.md#6-deployment-and-key-management-assumptions)) |

**Traffic identity is not configured in this file — but fleet membership is.** Agents are defined in `agent.talon.yaml` files (one per AI use case), each bound to a vault key via `agent.key.secret_name` — see [Agent identity and key binding](#agent-identity-and-key-binding). At startup the gateway builds an immutable identity registry from them and requires at least one keyed agent. Two membership modes:

- **`agents_dir` (fleet mode, #267):** set the top-level `agents_dir:` key (or `TALON_AGENTS_DIR`) to a directory that is scanned recursively at startup — every file named exactly `agent.talon.yaml` under it is one loaded agent with its own key. When set, the directory is **authoritative for fleet membership**: `default_policy` no longer defines an agent (no mode merging). The scan is **fail-closed**: a schema-invalid file, an unknown key (typo), or two files sharing an `agent.name` reject the whole scan with an error naming the offending paths — startup refuses rather than serving a partial fleet. Hidden (dot-prefixed) directories are skipped; symlinked directories are not followed. Validate the directory with `talon validate --dir <dir>` (or just `talon validate` when `agents_dir` is configured); `talon doctor` preflights the identical scan + registry dry-run.
- **Single-file mode (default):** without `agents_dir`, exactly one agent policy is loaded — selected via `TALON_DEFAULT_POLICY` (default `agent.talon.yaml`) or `--policy`.

> **Unreleased:** on `main`, not in v1.18.3 or earlier.

**`principals_file` (optional, #644):** set the top-level `principals_file:` key (or `TALON_PRINCIPALS_FILE`) to a YAML file that binds further credentials of existing use cases to consumer principals (a person or a service, with an optional department and team). Unset, which is the default, every use case has its one shared key and nothing changes: no record, digest or response differs. The file is part of the agent source in both modes: it is scanned with the agent files, covered by the same generation digest, validated fail-closed (an invalid mapping rejects the whole generation and the last valid one keeps serving) and activated in the same atomic swap, so an added or removed credential takes effect at the next re-scan without a restart. The key itself is read at start: adding, changing or removing `principals_file` needs a restart, a configured file that does not exist is an error (never "no principals"), and `talon serve` refuses to start when it is set and no use case is configured. A relative path is resolved against the working directory. `talon validate` and `talon doctor` check the configured file as `talon serve` does; `talon serve --proxy-quickstart` ignores it. Format, rules and limits: [consumer principals](authentication-and-key-scopes.md#consumer-principals).

**Periodic safe reload (`agents_reload_interval`, #269).** `talon serve` re-scans the agent source (single-file or `agents_dir`) on this cadence (default `2s`, before #575 `30s`; `"0"` disables; a negative value is a config error, not a silent disable; sub-second values are floored to 1s; the environment variable is `TALON_AGENTS_RELOAD_INTERVAL`). An unchanged tick is cheap (#575): with no action-source refresh due it hashes the files' raw bytes and stops when they equal the active generation's, so nothing is parsed or validated and there is no vault I/O and no evidence; any changed byte runs the full strict scan below. A newly registered use case therefore becomes active at the next re-scan, once the new generation is built (that build grows with the number of use cases); until then its requests get the generic `401 invalid_agent_key`. The running process publishes its interval in its runtime record (`catalog.reload_interval_ms`), and `talon agents add`, `talon agents show` and `talon agents enable|disable` state it, say that a restart is needed when reload is disabled, and name the blocking file and cause when the last re-scan was rejected. A valid change activates as **one atomic generation swap** (catalog + compiled bundles + identity registry together), records a signed `config_reload` fact naming the generation (an installation event under the reserved namespace `system`, listed in the console under System › Installation activity, never as a tenant), and rolls the swap back if that record cannot be written. Registry construction is **mode-aware and vault-independent for unchanged bindings**: an unchanged agent key is reused from the previous generation, so an emergency `disable` (or any policy edit) never depends on re-reading the vault binding it is changing; single-file native-only agents (no key binding) reload without a registry. An **invalid edit never takes a working fleet offline**: the last-known-good generation keeps serving, the rejection is logged loudly and recorded once per distinct broken state — a failed rejection-evidence write is retried on the next tick so a temporary outage never loses the record — and reverting the edit clears the rejection. While the same broken bytes stay on disk they are not re-scanned on every tick (#575): the next full scan runs one interval after the rejection, then at doubling waits up to 30s (or the interval, when that is longer), so a fix outside the files, such as a key stored in the vault, is picked up within that; any change to the files is scanned at the next tick. The same backoff paces the retry of an activation that was rolled back because its record could not be written: an evidence-store outage costs one rebuild per 30 s at most, and the activation lands at the first retry after the store is back. In-flight requests and runs finish on the generation they captured at entry. `GET /v1/agents/fleet` (admin) reports the active generation, membership with `enabled` flags, and the most recent rejection with per-path causes from **one coherent read** (a rolled-back generation is never reported active) — the running server is the operational source of truth.

**Removed-agent data lifecycle (`orphan_retention_days`, #269).** Memory and session rows whose agent has left the catalog (removed by a reload) age out under this fixed org-level floor (default `90`), independent of any live agent policy — so orphaned data can never persist indefinitely. Rows for agents still in the catalog follow that agent's own `audit.retention_days` / `memory.retention_days`; session rows of an agent whose declared `audit` section leaves `retention_days` unset are not swept at all ([Audit configuration](#audit-configuration)).

**Hot vs restart-required.** Hot-reloadable: agent file contents (`enabled`, identity metadata, key binding *name*, policy overrides), `agents_dir` membership and the contents of the principal mapping file (`principals_file`, #644; **Unreleased:** on `main`, not in v1.18.3 or earlier). Restart-required: the `principals_file` key itself (unreleased, as above), the company action policy (`gateway.organization_policy.constraints.forbidden_tools` / `.action_approvals`, #425 — loaded once at start and frozen into every generation; a restart activates the change as a new effective generation and invalidates approvals established under the old one), trigger/webhook **definitions** and webhook secret values (#297, #479 — dispatch still re-resolves the current generation, so `enabled` and policy edits govern the next firing), `gateway:` block (organization policy, providers), listeners/ports, scanner infrastructure, pricing and sovereignty. **Key rotation** via `talon secrets set` alone is not detected (the file digest is unchanged) — rotate = set the secret + restart, or change the agent file's content (an mtime-only `touch` leaves the digest unchanged and is not detected). A provider key (`gateway.providers.<name>.secret_name`) is different: it is read from the vault for each request, so a new value set with `talon secrets set` is used from the next request without a restart. **Secret deletion/revocation of an *enabled* agent is likewise NOT a hot revocation:** the reload cannot build a valid registry for that agent, so the whole generation is rejected and last-known-good keeps the old key serving. To revoke access, **disable** the agent — that IS hot: the disabled generation activates with the prior key carried forward as a *denial-only* identity (the gateway returns an attributed 403; the tenant-API surface rejects it), so the old credential authorizes nothing — or restart.

**`talon agents add <name>` (#472).** Registers an existing AI application as one AI use case of an `agents_dir` installation without hand-editing YAML. Guide: [connect an existing application](../guides/add-talon-to-existing-app.md). It writes `<agents_dir>/<name>/agent.talon.yaml` declaring only `agent.name`, `description` (`--description`), `tenant_id` (`--tenant`, default `default`), the key binding `key.secret_name: <name>-talon-key`, `policies.cost_limits: {}` and, with `--owner`, `metadata.owner`. Every policy is therefore the organization policy (`gateway.organization_policy`) until the file adds a restriction, and company constraints cannot be lifted from it. It generates a 192-bit key, stores it in the vault as `<name>-talon-key` with an ACL that only this use case in its tenant can read, and prints it **once**, last, in a block of its own, after the registration has completed. One use case has one active key; the command never binds or replaces an existing secret (the unreleased `--use-existing-key` option was removed: a key someone already knows could keep authenticating after a failed registration).

**What the command prints.** The registered identity and owner; the configuration file; the signed registration record; the company policy the use case runs under, rendered from the canonical effective-policy projection (the lines `talon agents show <name> --effective` prints, each rule with its winning layer and precedence); activation; how to connect the application; how to verify its first request; what the command did not verify; then the key. Everything above the key block is free of secrets.

**The company policy is checked and reported, in two separate statements.** The command reads the gateway config `talon serve` loads (`TALON_GATEWAY_CONFIG`, default `talon.config.yaml`):
- **What the file declares.** Three cases: no gateway config; a gateway config **without** a `gateway.organization_policy` block (only the loader's built-in defaults would apply, which nobody chose); or an explicit organization policy, which is summarised. Only the last is a company policy. In the first two cases the registration is **refused** unless `--no-company-policy` states that this is intended, and the result then carries a warning. A present but invalid gateway config is an error.
- **Whether it is active.** A configured policy is called `ACTIVE` only when a running gateway of this installation reports having loaded that exact file (by digest, from its runtime record). Otherwise the output says `NOT PROVEN ACTIVE` with the reason. The company policy is read at start; a change needs a restart.

**What the command prints** is a short answer, in this order: what was registered (owner and purpose are written to the file as the use case's declared operating record, `agent.use_case.owners.technical` and `agent.use_case.purpose`, the record `talon agents` and the console show); the company policy that applies, the company's defaults apart from what always binds, from the canonical effective-policy projection; whether a running Talon serves it (`Active` only when a running process loaded the use case; a running gateway that has not loaded the current gateway config is a warning); where to point the application; how to verify; and last, in a block of its own, the key. The layer that wins each rule, its precedence and every other fact are `talon agents show <name> --effective`.

**The connection recipe is stated only as far as it is established.** One base URL `<talon-url>/v1/proxy/<provider>/v1` per provider the gateway config enables; when no provider is enabled the output says that no endpoint can be named. The address is never named: `<talon-url>` stays a placeholder, and the output says that it is the address of the Talon gateway serving this installation, supplied by the operator. A server that answers at some address is not thereby this installation's gateway, so none is looked for. Other paths are referenced from the [integration chooser](../guides/choosing-integration-path.md).

**`talon agents` and `talon agents show <name>`** are the operator's views of the result. The listing has one line per use case: `STATE` (the file), `RUNTIME` (what a running process has loaded, from its own runtime record), `LAST REQUEST` (observed traffic), cost and `ATTENTION`. The single view adds the policy line, the newest request with its evidence, and one next step (`verification.next` of the effective report: a fixed mapping from the report's facts to a sentence and, where one exists, a command). Neither says "healthy" for a use case that nothing has loaded or reached, and a blocking health condition (an exhausted cap, a policy that denies all new work) leads the status and the next step whatever earlier traffic verified. Both human views show this machine's installation from its own files, evidence and runtime records and ask no server. With `--url <server>` they show the fleet facts that server reports, alone, with the statement that no verification was performed: a server's rows are never combined with this machine's evidence, because nothing a server reports identifies its installation (a fleet generation is a digest of configuration content). `--effective` is this machine's report and refuses `--url`. `--json` is unchanged: the fleet rows, server-first. See [operate AI use cases](../guides/operate-ai-use-cases.md).

**The operational contract.** The evidence store, the vault and the agent file share no transaction, so a registration is **not atomic** and is not described as one. Serialization, order and ownership are what make it safe:
1. **One registration at a time per installation.** Before it writes anything, `talon agents add` takes an advisory lock on `<data_dir>/registration.lock`, plans again under it (what it read before may be stale) and holds it until its terminal record is written. The data directory is the scope because it holds both shared stores: the evidence store and the vault, whose secret name `<name>-talon-key` carries no tenant. Registrations given different `--tenant` values or different `agents_dir` paths therefore serialize too. A second registration waits up to 30 seconds, then refuses without writing. The operating system releases the lock when the process exits, however it exits: a killed registration leaves no lock. The lock exists on Unix platforms; Talon's released executables are Linux and macOS. On a platform without it `talon agents add` refuses to run and creates nothing (`--dry-run` still works): a registration is never run unserialized.
2. **Nothing is registered and no store is changed when** a check refuses. *Before the lock*, creating nothing at all: `agents_dir` is unset, the name is not valid, the existing fleet does not validate, the company policy is missing (see above) or invalid, or the generated file fails the loader and the effective action-policy compiler. *Under the lock*: the name is registered, or an agent file or a vault secret of that name exists that no unfinished registration accounts for. Whether a name is free is never decided before the lock, because a key or a file under it may be the work in progress of a registration that is running; such a refusal can therefore leave the empty lock file (and the data directory, on an installation that had none) and nothing else. The vault and the evidence store are read through read-only connections for these checks.
3. **A signed `agent_registration_intent` record** is written first. It commits to what the registration is about to create: the vault secret's name and the **ownership token** of the key version (a random value the vault assigns to that version, issued before the key is stored; it is not the key and not derived from it), and, for the agent file, its path, its SHA-256 and its **registration marker**. The marker is a random value this registration writes into the generated file as a comment line (`# registration: …`; not a secret, not configuration, no effect on policy or identity). Without it the generated file is the same for every registration of the same name, owner and tenant, and its digest would also match a file someone else created with that content.
4. **The key is created only if absent** (one statement on the vault's primary key). An existing secret is never overwritten.
5. **The agent file is created without overwriting**, after the key exists, so a running server never loads a use case whose key is missing. Publication is tracked on its own: once the file is linked into place it is this registration's file whether or not removing the temporary file then succeeds. A temporary file that could not be removed is reported as `leftover:` in the output and in the completion record; it is never treated as a failed publication.
6. **The fleet is re-scanned**, then a signed `agent_registered` record completes the registration. No record carries the key. The key is printed only after this record.
7. **A failure with an error undoes only what this registration created:** its own version of the key, by ownership token (a secret someone else stored under the name meanwhile is left alone), and the very file it published, identified by file identity, modification time, size and content digest (a file that was substituted under the same path is left alone and named). It writes a signed `agent_registration_rolled_back` record naming the cause and what was removed. Anything it could not remove is named in the error; otherwise the error states that nothing was left behind. When the rollback record itself cannot be written (the evidence store became unavailable), the artifacts are still removed and the error says that the rollback is not recorded: the next `talon agents add <name>` finds nothing of that registration, writes the missing `agent_registration_rolled_back` record and proceeds. A running server that loaded the use case between step 5 and the rollback drops it on its next reload (`agents_reload_interval`, default 2s).
8. **A process that dies** after step 3 cleans up nothing, and its lock is gone. What it leaves (a key that was never shown, possibly an agent file a running server loads) cannot be used by anyone. A signed intent without a terminal record does not say why it has none, so `talon doctor` (`agent_registrations`) reports three states and keeps them apart: **IN PROGRESS** when the registration lock is held (a registration is running; not a fault, nothing to do), **INTERRUPTED** when the lock is free, **UNRESOLVED** when the lock cannot be probed. Recovery is by proof, never by the existence of the intent, and happens under the lock in the next `talon agents add <name>`: the key version whose ownership token equals the intent's is removed, and the agent file is removed when all of this holds: it carries the intent's registration marker, it is at the committed path, the digest of the whole file equals the committed one, and it is a regular file in a real directory (a symbolic link at the file or at the use case's directory is never followed or removed). The interrupted registration is then recorded as rolled back and the new registration proceeds (`Recovered` lines in the output). When none of the committed artifacts exists, it is recorded as rolled back and nothing is touched. When something under the name is **not** what the intent committed to (other content, no marker or another one, a link, another key version, an intent of an earlier version that recorded no marker or no token, an intent whose signature does not verify, an intent that committed to an agent file under another `agents_dir` than this run uses), nothing is changed and nothing is written; the message states what exists and what it was compared with, and recommends no deletion. The limit of this proof is content: a copy of the file made byte for byte, marker included, at the committed path cannot be told from the original.
9. **After the completion record** the registration stands. If the key could not be shown (for example the terminal closed), it cannot be shown again: replace it ([replace a key](../guides/operate-ai-use-cases.md#how-do-i-replace-a-key)).

`--dry-run` prints the file and the company policy and writes nothing: no directory, vault, evidence store or lock file is created on a fresh installation, and existing stores stay byte-identical. It lists unfinished registrations of the name with what the lock says about them, and judges none; while a registration is running it does not judge whether a name is taken either. On a real first registration the command creates `agents_dir` and the data directory when they do not exist. A running `talon serve` loads the new use case within `agents_reload_interval`. *(Backed by `TestAgentsAdd_FirstAndSecondUseCase`, `TestAgentsAdd_RefusesWithoutWriting`, `TestAgentsAdd_FailureAtEveryStepIsRolledBack`, `TestAgentsAdd_AStepItselfFails`, `TestAgentsAdd_AbruptProcessDeathAtEveryStep`, `TestAgentsAdd_ConcurrentRegistrationsOneWinner`, `TestAgentsAdd_RollbackRemovesOnlyItsOwnKey`, `TestAgentsAdd_DryRunWritesNothing`, `TestAgentsAdd_DryRunOnAFreshInstallationCreatesNothing`, `TestAgentsAdd_DryRunLeavesExistingStoresUntouched`, `TestAgentsAdd_CompanyPolicyIsRequiredAndReported`, `TestAgentsAdd_RecoveryRemovesAFileOnlyWhenItIsProvablyTheRegistrations`, `TestAgentsAdd_RefusesWhereTheLockIsNotAvailable`, `TestAgentsAdd_LiveRegistrationIsInProgressNeverInterrupted`, `TestAgentsAdd_PlanningBeforeTheLockNeverJudgesTheName`, `TestAgentsAdd_ARunningRegistrationIsNeverJudgedByItsArtifacts`, `TestAgentsAdd_UnfinishedIntentNeverJustifiesDeletingWhatItDidNotCreate`, `TestAgentsAdd_PublicationIsTrackedApartFromTempFileCleanup`, `TestLock_ExclusivePerDataDirectory`, `TestLock_ReleasedWhenTheHolderIsKilled`, `TestFindUnresolved_OldIntentsStayVisibleAndPartialListsSaySo`, `TestRun_ReportsInterruptedRegistrations`, `TestRegistrationsResult_StatesAreKeptApart`, and with real processes `TestE2E_Onboarding_FirstAndSecondApplication`, `TestE2E_Onboarding_CredentialLifecycle`, `TestE2E_Onboarding_ConcurrentProcessesOneWinner`.)*

**`talon agents enable|disable <name>` (#268).** The config-backed kill switch: `enabled: false` denies NEW work for that agent (gateway requests → attributed 403 `agent_disabled`; native runs and trigger dispatch → refused before any lifecycle state) while in-flight work finishes. The command is **host-local by design** (it edits the YAML on this machine; remote administration is out of scope), rewrites the file atomically via a structural YAML edit that preserves comments, and records **intent + completion** as signed evidence in the agent's tenant — a failed completion record rolls the file back so recorded and actual state never diverge. A running `talon serve` applies the change within the reload interval.

```
talon.config.yaml
└── agents_dir: ./agents

./agents/
├── customer-support/agent.talon.yaml
├── coding/agent.talon.yaml
└── summarizer/agent.talon.yaml
```

**Every execution surface resolves the same fleet (#267).** Each discovered agent gets a **compiled runtime bundle** — its own OPA engine, policy-aware PII scanner, and router (routing rules + cost limits over the shared provider clients) — published as ONE atomic generation. The gateway identity registry, `talon run --agent <name>`, the server run API (`/v1/agents/run`, native chat), and trigger dispatch all resolve agents from that catalog, so an agent can never execute under another agent's engine or routing; a run captures one generation at entry and completes under it. Schedules and webhooks register at startup for every discovered agent (definition changes are restart-required, #297); memory retention runs per agent under that agent's own policy. Naming an unknown agent errors explicitly, listing the discovered agents (#290; see LIMITATIONS.md §8 for the remaining single-policy edges: MCP/graph interception, offline `talon costs` caps).

**Removed keys fail validation** (breaking changes, #266/#287): `gateway.callers[]` (with `tenant_key`), `gateway.default_policy`, `organization_policy.require_caller_id`, `identify_by: source_ip`, `trusted_proxy_cidrs`, and `rate_limits.per_caller_requests_per_min` are rejected at config load with an explicit error naming the replacement. The flat `organization_policy` keys are likewise rejected with migration errors naming each key's new home (#287): `default_pii_action` → `defaults.pii_action`, `response_pii_action` → `defaults.response_pii_action`, `max_daily_cost` / `max_monthly_cost` → `defaults.daily_cost` / `defaults.monthly_cost` (the per-agent baselines the old keys were) or `constraints.max_daily_cost` / `max_monthly_cost` (new: org ceilings no agent can exceed), `tool_policy_action` → `defaults.tool_policy_action`, `attachment_policy` → `defaults.attachment_policy`, and `allowed_providers`, `allowed_models` / `blocked_models`, `max_data_tier`, `forbidden_tools`, `egress` → the same names under `constraints.`. A config written for a removed layout never runs silently ungoverned.

**Unknown keys fail load** (strict decoding, #266): the entire `gateway:` block is decoded with unknown-field rejection, because several of its settings enforce security boundaries — a typo like `allowed_provider:` must fail loudly rather than silently disable an intended organization hard constraint. Gateway settings must live under a top-level `gateway:` block: the old root-layout form (gateway fields at the file root) is removed and fails load with a migration error, because it could only ever be decoded permissively. The accepted surface is published as `schemas/talon.config.schema.json` and kept in lockstep with the runtime by a parity test (`TestConfigSchema_RuntimeParity`).

**Model-less requests fail closed under model policies**: the OpenAI-compatible extractor does not require a `model` field, and some compatible endpoints apply a server-side default. When any model allowlist/blocklist (agent or organization) is active, a request that omits its model is denied with `model_required_for_policy_evaluation` — the prompt never crosses the provider boundary unevaluated, and `blocked_models: ["*"]` genuinely blocks every request.

#### Identity resolution and effective policy

Every request to the proxy presents an agent key (`Authorization: Bearer <key>` or `x-api-key: <key>`). The gateway matches it against the identity registry in constant time; an unknown or missing key is rejected with `401 Invalid or missing agent key`. There is no source-IP identity and no anonymous fallback — the only non-key path is the explicit synthetic identity injected in-process by `talon serve --proxy-quickstart`.

```
presented key ──► known agent? ──yes──► agent identity ─► org baseline + agent override ─► effective policy
                        │ no
                        ▼
                     reject      (only exception: explicit quickstart synthetic identity)
```

The effective policy for one request is: **organization baseline (`organization_policy.defaults`) → the agent's one override → provider destination constraints**. Provider constraints (`allowed_models` / `blocked_models`, `forbidden_tools`, `tool_policy_action` on the provider entry) are hard constraints applied to the already-resolved policy — not a second override layer. The organization additionally declares its own hard constraints (`organization_policy.constraints`: `allowed_providers`, `allowed_models` / `blocked_models`, `allowed_tools`, `forbidden_tools`, budget ceilings, `max_data_tier`, `egress`) that bind every agent regardless of its override. One function (`ResolveEffectivePolicy`, `internal/gateway/effective.go`) computes this for enforcement, failover candidate checks, `talon costs`, and the `/v1/costs/budget` endpoint; nothing re-derives baseline + override independently.

Per-field contract (mirrors `internal/gateway/effective.go`; the code and this table are kept in sync):

| Field | Contract |
|---|---|
| `defaults.daily_cost` / `defaults.monthly_cost` | override replaces when > 0 |
| `defaults.session_cost` | override replaces when > 0 (#283) |
| `constraints.max_daily_cost` / `max_monthly_cost` / `max_session_cost` | org budget **ceilings**: enforced by their own Rego rules alongside the resolved per-agent cap; an override can never raise them; deny reasons name the organization (#287/#283); 0 = no ceiling |
| `defaults.pii_action` | monotonic: the baseline is a floor and the override applies only when **stricter** (`block` > `redact` > `warn` > `allow`); a weaker override is ignored |
| `defaults.response_pii_action` | baseline level: falls back to `defaults.pii_action`; override level: same monotonic tighten-only rule — and the override's **input** `pii_action` does **not** cascade to the response action. Streaming semantics per action: see [below](#response-pii-actions-and-streaming) |
| allowed / blocked models | override replaces when non-empty; organization lists (`constraints.allowed_models` / `.blocked_models`) and provider lists are hard constraints the override never escapes |
| `constraints.allowed_providers` | agent list narrows within the organization hard constraint; empty = unrestricted at that level; a provider must pass **both** lists |
| `constraints.max_data_tier` | organization cap is a ceiling; the agent override applies only when **lower** (tighter) |
| `allowed_tools` | most-specific non-empty list wins; `constraints.allowed_tools` is a **hard** org allowlist checked in addition — a tool must pass both (#282) |
| `constraints.forbidden_tools` | union of org ∪ provider ∪ override, glob patterns (`*`, `delete_*`; a malformed glob or a pattern containing a comma or a control character is a load error); for **catalogued actions** the organization entries are the company DENY no use case can lift (#425) |
| `constraints.action_approvals` | company approval requirements for catalogued actions (`rules.<id>.actions` + `approver_groups`; `argument_rules.<id>` — `actions`, `argument`, `type`, `operator`, `value`, `effect`, `approver_groups`: typed conditions on one argument that require approval or deny, which a use case can add to but never lift, #205, see [Action Gateway](action-gateway.md#argument-rules-205)), compiled with each use case's `policies.approvals.rules` into one effective action policy; a use case may add rules but a rule matching a company-governed action must name the same approver groups (#425); group names follow the approver store's grammar (`[a-z0-9][a-z0-9_-]{0,63}`). Not a gateway-traffic control: it governs the Action Gateway on both serving modes |
| `defaults.tool_policy_action` | operator layers merge most-specific (provider > org default); the agent layer is monotonic — an agent can tighten `filter` → `block` but never loosen `block` → `filter` (#287) |
| `defaults.attachment_policy` | baseline only (#266) |
| `constraints.egress` | logical intersection: the organization egress and the agent egress are both evaluated and a destination must pass **both** — the agent narrows within the org boundary, never widens or replaces it |

Timeout phases (`gateway.timeouts`):

| Key | Default | Bounds |
|-----|---------|--------|
| `connect_timeout` | `10s` | Connection establishment: TCP dial + TLS handshake. |
| `response_header_timeout` | `request_timeout` | Wait for upstream response headers (time-to-first-byte) after the request is sent. Non-streaming LLM calls with large inputs routinely take >10s before headers — keep this at least as generous as your longest expected generation. |
| `request_timeout` | `120s` | Entire request lifecycle for non-streaming responses, including reading the full body. Also bounds a streaming request until the response is identified as SSE; from that point `stream_idle_timeout` takes over (#217). Raise for long non-streaming generations. |
| `stream_idle_timeout` | `60s` | Maximum silence between upstream stream chunks. A live SSE stream may run past `request_timeout` as long as chunks keep arriving; silence longer than this aborts the stream with the family-correct terminal error event, or with HTTP 504 when the stream has not delivered its first event yet. `0` disables idle enforcement. Raise for slow local providers (CPU inference can pause >60s before the first token). |

Provider auth mode:

- `gateway.providers.<provider>.upstream_auth_mode`:
  - `secret` (default): read provider credential from Talon vault (`secret_name` required).
  - `client_bearer`: forward the presented bearer token upstream. **Rejected at config load outside `--proxy-quickstart`** — in a normal gateway the presented bearer is a Talon agent key, and forwarding it upstream would leak workload credentials (#266). The quickstart profile is built in-process, so no YAML config can enable this mode.

Responses API store handling:

- `gateway.providers.<provider>.responses_store_mode` controls the OpenAI Responses API `store` field:
  - `preserve` (default): forward the client's `store` intent untouched — an explicit `store: false` is honored for every client. This is the right choice for Codex CLI (which sends `store: false` and resends the full transcript each turn).
  - `force_if_absent`: set `store: true` only when the client sent no `store` field. Opt-in for clients that reference `previous_response_id` across turns (e.g. OpenClaw) — stored items are required or follow-up turns 404.
  - `force_true`: always set `store: true`, overriding an explicit client `store: false`. Any such override is recorded in signed evidence (gateway annotation `responses_store_overridden`), because it reverses the client's stated retention intent.

Quickstart note:

- `talon serve --proxy-quickstart` builds gateway config in memory (no YAML required).
- Use [proxy quickstart reference](proxy-quickstart.md) for quickstart flags/env and compatibility limits.

#### Egress rules (destination × data classification)

`gateway.organization_policy.constraints.egress` restricts which destinations (providers
and/or regions) each data classification tier may leave Talon for. The check runs in
the policy evaluation step — before secrets are retrieved and before any
request bytes reach the upstream — and the decision is recorded in signed
evidence (`egress_decision`, evidence integrity spec v1.2). This supports
data-transfer controls (e.g. GDPR Chapter V transfer policies, ISO 27001
A.5.14 information transfer); Talon provides the enforcement and evidence,
not a compliance determination.

```yaml
gateway:
  providers:
    openai:
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
      region: "US"        # destination region used by egress rules
    mistral-eu:
      base_url: "https://api.mistral.ai"
      secret_name: "mistral-api-key"
      region: "EU"
  organization_policy:
    constraints:
      egress:
        default_action: allow   # applied when no rule covers the request's tier
        rules:
          - tier: public                        # alias for 0
            allowed_providers: ["*"]            # public data: anywhere
          - tier: internal                      # alias for 1
            allowed_providers: ["openai", "mistral-eu"]
          - tier: confidential                  # alias for 2
            allowed_regions: ["EU", "LOCAL"]    # PII: EU/local destinations only
```

Behavior:

- Tiers may be written as numbers (`0`, `1`, `2`) or named aliases (`public`,
  `internal`, `confidential`; case-insensitive) — same ascending-sensitivity
  convention as ISO 27001 practice and Microsoft Purview/AGT. The aliases also
  work for `policies.data_classification.max_data_tier` in agent files.
  Evidence records always store the numeric tier.

- A request is allowed when **any** rule for its tier matches the destination,
  either by provider name (`allowed_providers`, `"*"` = any) or by the
  provider's resolved region (`allowed_regions`).
- `allowed_providers` values are normalized to lowercase and `allowed_regions`
  to uppercase at load time (except `"*"` and `"unknown"`). Provider
  `region` fields follow the same uppercase convention.
- A destination with an **unknown region never matches** `allowed_regions`
  (fail-closed): set `gateway.providers.<name>.region` explicitly for custom
  `base_url` endpoints. Known providers fall back to registry metadata.
- `default_action: deny` turns the policy into an allowlist: tiers without a
  rule are denied.
- Per-agent layer: `policies.egress` in the agent file is a **second
  boundary evaluated alongside** the organization policy — a destination must
  be permitted by **both** (logical intersection). The agent can only narrow
  within the organization boundary; it can never widen or replace it.
- When no `egress` block is configured at either level, egress is not
  evaluated and behavior is unchanged.
- Denials return HTTP 403 with machine code
  `egress_tier_destination_disallowed` (rule exists for the tier, destination
  not permitted) or `egress_destination_disallowed` (no rule for the tier,
  `default_action: deny`), and map to the `POLICY_DENIED_EGRESS` explanation
  code. Egress denials are always enforced — the request is never forwarded
  (#442).

**Relationship to `llm.routing.data_sovereignty_mode`:** the two controls are
complementary and share the same sources of truth, but govern different
planes. (Note: `data_sovereignty_mode` is itself set by the top-level
[`sovereignty.mode`](#sovereignty-block-data-residency--air-gap) when present —
declare the posture there once.)

- `data_sovereignty_mode` (`eu_strict` / `eu_preferred` / `global`) applies
  when **Talon selects the provider** — agent runs (`talon run`, triggers,
  agent chat). The router filters candidates via `routing.rego` and records
  the choice in the `routing_decision` evidence section.
- Gateway `egress` rules apply when **the agent has already chosen the
  provider** (it is in the proxy URL). The gateway cannot reroute; it can only
  allow or deny, recorded in the `egress_decision` evidence section.
- Both resolve a provider's location from the same registry metadata
  (`EU`/`US`/`LOCAL` jurisdictions), with an explicit per-provider `region`
  override taking precedence. Routing candidates always carry registry
  metadata; the gateway may face an unregistered upstream, in which case its
  region resolves to `unknown`, which never matches an `allowed_regions` list
  (fail closed).
- The gateway does **not** auto-derive egress rules from
  `data_sovereignty_mode`. If you run agents with `eu_strict`, mirror it at
  the gateway explicitly:

```yaml
gateway:
  organization_policy:
    constraints:
      egress:
        default_action: deny
        rules:
          - tier: public
            allowed_regions: ["EU", "LOCAL"]
          - tier: internal
            allowed_regions: ["EU", "LOCAL"]
          - tier: confidential
            allowed_regions: ["EU", "LOCAL"]
```

  (`global` ≈ no egress block; `eu_preferred` has no egress equivalent — a
  preference order only makes sense when Talon picks the provider, not when
  it admits an agent-chosen one.)

#### Provider fallback chains (error-driven failover)

**Scope: this is same-wire-format failover, not cross-provider translation.**
A chain moves traffic between endpoints that speak the same API — an
OpenAI-compatible endpoint to another OpenAI-compatible endpoint, or an
Anthropic-compatible endpoint to another Anthropic-compatible one. Talon does
not translate request/response schemas between families (e.g. OpenAI ↔
Anthropic); the body is forwarded as-is except for an optional model rewrite,
and cross-family chains are rejected at config load.

On a **transient** upstream failure (timeout, connection failure, HTTP 429 or
5xx) Talon retries the request against the ordered fallback chain. A
permanent error from the **primary** (401/403/4xx) passes through unchanged —
it never triggers failover. Once failover **is** engaged, only a successful
response ends the chain: a fallback candidate that fails for any reason
(including a permanent 401 from a misconfigured secret) is recorded as a
failed attempt and the walk continues to the next candidate. When the chain
is exhausted the request **fails closed**: the client gets an error and the
refusal is recorded as a governance outcome — a failed fallback is never
evidenced as "the provider actually used".

Every candidate passes a filter pipeline before dispatch:

- **Sovereignty (hard invariant):** under `sovereignty.mode: eu_strict` a
  non-EU/LOCAL candidate is always skipped — Talon never dispatches outside
  EU/LOCAL under eu_strict.
- **Agent provider allowlist (hard):** a candidate outside the agent's
  `policies.allowed_providers` is never dispatched.
- **Target tool policy and gateway policy:** each candidate re-runs the
  target provider's tool policy and the full gateway policy with the
  candidate's provider, model, recomputed cost estimate, destination region,
  and session context — the same input surface as the primary. A denial
  skips the candidate; a denied candidate is never dispatched (#442).

Gateway (proxy path) — chain per provider; all members must share the
provider's API family. The family defaults by name (`anthropic` → Anthropic
Messages API, everything else → OpenAI-compatible); set `api_family`
explicitly for aliased endpoints — it drives request parsing, PII redaction,
tool filtering, provider-native error shape, chain validation, and upstream
auth conventions (x-api-key + anthropic-version vs bearer):

```yaml
gateway:
  providers:
    openai:
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
      region: "EU"
      fallback:
        - provider: "mistral-eu"        # tried in order on transient failure
          model: "mistral-large-latest" # optional: rewrite the body's model field
    mistral-eu:
      base_url: "https://api.mistral.ai"
      secret_name: "mistral-api-key"
      region: "EU"
    anthropic-eu:
      base_url: "https://eu.anthropic.example.com"
      secret_name: "anthropic-eu-key"
      region: "EU"
      api_family: "anthropic"   # anthropic-compatible alias: joins anthropic chains
```

Agent runs (`talon run`) — chain per routing tier; candidates are re-checked
against the compliance routing policy (sovereignty) before dispatch:

```yaml
policies:
  model_routing:
    tier_1:
      primary: gpt-4o
      fallback_chain:        # supersedes the legacy single `fallback` for error-driven failover
        - mistral-large-latest
        - llama3:70b
```

Evidence: each failed attempt is a separate signed record
(`gateway_failover_attempt` / `llm_failover_attempt`, `failover.role:
failed_attempt`), and each failover engagement gets exactly one terminal
record — the fallback decision (`failover.role: fallback_decision` with the
provider actually used and links to the failed attempts) or the fail-closed
outcome (`failover.role: fail_closed`). For gateway requests the terminal
lives on the request's final record; agent runs persist a dedicated
`llm_failover_decision` record per engagement. All records of one engagement
share a `failover_group_id` — an agentic run makes many LLM calls under one
correlation ID, and each call's chain verifies independently. Verify with
`talon audit verify --failover [correlation-id]`. OTel spans expose
`talon.provider.original`, `talon.provider.selected`, and
`talon.provider.fallback_reason`.

**Relationship to `compliance.data_residency` (agent policy):** that field is
a *declaration*, not an enforcement knob — it is stamped into evidence and
used by auditor exports. If you declare `data_residency: eu` but run with
`data_sovereignty_mode: eu_preferred` or `global`, non-EU providers remain
reachable and `talon compliance ropa` adds a `consistency:` warning when
non-EU destinations appear in the data-flow evidence. To make enforcement
match the declaration, set `data_sovereignty_mode: eu_strict` (and configure
an EU or local provider).


#### Response PII actions and streaming

`response_pii_action` selects what the response-side detector may do, and that decides whether a streaming (SSE) response can be delivered as it arrives (#476):

| Action | Streaming delivery | Response scan | May alter delivered bytes | Preventive |
|---|---|---|---|---|
| `allow` | streams normally | none | no | no |
| `warn` | streams normally — each SSE event is flushed to the client as the provider emits it | **after delivery**, over a bounded capture (4 MiB of raw SSE per response) | no | no — post-delivery observation; cannot recall PII already delivered |
| `redact` | buffered: the whole stream is held until the verdict | before release | yes | yes |
| `block` | buffered: the whole stream is held until the decision | before release | yes (withheld, HTTP 451) | yes |

Signed evidence records which of these happened in `classification.response_scan`: `action`, `enforcement` (`post_delivery_observation` for a streamed `warn`, `observation` for a non-streaming `warn`, `preventive` for `redact`/`block`, `preventive_per_unit` for `redact`/`block` on a stream that an external runtime holds unit by unit — OpenShell `STREAM_BYTES`; withheld from the first unit carrying PII on, never redacted), `status` (`complete` | `incomplete`) and, when incomplete, `incomplete_reason` (`capture_limit_exceeded`, `upstream_error`, `client_cancelled`, `scanner_unavailable`, `no_text_content`), plus `bytes_observed` / `capture_limit` for streamed observations. An incomplete observation is never a clean scan: `output_pii_detected: false` only means "none found in what was observed". A scanner failure after delivery leaves the delivered stream untouched and marks the observation incomplete; under `redact`/`block` scanner failure stays fail-closed (HTTP 502). A non-streaming response is scanned before the write. What is scanned is the answer text and the tool-call arguments the model returns (their string values). Under `redact`/`block`, a 2xx body or buffered stream of no Chat Completions, Anthropic Messages or Responses shape is scanned as raw text, and the record carries `gateway_annotations: ["response_text_body_scanned"]`. Under `warn` such a body records `no_text_content`. Where redaction cannot keep the response intact — tool-call arguments that are not JSON, a Chat Completions or Anthropic stream that carries tool calls, a stream of no known shape — `redact` withholds it (HTTP 451) instead ([limitations](../../LIMITATIONS.md#5-scanner-compatibility-boundary)).

### OpenShell delegated boundary (`gateway.openshell`)

Optional (#482/#457). When enabled, `talon serve --gateway` additionally serves NVIDIA OpenShell's supervisor-middleware gRPC contract (pinned to and live-tested against OpenShell v0.1.3, v0.1.4 pinned; extension protocol 1.0 negotiated at `Describe`) so OpenShell can ask Talon to decide model requests its sandbox network policy admits, **before** OpenShell injects the provider credential, and — with `response_governance` — to inspect the provider's response before the sandbox receives it (actual usage and cost settlement, response PII policy). With `self_destination`, a sandbox request addressed to Talon's own Action Gateway is authenticated at the hop and carried to ingress as a request-bound workload assertion. Talon does not dispatch, retry or fall back on the model path and never sees the provider key. `talon doctor --gateway-config <file>` reports the `openshell` checks (transport, identity keys, bindings, self destination, response governance). Full guide: [docs/integration/openshell.md](../integration/openshell.md).

```yaml
gateway:
  openshell:
    enabled: true
    listen: "0.0.0.0:50051"          # reachable from the OpenShell gateway AND every sandbox supervisor
    tls:
      cert_file: /etc/talon/openshell-middleware.pem
      key_file:  /etc/talon/openshell-middleware-key.pem
    # allow_insecure_transport: true  # plaintext h2c for local fixtures only; OpenShell sends no caller token → everything denied
    identity:
      issuer:   "openshell-gateway:<gateway_id>"           # exact iss claim of the supervisor's extension JWT
      audience: "urn:openshell:extension:middleware:talon"  # exact registration audience
      jwks_url: "https://<openshell-gateway>/.well-known/jwks.json"  # exactly one of jwks_url | jwks_file
    self_destination:                                 # optional: sandboxes reach Talon's OWN Action Gateway here
      hosts: ["talon.corp.example"]                   # or "host:port" when a provider shares the hostname
      assertion_ttl: 60s                              # workload assertion lifetime, 5s–5m
    response_governance:                              # recommended: HTTP_RESPONSE / PRE_RETURN
      enabled: true
      settlement_timeout: 5m                          # unobserved responses settle with the estimate after this (30s–1h)
      max_capture_bytes: 1048576                      # response body bound (≤ max_payload_bytes)
      max_pending: 10000                              # settlement ledger bound; new requests refused beyond it (100–1000000)
      ledger_retention: 720h                          # settled ledger rows pruned after this (24h–8760h); pending rows never
    middleware_name: talon            # default talon; must equal the gateway.toml registration name
    max_payload_bytes: 4194304        # default and ceiling 4 MiB
    request_timeout: 10s              # advertised in the manifest; 10ms–30s
```

| Key | Required | Notes |
|---|---|---|
| `listen` | yes | gRPC bind address |
| `tls.cert_file` / `tls.key_file` | yes unless `allow_insecure_transport` | HTTPS with ALPN h2 |
| `identity.issuer`, `identity.audience` | yes | exact-match trust anchors; caller tokens with any other value are rejected before evaluation |
| `identity.jwks_url` or `identity.jwks_file` | exactly one | Ed25519 (OKP) keys; the URL must be https (loopback http allowed) |

Destination → provider mapping uses the **host** of each enabled provider's `base_url`; a host with no match is denied with `destination_not_governed`. Sandbox identities are bound to use cases in the agent file (`agent.workload_identity.bindings`), never here.

### Gateway metrics API

When the gateway is enabled, Talon serves a real-time metrics snapshot. Access is controlled by `TALON_ADMIN_KEY` (`X-Talon-Admin-Key` header). Talon ships no browser dashboard; `talon metrics` reads the same snapshot.

Metrics endpoints:

| Endpoint | Description |
|----------|-------------|
| `GET /api/v1/metrics` | Metrics snapshot as JSON (programmatic access). |
| `GET /api/v1/metrics/stream` | Server-Sent Events stream (one snapshot every 5 seconds). |

Both endpoints require the admin key:

- `X-Talon-Admin-Key: <TALON_ADMIN_KEY>` (preferred)
- or `Authorization: Bearer <TALON_ADMIN_KEY>` (fallback)

Query-string and cookie credentials are not accepted.

See [Gateway metrics API reference](gateway-metrics-api.md) for the full API schema and snapshot field descriptions.

### Server and API

- **Admin key:** Set `TALON_ADMIN_KEY` to protect admin-only and metrics endpoints.
- **Agent keys:** each agent's vault-bound traffic key (`agent.key.secret_name`) authenticates `/v1/proxy` **and** the tenant-scoped evidence/costs/status APIs, scoped to the agent's derived tenant.
- **Gateway:** Enable with `--gateway` and `--gateway-config <path>`. See [How to choose your integration path](../guides/choosing-integration-path.md) and gateway guides.
- **Governed MCP:** every `talon serve` serves `POST /mcp` for the AI use cases that declare MCP action sources; the use case's key is the identity. `--proxy-config` was removed (#431). See [governed MCP tools](../guides/mcp-governed-tools.md).
- **Auth model:** See [Authentication and key scopes](authentication-and-key-scopes.md) for endpoint-to-key mapping (agent keys vs admin key).
- **Operational control:** Run management, overrides, and tool approval gates are exposed via admin API. See [Operational control plane](operational-control-plane.md).

#### Tool approval remediation hook

The admin approval endpoint supports a minimal remediation mode that performs
re-redact/re-scan before approval is finalized:

```json
POST /v1/tool-approvals/{id}/decide
{
  "decision": "approve",
  "reason": "apply remediation",
  "remediation": { "mode": "re_redact_rescan" }
}
```

Behavior:

- If remediation passes verification, approval is recorded with remediation metadata.
- If remediation fails, the request remains pending (no bypass) and returns `422`.

### Observability

| Variable | Purpose | Default |
|----------|---------|---------|
| `TALON_OTEL_ENABLED` | Write OpenTelemetry traces and metrics to stdout (the same as `--otel`). | `false` |

There is no OTLP exporter: `OTEL_EXPORTER_OTLP_ENDPOINT` is not read, and traces and metrics go to stdout only.

See [Observability](../OBSERVABILITY.md) for the full metrics catalogue. The Prometheus + Grafana stack in [examples/observability](../../examples/observability/) expects OTLP from Talon and therefore receives nothing from this version.
