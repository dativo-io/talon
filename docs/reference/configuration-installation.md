# Configuration reference: installation (`talon.config.yaml` top level and environment)

The top-level settings of `talon.config.yaml` other than `gateway:` ([gateway](configuration-gateway.md)) and fleet membership ([fleet](configuration-fleet.md)): data directory, keys, listener, LLM routing, sovereignty, cache, scanner, controller identity, observability, and the environment variables. Entry page: [Configuration reference](configuration.md).

`talon.config.yaml` is read by Viper, which merges environment variables, the config file and defaults. `talon doctor` checks it (cache, evidence path, gateway and more). `schemas/talon.config.schema.json` describes it; its parity with the runtime is test-checked, but schema acceptance is not proof that a key has an effect.

## Environment variables

The **top-level** scalar keys of `talon.config.yaml` can be set as `TALON_<KEY>` (upper case): `data_dir` → `TALON_DATA_DIR`, `agents_dir` → `TALON_AGENTS_DIR`, and so on. An environment variable takes precedence over the config file; a command-line flag that is set takes precedence over both. Nested keys (anything under `gateway:`, `llm:`, `cache:`, `scanner:` …) have no environment variable.

Not every `TALON_*` variable is a config field. `TALON_GATEWAY_CONFIG`, `TALON_ADMIN_KEY`, `TALON_MCP_ALLOWED_ORIGINS`, `TALON_APPROVER_KEY`, `TALON_OPERATOR`, `TALON_OTEL_ENABLED` and `TALON_METRICS_RECONCILE_*` are read directly by the commands that use them and have no `talon.config.yaml` key. `credentials_file` is the opposite: it is read from the config file only, and setting `TALON_CREDENTIALS_FILE` while the config names a key file is an error ([crypto keys](#crypto-keys)).

| Variable | Purpose | Default |
|----------|---------|---------|
| `TALON_DATA_DIR` | `data_dir`: base directory for state (vault, evidence, memory DBs). For project-scoped evaluation use `TALON_DATA_DIR=$(pwd)/.talon`. | `~/.talon` |
| `TALON_SECRETS_KEY` | `secrets_key`: AES-256 vault key, 32 raw bytes or 64 hex chars (256 bits). | Derived from the data-directory path (not secret; development only) |
| `TALON_SIGNING_KEY` | `signing_key`: HMAC key, >=32 raw bytes or 64+ hex chars (>=256 bits). | Derived from the data-directory path (not secret; development only) |
| `TALON_DEFAULT_POLICY` | `default_policy`: filename of the agent policy file. | `agent.talon.yaml` |
| `TALON_GATEWAY_CONFIG` | Gateway config file read by native-only `talon serve`, `talon run`, `talon plan execute` and the offline commands (`talon validate`, `talon actions`, `talon agents`, `talon costs`, `talon backup`) for the organization baseline, the company action policy (#425) and the destination rules of native runs (#432). Unset, they read `--gateway-config` when it is passed to `talon serve`, else the operator config the command read (`--config`, `./talon.config.yaml`, `~/.talon/talon.config.yaml`). An absent file means no company policy; a present but invalid file is an error for every one of them. | the operator config that was read, else `./talon.config.yaml` |
| `TALON_MAX_ATTACHMENT_MB` | `max_attachment_mb`: max attachment size in MB for agent runs. | `10` |
| `TALON_OLLAMA_BASE_URL` | `ollama_base_url`: Ollama endpoint. | `http://localhost:11434` |
| `TALON_ADMIN_KEY` | Admin key for control-plane and metrics endpoints (serve only). Loaded from the key file when the config names one ([crypto keys](#crypto-keys)). | — |
| `TALON_MCP_ALLOWED_ORIGINS` | Comma-separated browser origins allowed on `/mcp` in addition to absent, loopback and same-host `Origin` (DNS-rebinding guard, #447). `*` is ignored; the CORS wildcard never applies to MCP. | — |
| `TALON_AGENTS_DIR` | `agents_dir`: fleet directory scanned for `agent.talon.yaml` files ([fleet](configuration-fleet.md#agents_dir-fleet-mode-267)). | unset (single-file mode) |
| `TALON_AGENTS_RELOAD_INTERVAL` | `agents_reload_interval`: how often `talon serve` re-scans the agent source; `0` disables. | `2s` |
| `TALON_ORPHAN_RETENTION_DAYS` | `orphan_retention_days`: retention of memory and session rows of agents that left the catalog. | `90` |
| `TALON_PRINCIPALS_FILE` | `principals_file`: consumer principal mapping. **Unreleased:** on `main`, not in v1.18.6 or earlier. | unset |
| `TALON_OLLAMA_MAX_NUM_PREDICT` | `ollama_max_num_predict` (integer): output-token ceiling for the native Ollama provider (`talon run`, `talon plan`, `talon serve` native runs); Ollama's `num_predict` becomes the caller's `max_tokens` capped at this value, or this value when the caller sets none. Unset, `0` or negative leaves `max_tokens` unchanged. Gateway traffic to an Ollama provider is not affected. | unset |
| `TALON_LOG_LEVEL`, `TALON_LOG_FORMAT` | `log_level` (`debug`, `info`, `warn`, `error`) and `log_format` (`console`, `json`); the `--log-level` / `--log-format` flags win when set. | `info`, `console` |
| `TALON_APPROVER_KEY` | Approver credential for `talon approvals` (read from the environment only, never a flag). | — |
| `TALON_OPERATOR` | Operator name recorded in the evidence of operator commands (`talon agents add`, `enable`, `disable`, `talon backup resume`, `talon audit import-external`). | `$USER`, else `cli` |
| `TALON_METRICS_RECONCILE_INTERVAL`, `TALON_METRICS_RECONCILE_WINDOW` | `talon serve --gateway`: interval and look-back window of the metrics reconciliation with the evidence store (Go durations; an unparsable value is ignored). | `30s`, `24h` |
| `TALON_OTEL_ENABLED` | See [Observability](#observability). | `false` |
| `OPENAI_API_KEY` | OpenAI key (dev fallback when not in vault). | -- |
| `OPENAI_BASE_URL` | OpenAI-compatible API base URL (e.g. for tests). | -- |
| `ANTHROPIC_API_KEY` | Anthropic key (dev fallback). | -- |
| `AWS_REGION` | AWS region for Bedrock. | -- |

## Crypto keys

With no keys configured, Talon derives deterministic keys from the data directory path. The path is the only input, so anyone who knows it (for example `/home/talon/.talon` in the container image) can compute both keys, decrypt the vault and sign evidence that verifies. This is acceptable for local development and **not for production**. Set explicit keys with full AES-256 / HMAC strength (256 bits); 64 hex characters decode to 32 bytes.

```bash
export TALON_SECRETS_KEY=$(openssl rand -hex 32)
export TALON_SIGNING_KEY=$(openssl rand -hex 32)
```

### `credentials_file` (since v1.18)

Bare name of the file holding the installation's keys; `talon init --gateway` writes `credentials_file: talon.env`. Every command that reads this config file loads `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` and `TALON_ADMIN_KEY` from it into its own environment, so nothing is sourced into the shell.

| Rule | What happens |
|---|---|
| Location | A bare file name, resolved in the config file's own directory. A path, `..` or a non-string value is an error; an empty value names no key file. No other directory is searched, and `TALON_CREDENTIALS_FILE` set in the environment is an error |
| Format | Read as data, never as shell: `NAME=value` lines for exactly the three keys (each once, all three), `#` comment lines and blank lines. Any other name, `export`, quotes, spaces, `$`, backticks or a duplicate is an error. Values are letters, digits and `+/=_.-`; `TALON_SECRETS_KEY` and `TALON_SIGNING_KEY` must be valid keys, `TALON_ADMIN_KEY` at least 32 characters |
| Trust | The key file is opened without following a symbolic link and must be a regular file of the current user that gives other users no access at all (`0600`). The config file naming it is checked the same way after it was read (others may read it, not change it). Linux and macOS only |
| Precedence | A key variable already set (non-empty) in the environment must equal the file's value; a different value stops the command and names the variable. The config file must not also set `secrets_key` or `signing_key`. An empty variable counts as unset |
| Failure | A named file that is missing, malformed, untrusted or unreadable stops every command that loads the config, also when the three keys are in the environment (`talon doctor` reports it as `credentials_file`). Talon never falls back to generated keys for it |
| Output | No value is printed; errors name the file, the line and the variable |

Without `credentials_file`, keys come from the environment (or the config file), else are derived. That is the shape of a service-managed deployment: the service manager injects the three keys (systemd `EnvironmentFile`, a secret manager) and the config names no key file; alternatively the service user owns the key file and talon commands run as that user. Where the config names its key file, `talon secrets set`, `delete`, `rotate` and the key write of `talon agents add` refuse a `TALON_SECRETS_KEY` that decrypts none of the existing vault entries, instead of writing or deleting under a second key. A replaced `TALON_SIGNING_KEY` is a rotation ([threat model](threat-model.md)): new records are signed with it.

## Serve block (listen address, since v1.18)

```yaml
serve:
  host: 127.0.0.1   # this machine only; other machines go through a TLS proxy
```

| Key | Default | Purpose |
|-----|---------|---------|
| `serve.host` | unset: every interface | The address `talon serve` listens on when `--host` is not given |

An explicit `--host` wins; without the block nothing changes (container images rely on the every-interface default). `talon init --gateway` writes `127.0.0.1`. A running server publishes its listen address in its runtime record; `talon doctor` (Running Talon) states it and sends one administrative request without a credential. Where the config names its key file, an answer (a server of v1.18.5 or earlier without the admin key) or an address other than `serve.host` fails; otherwise both are warnings. Changing the block needs a restart.

## LLM block

Optional. Configures the provider registry and data sovereignty routing used by `talon run` and the agent runner.

| Key | Purpose |
|---------|---------|
| `llm.providers` | Map of provider IDs to `type`, `config` and `enabled`. When it names providers, native runs use only the enabled ones ([types and settings](#providers-of-native-runs)). |
| `llm.routing.data_sovereignty_mode` | `eu_strict`, `eu_preferred` or `global`. When set, the router evaluates each candidate with OPA `routing.rego` and records the selected provider and rejected candidates in evidence. **Superseded by [`sovereignty.mode`](#sovereignty-block-data-residency--air-gap)**: when that is set it is the source of truth and overrides this value (with a warning). |
| `llm.pricing_file` | Path to the price list (default `pricing/models.yaml`). Every cost and spending cap uses it; it replaces the built-in list, and a model it does not price is refused by the gateway ([the price list](provider-registry.md#the-price-list)). Relative to the directory `talon serve` runs in with `agents_dir`, otherwise to the policy file's. |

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

Full reference: [Provider registry](provider-registry.md).

### Providers of native runs

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

`talon run`, `talon plan execute` and the native API find the provider by the model's name, among the entries of `llm.providers`, without the ones that say `enabled: false`. A model that none of them serves is refused before a request is sent, also when another provider's key is in the environment or the vault. `talon validate` names such models and missing settings. The LLM gateway does not read this section.

| `type` | Models | `config` | Key: secret in the vault, environment variable |
|---|---|---|---|
| `openai` | `gpt-…` | `base_url` (default: `OPENAI_BASE_URL`, then OpenAI) | `openai-api-key`, `OPENAI_API_KEY` |
| `azure-openai` | `gpt-…`, before `openai` | `resource_name` or `base_url`; `region`; `deployment_name` | `azure-openai-key`, `AZURE_OPENAI_KEY` |
| `anthropic` | `claude-…` | `base_url` | `anthropic-api-key`, `ANTHROPIC_API_KEY` |
| `bedrock` | a name with a vendor prefix (`anthropic.claude-…`), also behind a geography (`eu.anthropic.claude-…`), and tiers with `bedrock_only` | `region` (default: `AWS_REGION`, then `eu-central-1`) | AWS credentials |
| `vertex` | `gemini-…` | `project` (default: `GOOGLE_CLOUD_PROJECT`), `region` (default: `europe-west1`), `base_url` | Google's Application Default Credentials |
| `mistral` | `mistral-…`, `ministral-…`, `codestral-…`, `magistral-…`, `devstral-…`, `pixtral-…` | `base_url` | `mistral-api-key`, `MISTRAL_API_KEY` |
| `cohere` | `command-…` | `base_url` | `cohere-api-key`, `COHERE_API_KEY` |
| `qwen` | `qwen…` without a colon | `base_url` (default: `https://dashscope.aliyuncs.com`, in China; `talon init --provider qwen --region ap-southeast-1` writes `https://dashscope-intl.aliyuncs.com`, Alibaba's International scope; of the other regions it accepts only `cn-beijing`) | `dashscope-api-key`, `DASHSCOPE_API_KEY` |
| `ollama` | `llama…`, `mistral…`, `gemma…`, `phi…` | `base_url` (default: `ollama_base_url`), `max_num_predict` | none |
| `generic-openai` | every name no other enabled provider serves | `base_url` (default: `OPENAI_BASE_URL`); `jurisdiction` (`US` by default) | `generic-openai-key`; `OPENAI_API_KEY` only when the address comes from `OPENAI_BASE_URL` |

```yaml
llm:
  providers:
    azure-openai:
      type: azure-openai
      enabled: true
      config:
        resource_name: my-resource     # https://my-resource.openai.azure.com
        region: westeurope
```

- **Keys.** `key_env` names another environment variable. A key in the environment is used before the one in the vault; for `generic-openai` it is the other way round. A key written into the file is not read. A `base_url` in a `generic-openai` entry may be another vendor's, so `OPENAI_API_KEY` is not sent there, even when `key_env` names it (`talon init` wrote that up to v1.18.6); `talon validate` says so. Store the key as `generic-openai-key`, or name another variable.
- **Azure OpenAI.** A model goes to the deployment of the same name. With `deployment_name`, every model goes to that one, and records and prices keep the model's name. Talon uses the v1 API, which needs no `api_version`.
- **`region`** of Azure OpenAI states where the resource is; Talon cannot check it. Without an EU region the signed record says `US`, and [`eu_strict`](#eu_strict) refuses the request, naming the entry and its region.
- **Bedrock.** AWS serves current Claude models through inference profiles. The geography in front of the name says where a request may be processed: `eu.`, `us.`, `global.` and others. Talon goes by that prefix, also when the profile is named by its ARN or belongs to a vendor Talon does not list. `eu.` counts as the configured region, and every other geography as outside the EU, so [`eu_strict`](#eu_strict) refuses it, as a tier's model and as the `fallback_model` of a budget. AWS lists the Regions of a profile on the page of the model.
- **Mistral or Ollama.** When both are enabled, names that end in `-latest` or a four-digit release go to Mistral and the others to Ollama.
- **One entry for each type.** Of two enabled entries with the same type, the first by name is used, and `talon validate` says so.
- **No entries.** Without `llm.providers`, OpenAI, Anthropic and Ollama are available, and Bedrock when `AWS_REGION` is set.

Limits:

- The clients of Azure OpenAI, Bedrock, Vertex AI, Mistral, Cohere, Qwen and `generic-openai` are tested against local servers that answer as the vendors' documentation describes. They have not run against the live services.
- A native run is one request without tools or streaming, with an [output limit](configuration-agent.md#budget-enforcement). Talon knows a model that thinks first by its name: OpenAI's `o…` and `gpt-5…` and later, Claude 4.7 and later, every Gemini model, `mistral-large-latest`, `mistral-large-4…`, `magistral-…`, `qwen3.5…` and later, and Cohere's `…-reasoning-…`. Any other model that thinks, for example behind `generic-openai`, has 2,000 tokens for both, and its answer can be cut off.
- Vertex AI: Google's own models only. Its multi-region `eu` is not on Talon's list of EU regions, so `eu_strict` refuses it.
- `eu_strict` refuses `generic-openai` whatever `jurisdiction` says. Use the LLM gateway, whose entry declares its `region`.
- The built-in price list has no prices for `generic-openai`. Until you [add them](provider-registry.md#a-model-without-a-price), a run under a spending cap is refused.
- The air-gap transport guard covers the LLM gateway, not native runs: these reach every enabled provider and, for Vertex AI, Google's sign-in service.

## Sovereignty block (data residency & air-gap)

Optional. The top-level `sovereignty:` block is the **single source of truth** for the data-sovereignty posture of **both** the `talon run` agent path and the gateway; set it here rather than under `llm.routing`.

| Field | Values | Purpose |
|-------|--------|---------|
| `sovereignty.mode` | `eu_strict`, `eu_preferred`, `global` | Source of truth; overrides a conflicting `llm.routing.data_sovereignty_mode` with a warning. `eu_strict` rules: [below](#eu_strict). `eu_preferred` and `global` impose no hard gate. |
| `sovereignty.deployment_mode` | `standard`, `air_gap` | `air_gap` is a stricter sub-mode that **implies `eu_strict`** (a looser `mode` is rejected). It adds deny-by-default EU/LOCAL gateway egress, a transport-level egress allowlist guard, and rejects generated default crypto keys ([air-gapped deployment](../guides/air-gapped-deployment.md)). |
| `sovereignty.allowed_egress_hosts` | list of host or URL strings | Optional extension of the air-gap transport allowlist, in addition to `ollama_base_url`, enabled gateway `base_url`s and loopback. |

### `eu_strict`

- Declared non-EU/LOCAL providers are **excluded from routing** (ERROR log at startup) and **denied at the gateway** (HTTP 403 + audit evidence). The process continues, unless `deployment_mode: air_gap` is set without explicit crypto keys.
- Covers operator-keyed providers (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`), `llm.providers` entries and enabled gateway upstreams. Non-declared registry defaults are filtered silently.
- Region-aware providers (Bedrock, Azure OpenAI, Vertex) are gated on their **configured region**, not just metadata: `AWS_REGION=us-east-1` excludes Bedrock, `AWS_REGION=eu-central-1` keeps it routable.

**Precedence:** `sovereignty.mode` (and `deployment_mode: air_gap`, which forces `eu_strict`) wins over `llm.routing.data_sovereignty_mode`. A `sovereignty` block in a `--gateway-config` file is merged with the operator config fail-safe (the stronger posture wins) before validation.

```yaml
sovereignty:
  mode: eu_strict                 # source of truth; excludes non-EU providers
  deployment_mode: air_gap        # optional: implies eu_strict + egress hardening
  allowed_egress_hosts:           # optional extra private EU endpoints
    - "llm.internal.example"
```

**Which native runs:** every one is routed under the mode: `talon run`, the run API, triggers and approved plans. In v1.18.5 and earlier, triggers and approved plans skip the routing policy, so a tier 2 prompt can reach a cloud provider there.

**Tier 2 under a mode.** With any mode set, `global` included, a native run whose input is tier 2 is routed to a `LOCAL` provider only. A `tier_2` routing that names a cloud model is refused before any call (`no provider allowed by routing policy for tier 2`); the run ends with an error, not a policy denial. With no mode set, no routing policy applies and the tier's model is used, so only explicit [destination rules](configuration-agent.md#destination-rules-of-native-runs) restrict tier 2. `talon init --provider <cloud provider>` writes a mode (`global` unless `--data-sovereignty` names another) and a cloud `tier_2` model: route `tier_2` to a local model, or remove the mode. **Unreleased:** on `main`, not in v1.18.6 or earlier. `talon init`, `talon validate` and `talon run --dry-run` name such a tier; in v1.18.6 a dry run reports `ALLOWED` for it.

**`talon doctor` checks:** `sovereignty_providers` warns when exclusions exist but compliant providers remain and fails only when nothing EU/LOCAL is routable. Gateway and native routability are checked **independently**: with `--gateway-config`, the gateway must have at least one compliant enabled provider, and a compliant native/LLM provider does not mask an all-excluded gateway. `air_gap_crypto_keys` fails on default keys; `air_gap_egress_guard` probes the transport. Gateway egress rules are a separate control: [egress](configuration-gateway.md#egress-rules-destination--data-classification).

## Cache block

Optional governed semantic cache, off by default. Checked by `talon doctor`.

| Key | Default | Purpose |
|-----|---------|---------|
| `cache.enabled` | `false` | Turn the semantic cache on. |
| `cache.default_ttl` | `3600` | Entry TTL in seconds. |
| `cache.ttl_by_tier` | — | Optional per-tier TTL overrides in seconds, keyed by `public`, `internal`, `confidential`; unlisted tiers fall back to `default_ttl`. |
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

## Scanner block (external PII engines)

Optional. Selects **one** globally active PII scanner engine per Talon instance. When absent, the built-in regex scanner is used (zero config, no runtime dependency). An external engine **replaces** the built-in scanner (no result merging) and is **fail-closed**: a scan timeout or error blocks egress wherever the declared rule action gates (`redact`/`block`); `warn` never gates.

| Key | Default | Purpose |
|-----|---------|---------|
| `scanner.type` | `regex` | `regex` (built-in), `presidio` (Presidio analyzer REST sidecar), `http` (custom engine speaking the Presidio wire format), or `llm` (OpenAI-compatible endpoint prompted for NER, e.g. Ollama). |
| `scanner.endpoint` | — | `http(s)://host:port` or `unix:///path/to.sock`. Required for `presidio`/`http`; defaults to `ollama_base_url` + `/v1` for `llm`. |
| `scanner.timeout` | `10s` | Per-scan deadline. No retries: a timeout is an engine failure and blocks under gating rule actions (`redact`/`block`). |
| `scanner.min_score` | `0.5` | Entities below this confidence are discarded. |
| `scanner.language` | `en` | Forwarded in Presidio `/analyze` requests. |
| `scanner.offset_encoding` | per type | Override the offset encoding the engine reports: `byte` or `rune`. Defaults: `presidio` → `rune` (stock Presidio reports codepoint offsets), `http` → `byte`. |
| `scanner.name` | engine type | Detector identity recorded in evidence. |
| `scanner.engine_version` | — | Operator-declared version recorded in evidence. |
| `scanner.entities` | — | Optional entity-type list. presidio/http: forwarded in each `/analyze` request. llm: replaces the policy-derived list in the NER prompt, the lever for shrinking prompt size (and CPU scan latency) to the types you govern. |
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

Under `sovereignty.deployment_mode: air_gap`, only provably local endpoints are accepted (unix sockets, loopback, private/link-local addresses). Wire protocol, fail-closed semantics and deployment patterns: [External scanner engines](external-scanners.md).

## Compliance block (controller identity)

Optional. Org-level declared facts for auditor exports, owned by the platform team with the DPO. The controller identity populates GDPR Art. 30(1)(a) in the RoPA export; per-agent processing declarations live in `agent.talon.yaml` ([declarations](configuration-agent.md#compliance-declarations-auditor-exports)).

```yaml
compliance:
  controller:
    name: "Example GmbH"
    contact: "privacy@example.eu"
    dpo_contact: "dpo@example.eu"
    address: "Examplestr. 1, 10115 Berlin, Germany"
    # representative: "Example EU Rep B.V."   # where applicable (GDPR Art. 27)
```

## Observability

| Variable | Purpose | Default |
|----------|---------|---------|
| `TALON_OTEL_ENABLED` | Write OpenTelemetry traces and metrics to stdout (the same as `--otel`). | `false` |

There is no OTLP exporter: `OTEL_EXPORTER_OTLP_ENDPOINT` is not read, and traces and metrics go to stdout only. Metrics catalogue: [Observability](../OBSERVABILITY.md). The Prometheus + Grafana stack in [examples/observability](../../examples/observability/) expects OTLP from Talon and therefore receives nothing from this version.

## How the files are created (`talon init`)

- **In a terminal (TTY):** `talon init` runs an interactive wizard: workload type, framework pack (e.g. OpenClaw), LLM provider, data residency (EU strict / preferred / global), compliance features, and optional EU compliance policy packs (GDPR, NIS2, DORA, EU AI Act). It writes both `agent.talon.yaml` and `talon.config.yaml` and prints vault-first next steps.
- **Non-interactive:** `talon init --scaffold` for default templates, or `talon init --pack <id>` for a starter pack (e.g. `openclaw`, `fintech-eu`). Scripts can use `talon init --provider openai --name my-agent` (optional `--data-sovereignty`, `--features`).
- **Connect existing applications through the gateway (since v1.18):** `talon init --gateway` creates, in the current directory, `talon.env` (the installation's `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` and `TALON_ADMIN_KEY`: random 256-bit values, mode `0600`, never printed), `talon.config.yaml` (`credentials_file: talon.env`, `agents_dir: ./agents`, `serve.host: 127.0.0.1`, the OpenAI provider and a company policy in `gateway.organization_policy`), `pricing/models.yaml` (the price list; in v1.18.6 and earlier it is not written) and `agents/`, then prints the next steps. Every command run with that configuration loads the keys from `talon.env` ([crypto keys](#crypto-keys)). It never overwrites or edits an existing file (a repeated run changes nothing; an interrupted one is completed by the next), takes no other `init` flag, and writes nothing when an existing `talon.env` is open to other users or lacks a key, or when the data directory already holds a vault or evidence that new keys could not open. It writes no `agent.talon.yaml`: use cases are registered with `talon agents add`. See [connect an existing application](../guides/add-talon-to-existing-app.md).
- **Try a fleet with a synthetic provider:** `talon init --pack fleet-quickstart` creates the same kind of installation as `talon init --gateway`, the same way (generated keys in `talon.env`, nothing replaced, a directory holding another installation refused), with `data_dir: .talon`, one provider pointing at a synthetic provider on `127.0.0.1`, a company policy, and `quickstart.sh`, which registers three example use cases and runs them. It takes no other init flag. See [Quick Start](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker).
- **Flags of the generated configuration:** `--pack` and `--scaffold` write fixed files and refuse `--provider`, `--region`, `--data-sovereignty`, `--features`, `--agent-output`, `--infra-output` and `--dry-run`. v1.18.6 and earlier ignore them.
- **Compliance policy packs:** `--compliance gdpr,nis2` (or `all`) merges curated EU policy packs into the generated `agent.talon.yaml` on every init path (wizard, `--pack`, `--scaffold`, scripted). Each applied pack annotates the output with the articles it supports, linked to `internal/compliance/mapping.go`. See the [Policy packs guide](../guides/policy-packs.md).
- **List options:** `talon init --list-providers`, `talon init --list-packs`, `talon init --list-features`, `talon init --list-compliance`.
