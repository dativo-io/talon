# Configuration reference: gateway (`gateway:` in `talon.config.yaml`)

The `gateway:` block configures the LLM API proxy that `talon serve --gateway` runs (`--gateway-config <path>`). Active policy is always enforced: the rule actions you declare (`pii_action: warn|redact|block`, allowlists, budgets, egress) decide how permissive the gateway is. How the organization policy combines with each agent's override: [effective policy](configuration.md#identity-resolution-and-effective-policy). Fleet membership and reload: [fleet](configuration-fleet.md).

**Unknown keys fail load** (strict decoding, #266): a typo like `allowed_provider:` must fail loudly, not silently disable an organization hard constraint. Gateway settings live under a top-level `gateway:` block; the old root layout fails load with a migration error. The accepted surface is published as `schemas/talon.config.schema.json`, kept in step with the runtime by `TestConfigSchema_RuntimeParity`.

## Gateway block

| Key | Contract |
|---------|---------|
| `gateway.enabled` | Boolean, default `false`. Does not start or stop the gateway: `talon serve --gateway` serves it either way and overrides `false` with a log line; a native-only `talon serve` ignores it. Read offline only: when `true`, `talon validate` refuses agent triggers as gateway mode does, `talon doctor` counts the enabled `gateway.providers` as LLM providers, and the Operations Console expects a running gateway process |
| `gateway.listen_prefix` | String, default `/v1/proxy` (empty becomes the default). Gateway only. `talon serve` always mounts the gateway at `/v1/proxy`. In v1.18.6 any other value loads and breaks it: requests to `/v1/proxy/…` get `400` ("does not match gateway prefix") and requests to the new prefix `404`, with no upstream call. **Unreleased:** on `main`, not in v1.18.6 or earlier. `talon validate`, `talon doctor` and `talon serve` refuse any value other than `/v1/proxy` (or `/v1/proxy/`) at load. Leave it unset |
| `gateway.providers` | LLM provider connections ([below](#providers)). |
| `gateway.organization_policy` | The organization policy every agent inherits, in two classes (#287): `defaults:`, per-agent starting values with field-specific precedence (positive budget overrides replace; PII and tool-policy action overrides can only tighten; attachment policy is company-owned), and `constraints:`, organization-wide **hard bounds** an agent may only tighten within (`allowed_providers`, `allowed_models` / `blocked_models`, `allowed_tools`, `forbidden_tools`, `action_approvals`, `max_daily_cost` / `max_monthly_cost` / `max_session_cost`, `max_data_tier`, `egress`). Per-field contract: [effective policy](configuration.md#identity-resolution-and-effective-policy). **Unreleased:** on `main`, not in v1.18.6 or earlier. Its provider, model, egress and `max_data_tier` constraints bind [native runs](#native-runs-and-company-destination-rules) too |
| `gateway.organization_policy.constraints.action_approvals` | The company action policy for catalogued actions (#425): [Action Gateway](action-gateway.md#company-action-policy-talonconfigyaml-425) |
| `gateway.organization_policy.scan_tool_content` | Observation-only PII scan of tool-related request content, and, since v1.18.6, of reasoning the provider signed: `evidence_only` (default) records findings in signed evidence (`classification.tool_content`); `off` disables it. Top-level in `organization_policy`, not under `defaults:` / `constraints:`. Enforcement on tool content is not offered until per-block-type tool redaction exists (#212) |
| `gateway.organization_policy.cost_webhook_url` | URL, default unset. `https`, or `http` to `localhost`, `127.0.0.1` or `*.localhost` only; any other value fails load. Gateway only (`/v1/proxy` and the OpenShell delegated path); native runs use the agent's `policies.cost_limits.budget_alert_webhook`. After the signed record commits, Talon POSTs one JSON event: `budget_threshold` when a use case's daily or monthly spend first reaches 80%, then 95%, of its binding cap in a UTC day or month, `budget_denied` for a `budget_exceeded` or `session_budget_exceeded` denial. Delivery is asynchronous, 10-second timeout, no retry; a failure is logged and the evidence stands |
| `gateway.organization_policy.defaults.retry` | Object, default absent: no retries. Gateway `/v1/proxy` only; not the OpenShell delegated path or native runs. `max_attempts` (0–5) retries a transient primary failure (timeout, connection error, 429, 5xx) on the same provider before the [fallback chain](#provider-fallback-chains-error-driven-failover), never after response bytes reached the client. Backoff is exponential with full jitter from `initial_backoff` (default `250ms`), at least a numeric `Retry-After`, at most `max_backoff` (default `2s`, ceiling `30s`); invalid values fail load. Each failed attempt is a signed record; a retry after a charged attempt is admitted against the caps again. An agent's `policies.retries` replaces the whole block |
| `gateway.rate_limits` | `global_requests_per_min` (default 300) and `per_agent_requests_per_min` (default 60), integers ≥ 1. A request over a limit is answered `429 rate_limited`. The per-use-case default is one request per second sustained: set both deliberately for a pilot |
| `gateway.timeouts` | Upstream timeouts, one per request phase ([below](#timeouts)) |
| `gateway.openshell` | Delegated boundary for NVIDIA OpenShell ([below](#openshell-delegated-boundary-gatewayopenshell)) |
| `gateway.response_scanning.enabled` | **Accepted and has no effect.** `true` does not enable response scanning and `false` does not disable it. Response PII handling is `organization_policy.defaults.response_pii_action` ([below](#response-pii-actions-and-streaming)). `talon validate`, `talon doctor` and `talon serve` at startup warn when the block is present, whatever its value |
| `gateway.network_interception` | **Accepted and has no effect.** `enabled`, `intercept_hosts` and `tls` are parsed and read nowhere: there is no DNS/TLS interception. A client is governed only when it is configured with Talon's URL and a use-case key ([LIMITATIONS §6](../../LIMITATIONS.md#6-deployment-and-key-management-assumptions)). `talon validate`, `talon doctor` and `talon serve` at startup warn when the block is present |
| `gateway.organization_policy.log_prompts`, `log_responses`, `log_response_preview_chars` | **Accepted and have no effect** on what is stored ([data inventory](data-inventory.md)). Warned about (**Unreleased:** on `main`, not in v1.18.6 or earlier) |

**Model-less requests fail closed under model policies and spending caps.** Some compatible endpoints apply a server-side default model. When any model allowlist or blocklist (agent, provider or organization) is active, a request without a model is denied `model_required_for_policy_evaluation`: the prompt never crosses the provider boundary unevaluated, and `blocked_models: ["*"]` blocks every request. Without a model policy the same request is refused under a spending cap, because no cap can count it, unless the price list declares the provider free. A batch (`POST /v1/messages/batches`) names a model per item, where Talon does not read it, so it is refused in the same way: send its requests one at a time. The answer is `400` with this code in every case on `main`, not in v1.18.6 or earlier ([error contract](error-contract.md)).

### Every model a request names

Since v1.18.6; v1.18.5 and earlier check `model` only, and their record names it whichever model answered.

A request can name models beside its `model`, and the provider may run any of them. Before anything is sent, each one must pass the same model lists and, under a spending cap, have a price. The admission estimate is that of the dearest.

| In the request | What is checked |
|---|---|
| `fallbacks` (Anthropic: another model answers when the first one refuses) | every model in the list |
| `fallbacks: "default"` (Anthropic chooses the model) | refused `model_not_allowed` while a model list applies, because the model is not known in advance |
| `models`, or `fallbacks` as names (routers with an OpenAI-format API) | every model in the list |
| `model` of a tool (Anthropic's advisor, an image generation tool) | that model, unless tool governance removes the tool. An OpenAI-format tool model needs no price: providers bill it per call |

A field counts each time it appears and in any letter case, `model` included. One that cannot be read is treated like `"default"`. A request may name at most 16 models beside its own. A failover target is held to its own provider's lists for the same models.

The signed record names the model that answered (`execution.model_used`) and, when it is another one, the requested model (`execution.original_model`); its cost: [answers from another model](financial-semantics.md#answers-from-another-model).

**Not covered:** a provider that substitutes a model without being asked, one that takes the model from the URL path, and the model of a provider-side tool that the request does not name. Do not send a use case with a model list to a provider that picks models on its own. Another name in the response is recorded when the request allowed other models or the response reports a fallback; on the OpenShell delegated path only in the second case.

## Providers

Keys of `gateway.providers.<name>`:

| Key | Contract |
|---|---|
| `base_url` | Upstream endpoint, required for an enabled provider. Its **host** is also the destination OpenShell requests are mapped by |
| `secret_name` | Vault entry holding the provider credential, read for each request: a new value set with `talon secrets set` is used from the next request without a restart |
| `region` | Destination region for egress rules and sovereignty (`EU`, `US`, `LOCAL`, …; uppercased). Overrides registry metadata; set it for custom `base_url` endpoints, whose region is otherwise `unknown`. A Bedrock inference profile of another geography than `eu.` (`global.…`, `us.…`), named in the request body, counts as processed there, whatever this says. The ID of an application inference profile does not show where that is |
| `allowed_models` / `blocked_models` / `forbidden_tools` / `tool_policy_action` | Destination constraints applied to the already-resolved policy, not a second override layer |
| `provider_retention_days` | **Unreleased:** on `main`, not in v1.18.6 or earlier. Declared days the provider account keeps request data, unverified: [retention limit](configuration.md#provider-retention-limit) |
| `api_family` | `openai` or `anthropic`. Defaults by name (`anthropic` → Anthropic Messages API, everything else → OpenAI-compatible); set it for aliased endpoints. It drives request parsing, PII redaction, tool filtering, provider-native error shape, chain validation and upstream auth conventions (`x-api-key` + `anthropic-version` vs bearer) |
| `fallback` | Ordered failover chain ([below](#provider-fallback-chains-error-driven-failover)) |
| `upstream_auth_mode` | `secret` (default): read the provider credential from the vault (`secret_name` required). `client_bearer` (forward the presented bearer upstream) is **rejected at config load outside `--proxy-quickstart`**: in a normal gateway the presented bearer is a Talon agent key, and forwarding it would leak workload credentials (#266) |
| `responses_store_mode` | OpenAI Responses API `store` field, below |
| `inject_stream_usage` | Boolean, default `true`. Gateway only, providers whose `api_family` is `openai`. On a `stream: true` request to `/v1/chat/completions`, sets `stream_options.include_usage: true`, keeping the client's other `stream_options`, so the upstream sends a final usage chunk; without one, the request's recorded cost is the admission estimate. `false` forwards the client body unchanged. Responses API and non-streaming requests, and a non-object `stream_options`, are never altered |

`responses_store_mode` values:

- `preserve` (default): forward the client's `store` intent untouched: an explicit `store: false` is honored. Right for Codex CLI, which sends `store: false` and the full transcript each turn.
- `force_if_absent`: set `store: true` only when the client sent no `store` field. Opt-in for clients that reference `previous_response_id` across turns (e.g. OpenClaw): stored items are required or follow-up turns 404.
- `force_true`: always set `store: true`, overriding an explicit `store: false`. Every override is recorded in signed evidence (gateway annotation `responses_store_overridden`), because it reverses the client's stated retention intent.

`talon serve --proxy-quickstart` builds the gateway config in memory (no YAML); its flags, environment and limits: [proxy quickstart reference](proxy-quickstart.md).

## Timeouts

`gateway.timeouts`:

| Key | Default | Bounds |
|-----|---------|--------|
| `connect_timeout` | `10s` | Connection establishment: TCP dial + TLS handshake. |
| `response_header_timeout` | `request_timeout` | Wait for upstream response headers (time-to-first-byte). Non-streaming LLM calls with large inputs routinely take >10s before headers: keep this at least as generous as your longest expected generation. |
| `request_timeout` | `120s` | Entire request lifecycle for non-streaming responses, including reading the body. Also bounds a streaming request until the response is identified as SSE; from then `stream_idle_timeout` takes over (#217). |
| `stream_idle_timeout` | `60s` | Maximum silence between upstream stream chunks. A live SSE stream may run past `request_timeout` while chunks keep arriving; longer silence aborts the stream with the family-correct terminal error event, or HTTP 504 before the first event. `0` disables idle enforcement. Raise for slow local providers (CPU inference can pause >60s before the first token). |

## Egress rules (destination × data classification)

`gateway.organization_policy.constraints.egress` restricts which destinations (providers and/or regions) each data classification tier may leave Talon for. The check runs in policy evaluation, before secrets are retrieved and before any request bytes reach the upstream, and the decision is recorded in signed evidence (`egress_decision`). This supports data-transfer controls (e.g. GDPR Chapter V transfer policies, ISO 27001 A.5.14 information transfer); Talon provides the enforcement and evidence, not a compliance determination.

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

- **Tiers** are numbers (`0`, `1`, `2`) or case-insensitive aliases (`public`, `internal`, `confidential`), ascending sensitivity. Evidence always stores the numeric tier.
- **Which tier:** that of the text under the request PII policy (tier 0: nothing detected). Tool content raises no tier; a Chat Completions `role=tool` message does ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)).
- **Matching:** a request is allowed when **any** rule for its tier matches the destination, by provider name (`allowed_providers`, `"*"` = any) or by the provider's resolved region (`allowed_regions`). Provider names are lowercased and regions uppercased at load (except `"*"` and `"unknown"`).
- **Unknown region never matches** `allowed_regions` (fail-closed): set the entry's [`region`](#providers).
- **`default_action: deny`** makes the policy an allowlist: tiers without a rule are denied.
- **Agent layer:** `policies.egress` in the agent file is a second boundary; a destination must pass **both**: the agent narrows, never widens or replaces.
- **No `egress` block** at either level: egress is not evaluated.
- **Retention limit** (on `main`): `max_provider_retention_days` refuses entries declared above it or undeclared, and every native run ([contract](configuration.md#provider-retention-limit)).
- **Denials** return HTTP 403 with `egress_tier_destination_disallowed` (a rule exists for the tier, destination not permitted) or `egress_destination_disallowed` (no rule for the tier, `default_action: deny`), mapping to the `POLICY_DENIED_EGRESS` explanation code. Egress denials are always enforced; the request is never forwarded (#442).

**Relationship to `llm.routing.data_sovereignty_mode`** (itself set by the top-level [`sovereignty.mode`](configuration-installation.md#sovereignty-block-data-residency--air-gap) when present). The two controls govern different planes:

- `data_sovereignty_mode` (`eu_strict` / `eu_preferred` / `global`) applies when **Talon selects the provider**: agent runs (`talon run`, triggers, agent chat). The router filters candidates and records the choice in `routing_decision`.
- Gateway `egress` applies when **the agent has already chosen the provider** (it is in the proxy URL). The gateway cannot reroute; it allows or denies, recorded in `egress_decision`.
- Both read a provider's location from registry metadata; an explicit `region` wins.
- The gateway does **not** derive egress rules from `data_sovereignty_mode`. Mirror `eu_strict` at the gateway explicitly (`global` ≈ no egress block; `eu_preferred` has no egress equivalent):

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

### Native runs and company destination rules

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

These rules also stop a native run:

| Rule | Refuses a native run whose |
|---|---|
| `organization_policy.constraints.allowed_providers` | provider entry is not listed |
| `organization_policy.constraints.allowed_models` / `blocked_models`, `providers.<name>.allowed_models` / `blocked_models` | model is outside a list |
| `organization_policy.constraints.egress` | entry or region is not permitted for the input's tier |
| `organization_policy.constraints.max_data_tier` | input is of a higher tier |

A native run's entry is the `llm.providers` entry of the same name, and takes this entry's `region` only when it sends to this entry's address; nothing else of `organization_policy` binds it. Details: [destination rules of native runs](configuration-agent.md#destination-rules-of-native-runs).

## Provider fallback chains (error-driven failover)

**Scope: same-wire-format failover, not cross-provider translation.** A chain stays within one API family (OpenAI-compatible or Anthropic-compatible): the governed body moves under each target's tool filter, store mode and model, and cross-family chains are rejected at config load.

- **Trigger:** a **transient** upstream failure (timeout, connection failure, HTTP 429 or 5xx) retries a [portable](#portable-requests) request along the ordered chain. A permanent **primary** error (401/403/4xx) passes through unchanged and never triggers failover.
- **Walk:** once engaged, only a success ends the chain. A fallback candidate that fails for any reason (including a permanent 401 from a misconfigured secret) is recorded as a failed attempt and the walk continues.
- **Exhaustion fails closed:** the client gets an error and the refusal is recorded as a governance outcome; a failed fallback is never evidenced as "the provider actually used".

Every candidate passes these filters before dispatch:

- **Sovereignty (hard invariant):** under `sovereignty.mode: eu_strict` a non-EU/LOCAL candidate is always skipped.
- **Agent provider allowlist (hard):** a candidate outside the agent's `policies.allowed_providers` is never dispatched.
- **Target tool policy and gateway policy:** each candidate re-runs the target provider's tool policy and the full gateway policy with its own provider, model, recomputed cost estimate, destination region and session context. A denied candidate is skipped, never dispatched (#442).

Gateway (proxy path): one chain per provider, within its [`api_family`](#providers).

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

### Portable requests

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Only a self-contained request moves to a fallback entry:

| Request | Outcome |
|---|---|
| `POST` to exactly `/v1/chat/completions`, `/v1/completions`, `/v1/responses` or (Anthropic format) `/v1/messages`, naming nothing stored | moves |
| Embeddings, also with an equal model name and vector length; any other operation, method or path spelling | stays: `operation_not_portable` |
| Names a previous response, stored conversation, prompt, item or skill, uploaded file, vector store or container | stays: `provider_state_referenced` |
| Unreadable body | stays: `portability_unknown` |

A request that stays gets the entry's own answer, or 502 without one. No fallback entry is asked or charged; the signed record lists each under `failover.skipped_candidates` with `filter: portability` and the reason (`talon audit show <id> --json`).

**Not covered:** provider-sealed content moves with a portable request. Anthropic drops a thinking block it cannot read and still answers (Claude Code sessions of another organization may get 403); OpenAI refuses another organization's encrypted reasoning (`invalid_encrypted_content`). Such a request, for example a Codex turn, gets the fallback's permanent error in place of the retryable 429. A response stored by a fallback entry is unknown to the entry asked next.

An entry for embeddings alone takes no `fallback`:

```yaml
gateway:
  providers:
    openai:                 # chat and text requests may use the chain
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
      region: "EU"
      fallback:
        - provider: "mistral-eu"
    # Clients send embeddings to /v1/proxy/openai-embeddings/v1/embeddings.
    # Under its own name the entry needs a price, in pricing/models.yaml
    # `openai-embeddings: { inherit: openai }`, and a place in any
    # `allowed_providers` list.
    openai-embeddings:
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
      region: "EU"
```

Agent runs (`talon run`): one chain per routing tier in the agent file; candidates are re-checked against the compliance routing policy (sovereignty) and, on `main`, the [destination rules](configuration-agent.md#destination-rules-of-native-runs) before dispatch:

```yaml
policies:
  model_routing:
    tier_1:
      primary: gpt-6.2-sol
      fallback_chain:        # supersedes the legacy single `fallback` for error-driven failover
        - mistral-large-latest
        - llama3:70b
```

**Evidence.** Each failed attempt is a separate signed record (`gateway_failover_attempt` / `llm_failover_attempt`, `failover.role: failed_attempt`), and each engagement gets exactly one terminal record: the fallback decision (`failover.role: fallback_decision`, with the provider actually used and links to the failed attempts) or the fail-closed outcome (`failover.role: fail_closed`). For gateway requests the terminal lives on the request's final record; agent runs persist a dedicated `llm_failover_decision` record per engagement. Records of one engagement share a `failover_group_id`: a run makes many LLM calls under one correlation ID, and each call's chain verifies independently.

Verify with `talon audit verify --failover [correlation-id]`. OTel spans expose `talon.provider.original`, `talon.provider.selected` and `talon.provider.fallback_reason`. `compliance.data_residency` is a declaration, not a routing control: [agent compliance](configuration-agent.md#compliance-declarations-auditor-exports).

## Response PII actions and streaming

`organization_policy.defaults.response_pii_action` selects what the response-side detector may do, which decides whether a streaming (SSE) response is delivered as it arrives (#476):

| Action | Streaming delivery | Response scan | May alter delivered bytes | Preventive |
|---|---|---|---|---|
| `allow` | streams normally | none | no | no |
| `warn` | streams normally: each SSE event is flushed as the provider emits it | **after delivery**, over a bounded capture (4 MiB of raw SSE per response) | no | no — post-delivery observation; cannot recall PII already delivered |
| `redact` | buffered: the whole stream is held until the verdict | before release | yes | yes |
| `block` | buffered: the whole stream is held until the decision | before release | yes (withheld, HTTP 451) | yes |

- **Scope of the scan:** the answer text and the string values of tool-call arguments the model returns. A non-streaming response is scanned before the write.
- **Scanner failure:** after delivery it leaves the delivered stream untouched and marks the observation incomplete; under `redact`/`block` it stays fail-closed (HTTP 502).
- **Unknown body shapes:** under `redact`/`block`, a 2xx body or buffered stream of no Chat Completions, Anthropic Messages or Responses shape is scanned as raw text, and the record carries `gateway_annotations: ["response_text_body_scanned"]`; under `warn` it records `no_text_content`.
- **Redaction that cannot keep the response intact** (tool-call arguments that are not JSON, a Chat Completions or Anthropic stream carrying tool calls, a stream of no known shape): `redact` withholds it (HTTP 451) instead ([limitations](../../LIMITATIONS.md#5-scanner-compatibility-boundary)).

**Evidence** (`classification.response_scan`):

| Field | Values |
|---|---|
| `action` | the applied action |
| `enforcement` | `post_delivery_observation` (streamed `warn`), `observation` (non-streaming `warn`), `preventive` (`redact`/`block`), `preventive_per_unit` (`redact`/`block` on a stream an external runtime holds unit by unit, OpenShell `STREAM_BYTES`: withheld from the first unit carrying PII on, never redacted) |
| `status` | `complete` or `incomplete` |
| `incomplete_reason` | `capture_limit_exceeded`, `upstream_error`, `client_cancelled`, `scanner_unavailable`, `no_text_content` |
| `bytes_observed` / `capture_limit` | streamed observations |

An incomplete observation is never a clean scan: `output_pii_detected: false` only means "none found in what was observed".

## OpenShell delegated boundary (`gateway.openshell`)

Optional (#482/#457): `talon serve --gateway` also serves NVIDIA OpenShell's supervisor-middleware gRPC contract (pinned to and live-tested against OpenShell v0.1.3, v0.1.4 pinned; extension protocol 1.0 negotiated at `Describe`). OpenShell asks Talon to decide model requests its sandbox network policy admits **before** it injects the provider credential and, with `response_governance`, to inspect the provider's response before the sandbox receives it (actual usage and cost settlement, response PII policy). With `self_destination`, a sandbox request addressed to Talon's own Action Gateway is authenticated at the hop and carried to ingress as a request-bound workload assertion. Talon does not dispatch, retry or fall back on the model path and never sees the provider key. Guide: [OpenShell](../integration/openshell.md).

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

Destination → provider mapping uses the **host** of each enabled provider's `base_url`; a host with no match is denied `destination_not_governed`. Sandbox identities are bound to use cases in the agent file (`agent.workload_identity.bindings`), never here.

`talon doctor --gateway-config <file>` reports the `openshell` checks (transport, identity keys, bindings, self destination, response governance).

## Removed keys

A config written for a removed layout never runs silently ungoverned: every key below fails load with an error naming the key and its replacement.

**Live non-enforcing postures (#442)**; the error also names the non-live alternatives:

- `gateway.mode` (`enforce|shadow|log_only`) (#442)
- MCP `proxy.mode` (`intercept|passthrough|shadow`) (#442); the MCP proxy itself was later removed (#431): governed MCP calls are Action Gateway operations
- `audit.observation_only` and `tool_policies.*.schema_validation` (agent policy) (#442)

Also removed: `talon serve --gateway-mode`, the `TALON_QUICKSTART_MODE` environment variable (a non-empty value is rejected at startup), and the `talon enforce status|report|enable|disable` commands. To check configuration without live traffic: `talon doctor` (infrastructure config), `talon validate` (agent policies), `talon run --dry-run` (native policy evaluation, no provider call) and the admin-only `POST /v1/policies/evaluate` (OPA input only); a side-effect-free policy-impact preview is tracked in #459. Feature-local vocabularies keep their meanings: `memory.mode: shadow`, `semantic_enrichment.mode: shadow` and `attachment_handling.scanning.action_on_detection: warn|log_only`. <!-- docs-cli: removed "talon serve --gateway-mode", "talon enforce": removed posture flag and commands -->

**Caller layout (#266/#287):** `gateway.callers[]` (with `tenant_key`), `gateway.default_policy`, `organization_policy.require_caller_id`, `identify_by: source_ip`, `trusted_proxy_cidrs` and `rate_limits.per_caller_requests_per_min`.

**Flat `organization_policy` keys (#287)**, each rejected with its new home:

| Removed key | New home |
|---|---|
| `default_pii_action` | `defaults.pii_action` |
| `response_pii_action` | `defaults.response_pii_action` |
| `max_daily_cost` / `max_monthly_cost` | `defaults.daily_cost` / `defaults.monthly_cost` (the per-agent baselines the old keys were) or `constraints.max_daily_cost` / `max_monthly_cost` (org ceilings no agent can exceed) |
| `tool_policy_action` | `defaults.tool_policy_action` |
| `attachment_policy` | `defaults.attachment_policy` |
| `allowed_providers`, `allowed_models` / `blocked_models`, `max_data_tier`, `forbidden_tools`, `egress` | the same names under `constraints.` |

## Serving surfaces

### Server and API

- **Admin key:** set `TALON_ADMIN_KEY` to protect admin-only and metrics endpoints.
- **Agent keys:** each agent's vault-bound traffic key (`agent.key.secret_name`) authenticates `/v1/proxy` **and** the tenant-scoped evidence/costs/status APIs, scoped to the agent's derived tenant.
- **Gateway:** enable with `--gateway` and `--gateway-config <path>`. See [How to choose your integration path](../guides/choosing-integration-path.md) and the gateway guides.
- **Governed MCP:** every `talon serve` serves `POST /mcp` for the AI use cases that declare MCP action sources; the use case's key is the identity. `--proxy-config` was removed (#431). See [governed MCP tools](../guides/mcp-governed-tools.md).
- **Auth model:** endpoint-to-key mapping (agent keys vs admin key): [Authentication and key scopes](authentication-and-key-scopes.md).
- **Operational control:** run management, overrides and tool approval gates are exposed via the admin API: [Operational control plane](operational-control-plane.md).

### Gateway metrics API

When the gateway is enabled, Talon serves a real-time metrics snapshot; `talon metrics` reads the same snapshot. Talon ships no browser dashboard. Full schema: [Gateway metrics API reference](gateway-metrics-api.md).

| Endpoint | Description |
|----------|-------------|
| `GET /api/v1/metrics` | Metrics snapshot as JSON (programmatic access). |
| `GET /api/v1/metrics/stream` | Server-Sent Events stream (one snapshot every 5 seconds). |

Both require the admin key as `X-Talon-Admin-Key: <TALON_ADMIN_KEY>` (preferred) or `Authorization: Bearer <TALON_ADMIN_KEY>` (fallback). Query-string and cookie credentials are not accepted.

### Tool approval remediation hook

The admin approval endpoint supports a minimal remediation mode that re-redacts and re-scans before approval is finalized:

```json
POST /v1/tool-approvals/{id}/decide
{
  "decision": "approve",
  "reason": "apply remediation",
  "remediation": { "mode": "re_redact_rescan" }
}
```

If remediation passes verification, the approval is recorded with remediation metadata. If it fails, the request remains pending (no bypass) and the endpoint returns `422`.
