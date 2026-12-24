# How to govern Codex CLI with Talon

Route Codex CLI's OpenAI traffic through Talon so each request is policy-checked, attributed per session and subagent, and recorded as signed evidence. Allow about 15 minutes.

**Talon can only govern Codex when Codex authenticates with an API key, not a ChatGPT subscription login.** Codex sends its subscription OAuth token when `requires_openai_auth = true` is set on a provider, and Talon rejects it as an unknown agent key. Governed operation is always *Talon use-case key in, vault-stored provider key out* ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).

<a id="summary"></a><a id="why-the-pack-defaults-look-like-this"></a>

## Why use it

Without Talon, every developer machine holds a real OpenAI key and spend is visible only on the invoice. Through Talon, Codex holds only a use-case key; the provider key stays in Talon's vault; leaked credentials in prompts are recorded; session, daily and monthly caps stop runaway loops; and Codex's `store: false` retention decision is preserved, with any override signed into evidence.

## Supported versions and execution paths

| Path | Talon endpoint | Evidence class |
|---|---|---|
| Codex CLI with an API key over the Responses API (`wire_api = "responses"`) | `/v1/proxy/openai/v1/responses` | Documented, not tested: no Codex executable is run; the Responses fixtures were written from the Codex source (2026-07) |
| Codex IDE extension (reads the same `~/.codex/config.toml`) | same | Documented, not tested |
| Codex with a ChatGPT subscription login | — | Unsupported |

This mirrors the Codex CLI row of the [integration inventory](choosing-integration-path.md#integration-inventory). The fixtures (`internal/gateway/conformance_responses_test.go`, `internal/gateway/testdata/conformance/responses/`) prove Talon's handling of the shapes Codex sends, not a Codex version. Two wire facts shape this guide: Codex speaks the **Responses API only**, and it **always streams**, so token usage arrives only in the terminal `response.completed` event, which Talon parses into signed cost evidence, cached tokens included.

<a id="failure-mode--defense-mapping"></a><a id="7-session-budgets"></a>

## What Talon enforces

| Risk | Talon control | Configuration |
|---|---|---|
| Real OpenAI key on every laptop | Vault-stored key injected upstream; clients hold only the use-case key | `talon secrets set openai-api-key`, `providers.openai.secret_name` |
| Subscription traffic posing as governed | OAuth tokens are rejected as unknown keys | use-case key via `env_key` |
| Runaway loop inside one session | Session admission cap, `403 session_budget_exceeded` with a structured `session_budget` record | `policies.session_limits.max_cost` |
| Slow overspend | Per-use-case daily and monthly caps | `policies.cost_limits.daily` / `.monthly` |
| Credentials pasted into prompts | High-precision recognizers (PEM, AWS `AKIA...`, GitHub tokens, `sk-ant-...`/`sk-proj-...`), recorded under input `warn` | `custom_recognizers` in the agent file |
| Retention decision silently reversed | `store: false` forwarded untouched by default; a `force_true` override is annotated `responses_store_overridden` | `responses_store_mode` |
| Body or stream mangled | Unknown fields (`client_metadata`, `prompt_cache_key`) forwarded untouched; streams delivered byte-identical, terminal `response.completed` included | — |
| Long generation cut mid-stream | Streams bounded by idle silence, not total duration (#217) | `stream_idle_timeout`; `request_timeout: 600s` for non-streaming calls |
| Hostile orchestration header values | Rejected at ingestion (over 128 bytes or outside the HTTP token charset), never truncated | — |

A budget denial dispatches nothing to the provider. Budget semantics, including the estimate overshoot bound, are in [Governing coding agents](governing-coding-agents.md#4-set-budgets).

**Why the pack defaults look like this.**

| Default | Reason |
|---|---|
| `response_pii_action: warn` (company baseline) | Codex always streams: `warn` delivers the stream as it arrives and records response PII after delivery. `redact`/`block` prevent, but buffer the **entire** stream, so time to first token becomes total generation time. |
| Input PII `warn` (`input_scan: true`, no redact) | Redaction mangles code; `warn` records findings and lets the request flow. |
| `request_timeout: 600s` | Bounds non-streaming calls and the header wait; live streams are bounded by `stream_idle_timeout`. Codex itself aborts a stream idle for about 300 s. |
| `responses_store_mode: preserve` | Codex's `store: false` is an explicit retention decision the gateway must not reverse. |
| Credential recognizers, not a secret scanner | They cover prompt and response traffic only; keep gitleaks or trufflehog in pre-commit. |

Active policy is always enforced (#442): there is no shadow mode, so roll out by choosing which rules you declare. Tighten one rule at a time (`redact` before `block`; raise a budget before lowering it) and read the evidence between steps.

<a id="what-talon-does-not-see"></a>

## What stays outside the enforcement boundary

- Codex's file edits, shell commands and local tools never pass through Talon. Evidence shows the model's tool-call *intentions*, not local results.
- A Codex profile that uses a provider key or a ChatGPT login reaches OpenAI directly.
- Session and subagent headers are **attribution, not authentication**: recorded with `provenance: "client_asserted"`, never a policy input. Budgets bind to the use case and its session, never to subagent labels.

See [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

<a id="prerequisites"></a><a id="steps"></a><a id="1-install-talon-and-generate-the-coding-agents-config"></a><a id="2-set-the-vault-key-store-the-real-openai-key-mint-the-agent-key"></a><a id="3-confirm-the-gateway-is-running"></a>

## Credentials and configuration

| Credential | Purpose | Where it lives |
|---|---|---|
| `TALON_SECRETS_KEY` | Encrypts the vault; the **same** value for `talon secrets set` and `talon serve` | Talon's environment |
| Use-case key (`$CODEX_KEY`) | Identifies the `codex` use case; Codex sends it as its "OpenAI API key" | Vault secret `codex-talon-key` (named by `agent.key.secret_name`) and Codex's environment via `env_key`. Rotate: `talon secrets set` on stdin, then restart Talon |
| Provider key (`sk-...`) | Talon's upstream credential | Vault secret `openai-api-key` only |

**Prerequisites:** Talon installed ([install](../QUICKSTART.md#install-native-binary)), Codex CLI installed, and an OpenAI API key with billing set up. Load real credentials from your secret manager; for remote deployments follow the secure installation in the [existing application guide](add-talon-to-existing-app.md).

### 1. Generate the coding-agents configuration

```bash
mkdir talon-coding && cd talon-coding
talon init --pack coding-agents
```

This writes (source: `internal/pack/templates/coding-agents/`):

- `agents/codex/agent.talon.yaml` — the **`codex`** use case: key binding, `session_limits.max_cost: 10.00`, `cost_limits.daily: 50.00` / `monthly: 500.00`, `input_scan: true`, `allowed_providers: ["openai"]`, `metadata.team: coding`, and the credential recognizers;
- `agent.talon.yaml` — the `claude-code` use case ([Claude Code guide](claude-code-integration.md));
- `talon.config.yaml` — the OpenAI provider, the company baseline (`pii_action: warn`, `response_pii_action: warn`) and `request_timeout: 600s`;
- `pricing/models.yaml` — the cost-estimation table (a copy of the embedded default).

This guide serves only the `codex` use case (`TALON_DEFAULT_POLICY`, below). To serve Codex **and** Claude Code from one `talon serve`, set `agents_dir: "."` in `talon.config.yaml` and provision both keys first.

### 2. Store the keys and start Talon

```bash
# 1. Set the vault encryption key once; keep it for the next steps (save it somewhere safe)
export TALON_SECRETS_KEY=$(openssl rand -hex 32)

# 2. Store your real OpenAI key (secret name must match the config's secret_name)
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key

# 3. Mint the codex agent's traffic key (bound via agent.key.secret_name);
#    keep $CODEX_KEY — Codex will present it to the gateway
CODEX_KEY="$(openssl rand -hex 24)"
printf '%s' "$CODEX_KEY" | talon secrets set codex-talon-key

# 4. Start Talon with the gateway — same shell so TALON_SECRETS_KEY is still set,
#    with the codex agent file active (see step 1)
export TALON_DEFAULT_POLICY=agents/codex/agent.talon.yaml
export TALON_ADMIN_KEY=$(openssl rand -hex 32)   # operator key (commands such as `talon agents --url` need it); without one the administrative endpoints accept every request
talon serve --host 127.0.0.1 --gateway           # this machine only, as in add-talon-to-existing-app.md, "3. Start Talon"
```

`talon agents --url http://localhost:8080` lists the use cases the running server serves.

<a id="5-verify"></a>

### Where the pricing table is read from

In this single-file flow, the relative `pricing_file: "pricing/models.yaml"` resolves against the **policy file's directory**: `talon serve` looks for `agents/codex/pricing/models.yaml`, misses, and logs `pricing file not found; embedded default pricing is active`. Untouched, that is harmless (the files are identical), but **edits to `./pricing/models.yaml` have no effect**; on `main`, `talon doctor` (`price_list`) names the file Talon reads. To make edits count, switch to fleet mode (`agents_dir: "."`, which resolves pricing from the project root), set `llm.pricing_file` to an absolute path, or move the table to `agents/codex/pricing/models.yaml`. A pricing entry without cache rates bills cache tokens at the full input rate (`pricing_basis: "cache_fallback_input_rate"`).

<a id="6-store-semantics--respect-codexs-retention-decision"></a>

### Responses `store` semantics

Codex sends `store: false` on every request (except Azure) and resends the full transcript each turn. Talon's handling is set per provider:

```yaml
gateway:
  providers:
    openai:
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
      responses_store_mode: preserve   # default
```

| Mode | Behaviour | Use when |
|---|---|---|
| `preserve` **(default)** | Forwards the client's `store` field untouched | Codex, and any client that manages its own transcript |
| `force_if_absent` | Adds `store: true` only when the client sent no `store` field | Clients that need `previous_response_id` continuity (e.g. OpenClaw) |
| `force_true` | Reverses an explicit `store: false` and records `responses_store_overridden` in signed evidence | Only if you accept that the provider retains data the client asked not to store |

For Codex, leave the default: it never uses `previous_response_id` over HTTP, so it loses nothing.

<a id="4-point-codex-cli-at-the-gateway"></a>

## How to connect

Add a Talon provider and a profile to `~/.codex/config.toml`:

```toml
[model_providers.talon]
name = "Talon gateway"
base_url = "http://127.0.0.1:8080/v1/proxy/openai/v1"
wire_api = "responses"
env_key = "TALON_CODEX_KEY"

[profiles.talon]
model_provider = "talon"
model = "gpt-5.3-codex"
```

```bash
export TALON_CODEX_KEY=$CODEX_KEY   # the value minted into codex-talon-key
codex --profile talon
```

(Or set `model_provider = "talon"` at the top level to make it the default.)

- **The trailing `/v1` in `base_url` is required.** Codex builds `{base_url}/responses`; without `/v1` every request is 404.
- **Never set `requires_openai_auth = true` on the Talon provider.** Codex would send its subscription OAuth token, which Talon rejects.
- `TALON_CODEX_KEY` holds the Talon use-case key, not your OpenAI key.
- If Talon runs on another host, use the `https://` address of the TLS proxy in front of it ([when the application runs on another machine](add-talon-to-existing-app.md#when-the-application-runs-on-another-machine)).

Codex's own identity headers (`session-id`, `x-openai-subagent`) are mapped by the built-in `codex` adapter and recorded as orchestration metadata. To group Codex work into a session chosen by an orchestrator (for example one spanning Claude Code and Codex), inject the generic header; it wins over `session-id` on conflict:

```toml
[model_providers.talon]
# ... as above ...
env_http_headers = { "X-Talon-Session-ID" = "TALON_SESSION_ID" }
```

The full header contract is in [Governing coding agents](governing-coding-agents.md#3-send-orchestration-metadata--the-neutral-contract).

<a id="youre-done"></a>

## How to verify

Allowed request:

```bash
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/responses \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $CODEX_KEY" \
  -d '{"model":"gpt-5.3-codex","input":"Say hi"}'
```

Expect a JSON response. Refusals:

- the same request with an unknown key gets `401` and no record;
- set `session_limits.max_cost: 0.0001` in `agents/codex/agent.talon.yaml` and restart `talon serve` in the same shell, then repeat the request with `-H "X-Talon-Session-ID: verify-1"`: it is refused `403 session_budget_exceeded` before dispatch, and its record carries the `session_budget` detail. Restore the limit afterwards.

Run a prompt in Codex, then read and verify the records:

```bash
talon audit list --agent codex
talon audit list --session <session-id>      # session summary, per-subagent rollup and records
talon costs --session <session-id> --json
talon audit verify --session <session-id>    # verifies every record of the session
```

`talon metrics --json` and `GET /api/v1/metrics` carry the same session data. Before pointing real traffic at the configuration, run `talon doctor`, `talon validate` and `talon run --dry-run "Refactor the payment module"` (a policy decision with no provider call).

**Troubleshooting.**

- **404 on every request** — `base_url` lacks the trailing `/v1`.
- **Authentication errors on every request** — `TALON_CODEX_KEY` is unset in Codex's shell, or the provider has `requires_openai_auth = true`.
- **"Service configuration error", `gateway_secret_get_failed` or "cipher: message authentication failed"** — `talon serve` runs with a different `TALON_SECRETS_KEY`; restart with the same value, or set a new one and store the provider key again.
- **Long generations cut off** — the stream was silent longer than `stream_idle_timeout` (default 60 s) or the provider failed; Talon then emits `response.failed` so Codex stops waiting. Non-streaming calls are bounded by `request_timeout` (`response_header_timeout` for the header wait).
- **Nothing streams for a long time, then everything at once** — `response_pii_action` is `redact` or `block`, which buffer the whole stream.
- **Another Responses client fails with "Item with id 'rs_...' not found"** — that client relies on `previous_response_id`; set `responses_store_mode: force_if_absent`.
- **`talon audit list --session` finds nothing** — use the session id Codex sent in `session-id`; read it from a recent record of `talon audit list --agent codex`.

<a id="8-roll-out-deliberately"></a>

## Key limitations

- Only model traffic is governed; local execution is not ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- Subscription billing cannot be governed.
- Budgets bound what Talon admits on a pre-request estimate, not the provider's invoice; one request can overshoot by the difference between its estimate and its settled cost.
- Response PII `warn` observes after delivery.
- Each record is verified on its own; a deleted record is not detected ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)).

**Next step:** [govern Claude Code through the same gateway](claude-code-integration.md), or a whole fleet with [Governing coding agents](governing-coding-agents.md).
