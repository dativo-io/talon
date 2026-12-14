# How to govern Codex CLI with Talon

**Credential handling:** Load the real OpenAI key as `OPENAI_API_KEY` on the Talon host. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

This guide shows how to route Codex CLI's OpenAI traffic through Talon so every request Talon evaluates is recorded, attributed per session and subagent, and policy-checked. Allow about 15 minutes.

One boundary up front, because it decides whether this guide applies to you: **Talon can only govern Codex when Codex authenticates with an API key, not a ChatGPT subscription login.** Codex sends subscription OAuth tokens when `requires_openai_auth = true` is set on a provider — Talon rejects those as unknown agent keys. Governed operation is always *Talon agent key in, vault-stored provider key out*. See [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

Two wire facts shape everything below (verified 2026-07 against the `openai/codex` source; see the pin notes in `internal/gateway/testdata/conformance/responses/README.md`): Codex speaks the **OpenAI Responses API only** (`wire_api = "responses"`; the `"chat"` value was removed in Feb 2026), and Codex **always streams** — token usage arrives only inside the terminal `response.completed` SSE event, which Talon parses into signed cost evidence (`extractUsageFromJSONPayload` in `internal/gateway/forward.go`, pinned by `TestExtractUsage_ResponsesCompleted` in `internal/gateway/cache_pricing_test.go`, including `input_tokens_details.cached_tokens`).

**Status:** Documented, not tested. No CI job or recorded run drives a Codex CLI executable through Talon. The Responses wire shapes Codex sends are replayed through the gateway from hand-authored fixtures (`TestConformanceResponses_Fixtures`, `TestConformanceResponses_StoreModes`: wire-protocol fixtures), which prove Talon's handling of those shapes, not a Codex version. Inventory row: [integration inventory](choosing-integration-path.md#integration-inventory).

**Bypass:** Codex's file edits, shell commands and local tools never pass through Talon, and a Codex profile that uses a provider key or a ChatGPT login reaches OpenAI directly. Talon governs only the requests sent to its URL with the use-case key ([what Talon does not see](#what-talon-does-not-see)).

## Prerequisites

- Talon installed ([install](../QUICKSTART.md#install-native-binary): `curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh` installs the latest published release with its own installer, `releases/download/vX.Y.Z/install.sh` with `TALON_VERSION=vX.Y.Z` pins one, or a source build, `go install github.com/dativo-io/talon/cmd/talon@vX.Y.Z`). On macOS, if `go install` fails with a linker error (e.g. `unsupported tapi file type`), use `CC=/usr/bin/clang go install ...@latest` or `make install` from a clone.
- Codex CLI installed
- A real OpenAI API key (`sk-...`) with billing set up — subscription-only accounts cannot be governed (see above)

## Steps

### 1. Install Talon and generate the coding-agents config

```bash
mkdir talon-coding && cd talon-coding
talon init --pack coding-agents
```

This creates four files (source of truth: `internal/pack/templates/coding-agents/`):

- `agents/codex/agent.talon.yaml` — the **`codex` agent**: Codex CLI's Talon traffic identity (`agent.key.secret_name: codex-talon-key`) plus its policy override with coding-tuned defaults — `session_limits.max_cost: 10.00`, `cost_limits.daily: 50.00` / `monthly: 500.00`, `input_scan: true` (input PII action `warn`), `allowed_providers: ["openai"]`, `metadata.team: coding` — and high-precision credential recognizers (PEM private-key blocks, AWS `AKIA...` key IDs, GitHub `ghp_`/`github_pat_` tokens, Anthropic/OpenAI `sk-ant-...`/`sk-proj-...` keys) so leaked credentials in prompt traffic land in evidence.
- `agent.talon.yaml` — the `claude-code` agent for Claude Code (the pack's primary agent; see the [Claude Code guide](claude-code-integration.md)).
- `talon.config.yaml` — gateway config with the OpenAI provider, the **organization baseline** (`organization_policy.defaults`: `pii_action: warn`, `response_pii_action: warn`), and a raised `request_timeout: 600s` (the response-header wait follows it by default).
- `pricing/models.yaml` — the LLM cost-estimation table (a copy of the embedded default). Note the resolution caveat in step 5 before editing it in this guide's single-file flow.

**One agent, or the whole fleet (#267, shipped):** this guide provisions only the `codex` agent, so `talon serve` runs it single-file via `TALON_DEFAULT_POLICY=agents/codex/agent.talon.yaml` (step 2). To govern Codex **and** Claude Code from one `talon serve`, set `agents_dir: "."` in `talon.config.yaml` (the pack ships it commented out) — discovery loads every `agent.talon.yaml` under it, each served with its own key, policy, and routing; provision both agents' keys first. See the [Claude Code guide](claude-code-integration.md) for the second agent.

These defaults are deliberate — see [Why the pack defaults look like this](#why-the-pack-defaults-look-like-this) below before changing them.

### 2. Set the vault key, store the real OpenAI key, mint the agent key

Talon encrypts secrets with `TALON_SECRETS_KEY`. Use the **same** value when storing the secrets and when starting the server, or the gateway returns "Service configuration error" / "cipher: message authentication failed".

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

Codex presents its agent key; Talon resolves it to the `codex` agent (and its derived tenant) and injects the vault-stored provider key upstream. Your real `sk-...` key never reaches developer machines.

**Three different keys (do not confuse):**

| Key | Purpose | Where it lives |
|-----|---------|----------------|
| **TALON_SECRETS_KEY** | Encrypts/decrypts the vault. Must be the **same** for `talon secrets set` and `talon serve`. | Environment. Set before the steps above. |
| **Agent key** (`$CODEX_KEY`) | Workload identity Codex sends to Talon as its "OpenAI API key"; resolves to the `codex` agent and its derived tenant. Not used for encryption. | Vault secret `codex-talon-key` (referenced by `agent.key.secret_name`), and in Codex's environment via the provider's `env_key` (step 4). Rotate with the stdin-based `talon secrets set codex-talon-key` procedure + restart — one active key, never two. |
| **Provider key** (`sk-...`) | Talon's upstream credential. | Vault secret `openai-api-key` only. |

### 3. Confirm the gateway is running

Leave `talon serve --gateway` running. The canonical check — which agents is
the server actually serving right now:

```bash
talon agents --url http://localhost:8080   # RUNTIME fleet view; --json to script it
```

Optional: test the Responses route with curl:

```bash
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/responses \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $CODEX_KEY" \
  -d '{"model":"gpt-5.3-codex","input":"Say hi"}'
```

You should get a JSON response, not "Invalid or missing agent key" (unknown key) or "Service configuration error" (vault key mismatch).

The Responses wire path — streaming SSE with tool calls, `client_metadata`/`prompt_cache_key` passthrough, full-transcript resend, `store` semantics — is covered by conformance fixtures in `internal/gateway/conformance_responses_test.go` and `internal/gateway/testdata/conformance/responses/`. The fixtures assert SSE streams reach the client **byte-identical including the terminal `response.completed` event** — Codex treats a stream that never ends with `response.completed` as an error and retries.

### 4. Point Codex CLI at the gateway

Edit `~/.codex/config.toml` and add a Talon provider plus a profile that uses it:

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

Then run Codex with the agent key in the environment variable named by `env_key`:

```bash
export TALON_CODEX_KEY=$CODEX_KEY   # the value minted into codex-talon-key
codex --profile talon
```

(Or set `model_provider = "talon"` at the top level of `config.toml` to make it the default instead of a profile.)

**Important:**

- **The trailing `/v1` in `base_url` is required.** Codex builds `POST {base_url}/responses`, and Talon's Responses handling matches the `/v1/responses` path (`isResponsesAPIPath` in `internal/gateway/responses_api.go`). Without it the joined path misses both Talon's Responses handling and OpenAI's endpoint — you get 404 on every request. The pack wizard's printed next-steps show the same `/v1`-suffixed value.
- **Never set `requires_openai_auth = true` on the Talon provider.** That makes Codex send its ChatGPT-subscription OAuth token, which Talon rejects as an unknown agent key. Subscription billing cannot be governed; this is a hard boundary, not a configuration gap ([LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- The value in `TALON_CODEX_KEY` is the Talon **agent key**, not your real OpenAI key. Talon resolves the `codex` agent by this key and injects the vault-stored key upstream — Codex never sees your `sk-...` key.
- The Codex IDE extension reads the same `~/.codex/config.toml`, including `model_providers`, so this configuration governs it too (verified 2026-07 against the `openai/codex` source; re-verify on Codex majors per the recapture notes in `internal/gateway/testdata/conformance/responses/README.md`).

Codex's native identity headers (`session-id` for the session, `x-openai-subagent` for the subagent) are recognized automatically by the built-in `codex` vendor adapter (`vendorAdapters` in `internal/gateway/orchmeta.go`, pinned by the "codex vendor adapter" case in `TestResolveOrchestration_Precedence`) and recorded in signed evidence as orchestration metadata. Codex's `client_metadata` body object and `prompt_cache_key` are forwarded untouched — the `client_metadata_passthrough` conformance fixture asserts no transform drops them.

Two honest caveats: header values are **attribution, not authentication** — they are recorded with `provenance: "client_asserted"` and are never a policy input (budgets bind to the Talon agent and the agent-scoped session, never to subagent labels; backed by `TestPolicyInputParity_WithAssertedSession`). And header values are validated at ingestion: longer than 128 bytes or outside the HTTP token charset means the request is rejected, not truncated (`internal/gateway/orchmeta.go`).

**Optional — cross-tool session continuity:** to group Codex work into an orchestrator-chosen session (e.g. spanning Claude Code and Codex), inject the generic header from an environment variable:

```toml
[model_providers.talon]
# ... as above ...
env_http_headers = { "X-Talon-Session-ID" = "TALON_SESSION_ID" }
```

When `TALON_SESSION_ID` is set in Codex's environment, every request carries the generic session header, and generic beats the vendor `session-id` on conflict (`TestResolveOrchestration_Precedence`). See [Governing coding agents](governing-coding-agents.md) for the full contract.

### 5. Verify

Run any prompt in Codex, then check the audit trail:

```bash
talon audit list
# Traffic for this agent only:
talon audit list --agent codex
```

Session-level views (all built on the same aggregation, `evidence.BuildSessionSummary`):

```bash
# Per-session summary + per-subagent rollup + the session's records
talon audit list --session <session-id>

# Per-session cost rollup, machine-readable
talon costs --session <session-id> --json

# Verify the HMAC signature of every record in a session
talon audit verify --session <session-id>
```

With `talon serve --gateway`, `talon metrics --json` / `GET /api/v1/metrics` carry the same data in the `sessions` array.

Because Codex always streams, cost figures depend on Talon parsing the usage block out of the terminal `response.completed` event — that parsing is shipped (`internal/gateway/forward.go`, `TestExtractUsage_ResponsesCompleted`); without it streamed cost would be estimate-only. One pricing caveat from [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary): a pricing entry without cache rates bills cache tokens at the full input rate (`pricing_basis: "cache_fallback_input_rate"`) — keep the pricing table current.

**Where the pricing table is read from (single-file caveat):** in this guide's single-file flow (`TALON_DEFAULT_POLICY=agents/codex/agent.talon.yaml`), the relative `pricing_file: "pricing/models.yaml"` in `talon.config.yaml` resolves against the **policy file's directory** — `talon serve` looks for `agents/codex/pricing/models.yaml`, misses, and logs `pricing file not found; embedded default pricing is active`. That's harmless untouched (the pack file is identical to the embedded default), but **edits to `./pricing/models.yaml` are silently ignored in this flow**. To make your edits count, do one of:
- switch to fleet mode (`agents_dir: "."` in `talon.config.yaml`) — fleet mode resolves pricing from the project root (#267), or
- set `llm.pricing_file` to an absolute path, or
- move the table to `agents/codex/pricing/models.yaml`.

**Troubleshooting**

- **404 on every request** — The `base_url` is missing the trailing `/v1`. Codex appends `/responses`, so `.../v1/proxy/openai` becomes `.../v1/proxy/openai/responses`, which matches neither Talon's `/v1/responses` handling nor OpenAI's endpoint. Set `base_url = "http://127.0.0.1:8080/v1/proxy/openai/v1"`.
- **Authentication errors on every request** — Either `TALON_CODEX_KEY` is unset in the shell running Codex (the `env_key` mechanism sends nothing), or the provider has `requires_openai_auth = true` and Codex is sending subscription OAuth, which Talon rejects. Remove `requires_openai_auth`, export the agent key, restart Codex. [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).
- **`gateway_secret_get_failed` / "cipher: message authentication failed" / "Service configuration error"** — Vault decryption failed. Use the **same** `TALON_SECRETS_KEY` for `talon secrets set` and `talon serve`. If you lost it, set a new one and re-run the stdin-based `talon secrets set openai-api-key` procedure.
- **Long generations are cut off mid-response** — For a streamed generation this means the stream went *silent* longer than `stream_idle_timeout` (default 60s; raise it for slow providers) or the provider died — a steadily-flowing stream is no longer bounded by `request_timeout` (#217), and Talon emits `response.failed` so Codex stops waiting. For non-streaming calls `request_timeout` still bounds the whole call: the pack sets `600s`, and the response-header wait defaults to `request_timeout` (tunable via `response_header_timeout`). Also note Codex itself aborts a stream that has been idle for ~300 seconds and retries; Talon cannot extend that client-side limit.
- **Streaming shows nothing for a long time, then everything at once** — `response_pii_action: redact` or `block` is preventive and buffers the entire SSE stream before release; time-to-first-token becomes total generation time. Use `warn` (streams normally, response PII observed after delivery) unless prevention is required ([LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- **A Responses client (not Codex) fails with "Item with id 'rs_...' not found. Items are not persisted when store is set to false"** — That client relies on `previous_response_id` continuity while sending `store: false` or no `store` field. Codex does not — it resends the full transcript each turn (`full_transcript_resend` conformance fixture). For clients that do, set `responses_store_mode: force_if_absent` on the provider (step 6).
- **`talon audit list --session` finds nothing** — The session ID must match what Codex sent in its `session-id` header. Check a recent record with `talon audit list --agent codex` and read the session ID from its orchestration metadata.

### 6. `store` semantics — respect Codex's retention decision

Codex sends `store: false` on every request (except Azure) and resends the full transcript each turn. `store: false` is a **retention decision**: the provider is being asked not to persist the conversation. Talon's handling is configured per provider:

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
| `preserve` **(default)** | Forwards the client's `store` field untouched; explicit `store: false` is honored, an absent field stays absent | Codex, and any client that manages its own transcript |
| `force_if_absent` | Injects `store: true` only when the client sent no `store` field; explicit `store: false` is still honored | Clients that need `previous_response_id` continuity (e.g. OpenClaw) |
| `force_true` | Reverses an explicit `store: false` — and records that in signed evidence (`gateway_annotations: ["responses_store_overridden"]`) | Only if you knowingly accept that the provider then retains data the client asked not to store |

All three modes are pinned end-to-end by `TestConformanceResponses_StoreModes` in `internal/gateway/conformance_responses_test.go`. For Codex, leave the default alone: `preserve` honors Codex's `store: false`, and Codex never uses `previous_response_id` over HTTP, so it loses nothing.

### 7. Session budgets

The pack sets a per-session spending cap in the `codex` agent file:

```yaml
policies:
  session_limits:
    max_cost: 10.00
```

This is an **estimate-based admission cap**, not an invoice ceiling: a new request is denied once settled plus in-flight session spend plus the request's pre-request estimate exceeds the limit (reserved atomically; a request whose settled cost exceeds its estimate can overshoot by that difference, [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)) — HTTP 403 with a provider-native error body (deny reason `session_budget_exceeded`), and the evidence record carries a structured `session_budget` detail (`limit`, `spent`, `estimate`).

Honest semantics, stated plainly ([LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)): one in-flight request whose settled cost exceeds its own estimate can overshoot the cap by that difference, and the next request is denied. Concurrent requests do not multiply the overshoot: each request's estimate is reserved atomically in the session store before policy evaluation (#144), so a 5-request burst against a 3-request cap admits exactly 3. The behavior is pinned by `TestSessionBudget_SingleRequestEstimateOvershoot`, `TestSessionBudget_ConcurrentReservationHardBound`, and the rest of `TestSessionBudget_*` in `internal/gateway/session_budget_test.go`.

Session budgets stack with the agent's daily/monthly caps (`policies.cost_limits`); session spend accumulates across provider routes for one agent (`TestSessionBudget_CrossProviderDeny`), and sessions from one agent never affect another agent's budget (`TestSessionBudget_AgentAndTenantIsolation`).

### 8. Roll out deliberately

Active policy is always enforced (#442) — there is no shadow posture to warm up in, so the rollout lever is *which rules you declare*, not whether they apply. The pack's defaults are chosen for that: input PII is `warn` (recorded in evidence, traffic flows), the only hard controls are the provider allowlist and the budgets, and a budget denial is a real 403 with **zero provider dispatch** (`TestSessionBudget_ExceededDeny_ZeroDispatch`). Check the configuration before pointing real traffic at it:

```bash
# Infrastructure config (talon.config.yaml) and agent policy (agent.talon.yaml)
talon doctor
talon validate

# A native policy decision with no provider call
talon run --dry-run "Refactor the payment module"
```

Tighten one rule at a time (`redact` before `block`; raise a budget before lowering it) and read the signed evidence between steps: `talon audit list --agent codex` shows every allow, warn, and deny as it actually happened.

---

## Why the pack defaults look like this

| Default | Reason |
|---|---|
| `response_pii_action: warn` (organization baseline) | Streams normally — Codex always streams: the SSE stream is delivered as it arrives and scanned **after** delivery; response PII is observed and recorded in signed evidence, not prevented. `redact`/`block` are preventive and buffer the **entire** SSE stream before releasing it (time-to-first-token becomes total generation time). A per-agent downgrade to `allow` is deliberately not expressible. [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary). |
| Input PII action `warn` (`input_scan: true`, no redact), not `redact` | Redaction mangles code. `warn` records findings in evidence and lets the request flow. |
| `request_timeout: 600s` | Bounds non-streaming calls and the header wait (which defaults to `request_timeout`). Live SSE streams are bounded by silence — `stream_idle_timeout` — not total duration (#217). Codex additionally aborts idle streams at ~300s on its side. |
| `responses_store_mode: preserve` | Codex's `store: false` is an explicit retention decision; the gateway must not silently reverse it (`TestConformanceResponses_StoreModes`). |
| `session_limits.max_cost` is an admission cap, not an invoice ceiling | Denies the *next* request over the limit rather than killing in-flight streams; see step 7 for the overshoot bounds. |
| Credential recognizers, not a secret scanner | The `agent.talon.yaml` recognizers cover high-precision formats only (PEM, `AKIA...`, `ghp_...`, `sk-ant-...`/`sk-proj-...`) in prompt/response traffic. Talon is not a repository secret scanner — keep gitleaks/trufflehog in pre-commit. |

## What Talon does not see

Talon governs **model API traffic**. Codex's local tool executions — file edits, shell commands, anything it does on the developer's machine — never transit the gateway. Evidence shows the model's tool-call *intentions*, not local execution results. Client-asserted session/subagent identity is attribution within an already-authenticated agent, not authentication of subagents. Both boundaries are documented in [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

---

## Failure mode → defense mapping

| Failure mode | Talon defense | Config / control |
|---|---|---|
| Developer routes Codex via Talon with `requires_openai_auth = true` (subscription OAuth) | Gateway rejects the OAuth token as an unknown agent key — ungoverned traffic cannot masquerade as governed | Agent-key auth via `env_key`; [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) |
| Real OpenAI key spread across developer laptops | Vault-stored key injected upstream; clients only ever hold the agent key | `talon secrets set openai-api-key`, `providers.openai.secret_name` |
| Gateway silently reverses Codex's `store: false` retention decision | Default `preserve` forwards it untouched; a `force_true` override is recorded in signed evidence (`responses_store_overridden`) | `responses_store_mode` (`TestConformanceResponses_StoreModes`) |
| Gateway transforms mangle Codex body shapes (`client_metadata`, `prompt_cache_key`, full-transcript resend) or the SSE stream | Conformance fixtures assert unknown fields forwarded untouched and streams delivered byte-identical incl. the terminal `response.completed` | `TestConformanceResponses_Fixtures`, `internal/gateway/testdata/conformance/responses/` |
| Streamed spend invisible (Codex always streams) | Usage parsed from the terminal `response.completed` event into signed cost evidence, incl. cached tokens | `internal/gateway/forward.go` (`TestExtractUsage_ResponsesCompleted`) |
| Agent loop burns budget inside one session | Soft session cap denies the next request with `session_budget_exceeded` + structured `session_budget` evidence | `session_limits.max_cost` (`TestSessionBudget_*`) |
| Slow-burn overspend across sessions | Per-agent daily/monthly caps | `policies.cost_limits.daily` / `.monthly` |
| Credentials pasted into prompts (AWS keys, GitHub tokens, PEM blocks, `sk-...`) | Input-side scan with high-precision recognizers; findings recorded in signed evidence | `agent.talon.yaml` `custom_recognizers`, input `warn` |
| Long generation hard-cut mid-stream | Streams bounded by idle silence, not total duration (#217) | `stream_idle_timeout` (raise for slow providers); `request_timeout: 600s` still bounds non-streaming calls and the header wait |
| Subagent forges its identity | Attribution, not authentication: `provenance: "client_asserted"`, never a policy input; budgets bind to the Talon agent | `TestPolicyInputParity_WithAssertedSession`; [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) |
| Hostile/oversized orchestration header values | Validated at ingestion: 128-byte cap, HTTP token charset, rejected not truncated | `internal/gateway/orchmeta.go` |
| Enforcement flipped on blind | No observe-only posture to hide behind: the pack ships `warn` for PII and real denials only for budgets/providers; verify config with `talon doctor` / `talon validate` before traffic | `pii_action: warn`, `talon run --dry-run` |
| Evidence tampering | Each record is HMAC-signed and verifiable on its own; there is no chain, so a deleted record is not detected ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)) | `talon audit verify --session <id>` verifies every record of a session |

---

## Summary

| Before | After |
|---|---|
| Codex CLI → OpenAI directly | Codex CLI → Talon → OpenAI |
| Real API key on every laptop | Key in Talon's encrypted vault only |
| No central audit | Every request in `talon audit`, attributed per session and subagent |
| No cost controls | Session, daily, and monthly caps per agent |
| No proof `store: false` survived the middlebox | Retention decision preserved by default; any override signed into evidence |

---

## You're done

Codex CLI now sends all OpenAI traffic through Talon. Talon records every request it evaluates as signed evidence, attributes sessions and subagents, parses streamed usage into cost evidence, preserves Codex's `store: false` retention decision, scans inputs for leaked credentials, and enforces session and agent budgets.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Govern Claude Code through the same gateway | [How to govern Claude Code with Talon](claude-code-integration.md) |
| Run an orchestrated fleet across both providers | [Governing coding agents](governing-coding-agents.md) |
| Cap spend per team or application | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Export evidence for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Understand the hard boundaries | [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) |

Conformance fixtures: #200 / PR #224.
