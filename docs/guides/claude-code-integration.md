# How to govern Claude Code with Talon

Route Claude Code's Anthropic API traffic through Talon so each request is policy-checked, attributed per session and subagent, and recorded as signed evidence. Allow about 15 minutes.

**Talon can only govern Claude Code when Claude Code authenticates with an API key, not a Claude subscription login.** Setting only `ANTHROPIC_BASE_URL` makes Claude Code send its subscription OAuth token, which Talon rejects as an unknown agent key. Governed operation is always *Talon use-case key in, vault-stored provider key out* ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).

<a id="summary"></a><a id="why-the-pack-defaults-look-like-this"></a>

## Why use it

Without Talon, every developer machine holds a real Anthropic key. Through Talon, Claude Code holds only a use-case key; the provider key stays in Talon's vault; leaked credentials in prompts are recorded; session, daily and monthly caps stop runaway loops; and every request, including `count_tokens`, leaves a verifiable record attributed to its session and subagent.

## Supported versions and execution paths

| Mode | Evidence class | Proof |
|---|---|---|
| Direct mode (this guide: Claude Code with a use-case key → `/v1/proxy/anthropic`) | Documented, not tested | No CI job runs a Claude Code executable in this mode. The Anthropic wire is covered by fixtures (`TestConformanceAnthropic_Fixtures`), which are not client evidence; smoke section 42 runs it against the real API only with a paid key and is not part of CI |
| Claude Code 2.1.319 inside OpenShell v0.1.3 (delegated mode) | Real client execution (source build) | `OpenShell Live` workflow, `claude-code` job (weekly and on changes to the delegated path): last recorded run 49312283002 on a source build identical to v1.18.3; [details](#claude-code-inside-an-openshell-sandbox-delegated-mode) |
| Claude Code 2.1.329 as an MCP client of `POST /mcp` | Manually verified (connect and list tools; no tool call) | [Governed MCP tools](mcp-governed-tools.md) |

This mirrors the Claude Code rows of the [integration inventory](choosing-integration-path.md#integration-inventory).

<a id="failure-mode--defense-mapping"></a><a id="6-session-budgets"></a>

## What Talon enforces

| Risk | Talon control | Configuration |
|---|---|---|
| Real Anthropic key on every laptop | Vault-stored key injected upstream; `upstream_auth_mode: client_bearer` is rejected at config load for the Anthropic family | `talon secrets set anthropic-api-key`, `providers.anthropic.secret_name` |
| Subscription traffic posing as governed | OAuth tokens are rejected as unknown keys | use-case key in `ANTHROPIC_AUTH_TOKEN` or `ANTHROPIC_API_KEY` |
| Runaway loop inside one session | Session admission cap; the denial is rendered in Anthropic's error format with `session_budget_exceeded` and a structured `session_budget` record | `policies.session_limits.max_cost` |
| Slow overspend | Per-use-case daily and monthly caps | `policies.cost_limits.daily` / `.monthly` |
| Credentials pasted into prompts | High-precision recognizers (PEM, AWS `AKIA...`, GitHub tokens, `sk-ant-...`/`sk-proj-...`), recorded under input `warn` | `custom_recognizers` in the agent file |
| Long generation cut mid-stream | Streams bounded by idle silence, not total duration (#217) | `stream_idle_timeout`; `request_timeout: 600s` for non-streaming calls |
| Hostile orchestration header values | Rejected at ingestion (over 128 bytes or outside the HTTP token charset), never truncated | — |

`count_tokens` calls, which Claude Code makes constantly, are governed like any request (PII-scanned, policy-checked, recorded as `invocation_type: gateway_count_tokens`) but booked at **cost 0**: the endpoint is free at the provider. A budget denial dispatches nothing to the provider; budget semantics, including the estimate overshoot bound, are in [Governing coding agents](governing-coding-agents.md#4-set-budgets).

**Why the pack defaults look like this.**

| Default | Reason |
|---|---|
| `response_pii_action: warn` (company baseline) | Streams normally and records response PII after delivery. `redact`/`block` prevent, but buffer the **entire** stream, so time to first token becomes total generation time. |
| Input PII `warn` (`input_scan: true`, no redact) | Redaction mangles code; `warn` records findings and lets the request flow. |
| `request_timeout: 600s` | Bounds non-streaming calls and the header wait; live streams are bounded by `stream_idle_timeout`. |
| Credential recognizers, not a secret scanner | They cover prompt and response traffic only; keep gitleaks or trufflehog in pre-commit. |

Active policy is always enforced (#442): there is no shadow mode, so roll out by choosing which rules you declare. Tighten one rule at a time (`redact` before `block`; raise a budget before lowering it) and read the evidence between steps.

<a id="what-talon-does-not-see"></a>

## What stays outside the enforcement boundary

- Claude Code's file edits, shell commands and local tools never pass through Talon. Evidence shows the model's tool_use *intentions*, not local results.
- A Claude Code that still holds a provider key or a subscription login can reach Anthropic directly.
- Claude Code's identity headers (`X-Claude-Code-Session-Id`, `X-Claude-Code-Agent-Id`, `X-Claude-Code-Parent-Agent-Id`) are mapped by the built-in adapter and recorded as **attribution, not authentication** (`provenance: "client_asserted"`); they are never a policy input.

See [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

<a id="prerequisites"></a><a id="steps"></a><a id="1-install-talon-and-generate-the-coding-agents-config"></a><a id="2-set-the-vault-key-store-the-real-anthropic-key-mint-the-agent-key"></a><a id="3-confirm-the-gateway-is-running"></a>

## Credentials and configuration

| Credential | Purpose | Where it lives |
|---|---|---|
| `TALON_SECRETS_KEY` | Encrypts the vault; the **same** value for `talon secrets set` and `talon serve` | Talon's environment |
| Use-case key (`$CLAUDE_CODE_KEY`) | Identifies the `claude-code` use case | Vault secret `claude-code-talon-key` (named by `agent.key.secret_name`) and Claude Code's environment as `ANTHROPIC_AUTH_TOKEN`. Rotate: `talon secrets set` on stdin, then restart Talon |
| Provider key (`sk-ant-...`) | Talon's upstream credential | Vault secret `anthropic-api-key` only |

**Prerequisites:** Talon installed ([install](../QUICKSTART.md#install-native-binary)), Claude Code installed, and an Anthropic API key with billing set up. Load real credentials from your secret manager; for remote deployments follow the secure installation in the [existing application guide](add-talon-to-existing-app.md).

### 1. Generate the coding-agents configuration

```bash
mkdir talon-coding && cd talon-coding
talon init --pack coding-agents
```

This writes:

- `agent.talon.yaml` — the **`claude-code`** use case: key binding, `session_limits.max_cost: 10.00`, `cost_limits.daily: 50.00` / `monthly: 500.00`, `input_scan: true`, `allowed_providers: ["anthropic"]`, and the credential recognizers;
- `agents/codex/agent.talon.yaml` — the `codex` use case ([Codex guide](codex-cli-integration.md)). To serve both from one `talon serve`, set `agents_dir: "."` in `talon.config.yaml` and provision both keys first;
- `talon.config.yaml` — the Anthropic provider, the company baseline (`pii_action: warn`, `response_pii_action: warn`) and `request_timeout: 600s`;
- `pricing/models.yaml` — the price list: costs and caps use it, and a model without a price is refused. In this guide's flow (policy at the project root) edits to it take effect; in the Codex single-file flow they do not ([pricing caveat](codex-cli-integration.md#where-the-pricing-table-is-read-from)).

### 2. Store the keys and start Talon

```bash
# 1. Set the vault encryption key once; keep it for the next steps (save it somewhere safe)
export TALON_SECRETS_KEY=$(openssl rand -hex 32)

# 2. Store your real Anthropic key (secret name must match the config's secret_name)
printf '%s' "$ANTHROPIC_API_KEY" | talon secrets set anthropic-api-key

# 3. Mint the claude-code agent's traffic key (bound via agent.key.secret_name);
#    keep $CLAUDE_CODE_KEY — Claude Code will present it to the gateway
CLAUDE_CODE_KEY="$(openssl rand -hex 24)"
printf '%s' "$CLAUDE_CODE_KEY" | talon secrets set claude-code-talon-key

# 4. Start Talon with the gateway — same shell so TALON_SECRETS_KEY is still set
export TALON_ADMIN_KEY=$(openssl rand -hex 32)   # operator key (commands such as `talon agents --url` need it); without one the administrative endpoints accept every request
talon serve --host 127.0.0.1 --gateway           # this machine only, as in add-talon-to-existing-app.md, "3. Start Talon"
```

Vault-stored keys are the only upstream auth mode for the Anthropic family. A provider block with `upstream_auth_mode: client_bearer` fails at startup with:

```
gateway provider "anthropic": upstream_auth_mode client_bearer is not supported for the anthropic API family (Anthropic uses x-api-key, not bearer tokens)
```

`talon agents --url http://localhost:8080` lists the use cases the running server serves.

<a id="4-point-claude-code-at-the-gateway"></a>

## How to connect

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8080/v1/proxy/anthropic
export ANTHROPIC_AUTH_TOKEN=$CLAUDE_CODE_KEY
claude
```

- `ANTHROPIC_AUTH_TOKEN` sends the use-case key as `Authorization: Bearer …`; `ANTHROPIC_API_KEY=$CLAUDE_CODE_KEY` also works, because the gateway accepts the key on either header.
- **Setting only `ANTHROPIC_BASE_URL` does not work**: Claude Code then sends its subscription token and every request fails authentication.
- If Talon runs on another host, use the `https://` address of the TLS proxy in front of it ([when the application runs on another machine](add-talon-to-existing-app.md#when-the-application-runs-on-another-machine)).

To group Claude Code and other tools into one orchestrator-chosen session, send `X-Talon-Session-ID`; see [Governing coding agents](governing-coding-agents.md#3-send-orchestration-metadata--the-neutral-contract).

## Claude Code inside an OpenShell sandbox (delegated mode)

This guide's recipe is the **direct** mode: Claude Code holds a Talon use-case key and dials Talon's `/v1/proxy`, and Talon injects the provider key. Inside an [NVIDIA OpenShell](../integration/openshell.md) sandbox the credential ownership is different and this recipe must **not** be used as a stand-in: the sandbox holds no Talon key and no provider key, OpenShell's supervisor hands each admitted request to Talon's `HTTP_REQUEST / PRE_CREDENTIALS` middleware under a gateway-signed sandbox identity, and OpenShell injects the provider credential only after Talon's decision. `ANTHROPIC_BASE_URL` then names the provider endpoint the sandbox policy admits, never Talon's proxy. See [Claude Code inside OpenShell](../integration/openshell.md#claude-code-inside-openshell); the latest `OpenShell Live` run states what currently passes.

<a id="5-verify"></a><a id="youre-done"></a>

## How to verify

Allowed request (the use-case key works as `x-api-key` or `Authorization: Bearer`):

```bash
curl -s -X POST http://localhost:8080/v1/proxy/anthropic/v1/messages \
  -H "Content-Type: application/json" \
  -H "x-api-key: $CLAUDE_CODE_KEY" \
  -H "anthropic-version: 2023-06-01" \
  -d '{"model":"claude-opus-4-8","max_tokens":32,"messages":[{"role":"user","content":"Say hi"}]}'
```

Expect a JSON completion. Refusals:

- the same request with an unknown key gets `401` and no record;
- set `session_limits.max_cost: 0.0001` in `agent.talon.yaml`, restart `talon serve` in the same shell, and repeat the request with `-H "X-Talon-Session-ID: verify-1"`: it is refused `403 session_budget_exceeded` before dispatch, and its record carries the `session_budget` detail. Restore the limit afterwards.

Run a prompt in Claude Code, then read and verify the records:

```bash
talon audit list --agent claude-code
talon audit list --session <session-id>      # session summary, per-subagent rollup and records
talon costs --session <session-id> --json
talon audit verify --session <session-id>    # verifies every record of the session
```

`talon metrics --json` and `GET /api/v1/metrics` carry the same session data. Before pointing real traffic at the configuration, run `talon doctor`, `talon validate` and `talon run --dry-run "Refactor the payment module"` (a policy decision with no provider call).

**Troubleshooting.**

- **Authentication errors on every request, but `claude` worked before** — you are logged in with a subscription and set only `ANTHROPIC_BASE_URL`. Set `ANTHROPIC_AUTH_TOKEN=$CLAUDE_CODE_KEY`.
- **`talon serve --gateway` fails at startup after you edited the provider block** — remove `upstream_auth_mode: client_bearer`.
- **"Service configuration error", `gateway_secret_get_failed` or "cipher: message authentication failed"** — `talon serve` runs with a different `TALON_SECRETS_KEY`; restart with the same value, or set a new one and store the provider key again.
- **Long generations cut off** — the stream was silent longer than `stream_idle_timeout` (default 60 s) or the provider failed. Non-streaming calls are bounded by `request_timeout` (`response_header_timeout` for the header wait).
- **Nothing streams for a long time, then everything at once** — `response_pii_action` is `redact` or `block`, which buffer the whole stream.
- **`talon audit list --session` finds nothing** — use the id Claude Code sent in `X-Claude-Code-Session-Id`; read it from a recent record of `talon audit list --agent claude-code`.

<a id="7-roll-out-deliberately"></a>

## Key limitations

- Only model traffic is governed; local execution is not ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- Subscription billing cannot be governed.
- Budgets bound what Talon admits on a pre-request estimate, not the provider's invoice; one request can overshoot by the difference between its estimate and its settled cost.
- Response PII `warn` observes after delivery.
- Each record is verified on its own; a deleted record is not detected ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)).

**Next step:** [govern Codex CLI through the same gateway](codex-cli-integration.md), or a whole fleet with [Governing coding agents](governing-coding-agents.md).
