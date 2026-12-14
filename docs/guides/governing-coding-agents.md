# How to govern a coding-agent fleet with Talon

**Credential handling:** Load `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` on the Talon host for the providers you use. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

This guide shows how to govern an orchestrated coding-agent fleet — Claude Code subagents and Codex executors fanning out across two providers — through one Talon gateway, with per-session budgets, per-subagent attribution, and signed evidence. It is also the **canonical reference for the neutral orchestration-metadata contract**. Allow about 20 minutes.

For single-tool setup without orchestration, start with the [OpenClaw guide](openclaw-integration.md) — the gateway mechanics (vault, agent identity, policy) are identical.

## The scenario

A platform team runs an orchestrator that plans a change, then fans out:

- **Claude Code subagents** (planner, generator, reviewer) call Anthropic's Messages API.
- **Codex executors** call OpenAI's Responses API.
- One logical coding session spans **both providers** and a tree of subagents.

### Terminology: the roles are labels, not Talon concepts

Every role name in this guide — *orchestrator*, *planner*, *generator*, *reviewer*, *executor*, *judge* — is an **illustration, not a vocabulary Talon knows**:

- An **orchestrator** is simply whatever client code coordinates the work (a lead agent session, a script, a CI job) and passes one session id to everything it spawns. Talon never sees a role called "orchestrator" — it sees a Talon agent identity (which key authenticated), a session id, and per-request subagent labels.
- **`X-Talon-Agent-ID` / `X-Talon-Parent-Agent-ID` / `X-Talon-Client` values are free-form strings you choose.** Talon does not validate them against any known set, assigns them no semantics, and never uses them in policy — it records them as attribution (`provenance: client_asserted`) and rolls costs up by them. Name your subagents whatever your fleet calls them.
- **The one enforced vocabulary is `X-Talon-Stage`**: exactly `generation` (producing candidate work), `judge` (evaluating or selecting between candidates), or `commit` (finalizing the chosen result). Any other value is silently dropped at ingestion — the request proceeds, no stage is recorded.
- **Talon agent ≠ tenant ≠ subagent id.** A *Talon agent* is a traffic identity defined by one `agent.talon.yaml`, authenticated by its vault-bound agent key (e.g. one agent per tool); a *tenant* is the owning account, derived from the agent (`key → agent → tenant_id`); a *subagent id* is the client-asserted runtime label above. Budgets and policy bind to Talon agents and tenants — never to subagent ids.
- A **wire family** (`api_family`) is the provider's HTTP API shape — `anthropic` (Messages API) or `openai` (Chat Completions / Responses) — which determines how Talon parses, redacts, and prices traffic on that route.

In practice: with **Claude Code** and **Codex CLI**, the vendor adapters pick up whatever session/subagent headers the tools emit — nothing to invent. With a **custom orchestrator**, you choose the labels and set the generic headers yourself; if a tool version doesn't emit identity headers, set the generic ones from the process that launches it.

The platform team wants three things:

1. **Budgets** — a runaway session stops burning money, no matter which provider route it uses.
2. **Attribution** — every request traceable to a session, a subagent, and its parent.
3. **Signed evidence** — one queryable, integrity-checkable record of what happened.

## How Talon sees it

Talon sits between the fleet and both providers as a gateway. Every request carries orchestration metadata in HTTP headers; Talon validates it, records it in signed evidence, and rolls it up:

| The fleet does | Talon records |
|---|---|
| Orchestrator picks a session id and passes it to every subagent | One session grouping all requests with that id, across both provider routes (`TestGatewayOrchestration_CrossProviderAndIsolation`) |
| Each subagent identifies itself and its parent | `agent_id` / `parent_agent_id` per request, rolled up per subagent in the session summary |
| Spend accumulates on both wires | One session cost total; `max_session_cost` denies on either route (`TestSessionBudget_CrossProviderDeny`) |
| A client asserts identity | Evidence with `provenance: "client_asserted"` — attribution, **not** authentication (see [Limitations](#what-talon-does-not-see-limitations)) |

## Prerequisites

- Talon installed ([install](../QUICKSTART.md#install-native-binary): `curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh` installs the latest published release with its own installer, `releases/download/vX.Y.Z/install.sh` with `TALON_VERSION=vX.Y.Z` pins one, or a source build, `go install github.com/dativo-io/talon/cmd/talon@vX.Y.Z`). macOS linker errors: `CC=/usr/bin/clang go install ...@latest`.
- Claude Code, Codex CLI, or any orchestrator/client that can set HTTP headers on its LLM requests.
- Real Anthropic and OpenAI API keys (for governed traffic; the [demo](#6-run-the-offline-demo) needs none).

## Steps

### 1. Generate the coding-agents pack

```bash
mkdir talon-coding && cd talon-coding
talon init --pack coding-agents --name coding-gateway
```

This creates `agent.talon.yaml`, `agents/codex/agent.talon.yaml`, `talon.config.yaml`, and `pricing/models.yaml` pre-configured for coding traffic (source of truth: `internal/pack/templates/coding-agents/`; the pricing table is a copy of the embedded default). The defaults are deliberate:

- **Two agents, one per tool** — `claude-code` (the primary `agent.talon.yaml`, Anthropic route) and `codex` (`agents/codex/agent.talon.yaml`, OpenAI route), each its own AI use case with its own vault-bound agent key, `metadata.team: coding`, `policies.allowed_providers`, and its own budgets. Budgets and audit attribute **per tool**. To serve both from one `talon serve`, set `agents_dir: "."` (#267, shipped; the pack ships it commented out) — discovery matches the exact filename `agent.talon.yaml` and fails closed on duplicate `agent.name`. Without `agents_dir`, `talon serve` runs the single default `agent.talon.yaml`.
- **Always enforced, deliberately permissive defaults** — there is no shadow posture (#442). The pack keeps traffic flowing by choice of rule action (input PII `warn`, response PII `warn`) and reserves real denials for the provider allowlist and the budgets. Tighten rule by rule after reading the evidence.
- **`response_pii_action: warn`** (organization baseline) — streams normally: the SSE stream reaches the developer as the provider emits it and is scanned *after* delivery; response PII is recorded in signed evidence as a post-delivery observation, not prevented (see [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) and [response PII actions and streaming](../reference/configuration.md#response-pii-actions-and-streaming)). `redact`/`block` are preventive and buffer the whole stream before release. Input-side scanning (`input_scan: true` → warn) still applies, and a per-agent downgrade to `allow` is deliberately not expressible.
- **Long timeouts** (`request_timeout: 600s`) — the 120s default hard-cuts long coding generations (#230).
- **Credential recognizers** — high-precision patterns for PEM private keys, AWS `AKIA...` ids, GitHub tokens, and `sk-ant-`/`sk-proj-` LLM keys. Talon is not a secret scanner; run gitleaks/trufflehog in pre-commit for repository hygiene — these cover prompt/response traffic only.
- **`session_limits.max_cost: 10.00`** per agent — the per-session admission cap, estimate-based, not an invoice ceiling (see [step 4](#4-set-budgets)).

**Identity topology choice** (this determines what "one session" means — see [session semantics](#session-semantics-what-one-session-means)):

| Topology | Effect | When |
|---|---|---|
| One agent per tool (pack default) | Per-tool budgets and attribution; a session id asserted under both agents is **two** sessions | Independent tools, per-team chargeback |
| One agent for the whole orchestrator, allowed on both providers (`policies.allowed_providers`) | One session spans both provider routes; subagent attribution via subagent ids | Orchestrated fan-out with a single fleet budget (this is what the [demo](#6-run-the-offline-demo) does) |

### 2. Store both provider keys and start the gateway

First generate the installation's keys into a `0600` file and load it, exactly as in [step 1 of the onboarding guide](add-talon-to-existing-app.md#1-prepare-talon-once) (`talon.env` with `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` and `TALON_ADMIN_KEY`). Values go to the vault on stdin, never as a command-line argument:

```bash
set -a; . ./talon.env; set +a
printf '%s' "$ANTHROPIC_API_KEY" | talon secrets set anthropic-api-key
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key

# Mint each tool's Talon agent key (bound via agent.key.secret_name)
CLAUDE_CODE_TALON_KEY="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$CLAUDE_CODE_TALON_KEY" | talon secrets set claude-code-talon-key
CODEX_TALON_KEY="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$CODEX_TALON_KEY" | talon secrets set codex-talon-key

talon serve --host 127.0.0.1 --port 8080 --gateway
```

Each tool authenticates with its **agent key**; Talon resolves the key to the agent, derives the tenant, and injects the real provider key upstream. For the Anthropic provider family, vault-stored keys are the **only** upstream auth mode — `upstream_auth_mode: client_bearer` is rejected at config load. This also means subscription/OAuth billing cannot be governed: pointing only `ANTHROPIC_BASE_URL` at Talon sends Claude Code's OAuth token, which Talon rejects. See [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

Point each tool's base URL at the gateway (`http://localhost:8080/v1/proxy/anthropic` for the Anthropic SDK; `http://localhost:8080/v1/proxy/openai/v1` for OpenAI-SDK/Codex clients, which append their own path — the trailing `/v1` matters, #235) with its agent key as the bearer token. Per-tool walk-throughs: [Claude Code](claude-code-integration.md), [Codex CLI](codex-cli-integration.md).

### 3. Send orchestration metadata — the neutral contract

This section is the canonical reference for the contract (implementation: `internal/gateway/orchmeta.go`, #194/#192).

#### Generic headers (work on every provider route)

| Header | Meaning |
|---|---|
| `X-Talon-Session-ID` | Groups requests into one coding session |
| `X-Talon-Agent-ID` | The subagent making this request |
| `X-Talon-Parent-Agent-ID` | The subagent that spawned it |
| `X-Talon-Client` | Client label recorded in evidence (e.g. `my-orchestrator`) |

Any client that can set headers participates fully — **no Talon change needed**. Example fan-out (orchestrator sets the same session id on both wires):

```bash
# Claude Code subagent → Anthropic route ($CLAUDE_CODE_TALON_KEY = the value minted
# into claude-code-talon-key)
curl -s -X POST http://localhost:8080/v1/proxy/anthropic/v1/messages \
  -H "Authorization: Bearer $CLAUDE_CODE_TALON_KEY" \
  -H "X-Talon-Session-ID: sess-feature-4711" \
  -H "X-Talon-Agent-ID: generator" \
  -H "content-type: application/json" -d '{...}'

# Codex executor → OpenAI route, child of generator
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/responses \
  -H "Authorization: Bearer $CODEX_TALON_KEY" \
  -H "X-Talon-Session-ID: sess-feature-4711" \
  -H "X-Talon-Agent-ID: executor" \
  -H "X-Talon-Parent-Agent-ID: generator" \
  -H "content-type: application/json" -d '{...}'
```

#### Vendor adapters are data, not code

Clients that already emit their own headers are mapped onto the same neutral contract by an adapter **table entry** (`vendorAdapters` in `internal/gateway/orchmeta.go`) — never a code branch in the request path. Two adapters ship today:

| Client | Session header | Agent header | Parent header |
|---|---|---|---|
| `claude-code` | `X-Claude-Code-Session-Id` | `X-Claude-Code-Agent-Id` | `X-Claude-Code-Parent-Agent-Id` |
| `codex` | `Session-Id` | `X-Openai-Subagent` | — (none; use the generic header for parent attribution) |

The first adapter with any populated header wins. Onboarding a new client is exactly one of: (a) the client sends the generic `X-Talon-*` headers — zero Talon changes — or (b) one new entry in the adapter table.

#### Precedence and provenance

- **Precedence per field: generic > vendor > synthetic.** If both `X-Talon-Session-ID` and a vendor session header are present *with different values*, the generic value is recorded and the vendor value is ignored — per field, so a generic session id can coexist with a vendor-asserted agent id (`TestResolveOrchestration_Precedence`).
- **`session_source`** records how the session id was obtained: `client_asserted` (generic header), `vendor_asserted` (adapter header), or `synthetic` (no client assertion; Talon derives `sess_<correlation-id>`).
- **`provenance` is always `client_asserted`.** Orchestration identity distinguishes subagents *within an already-authenticated agent*; it does not authenticate them. It is exactly as trustworthy as the workload that presented the agent key.
- **Identity is never a policy input.** Budgets bind to the Talon agent and the agent-scoped session tuple, never to subagent `agent_id` labels (`TestPolicyInputParity_WithAssertedSession`). Acting on client-asserted identity waits for workload attestation (#149).
- **Per-agent opt-out**: `agent.accept_client_metadata: false` in the agent file ignores asserted subagent/parent/client identity and vendor session headers (the generic `X-Talon-Session-ID` still resolves the session id). Default is `true`; the flag gates *recording* only (`TestGatewayOrchestration_FlagOff`). Requests without any asserted session id get a synthetic `sess_<correlation-id>` in evidence either way — synthetic ids never create session-store state or budgets.
- Optional `X-Talon-Stage` tags a request's pipeline stage; only `generation`, `judge`, `commit` are accepted — anything else is dropped at ingestion (`TestNormalizeStage`).

#### Header hygiene

Every orchestration value must be RFC 7230 token charset and at most **128 bytes**. Violations are **rejected with HTTP 400 — never truncated** — so hostile client-asserted strings never reach signed evidence or operator surfaces (`TestResolveOrchestration_Hygiene`, `TestGatewayOrchestration_HygieneRejectedAtGateway`).

#### Session semantics: what "one session" means

One session id groups requests **across providers**, scoped per **(tenant, agent)**. Two different agents asserting the same session id get **separate sessions and separate session budgets** — a session id is not a cross-tenant or cross-agent join key (`TestSessionBudget_AgentAndTenantIsolation`). Synthetic session ids are evidence-only and never create session state or budget rows (`TestSessionBudget_SyntheticSessionsCreateNoRows`).

### 4. Set budgets

Per agent, in its `agent.talon.yaml` — the agent's one override over the organization baseline:

```yaml
policies:
  session_limits:
    max_cost: 10.00   # admission cap per coding session (estimate-based)
  cost_limits:
    daily: 50.00
    monthly: 500.00
```

How the session cap (`session_limits.max_cost`) behaves — precisely:

- A **new** request is denied once accrued session spend + the pre-request estimate exceeds the limit. The denial is HTTP 403 with a **provider-native error body** (`session_budget_exceeded: session spend 6.00 + estimate 1.00 exceeds limit 5.00`), so clients surface it like any provider error. One documented exception: errors emitted **before routing** (e.g. a request for an unknown provider prefix) use the OpenAI error shape, since no provider — and therefore no wire family — was resolved yet (#195).
- Spend accumulates **per session, not per provider** — the same session is denied on the other provider's route too (`TestSessionBudget_CrossProviderDeny`).
- Admission is **estimate-based**: each request reserves its pre-request estimate atomically in the session store before policy evaluation, so concurrent requests serialize against settled + in-flight spend (a 5-request burst against a 3-request cap admits exactly 3, `TestSessionBudget_ConcurrentReservationHardBound`). One in-flight request whose settled cost exceeds its own estimate still overshoots by that difference — a long-context turn can cost tens of times the 500/500-token estimate — and the next request is denied (`TestSessionBudget_SingleRequestEstimateOvershoot`). The cap bounds what Talon *admits*, not the provider's invoice.
- The **agent daily/monthly caps** (`cost_limits`) hold under the same concurrency: an in-flight ledger in the gateway counts every admitted request's estimate against the cap until its settled record committed, so parallel sessions of one agent cannot race past a shared cap (`TestBudget_ConcurrentSessions_AgentCapHardBound`).
- Session denies carry a **structured evidence detail** (limit, spent, estimate) — populated only for session-budget denies, not other reasons (`TestSessionBudgetDetail_OnlyOnSessionDeny`).
- A budget deny is **preventive**: the provider is never dispatched (`TestSessionBudget_ExceededDeny_ZeroDispatch` asserts zero upstream calls). There is no observe-and-forward posture (#442).
- Budget state is a **precondition**: if the session store (session cap) or the evidence-store spend read (daily/monthly caps) fails while the cap binds, the request is denied **503 `budget_unavailable`** with nothing dispatched, and the signed deny carries `session_budget_unavailable` / `agent_budget_unavailable` so an outage is never mistaken for exhaustion (`TestSessionBudget_StoreFailure_FailClosed`, `TestBudget_AgentSpendUnreadable_FailClosed`). The code is retriable; the store, not the request, is the problem.
- A model missing from `pricing/models.yaml` cannot be priced, and a cap enforced against a flat guess is not a cap: under a binding cap the request is denied **403 `pricing_unavailable`** naming the model to add (`TestBudget_UnpricedModel_DeniedUnderCap`). Keep the table current when a provider ships a new model — the error tells you which one.

### 5. Watch it: audit, costs, metrics

All session surfaces read the same signed evidence through one aggregation (`evidence.BuildSessionSummary`) — the CLI, the export, and the metrics API cannot disagree.

```bash
# Per-session summary + the session's records (per-subagent rollup)
talon audit list --session sess-feature-4711

# Verify HMAC integrity of every record in the session
talon audit verify --session sess-feature-4711

# Export only this session's records (for hand-off). Cache-aware cost columns
# (cache_read_tokens, cache_write_tokens, pricing_basis) are included.
talon audit export --session sess-feature-4711

# Per-session cost rollup, machine-readable
talon costs --session sess-feature-4711 --json
```

Scoping: without `--tenant`/`--agent` these session commands are **unscoped** (they show the whole session, whichever tenant owns it — local CLI access implies DB access anyway); pass `--tenant` and/or `--agent` to filter. Note `talon costs`' *calendar* rollups (no `--session`) default to tenant `default` — the session forms do not.

With `talon serve --gateway`, the metrics snapshot (`talon metrics --json`, `GET /api/v1/metrics`) carries a `sessions` array with the same per-session summaries and per-subagent attribution, and `denials_by_reason` — budget trips show up as `session_budget_exceeded` counts.

### 6. Run the offline demo

The whole scenario — one session, two providers, subagent tree, PII warn, session budget trip, signed evidence — runs offline in about 30 seconds:

```bash
make coding-agents-demo        # from the repo root
# or: cd examples/coding-agents-demo && docker compose up -d --build && ./demo.sh all
```

The mock provider speaks both the Anthropic Messages wire and the OpenAI Responses wire (including SSE with cache-token usage), so no real API key exists anywhere in the stack. The same sequence is smoke-run in CI: `go test -tags=integration ./tests/integration -run TestCodingAgentsDemo_EndToEnd`. See [examples/coding-agents-demo/README.md](../../examples/coding-agents-demo/README.md).

---

## Failure mode → defense mapping

| Failure mode | Talon defense | Control / backing |
|---|---|---|
| Runaway spend inside one coding session | Per-session estimate-based admission cap; new requests denied 403 with provider-native `session_budget_exceeded` | `max_session_cost`; `TestSessionBudget_ConcurrentReservationHardBound`, `TestSessionBudget_SingleRequestEstimateOvershoot` |
| Session shifts spend to the other provider's route | Session spend accumulates cross-provider; denied on both routes | `TestSessionBudget_CrossProviderDeny` |
| Two teams collide on the same session id | Sessions scoped per (tenant, agent) — separate sessions, separate budgets | `TestSessionBudget_AgentAndTenantIsolation` |
| Hostile header value aimed at evidence or operator surfaces | Hygiene gate: token charset, ≤128 bytes, reject 400 (never truncate) | `TestGatewayOrchestration_HygieneRejectedAtGateway` |
| Junk stage strings bloating session state | Fixed stage set (`generation`/`judge`/`commit`); others dropped at ingestion | `TestNormalizeStage` |
| Subagent forges its identity | Attribution, not authentication: `provenance: client_asserted`; identity never a policy input; budgets bind to the Talon agent | `TestPolicyInputParity_WithAssertedSession`; [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) |
| Session or evidence store outage while a cap binds | Fail-closed: 503 `budget_unavailable`, zero dispatch; gap annotated in the signed deny (`session_budget_unavailable` / `agent_budget_unavailable`) | `TestSessionBudget_StoreFailure_FailClosed`, `TestBudget_AgentSpendUnreadable_FailClosed` |
| Parallel sessions of one agent race a shared daily cap | In-flight estimates count against the cap until settled; exactly the headroom is admitted | `TestBudget_ConcurrentSessions_AgentCapHardBound` |
| New model not yet in the pricing table | Denied 403 `pricing_unavailable` under a cap instead of settled at a flat under-estimate | `TestBudget_UnpricedModel_DeniedUnderCap` |
| Budget denials disrupting rollout | Start with a generous `session_limits.max_cost`, read `talon audit list --session`, then lower it; denials are always real and dispatch nothing | `session_limits.max_cost`; `TestSessionBudget_ExceededDeny_ZeroDispatch` |
| Credentials pasted into prompts | High-precision recognizers (PEM, `AKIA...`, GitHub tokens, `sk-ant-`/`sk-proj-`) evidenced via `pii_action: warn` | pack `agent.talon.yaml` `custom_recognizers` |
| Evidence tampering | HMAC verification over every record in the session | `talon audit verify --session <id>` |

---

## What Talon does not see (limitations)

[LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) is the honest boundary statement for this whole scenario. In one breath:

- **Local tool execution is invisible** — file edits, shell commands, and local tool runs never transit the gateway; evidence shows the model's tool_use *intentions*, not local execution.
- **Client-asserted identity is attribution, not authentication** — attestation is #149.
- **Subscription/OAuth billing cannot be governed** — governed operation requires the agent-key + vault-injected-key model.
- **Budgets bound what Talon admits, not the provider's invoice** — admission is decided on a pre-request estimate; a request whose settled cost exceeds its estimate overshoots by that difference ([LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- **Response PII `warn` is observation after delivery, not prevention** — it cannot recall what the developer already saw; `redact`/`block` prevent, and therefore buffer whole streams.
- **Cache pricing falls back to the input rate** when a pricing entry lacks cache rates.

## Summary

| Before | After |
|---|---|
| Orchestrator → two providers directly | Orchestrator → Talon → both providers |
| Spend per API key, unattributed | Per-session and per-agent daily/monthly admission caps (estimate-based, not invoice ceilings) |
| No idea which subagent did what | Per-subagent attribution in one session view |
| Logs you hope are intact | Signed evidence; `talon audit verify --session` |

---

## You're done

Your fleet's traffic now flows through one gateway: every request carries session and subagent attribution, session budgets deny runaway spend on either provider route, and one aggregation feeds the CLI, the export, and the metrics API.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| See the whole scenario run offline | [Coding-agents demo](../../examples/coding-agents-demo/README.md) (`make coding-agents-demo`) |
| Cap daily spend per team | [Cost governance by agent](cost-governance-by-agent.md) |
| Hand evidence to an auditor | [Compliance export runbook](compliance-export-runbook.md) |
| Copy-paste policy recipes | [Policy cookbook](policy-cookbook.md) |
| Know exactly where the boundary is | [LIMITATIONS.md §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) |
