# How to choose your integration path

Use this guide to pick a real enforcement boundary: model API gateway, HTTP Action Gateway, governed MCP endpoint, native Talon runtime, or delegated enforcement through OpenShell. These are different execution surfaces with different guarantees.

---

## Decision table

| Your situation | Talon path | Auth | Where to go next |
|----------------|------------|------|-------------------|
| **An MCP client calls consequential tools of an MCP server** (CRM, ticketing, internal tools) | Governed MCP endpoint `POST /mcp`: the MCP server is a trusted action source of the use case; every `tools/call` is an Action Gateway operation (company policy, approvals, at most one dispatch, signed lifecycle evidence); `tools/list` lists only the use case's governed tools | The use case's agent key (`Authorization: Bearer <agent-key-value>`); the admin key is refused | [Governed MCP tools](mcp-governed-tools.md) |
| **Your app calls LLM APIs** (an OpenAI or Anthropic SDK app, n8n AI nodes, Slack bot, OpenClaw, CoPaw, script) — not subscription desktop apps ([why](desktop-app-governance.md)) | LLM API gateway at `POST /v1/proxy/{provider}/v1/...`. Request and response PII policy, tool filtering of the request's `tools` array, operator kill switch | Use-case key (`Authorization: Bearer <use-case key>`) | [Connect an existing application](add-talon-to-existing-app.md) (including [n8n](add-talon-to-existing-app.md#n8n)), [OpenClaw](openclaw-integration.md), [CoPaw](copaw-integration.md), [Slack bot](slack-bot-integration.md) |
| **Consequential HTTP business action** (refund, publish, mutation, including from an n8n workflow) | HTTP Action Gateway (`POST /v1/action-operations`, `/v1/approvals`) — immutable exact payload, authenticated reviewer decision and at-most-once Talon-forwarded HTTP attempt | Agent key for the action operation; separate tenant-scoped approver principal for decisions | [Action Gateway](../reference/action-gateway.md), [n8n refund approvals](n8n-refund-approvals.md) |
| **Contained agent in OpenShell** | OpenShell delegates model-policy decisions at `HTTP_REQUEST / PRE_CREDENTIALS`; optional `HTTP_RESPONSE / PRE_RETURN` governance observes usage and applies response policy; a verified sandbox hop can reach Talon's own HTTP Action Gateway | OpenShell-issued gateway-signed token verified by Talon; action hop uses short-lived, request-bound workload assertion (no Talon secret in sandbox) | [OpenShell integration](../integration/openshell.md) |
| **New agent from scratch** | Native Talon (`talon run`, `POST /v1/agents/run`, `POST /v1/chat/completions`) | Agent key (`Authorization: Bearer <agent-key-value>`) | [Your first governed agent](../tutorials/first-governed-agent.md), [QUICKSTART](../QUICKSTART.md) |

---

These paths are ways to connect **one AI use case** (one `agent.talon.yaml`, one identity, one Talon key), not kinds of application: a use case registered with `talon agents add` can use the LLM gateway, the Action Gateway and the governed MCP endpoint with the same key. `talon agents show <name> --effective` reports per boundary whether an authenticated request of the use case has been observed there.

## In short

- **HTTP Action Gateway** — Binds the exact operation identity, normalized payload and trusted destination. The runtime establishes the operation and later claims an attempt; an authorized approver can decide without dispatching it. MCP-discovered action definitions execute on the same spine through the governed MCP endpoint (#431).
- **OpenShell** — The runtime contains the agent, holds provider credentials and enforces model-traffic decisions returned by Talon's middleware. Talon signs request decisions as `delegated_expected`, **not** proof the runtime honored them. With opt-in `gateway.openshell.response_governance`, Talon can inspect supported provider responses, enforce preventive output policy and settle observed usage; without it, responses and usage remain estimate-only. A separate verified sandbox-to-Action-Gateway hop governs Talon-forwarded HTTP actions, not arbitrary local effects. Talon does not observe local containment effects and does not retry/fallback on delegated model traffic. See the [validation matrix](../integration/openshell.md) before relying on an external runtime version.
- **Governed MCP endpoint** — Governs **tool-level** MCP traffic to an MCP server declared as a trusted action source of the use case (`actions.sources`, `actions.definitions`). The MCP client talks to Talon's `POST /mcp`, never to the MCP server. Every `tools/call` is an Action Gateway operation: a consequential tool is first prepared (nothing is sent) and executed with `talon_execute_operation`; a trusted read-only tool runs in one call. PII on arguments and results follows the use case's effective company policy. Every `talon serve` serves it. See [Governed MCP tools](mcp-governed-tools.md).
- **LLM API gateway** — Intercepts **request-level** LLM API traffic from your own apps. Your app changes only the base URL and presents its agent key; Talon enforces the agent's effective model and cost policy, scans responses for PII (redact/block/warn), filters forbidden tools from the request's `tools` array (per-tool argument redaction under `tool_policies` is accepted but not enforced, [LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)), honours the operator kill switch (`talon agents disable <name>` denies the use case's new requests with `agent_disabled`; requests already in flight finish), and records evidence. Enable with `talon serve --gateway --gateway-config <path>`.
- **Native Talon** — You run agents via `talon run` or the REST API. Full policy-as-code, triggers, memory, and audit. No proxy; Talon is the agent runtime.

**MCP compatibility:** `POST /mcp` speaks `2026-07-28` only. Older handshakes (`initialize`) and protocol sessions are not supported. See the [MCP migration guide](mcp-2026-migration.md). A governed MCP call has the Action Gateway's bound-approval/at-most-once execution contract; tools a client reaches without going through Talon are not governed. **Policy posture:** there is no global shadow/log-only/observe-and-forward runtime mode; active rules are enforced (#442).

You can use **both** the governed MCP endpoint and the LLM gateway on the same server: every `talon serve` serves `POST /mcp`, and `--gateway` adds the LLM gateway.

---

<a id="compatibility-for-v1170"></a>

## Integration inventory

This is the one compatibility table for Talon's integrations; integration pages mirror their row. It describes `main` and the latest published release, v1.18.3. Find your stack before installing. Support describes a product boundary; the evidence class says what executes it:

- **Tested (CI)**: a CI job runs it on every pull request or on a schedule.
- **Tested (published release)**: a job runs it against the published release artifacts (release verification, pilot acceptance, install smoke).
- **Tested (source build)**: run from a source build only.
- **Manually verified**: one recorded manual run; it says nothing about later versions.
- **Documented, not tested**: the path is described; nothing executes it.
- **Historical**: verified on an older version or a removed path; not current.
- **Unsupported**: does not work or is outside the boundary.

A test proves the named scenario with the named version, usually with a deterministic local or mock provider and synthetic data, not a real paid provider or an entire framework. An unqualified or untested combination has no established result: qualify it in a bounded pilot first. Traffic that does not go through Talon, and actions a client runs locally, are never governed ([limitations](../../LIMITATIONS.md)).

### Model providers and application SDKs

| Stack / profile | Support boundary | Tested version | Evidence class | Proof | Start here |
| --- | --- | --- | --- | --- | --- |
| OpenAI-compatible application, Node SDK | Supported model gateway route; use-case bearer key | OpenAI Node SDK 7.59.0 | Tested (CI); Tested (published release) | CI `Browser (console pairing)` job, step `scripts/onboarding-acceptance.sh`; release `release-pilot-acceptance` (`scripts/pilot-acceptance.sh`) | [Connect an existing app](add-talon-to-existing-app.md) |
| Python OpenAI-compatible SDK, other HTTP clients | Documented model gateway route; use-case bearer key | — | Documented, not tested | — | [Existing application guide](add-talon-to-existing-app.md); run the positive and negative checks with your SDK |
| Anthropic Messages API applications | Supported provider-compatible route (`/v1/proxy/anthropic`); use-case key | wire fixtures (no SDK version) | Wire: Tested (CI). Anthropic SDK: Documented, not tested | `TestConformanceAnthropic_Fixtures` (CI `Test` job); smoke section 42 against the real API needs a paid key and is not in CI | [Point the application at Talon](add-talon-to-existing-app.md#4-point-the-application-at-talon) |
| OpenAI, Anthropic, Azure OpenAI, Bedrock, Mistral, Ollama, Vertex, Qwen, Cohere, generic OpenAI | Registered native router providers; not a list of gateway wire protocols | — | Documented, not tested per provider, region or model | Provider registry unit tests only | [Provider registry](../reference/provider-registry.md) |
| Streaming model responses | Supported response-policy semantics on the gateway | — | Tested (CI); Tested (published release) | `TestE2E_StreamingWarn_*`, `TestE2E_StreamingRedact_*`, `TestE2E_StreamingAllow_*` (CI `Test` job e2e; release pilot acceptance) | [Request lifecycle](../explanation/what-talon-does-to-your-request.md); warn is observation, not prevention |

A client that implements an OpenAI-compatible API is not automatically compatible with every OpenAI endpoint. The [proxy quickstart](../tutorials/proxy-quickstart.md) is a separate local quickstart profile, not the authenticated company gateway contract. Do not assume embeddings, retrieval endpoints or every provider-native feature are supported merely because chat works.

### n8n and HTTP workflows

Start with the [n8n setup guide](add-talon-to-existing-app.md#n8n). The model gateway and the Action Gateway are separate routes.

| Stack / profile | Support boundary | Tested version | Evidence class | Proof | Start here |
| --- | --- | --- | --- | --- | --- |
| Self-hosted n8n, native model and stock HTTP nodes | Model gateway; OpenAI credential, Responses and Chat Completions calls | n8n 2.49.5 | Tested (CI) | `n8n-compat` workflow (stock nodes, private Docker network, templates, examples; mock provider) | [Connect n8n](add-talon-to-existing-app.md#n8n) |
| n8n Cloud | Model gateway over authenticated HTTPS to customer-hosted Talon | n8n Cloud 3.5.3 with Talon v1.18.0 | Manually verified | one owner-run [Cloud receipt](https://github.com/dativo-io/talon/issues/575#issuecomment-7459664143): credentials, Basic LLM Chain, HTTP Request, policy refusal, signed evidence; synthetic provider | [Connect n8n](add-talon-to-existing-app.md#n8n) |
| Self-hosted n8n, refund reference | HTTP Action Gateway; separate use-case and reviewer credentials | n8n 2.49.5 | Tested (CI); Tested (published release) | `n8n-refund-live` workflow (single process and two-worker queue, counting refund service); release pilot acceptance runs the same workflow | [n8n refund approval](n8n-refund-approvals.md) |
| Custom HTTP automation | Declared HTTP Action Gateway operation contract | — | Tested (CI) for the contract, not for any client | `make test-action-smoke` (CI `Test` job), Action Gateway e2e suite | [Exact-action reference](../reference/action-gateway.md) |

Other n8n versions, Cloud action routes and Cloud load are not established. Approval is not dispatch: n8n must use the documented claim flow. Direct provider or tool calls bypass Talon.

### MCP, agent runtimes and coding assistants

| Stack / profile | Support boundary | Tested version | Evidence class | Proof | Start here |
| --- | --- | --- | --- | --- | --- |
| Official MCP Go SDK client | Governed `POST /mcp`; use-case key; trusted declared action sources | go-sdk v1.8.0 | Tested (CI); Tested (published release) | `TestE2E_MCP_StandardSDKClient` (CI `Test` job e2e; release pilot acceptance) | [Governed MCP tools](mcp-governed-tools.md) |
| Other MCP clients using 2026-07-28 | Supported wire contract; the client must implement the stateless protocol | — | Documented, not tested | — | [MCP migration](mcp-2026-migration.md) |
| Claude Code as an MCP client | Governed `POST /mcp` | Claude Code 2.1.329 | Manually verified (connect and list tools; no tool call) | recorded in [Governed MCP tools](mcp-governed-tools.md) | [Governed MCP tools](mcp-governed-tools.md) |
| Legacy MCP `initialize`/session handshake or `/mcp/proxy` | Unsupported | — | Unsupported | — | [MCP migration](mcp-2026-migration.md) |
| Claude Code, direct (use-case key → `/v1/proxy/anthropic`) | Documented API-key integration; not subscription login, not local tool control | — | Documented, not tested | Anthropic wire fixtures only (above); smoke section 42 needs a paid key, not in CI | [Claude Code](claude-code-integration.md) |
| Claude Code inside OpenShell (delegated Anthropic path) | Delegated model decisions at `PRE_CREDENTIALS`; OpenShell owns the credential | Claude Code 2.1.319, OpenShell v0.1.3 | Tested (CI) | `OpenShell Live` workflow, `claude-code` job (weekly and on delegated-path changes; mock Anthropic provider) | [Claude Code inside OpenShell](../integration/openshell.md#real-claude-code-lane-528--delegated-anthropic-path-c01c03-producer-conformance) |
| Codex CLI | Documented API-key integration over the Responses API; not ChatGPT login, not local tool control | — | Documented, not tested (Responses wire: Tested (CI) with hand-authored fixtures) | `TestConformanceResponses_Fixtures`, `TestConformanceResponses_StoreModes`; no Codex executable is run | [Codex CLI](codex-cli-integration.md) |
| Orchestrator session and subagent headers | Attribution metadata on the gateway; not authentication | — | Tested (CI) | `TestCodingAgentsDemo_EndToEnd` (CI `Test` job, integration tests) | [Governing coding agents](governing-coding-agents.md) |
| OpenShell | Delegated model decisions, opt-in response governance, sandbox → Action Gateway hop | v0.1.3 (validated baseline); v0.1.4 (experimental matrix entry) | Tested (CI) | `OpenShell Live` workflow `live` and `showcase` jobs; fixture smoke `make test-openshell-smoke` in every CI run | [OpenShell validation matrix](../integration/openshell.md) |
| LangChain through the gateway | OpenAI-compatible gateway route | — | Documented, not tested | — | [LangChain / LangGraph](../integration/langchain-langgraph.md) |
| Graph events API (LangGraph and other graph runtimes) | `POST /v1/graph/events`; the runtime must honour decisions | — | Tested (CI), server side only | `internal/agent/graphadapter` tests (CI `Test` job); no graph runtime is run | [LangChain / LangGraph](../integration/langchain-langgraph.md) |
| CrewAI starter pack (`talon init --pack crewai`) | Scaffolds three native agent policies; no CrewAI integration guide exists | — | Tested (CI) for scaffolding only; the CrewAI integration is undocumented | `internal/cmd/init_pack_test.go` (CI `Test` job) | — |
| OpenClaw | Routed model traffic; OpenClaw's own tools are not governed | — | Documented, not tested | — | [OpenClaw](openclaw-integration.md) |
| CoPaw | Routed model traffic; CoPaw's own skills are not governed | — | Documented, not tested | — | [CoPaw](copaw-integration.md) |
| Slack bots | Routed model traffic of a bot you control | — | Documented, not tested | — | [Slack](slack-bot-integration.md) |
| CI/CD pipelines | Routed model traffic of a job | — | Documented, not tested | — | [CI/CD](cicd-pipeline-governance.md) |
| ChatGPT Desktop, Claude Desktop | Subscription logins cannot be governed; base-URL support unverified | — | Unsupported | — | [Desktop apps](desktop-app-governance.md) |
| GitHub Copilot CLI | Historical integration guide (verified on the removed MCP proxy) | earlier releases only | Historical | — | [Historical guide](github-copilot-cli-governance.md) |
| Native Talon | Supported native run boundary; no external workflow lifecycle ownership | — | Tested (CI) | native runner unit and e2e tests (CI `Test` job) | [First governed agent](../tutorials/first-governed-agent.md) |

### Deployment and operational integrations

| Profile | Support boundary | Tested version | Evidence class | Proof | Start here |
| --- | --- | --- | --- | --- | --- |
| Linux amd64 single node | Supported self-hosted pilot profile; operator supplies TLS and host protection | every release (latest v1.18.3) | Tested (published release); Tested (CI) | release `release-pilot-acceptance`, `release-console-acceptance`, `release-verify` (a release is published only after they pass); upgrade and backup e2e tests (CI `Test` job) | [Single-node production](single-node-production.md), [production pilot](production-pilot.md) |
| Published Docker image / local Compose | Documented evaluation path; loopback demo is not production | every release | Tested (CI); Tested (published release) | CI `Docker Build` job; release verification; `install-smoke` workflow `quickstart` and `console-compose` jobs (manual dispatch) | [Quickstart](../QUICKSTART.md) |
| Native fleet quickstart | Local evaluation | linux/amd64, darwin/arm64 | Tested (source build) | CI `fleet-quickstart` job (both platforms) | [Quickstart](../QUICKSTART.md) |
| macOS release archives (amd64 / arm64) | Best-effort archives with checksums | — | Documented, not tested (built and checksummed by release `release-darwin`; no test runs them) | — | [Releases](https://github.com/dativo-io/talon/releases) |
| Linux arm64 / source build | Documented source installation; no published Linux arm64 archive | — | Documented, not tested on arm64 | — | [Installation reference](../QUICKSTART.md#install-native-binary) |
| Kubernetes / multi-replica active-active | No supported HA profile | — | Unsupported | — | [Single-node production](single-node-production.md), [limitations](../../LIMITATIONS.md) |
| Presidio-compatible external scanner | Documented HTTP or Unix socket result contract | — | Tested (CI) for the result contract with fixtures; no Presidio engine is run | `internal/classifier/presidio` tests (CI `Test` job) | [External scanners](../reference/external-scanners.md), [scanner matrix](../reference/presidio-compatibility-matrix.md) |

For any unqualified combination, first register a dedicated synthetic use case, send an allowed request and a known denied request, verify evidence and an independent upstream count, test failure behavior and document the exact client version. Only expand to production after evaluating the [production pilot](production-pilot.md). Do not use a provider key as a Talon use-case credential or assume traffic bypassing Talon is governed.

## Before you start a server for any of these

The recipes linked above show the shortest command that demonstrates their path. For anything beyond an experiment on your own machine, start Talon the way [connect an existing application](add-talon-to-existing-app.md#1-prepare-talon-once) does:

- generate `TALON_SECRETS_KEY`, `TALON_SIGNING_KEY` and `TALON_ADMIN_KEY` into a file only you can read and load it into the server's environment. Without `TALON_ADMIN_KEY` the server is in development mode and its administrative endpoints accept every request;
- bind the listener: `talon serve --host 127.0.0.1 …`. Without `--host` the server listens on every network interface;
- `talon serve` does not terminate TLS. Applications on other machines reach it through a TLS-terminating proxy that forwards only the application routes;
- give secrets to `talon secrets set <name>` on stdin, never as an argument.

---

## You're done

You now know which Talon path fits your situation (governed MCP endpoint, LLM gateway, Action Gateway, or native). Pick the doc from the table above and follow it.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Register an existing application, connect it and verify it | [Connect an existing application](add-talon-to-existing-app.md) (`talon agents add`, then `talon agents show <name> --effective`) |
| Route OpenClaw or CoPaw through Talon | [OpenClaw](openclaw-integration.md), [CoPaw](copaw-integration.md) |
| Govern the consequential tools of an MCP server | [Governed MCP tools](mcp-governed-tools.md) |
| Authorize a high-impact HTTP action | [Action Gateway](../reference/action-gateway.md) |
| Govern a contained OpenShell agent | [OpenShell integration](../integration/openshell.md) |
| Build a new agent from scratch | [Your first agent with Talon](../tutorials/first-governed-agent.md) |
