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

This is the one compatibility table for Talon's integrations; integration pages mirror their row. Each row names its own tested version: some rows were run against the published v1.18.3 artifacts, others only against a source build of `main` or an earlier release, and the Evidence column says which. The run identifiers are GitHub Actions runs in this repository, recorded on 2026-12-14; a CI job that exists but is not named with a run is not evidence. Support describes a product boundary; the evidence class says what executed it:

- **Tested (published artifact)**: a job ran it against the released binary, image or archive (release verification, pilot or Console acceptance, install smoke). The client may be a test client.
- **Tested (source build)**: a job ran it against Talon built from a commit (pull requests, `main`, or a path-filtered workflow). It says nothing about a release by itself.
- **Real client execution**: the actual third-party client ran against Talon (an SDK library, n8n, the `claude` executable, an OpenShell runtime), qualified with *published artifact* or *source build*.
- **Wire-protocol fixture**: recorded or hand-authored request and response shapes replayed by a test client. No third-party client runs, so it does not show that the client works.
- **Manually verified**: one recorded manual run, with what, which version, when and where it is recorded. It says nothing about later versions.
- **Documented, not tested**: the path is described; nothing executes it.
- **Historical** / **Unsupported**: verified on an older version or a removed path / does not work or is outside the boundary.

Compatibility is never inferred from a neighbouring row: a provider-wire fixture is not evidence for a client, and a scaffold test is not evidence for a framework. A test proves the named scenario with the named version, usually with a deterministic local or mock provider and synthetic data, not a real paid provider or an entire framework. An unqualified or untested combination has no established result: qualify it in a bounded pilot first. Traffic that does not go through Talon, and actions a client runs locally, are never governed ([limitations](../../LIMITATIONS.md)).

"Release v1.18.3" below means the acceptance jobs of the v1.18.3 release workflow, which all passed before publication; "source CI" means the pull-request CI of `main`. The workflow run behind every entry is listed in [Inventory evidence](../contributor/documentation-acceptance.md#inventory-evidence).

### Model providers and application SDKs

| Stack / profile | Support boundary | Tested version | Evidence class | Proof | Evidence | Start here |
| --- | --- | --- | --- | --- | --- | --- |
| OpenAI-compatible application, Node SDK | Supported model gateway route; use-case bearer key | OpenAI Node SDK 7.59.0; Talon v1.18.3 and `main` | Real client execution (published artifact; also source build) | the real SDK against a real `talon serve --gateway`: `TestE2E_PilotJourney` and `scripts/onboarding-acceptance.sh`; counting upstream, not a provider | Release v1.18.3 pilot acceptance; source CI onboarding acceptance | [Connect an existing app](add-talon-to-existing-app.md) |
| Python OpenAI-compatible SDK, other HTTP clients | Documented model gateway route | Python `openai` 3.69.1 with Talon v1.18.3 | Manually verified (Python SDK); other clients documented, not tested | an independent review ran the documented Python integration (allowed request, refusal, evidence) | no test or workflow runs a Python client | [Existing application guide](add-talon-to-existing-app.md); run the positive and negative checks with your SDK |
| Anthropic Messages API applications | Supported provider-compatible route `/v1/proxy/anthropic`; no Anthropic SDK has been run | hand-authored fixtures (2026-07) | Wire-protocol fixture | `TestConformanceAnthropic_Fixtures` against a canned upstream | `internal/gateway/testdata/conformance/README.md`; source CI `Test` job | [Point the application at Talon](add-talon-to-existing-app.md#4-point-the-application-at-talon) |
| OpenAI, Anthropic, Azure OpenAI, Bedrock, Mistral, Ollama, Vertex, Qwen, Cohere, generic OpenAI | Registered native router providers | — | Documented, not tested | provider registry unit tests only | — | [Provider registry](../reference/provider-registry.md) |
| Streaming model responses | Response-policy semantics on the gateway | Talon v1.18.3 | Tested (published artifact) | `TestE2E_Streaming{Warn,Redact,Allow}_*` on the released binary; Go client, mock upstream | Release v1.18.3 pilot acceptance | [Request lifecycle](../explanation/what-talon-does-to-your-request.md); warn is observation, not prevention |

### n8n and HTTP workflows

| Stack / profile | Support boundary | Tested version | Evidence class | Proof | Evidence | Start here |
| --- | --- | --- | --- | --- | --- | --- |
| Self-hosted n8n, native model and stock HTTP nodes | Model gateway | n8n 2.49.5; Talon from source; published artifact only for v1.18.0 | Real client execution (source build) | real n8n (image pinned by digest, and npm) against Talon built from the commit; mock provider | n8n-compat on source builds; published artifact in CI only for v1.18.0. Manually verified on the published v1.18.3 archive with n8n 2.49.5 and a synthetic upstream ([task acceptance](../contributor/documentation-acceptance.md#task-acceptance-runs)) | [Connect n8n](add-talon-to-existing-app.md#n8n) |
| n8n Cloud | Model gateway over HTTPS to customer-hosted Talon | n8n Cloud 3.5.3, Talon v1.18.0 | Manually verified | one run on 2026-12-06 by the maintainer: published v1.18.0 binary, Caddy 2.11.9, synthetic provider | recorded on issue #575; not repeated on v1.18.3 | [Connect n8n](add-talon-to-existing-app.md#n8n) |
| Self-hosted n8n, refund reference | HTTP Action Gateway; separate reviewer credential | n8n 2.49.5; single process on v1.18.3, two-worker queue mode on source and v1.18.0 | Real client execution (published artifact, single process; queue mode: source build) | the real n8n refund workflow against the released binary in pilot acceptance | Release v1.18.3 pilot acceptance; queue mode: n8n-refund-live on `main` and on v1.18.0 | [n8n refund approval](n8n-refund-approvals.md) |
| Custom HTTP automation | Declared HTTP Action Gateway operation contract | Talon v1.18.3 | Tested (published artifact), for the operation contract | `TestE2E_ActionGateway*` on the released binary; `make test-action-smoke` | Release v1.18.3 pilot acceptance; source CI `Test` job (Action Gateway smoke) | [Exact-action reference](../reference/action-gateway.md) |

### MCP, agent runtimes and coding assistants

| Stack / profile | Support boundary | Tested version | Evidence class | Proof | Evidence | Start here |
| --- | --- | --- | --- | --- | --- | --- |
| Official MCP Go SDK client | Governed `POST /mcp` | go-sdk v1.8.0; Talon v1.18.3 | Real client execution (published artifact) | the unmodified SDK library in `TestE2E_MCP_StandardSDKClient` against the released binary | Release v1.18.3 pilot acceptance | [Governed MCP tools](mcp-governed-tools.md) |
| Other MCP clients using 2026-07-28 | Wire contract | — | Documented, not tested | — | — | [MCP migration](mcp-2026-migration.md) |
| Claude Code as an MCP client | Governed `POST /mcp`: connect and `tools/list` only | Claude Code 2.1.329; Talon build before v1.17.0, exact version not recorded | Manually verified | connect and list, no tool call | `examples/mcp-governed/README.md`, recorded 2026-11-21; says nothing about v1.18.3 | [Governed MCP tools](mcp-governed-tools.md) |
| Legacy MCP `initialize`/session handshake or `/mcp/proxy` | Unsupported | — | Unsupported | `/mcp/proxy` returns 404 (`tests/e2e/mcp_governed_e2e_test.go`) | — | [MCP migration](mcp-2026-migration.md) |
| Claude Code, direct (use-case key → `/v1/proxy/anthropic`) | API-key integration | — | Documented, not tested | the Anthropic wire fixtures are not client evidence | — | [Claude Code](claude-code-integration.md) |
| Claude Code inside OpenShell (delegated Anthropic path) | Delegated decisions at `PRE_CREDENTIALS` | Claude Code 2.1.319, OpenShell v0.1.3; Talon from source | Real client execution (source build) | the real pinned `claude` executable in a real OpenShell sandbox; mock Anthropic provider | OpenShell Live on a source build identical to v1.18.3. It runs weekly and on changes to the delegated path, not on every change | [Claude Code inside OpenShell](../integration/openshell.md#real-claude-code-lane-528--delegated-anthropic-path-c01c03-producer-conformance) |
| Codex CLI | API-key integration over the Responses API | — | Documented, not tested | no Codex executable is run; the Responses fixtures were written from the Codex source (2026-07) | `internal/gateway/conformance_responses_test.go` | [Codex CLI](codex-cli-integration.md) |
| Orchestrator session and subagent headers | Attribution metadata | — | Wire-protocol fixture | header shapes sent by a Go client to a mock; no orchestrator runs | `tests/integration/coding_agents_demo_test.go`; source CI `Test` job | [Governing coding agents](governing-coding-agents.md) |
| OpenShell | Delegated decisions, response governance, sandbox → Action Gateway | v0.1.3 baseline; v0.1.4 experimental | Real client execution (published artifact: the v0.1.3 showcase; source build: the live cases) | the real OpenShell gateway and sandbox; `make test-openshell-smoke` is a fixture and not part of this evidence | Release v1.18.3 verify-and-publish (showcase); OpenShell Live on a source build | [OpenShell validation matrix](../integration/openshell.md) |
| LangChain through the gateway | OpenAI-compatible route | — | Documented, not tested | `examples/langchain-integration` is run by nothing | — | [LangChain / LangGraph](../integration/langchain-langgraph.md) |
| Graph events API (LangGraph and other graph runtimes) | `POST /v1/graph/events`, server side | — | Tested (source build), server side only | `internal/agent/graphadapter` tests; no graph runtime runs | source CI `Test` job | [LangChain / LangGraph](../integration/langchain-langgraph.md) |
| `talon init --pack crewai` scaffold (not a CrewAI integration) | Writes three native agent policies; no CrewAI client is documented or run | — | Tested (source build), scaffold only | `internal/cmd/init_pack_test.go` | source CI `Test` job | — |
| OpenClaw | Routed model traffic | — | Documented, not tested | no OpenClaw process runs; smoke section 13 mentions it but no workflow runs smoke sections | — | [OpenClaw](openclaw-integration.md) |
| CoPaw | Routed model traffic | — | Documented, not tested | `tests/integration/copaw_gateway_test.go` is a Go client with a mock upstream, not CoPaw | — | [CoPaw](copaw-integration.md) |
| Slack bots | Routed model traffic | — | Documented, not tested | — | — | [Slack](slack-bot-integration.md) |
| CI/CD pipelines | Routed model traffic | — | Documented, not tested | — | — | [CI/CD](cicd-pipeline-governance.md) |
| ChatGPT Desktop, Claude Desktop | Subscription logins | — | Unsupported | — | — | [Desktop apps](desktop-app-governance.md) |
| GitHub Copilot CLI | Historical guide | earlier releases | Historical | — | — | [Historical guide](github-copilot-cli-governance.md) |
| Native Talon | Supported native run boundary; no external workflow lifecycle ownership | — | Tested (source build) | native runner unit and e2e tests | source CI `Test` job | [First governed agent](../tutorials/first-governed-agent.md) |

### Deployment and operational integrations

| Profile | Support boundary | Tested version | Evidence class | Proof | Evidence | Start here |
| --- | --- | --- | --- | --- | --- | --- |
| Linux amd64 single node | Supported self-hosted pilot profile; operator supplies TLS and host protection | v1.18.3 | Tested (published artifact) | pilot acceptance, Console acceptance and release verification (a release is published only after they pass); upgrade from the previous stable release and backup/restore | Release v1.18.3 (all three jobs) | [Single-node production](single-node-production.md) |
| Published Docker image / local Compose | Documented evaluation path; loopback demo is not production | v1.18.3 | Tested (published artifact) | release verification runs the published-image quickstart and the Compose console | Release v1.18.3 verify-and-publish | [Quickstart](../QUICKSTART.md) |
| Native fleet quickstart | Local evaluation | linux/amd64 (published artifact and source); darwin/arm64 (source build only) | Tested (published artifact) on linux/amd64; Tested (source build) on both | `scripts/fleet-quickstart-acceptance.sh`; the release workflow does not run it | v1.18.3 install smoke: linux/amd64 passed, darwin/arm64 failed while installing, so darwin/arm64 is unverified for v1.18.3; source CI `fleet-quickstart` jobs (both platforms); a manual run of the documented commands on the published linux/amd64 archive ([task acceptance](../contributor/documentation-acceptance.md#task-acceptance-runs)) | [Quickstart](../QUICKSTART.md) |
| macOS release archives (amd64 / arm64) | Best-effort archives with checksums | — | Documented, not tested | built and checksummed by the release; only the fleet quickstart smoke above tries one | — | [Releases](https://github.com/dativo-io/talon/releases) |
| Linux arm64 / source build | Documented source installation; no published Linux arm64 archive | — | Documented, not tested on arm64 | — | — | [Installation reference](../QUICKSTART.md#install-native-binary) |
| Kubernetes / multi-replica active-active | No supported HA profile | — | Unsupported | — | — | [Single-node production](single-node-production.md), [limitations](../../LIMITATIONS.md) |
| Presidio-compatible external scanner | Documented HTTP or Unix socket result contract | — | Wire-protocol fixture, for the result contract; no Presidio engine is run | `internal/classifier/presidio` tests | source CI `Test` job | [External scanners](../reference/external-scanners.md), [scanner matrix](../reference/presidio-compatibility-matrix.md) |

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
