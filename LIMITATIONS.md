# Talon Security Boundaries & Limitations

Talon is a control plane for AI use cases: policy enforcement, cost controls, routing controls, PII handling and signed evidence for the traffic routed through it. This page states what it does not control or prove.

Entries name the enforcement paths they affect: **LLM gateway**, **governed MCP** (`POST /mcp`), **HTTP Action Gateway** (`/v1/action-operations`), **graph events** (`POST /v1/graph/events`), **native `talon run`** (with `POST /v1/agents/run` and triggers) and **OpenShell delegated**. The [governance control matrix](docs/reference/governance-control-matrix.md) shows which control runs where.

---

## Current Status Overview

| Capability | Status | Description |
| :--- | :--- | :--- |
| **Available Now** | ✅ | Proxy governance, input/output PII scan, policy decision, cost caps, policy-valid fallback, exact governed actions over HTTP and MCP (§10), OpenShell delegation (§9), signed evidence, audit verify. |
| **Partial Today** | 🟡 | EU routing proof is deny/allow evidence, not rerouting; budget admission is estimate-based (§7). |
| **Roadmap** | ⏳ | Native runner actions (#430), MCP Tasks (#448), policy-impact preview (#459), offline evidence replay (#441), trust mesh/A2A. |

---

## 1. Compliance Boundary

### Talon supplies supporting controls and evidence, not compliance

Use Talon's records and exports as supporting evidence; legal and compliance determinations remain entirely the operator's. **Paths:** all. Talon does not make an organization compliant with GDPR, NIS2 or the EU AI Act. Air-gap mode and the auditor exports (audit pack, RoPA, Annex IV) are shipped; their output is supporting evidence, never a compliance determination. See the [compliance export runbook](docs/guides/compliance-export-runbook.md).

## 2. Evidence Boundary

### A signature proves integrity under one shared key, not origin or completeness

Guard `TALON_SIGNING_KEY` like the evidence: any holder can write a record that verifies. **Paths:** all. The HMAC is symmetric and proves a body is unchanged since a key holder signed it, not that the request passed through Talon, that the policy was right or the answer safe. Records are not chained, so deletion is undetected. Indexed columns (`tenant_id`, `agent_id`, `session_id`, …) are checked only on verification, so budgets, `talon costs` and listings trust them; a NULL `session_id` hides a record from session reads without failing it. Check a whole store with `talon backup verify <dir>`. See [evidence integrity spec §9](docs/reference/evidence-integrity-spec.md#9-limitations).

<a id="evidence-is-kept-without-limit-session-retention-needs-an-explicit-setting"></a>

### Evidence is kept without limit

Archive evidence under your own retention policy. **Paths:** all. No code path deletes evidence, and erasing one person's data from signed records is not supported. `audit.retention_days` (default 2555) removes session rows only. v1.18.3 and earlier: set it explicitly, or an `audit` block without it keeps session rows without limit. See [single-node limits](docs/guides/single-node-production.md#limits).

### Evidence holds pseudonymised personal data and some client text

Restrict reads of the evidence store and backups, and keep personal data out of `X-Talon-Reasoning`. **Paths:** all; LLM gateway (reasoning header). `data_flow` digests are SHA-256 over tenant id, correlation id and the value, so a reader can confirm a guessed value. The reasoning header is stored with detected personal data redacted, cut to 1 KiB; undetected data stays. `log_prompts`, `log_responses` and `log_response_preview_chars` do nothing: [gateway block](docs/reference/configuration-gateway.md#gateway-block). See the [data inventory](docs/reference/data-inventory.md).

### `<private>` mount text reaches the provider

Keep text that must not leave the installation out of context mounts. **Paths:** native runs. Storage drops only verbatim repeats: see [context mounts](docs/reference/configuration-agent.md#context-mounts).

## 3. Tool-Governance Boundary

### Only routed requests and declared MCP sources are tool-governed

Route consequential tool calls through the Action Gateway or governed MCP; on model traffic Talon only removes forbidden tools from the request. **Paths:** LLM gateway, governed MCP. Tools a client runs locally or reaches without Talon are not governed. Of a provider-called MCP server, only tools a request names are judged (forbid `mcp` and `mcp_toolset` to exclude it); another endpoint's own tool switch is not: switch it off there. Governed MCP covers only tools of a declared action source (§10). The native runner has no tool registry. See [governed MCP tools](docs/guides/mcp-governed-tools.md).

### Tool content in requests is recorded, not enforced

Treat PII findings in request tool content as visibility: they never block, redact or raise a tier. **Paths:** LLM gateway; coding agents are most affected. PII in tool calls, their results and signed reasoning is recorded (`classification.tool_content`) and forwarded unchanged. Exception: a Chat Completions `role=tool` message is text under the request PII policy. See [egress rules](docs/reference/configuration-gateway.md#egress-rules-destination--data-classification).

### Tool-call arguments in responses follow the response PII action, with gaps

Expect HTTP 451 instead of redaction when tool-call arguments are not JSON or a stream carrying tool calls cannot be rewritten. **Paths:** LLM gateway. Only string values are scanned, so personal data written as a number is missed. `message.function_call`, `custom_tool_call` and `mcp_call` are not read: such a response is delivered and recorded `incomplete`. See [response PII scan](docs/explanation/what-talon-does-to-your-request.md#step-11-response-pii-scan).

### `tool_policies` and `tool_governance` are accepted but not enforced

Do not rely on `tool_policies` or `tool_governance`: `talon validate` accepts them, but no request path applies them. **Paths:** not LLM gateway, governed MCP or native `talon run`; their row-count, dry-run and forbidden-value rules run only on graph events, under the default policy file. **Workaround:** `forbidden_tools` / `allowed_tools` for model traffic; Action Gateway argument rules for actions. See the [configuration reference](docs/reference/configuration.md).

`talon validate`, `talon doctor`, `talon serve` (at startup, and on a reload that loads a new or changed file), `talon run` and `talon plan execute` warn once per use case that sets either key or the `copaw` block, which no request path reads either. Loading and exit codes are unchanged.

## 4. Isolation Boundary

### Talon is not a sandbox, and traffic that bypasses it is ungoverned

Secure tools, providers and hosts as separate trust boundaries, and force traffic through Talon with network policy. **Paths:** all. Talon provides process-level controls, not OS or kernel isolation. Local shell, filesystem, browser and direct API actions bypassing Talon are neither controlled nor recorded. **Workaround:** a containment runtime (§9). See [what Talon cannot control](docs/reference/control-plane-boundaries.md#18-what-talon-cannot-control).

## 5. Scanner Compatibility Boundary

### External scanners: result-shape compatibility, unauthenticated transport

Network-isolate any external Presidio-compatible engine: its adapter protocol has no authentication. **Paths:** every path that scans PII. Compatibility is the result shape, not Presidio behavioural parity; gRPC and managed sidecars are unsupported. Semantic enrichment is skipped, and unknown custom entity types get sensitivity tier 1 unless the engine sends `expected_sensitivity`. See [external scanners](docs/reference/external-scanners.md#limitations).

### The built-in detector is pattern-based; undetected data passes

Configure an external engine for multilingual text, free-text names or formats the patterns miss: PII actions act only on detections. **Paths:** all that scan PII. Not detected: cards other than 16-digit Visa, Mastercard 51–55 and Discover; IBANs outside its table; obfuscated identifiers; names without title or context word; [token numbers and unread fields](docs/explanation/what-talon-does-to-your-request.md#step-4-extract-model-and-text). False positives under response `block` withhold an answer already billed. Remediation is minimal (re-redact and re-scan for tool approvals only); residual PII after redaction stays blocked. See [input PII scan](docs/explanation/what-talon-does-to-your-request.md#step-5-pii-scan-input).

### Response bodies of unknown shape are scanned whole under `redact` and `block`

Expect false positives (a 10-digit number reads as an identifier) when a 2xx body is not a Chat Completions, Anthropic or Responses object. **Paths:** LLM gateway, OpenShell delegated. Such bodies are scanned as text (`response_text_body_scanned`); `redact` refuses such a stream. Under `allow` and `warn` they are delivered, and provider 4xx/5xx bodies pass through. See the [configuration reference](docs/reference/configuration.md).

### Client request headers reach the provider unscanned

Turn off client context headers that can carry personal data; Talon drops only n8n's three. **Paths:** LLM gateway. Header values are never PII-scanned. Every client header is forwarded unchanged except `Authorization` and `X-Api-Key` (replaced by the provider credential), `X-Request-Id`, `Accept-Encoding`, `Content-Length`, every `X-Talon-*` header, and `x-n8n-workflow-id`, `x-n8n-workflow-name` and `x-n8n-execution-id` in any letter case, which are neither forwarded nor recorded (v1.18.3 and earlier forward them). Other clients' context headers reach the provider. See [forwarding](docs/explanation/what-talon-does-to-your-request.md#step-10-forward-to-upstream).

## 6. Deployment and Key-Management Assumptions

### The signing and vault keys cannot be rotated

Keep `TALON_SIGNING_KEY` and `TALON_SECRETS_KEY` for the life of the data; never run production on derived keys. **Paths:** all. After a signing-key change older records verify only with the old key earlier backups fail `talon backup verify`, and cold backups are refused while the old key's runtime records remain. A new vault key means a new vault: every provider and use-case key set again. Unset keys derive from the data-directory path, which anyone can compute. See [key rotation](docs/reference/authentication-and-key-scopes.md#key-rotation).

### Talon trusts provider configuration and ignores two gateway keys

Verify provider entries yourself, and set response PII handling with `gateway.organization_policy.defaults.response_pii_action`. **Paths:** LLM gateway, native `talon run`, OpenShell delegated. Routing, sovereignty and [retention](docs/reference/configuration.md#provider-retention-limit) evidence repeats your configuration: Talon cannot verify a provider's retention or zero-data-retention agreement. `gateway.response_scanning.enabled` and `gateway.network_interception` pass validation but do nothing: clients must use Talon's URL. Model lists cannot see [provider substitutions](docs/reference/configuration-gateway.md#every-model-a-request-names). See the [provider registry](docs/reference/provider-registry.md).

`talon validate`, `talon doctor` and `talon serve` at startup warn when either block is present, whatever its value. Loading, startup and exit codes are unchanged.

### One node, no high availability

Run one `talon serve` per data directory and size the host with your own load test. **Paths:** all. There is no HA, replication or failover, and capacity is not benchmarked. Budget admission reads the use case's month of records on each request ([benchmarks](docs/reference/benchmarks.md)). The systemd deployment is tested with processes the tests start, not under systemd. See [single-node limits](docs/guides/single-node-production.md#limits).

### A restore or rollback returns to an earlier ledger

Reconcile with downstream systems before `talon backup resume`: a restored ledger alone does not provide at-most-once execution for the lost interval. **Paths:** HTTP Action Gateway and governed MCP are held (`recovery_hold`); the LLM gateway is not. Only cold backups are coherent; keys are not in them. Operations established after the backup must be found downstream and held by id; a held id is held for every tenant and use case. Only the upgrade from the preceding stable release is tested; rollback is a restore, and a release older than the recovery hold can dispatch from a restored ledger unless isolated. See [restore](docs/guides/single-node-production.md#restore).

## 7. Coding-Agent and Orchestration Boundary

### Subagent identity is attribution, not authentication

Never use orchestration headers for access control: they are as trustworthy as the agent key sent with them. **Paths:** LLM gateway. `X-Talon-*` orchestration and vendor session headers are recorded as `client_asserted` and never enter policy; budgets bind to the agent, not an asserted subagent. See [governing coding agents](docs/guides/governing-coding-agents.md).

### A session ID groups economics; it is not a business task

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Send your runtime's execution ID as `X-Talon-Session-ID`; only Claude Code and Codex headers are read natively. **Paths:** LLM gateway. A session cap binds only requests carrying the ID; the use case's caps, including the company baseline (a per-use-case default, not a shared quota), still bind the rest. A gateway session never completes, cross-runtime correlation is not implemented, and request-only IDs appear as one-record sessions in observed lists. Business outcomes are judged outside Talon. See [session economics](docs/reference/financial-semantics.md#session-and-request-economics).

### Local tool execution is invisible

Govern a coding agent's local actions with a containment runtime or governed MCP. **Paths:** LLM gateway, governed MCP. File edits, shell commands and local tool runs never transit Talon; evidence shows tool-call intentions, not execution. See [what Talon does not see](docs/guides/governing-coding-agents.md#what-talon-does-not-see-limitations).

### Subscription and OAuth billing cannot be governed

Use a Talon agent key with a vault-stored provider key; a subscription OAuth token sent to Talon is rejected. **Paths:** LLM gateway. For Anthropic the vault secret is the only upstream auth mode (`client_bearer` is rejected). Subscription traffic calling the provider directly is not seen or counted. For Codex, never set `requires_openai_auth = true` on the Talon profile. See the [Claude Code guide](docs/guides/claude-code-integration.md).

### Response PII `warn` observes streams after delivery

Use `response_pii_action: redact` or `block` when personal data must not reach the client. **Paths:** LLM gateway, OpenShell delegated. `warn` scans after delivery (`post_delivery_observation`, 4 MiB capture, gaps recorded `incomplete`). `redact` and `block` hold the whole stream, delaying the first token to the end of generation. See [streaming behavior](docs/explanation/what-talon-does-to-your-request.md#streaming-behavior).

### Streams end on silence; Chat Completions cannot signal failure mid-stream

Treat a Chat Completions stream without `[DONE]` or `finish_reason` as failed, and raise `stream_idle_timeout` (60 s) for slow local providers. **Paths:** LLM gateway. A flowing stream may outlast `request_timeout`. Chat Completions has no mid-stream error event, so a dead upstream looks like an ended stream; Talon never fabricates `[DONE]`. Failures before any byte was sent get HTTP 502/504. See the [error contract](docs/reference/error-contract.md#semantics-clients-may-rely-on).

### Budgets are admission caps on estimates, not an invoice ceiling

Set caps below the spend you cannot exceed: each cap admits on a fixed estimate (500 tokens in, 500 out), and a long-context turn can cost tens of times that. **Paths:** LLM gateway, OpenShell delegated. Concurrent bursts cannot overshoot, but requests in flight when a cap is crossed can each exceed their estimate. Talon guarantees that no request is admitted past a cap and every settled charge counts, not that the invoice stops there. The in-flight ledger is process-local. See [budget admission and settlement](docs/guides/cost-governance-by-agent.md#budget-admission-and-settlement).

### Budget state and pricing fail closed on the gateway

Price every routed model (`models: {}` for self-hosted ones): the organization baseline (100 daily, 2000 monthly when unset) always binds a cap, and models without a price are denied under it. **Paths:** LLM gateway. Unreadable budget state denies `budget_unavailable` (503); a missing price gets `pricing_unavailable` (403). While the evidence store refuses writes, new requests get `store_unavailable`; held records of in-flight requests are lost if the process stops. See [when something is unavailable](docs/guides/single-node-production.md#when-something-is-unavailable).

### Native `talon run` budgets are weaker than the gateway's

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Route workloads that run concurrently against one cap through the LLM gateway. **Paths:** native `talon run`. Daily, monthly and session caps are checked against settled spend without an in-flight ledger or reservation, so concurrent runs can each be admitted past a cap. A client-asserted session ID is not joined: only the run's own estimate meets `session_limits.max_cost`. Unreadable spend or request counts deny the run (`budget_unavailable`, `store_unavailable`) when a cap or rate limit depends on them; the HTTP API answers 403 `policy_denied`. See [native agents](docs/guides/cost-governance-by-agent.md#native-agents-no-gateway).

### Amounts are estimates where usage or rates are missing

Keep cache rates in the pricing table, and treat `records_cost_without_usage` as possibly far below the real charge. **Paths:** LLM gateway, native `talon run`, OpenShell delegated. Invalid or missing usage books a fixed estimate. Without cache rates, cache tokens are priced at the input rate (`cache_fallback_input_rate`): reads over-counted about 10×, Anthropic writes under-counted up to 25%. A failed native provider call records no cost. See [cost estimation](docs/reference/provider-registry.md#cost-estimation).

### Cache-write and prompt-tier pricing are partial estimates

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Price models charged by prompt length or write class in your own list, and compare first records with the provider's usage page. **Paths:** LLM gateway. The list holds standard published prices as of the dates in it, no batch, regional or contract prices, and an upgrade does not change your file. Models marked `highest_prompt_tier` carry their highest rates: a short prompt's input is overstated 2× (`claude-haiku-5-5` 5×), also against caps. Write classes are read for Anthropic and the provider named `openai` only (fixture-proven); other providers' writes stay input tokens. Writes without class or rate are estimates. See [the price list](docs/reference/provider-registry.md#the-price-list).

### Talon observes a provider's prompt cache; it does not control it

Give use cases separate upstream credentials if they must not share a provider cache. **Paths:** LLM gateway. Talon forwards cache settings unchanged and never reorders prompts. A provider isolates its cache by its own account, not by Talon tenant. See [provider prompt caching](docs/guides/cost-governance-by-agent.md#provider-prompt-caching).

### The uncached-input comparison is a price-list estimate, not a saving

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Read `cache_economics` with its `coverage`, never as a measured saving. **Paths:** LLM gateway records only. It prices the same input tokens at the fresh-input rate without knowing what uncached requests would have cost, and excludes native records, records without pricing provenance, estimated writes and storage charges. See [period report](docs/reference/financial-semantics.md#period-report-645).

### Pricing provenance identifies Talon's prices, not the provider's bill

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Declare a new `revision` for every price change, and fix the accounting currency before the first start: it cannot change. **Paths:** LLM gateway, native `talon run`, OpenShell delegated. Amounts are never repriced; earlier records read *pricing revision unknown*. Revision collisions are detected within one store only, and model-ID lookup is outside the digest. See [pricing provenance](docs/reference/provider-registry.md#pricing-revisions-and-provenance).

### Amounts are float64, not decimal currency

Round amounts yourself where a bill rounds to cents. **Paths:** all cost-bearing paths. Amounts are exact to 1e-15 relative per amount and 1e-12 per total. Some text views (`talon report`, `talon metrics`, `talon monitor`) print four decimals and can show a tiny amount as `0.0000`; stored and exported amounts are unaffected. See [monetary precision](docs/reference/financial-semantics.md#monetary-precision).

### `responses_store_mode: force_true` overrides a client's `store: false`

Keep the default `preserve` unless provider-side retention is intended. **Paths:** LLM gateway (Responses API). `force_true` reverses an explicit `store: false` and records `responses_store_overridden`; the provider then retains data the client asked it not to. See the [Codex CLI guide](docs/guides/codex-cli-integration.md).

## 8. Fleet Boundaries (#267 — multi-agent runtime shipped; these edges remain)

### Graph events, `/v1/policies` and offline cap answers use the default policy file

Route traffic through the LLM gateway when it must be judged under each use case's own policy. **Paths:** graph events, native `talon run`. Graph events and `/v1/policies` use the default policy file; under `talon serve --gateway` graph events require the admin key. Offline, `talon costs --agent` reads caps from the default file. An agent missing from the catalog fails loudly, never running under another's policy. See [by-design notes](docs/reference/governance-control-matrix.md#by-design-notes).

### Registration is neither a transaction nor a connection

Run `talon doctor` after an interrupted `talon agents add`, and confirm traffic with `talon agents show <name> --effective`. **Paths:** all. Registration writes across three stores without a shared transaction; a crash cleans up nothing, and a retry removes only what the signed intent proves it created. A registration issues a key but routes nothing; use of the current key is inferred from vault versions and process start times, not recorded; records of the removed MCP proxy read "policy not proven". Where the registration lock is unavailable (platforms other than Linux and macOS) `talon agents add` refuses to run. See [which credential a request used](docs/guides/operate-ai-use-cases.md#which-credential-a-request-used) and [interrupted registrations](docs/guides/operate-ai-use-cases.md#how-do-i-recover-from-an-interrupted-registration).

### One active key per use case; replacing it needs a restart

Replace a key with `talon secrets set` (stdin), then restart `talon serve`. **Paths:** LLM gateway, governed MCP, HTTP Action Gateway. Until the restart the old key works. `talon secrets rotate` only re-encrypts the same value; there is no overlap window and no remote registration API. See [key rotation](docs/reference/authentication-and-key-scopes.md#key-rotation).

### `talon serve` listens on every interface and has no TLS

Set `TALON_ADMIN_KEY`, mint every declared key, bind `127.0.0.1` (`--host` or `serve.host`) and terminate TLS in front before exposing a server. **Paths:** all served paths. Without the admin key administrative routes answer `401` (in v1.18.5 and earlier they answer without a credential); an unresolvable declared key stops start-up. See [authentication and key scopes](docs/reference/authentication-and-key-scopes.md).

### Triggers run natively, load at startup and accept one webhook secret

Restart after changing a trigger or webhook secret, and mint webhook secrets, never choose them. **Paths:** native `talon run`. Trigger runs take only [destination rules](docs/reference/configuration-agent.md#destination-rules-of-native-runs) from `gateway.organization_policy`; `talon serve --gateway` and quickstart refuse to start with any trigger declared, and reject a reload adding one. Webhooks accept only their own secret (at least 32 bytes) with no rate limit or lockout; body-signing senders (GitHub, Slack) and `require_approval` are unsupported. See [authentication and key scopes](docs/reference/authentication-and-key-scopes.md).

## 9. External Containment Runtime Boundary (#482/#457 — OpenShell reference composition: model request side verified against the released v0.1.3; response side and sandbox → Action Gateway channel fixture-tested, live validation by the `OpenShell Live` workflow)

Talon can act as decision middleware for a containment runtime (reference: NVIDIA OpenShell v0.1.3), which enforces Talon's answers. Details: [OpenShell integration](docs/integration/openshell.md).

### Talon decides; the runtime enforces, unobserved

Rely on the runtime's hook contract for enforcement: a delegated record proves Talon returned a decision, not that it was honoured. **Paths:** OpenShell delegated. Records carry `delegated_expected`. Talon performs no retries or fallback there, so its `retry`/`fallback` settings are inert; each SDK retry is a new decision. A delegated request maps to a provider by hostname only: providers sharing a hostname are denied `destination_not_governed`. See [OpenShell integration](docs/integration/openshell.md).

### The direct-to-provider bypass is the runtime's to prevent

Make the runtime's network policy admit provider hosts only through Talon; otherwise traffic is ungoverned and undetectable. **Paths:** OpenShell delegated. No Talon rule is compiled into runtime policy. Imported runtime denials (`talon audit import-external`) are labelled `external_asserted`: the runtime's unsigned statement, not something Talon saw. See [control-plane boundaries](docs/reference/control-plane-boundaries.md).

### Without response governance Talon never sees the answer

Enable `gateway.openshell.response_governance` for actual cost and response PII control on delegated traffic. **Paths:** OpenShell delegated. Without it cost is estimate-only, token counts are zero and response PII controls do not apply. With it, a block cannot undo the provider call. See [OpenShell integration](docs/integration/openshell.md).

### Delegated streams are withheld unit by unit, never rewritten

Expect `redact` to withhold a delegated stream, and expect clients to retry it at the provider's price. **Paths:** OpenShell delegated. The stream stops at the first unit carrying PII; a value split across units is caught only after its first part was released. Held-whole bodies scan text fields, not tool-use arguments. Claude Code 2.1.319 retries a withheld stream about ten times, then without streaming; each attempt is a separately billed call. See [OpenShell integration](docs/integration/openshell.md).

### Delegated settlement is bounded and can overcount

Size `settlement_timeout` and `max_pending`, and read delegated spend as an upper bound. **Paths:** OpenShell delegated. An unobserved response is booked at its estimate, and a request never sums below it. At `max_pending` new requests are refused. A crash can charge a session budget twice, though signed records stay exactly once. Compressed, oversized or unsupported bodies fail closed under preventive policies; the `WEBSOCKET_MESSAGE` binding is not implemented. See [OpenShell integration](docs/integration/openshell.md).

### Workload identity and the hop assertion are bearer credentials

Protect the runtime gateway and `TALON_SECRETS_KEY` as credential issuers. **Paths:** OpenShell delegated, HTTP Action Gateway. A compromised runtime gateway can mint tokens for any sandbox; OpenShell tokens are reused bearers without mTLS. The Action Gateway hop assertion is replayable within `assertion_ttl` (60 s); idempotency prevents a second effect. Talon claims no host or kernel compromise resistance and implements no sandboxing. See [OpenShell integration](docs/integration/openshell.md).

### Live validation covers the docker driver and a mock provider

Check the latest `OpenShell Live` workflow run, not this page, for whether the composition passes. **Paths:** OpenShell delegated. The lane needs Docker and runs outside ordinary CI. Podman, MicroVM and Kubernetes drivers are not exercised. The Claude Code lane uses an Anthropic-shaped mock: the real API, `count_tokens`, tool use, hooks and MCP are not exercised there. See [OpenShell integration](docs/integration/openshell.md).

## 10. Exact Action Governance Boundary (#458 — first end-to-end spine shipped; these edges remain)

### Only Action Gateway operations are governed actions

Send consequential actions to `/v1/action-operations` or as declared tools on `POST /mcp`; nothing else gets exact binding, approval and at-most-once dispatch. **Paths:** HTTP Action Gateway, governed MCP. Talon dispatches every authorized attempt itself; client-executed actions, cancellation and reconciliation of `unknown` are not implemented. The MCP proxy (`/mcp/proxy`) is removed. See the [Action Gateway reference](docs/reference/action-gateway.md).

### At most once per operation, not per business intent

Send a stable `_meta["io.dativo.talon/operationId"]` from MCP clients, and make destinations deduplicate on Talon's `Idempotency-Key`. **Paths:** governed MCP, HTTP Action Gateway. A model that repeats a prepared call and executes both performs two actions. Talon guarantees at most one dispatch per operation in one installation, not an exactly-once effect. See [what "at most once" covers](docs/reference/action-gateway.md#what-at-most-once-covers).

### `unknown` means the effect may have happened

Check the destination before acting on an `unknown` operation: it is never "no effect" and never retried. **Paths:** HTTP Action Gateway, governed MCP. Only a status declared in `destination.success.status_codes` is `succeeded`; any other answer after dispatch, a lost response, MCP `isError` or `input_required` is `unknown`, and `dispatch_armed` is intent, not observation. See the [outcome truth table](docs/reference/action-gateway.md#dispatch-and-outcome-truth-table).

### Governed MCP speaks MCP 2026-07-28 only

Upgrade clients to the 2026-07-28 wire; earlier versions are not negotiated. **Paths:** governed MCP. Not supported: `initialize`, `Mcp-Session-Id`, SSE responses, `resources/*`, `prompts/*`, Tasks and pagination. The company PII baseline for `/mcp` is read at process start; a use case's own change applies at reload and can only tighten it. See [MCP 2026-07-28 boundary](docs/reference/control-plane-boundaries.md#10-mcp-2026-07-28-boundary).

### The HTTP Action Gateway runs no PII scan

Constrain data sent through HTTP actions with the input schema, argument rules and reviewer projection. **Paths:** HTTP Action Gateway. No PII classifier runs on arguments or responses; governed MCP does scan them. See [governed MCP PII](docs/guides/mcp-governed-tools.md#5-pii).

### Approvals use local approvers and the CLI

Decide approvals with `talon approvals approve|reject`, and watch `talon approvals list` yourself: nobody is notified. **Paths:** HTTP Action Gateway, governed MCP. Reviewers are tenant-scoped local principals: no SSO, delegation, quorum or self-approval prevention. The console shows no argument values or reasons and decides nothing; its tenant selector is a filter. Decision reasons reach the requesting application. An expired approval stays `pending` in the store, listed as expired. Legacy `--role` approvers work for Plan Review only. See [reviewing approvals](docs/reference/action-gateway.md#reviewing-approvals-talon-approvals-433).

### Action payloads are sealed under one key

Re-establish open operations after a vault-key change: they then fail `payload_unavailable`. **Paths:** HTTP Action Gateway, governed MCP. Payloads are AES-256-GCM sealed under a key derived from the vault key and kept until the operation closes. See [binding and identity](docs/reference/action-gateway.md#binding-and-identity).

### An undiscoverable MCP source stops the whole server at startup

Start trusted MCP sources before `talon serve`. **Paths:** governed MCP, HTTP Action Gateway, LLM gateway of the same process. At startup there is no last-known-good catalog; later failures keep it serving. A reload between authentication and resolution is refused `generation_changed`. Source hints and `outputSchema` are facts, not authority or validation. See [catalog generation](docs/reference/action-gateway.md#catalog-in-the-runtime-generation).

### Action policy is narrow and restart-activated

Restart after editing the company action policy, and express domain constraints in the input schema. **Paths:** HTTP Action Gateway, governed MCP. Company rules match action names only and need a restart; pending approvals then fail `approval_binding_stale`. An argument rule compares one top-level argument with one operand and never grants. Schemas are a JSON Schema 2020-12 subset; masked reviewer fields are refused. See [argument rules](docs/reference/action-gateway.md#argument-rules-205).

## 11. Operator UI Boundary (legacy dashboards removed; read-only operations console shipped)

### The console is read-only and its lists are bounded

Use the CLI for every change and for long operations (`talon audit verify --operation`). **Paths:** none (operator view). Legacy dashboards answer `404` ([migration map](docs/reference/legacy-dashboard-migration-map.md)), and admin-key query strings and cookies no longer authenticate. Search covers names and exact ids; an operation card reads at most 50 records; costs offer four periods. See the [operations console guide](docs/guides/operations-console.md#what-the-console-does-not-do).

### Console state is projected from records, not probed

Read health and "proven active" as statements about self-reported, loaded inputs, not liveness checks or dry runs. **Paths:** none (operator view). A process that cannot write its heartbeat reads offline while serving. Agent authentication *OK* means keys are loaded, not that clients present them. See the [console read contract](docs/reference/console-read-contract.md).

### Cost figures are Talon's accounting estimate

Reconcile spend with the provider's invoice. **Paths:** none (operator view). Figures exclude in-flight reservations, uncommitted charges and usage outside Talon, and spending-cap denial counts exclude native `talon run` cost denials. The metrics snapshot is narrower telemetry: read spend from `talon costs`. See [cost and token operations](docs/reference/console-read-contract.md#210-cost-and-token-operations-580).

### Console access trusts the host and its log

Restrict the console's log, and add TLS with `--secure-cookie` and `--allowed-host` for remote access. **Paths:** none (operator view). Anyone reading the log can pair a browser. Verification needs the signing key. Pairing does not secure the data-plane API: Compose publishes it on loopback. See [console access](docs/reference/console-access.md).

<a id="12-consumer-identity-boundary-644--optional-principal-mapping-shipped-these-edges-remain"></a>

## 12. Consumer Identity Boundary (#644 — optional principal mapping on `main`; these edges remain)

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

With `principals_file` set, credentials bound to one person or service record who consumed ([consumer principals](docs/reference/authentication-and-key-scopes.md#consumer-principals)).

### Identity-aware governance, not identity management

Keep your identity provider for sign-in and lifecycle; a principal is an entry in one operator-maintained file. **Paths:** LLM gateway, governed MCP, HTTP Action Gateway. Possession of a credential is the proof, so a shared credential attributes to its principal. No per-principal policy or budget exists. Shared-key requests, OpenShell delegated and the workload hop, native `talon run`, triggers, webhooks, plan review and earlier records carry no consumer; none is inferred from headers, prompts, IPs or metadata, so expect an unknown share. See [the mapping file](docs/reference/authentication-and-key-scopes.md#the-mapping-file).

### Revocation applies at activation, and activation is slow at scale

Disable the whole use case (`talon agents disable <name>`) when access must stop at once. **Paths:** LLM gateway, governed MCP, HTTP Action Gateway. A removed credential stops at the next activation (default 2 s), which takes about 33 s with 5,000 credentials. An invalid mapping revokes nothing. Never reuse a principal id: reuse is detected only within the active configuration. See [issue, rotate, revoke](docs/reference/authentication-and-key-scopes.md#issue-rotate-revoke).

### A session id belongs to its first consumer for good

Never reuse session ids across consumers, even after retention removed the row. **Paths:** LLM gateway, governed MCP, HTTP Action Gateway. Another consumer gets `409 session_owner_conflict`. When ownership cannot be read, requests naming a session are refused (`503 store_unavailable`). Request-only IDs never join a session, and actions verify a session but never create one. See [a session has one consumer](docs/reference/authentication-and-key-scopes.md#a-session-has-one-consumer).

### Consumer facts are personal data that cannot be erased

Use opaque principal ids, and restrict reads of the evidence database and backups. **Paths:** all paths that record a consumer. Consumer facts are in the signed body (§2): kept as long as the evidence. A usage credential reads such records without the consumer block and signature. See [who can read it](docs/reference/authentication-and-key-scopes.md#who-can-read-it).

### The period report is a report, not an analytics product

Read active-people counts as a floor where shared keys are used. **Paths:** all cost-bearing paths. Four presets, no custom range or forecast. Periods with unpriced usage, outstanding settlements or unequal months are not compared. The Sessions page lists the 200 most recent sessions. Semantic-cache savings are not in it; `talon report` states them. A 30-day all-tenant report took about 4 s on 50,000 records. See [period report](docs/reference/financial-semantics.md#period-report-645).
