# Talon Documentation

This documentation is organised around the [Diátaxis](https://diataxis.fr/) framework: four types of documentation for different user needs.

| Type | When to use it |
|------|----------------|
| **Tutorial** | You are learning; you want a guided, step-by-step experience. |
| **How-to guide** | You have a goal; you want directions to get something done. |
| **Reference** | You need accurate, neutral facts (commands, config, API). |
| **Explanation** | You want context and understanding (why, architecture, adoption). |

---

## Start here

Two ways to start. Pick the one you mean.

| | Try Talon | Connect your existing application |
|---|---|---|
| For | seeing real policy decisions and signed evidence in a few minutes, with no provider key and no application | putting an application you already run behind your company policy |
| Start | [Quickstart](QUICKSTART.md) (published image), or the [60-second demo](tutorials/quickstart-demo.md) (Docker Compose from a clone) | [Connect an existing application](guides/add-talon-to-existing-app.md) |
| Then | — | [Operate AI use cases](guides/operate-ai-use-cases.md): the day-two task reference. For consequential actions, use the [n8n refund approval walkthrough](guides/n8n-refund-approvals.md). |

## New here?

Pick the path that matches your goal. For what Talon is **not** building, read [Roadmap & focus](../ROADMAP.md) early.

### Evaluator (~15 minutes)

0. **Evaluating Talon for a pilot in your organisation?** Start at [Evaluate Talon](guides/evaluate-talon.md): the evaluation pack, a bounded pilot scope and the acceptance scorecard.
1. [Product demo](../examples/product-demo/README.md) — the control-plane proof: three AI use cases (customer-support, coding-assistant, document-summary) operated through one Talon in one period — policy-valid failover, PII redaction, an organization tool boundary, a projected-cost budget stop, the `talon agents` fleet view, and a signed export verified offline. Real providers, ≈ $0.02–0.05 (`make product-demo`).
2. [60-second demo](tutorials/quickstart-demo.md) — Docker Compose, mock provider, evidence in SQLite. No API key.
3. [Governed session demo](../examples/governed-session/README.md) — a deeper single real session under budget caps, policy, sovereignty routing, and session-level audit. Read the recorded walkthrough with no keys, or run it with your own keys (≈ $0.03).
4. [Evidence integrity 5-minute proof](tutorials/evidence-integrity-demo.md) — verify, export, tamper, fail verification. No API key.

When you need the proof layer for an auditor or customer review, continue with the [sample auditor pack](../examples/auditor-pack/README.md) (`make auditor-pack`).

### Builder (native binary, cold start)

1. [Installation](QUICKSTART.md#install-native-binary) — `make install` or `go install` on macOS/arm64; linux/amd64 release tarball or install script.
2. Set `TALON_SECRETS_KEY`, then `talon init --scaffold --name my-agent`, then `talon run --dry-run "hello"`.
3. [Your first governed agent](tutorials/first-governed-agent.md) — live LLM run and audit trail.

Smoke-check the builder path: `make verify-newcomer` (from repo root).

## Open-source and corporate adoption

Talon OSS retains the complete local enforcement, exact-action approval and signed evidence kernel. The commercial edition is being developed for integration with corporate identity/domain systems, SIEM/SOC, external approval workflows, cross-team operations and selected supported production profiles. Those features are **planned, not shipped**. See [OSS vs Enterprise boundaries](explanation/oss-enterprise-boundary.md) and the [public editions overview](https://dativo.io/enterprise/).

## Start Here (jobs-to-be-done)

Choose the shortest path for your situation:

1. **"I need to apply company policy and authorize consequential actions before execution."**
   - Choose the boundary: [Integration paths](guides/choosing-integration-path.md)
   - Exact action and human decision: [Action Gateway](reference/action-gateway.md), [n8n refund approvals](guides/n8n-refund-approvals.md), and [repeatable no-key action proof](tutorials/action-gateway-proof.md)
   - Runtime policy: [Policy cookbook](guides/policy-cookbook.md) · [Control-plane boundaries](reference/control-plane-boundaries.md)
   - Containment integration: [OpenShell](integration/openshell.md) (delegated request policy, opt-in response governance, verified sandbox-to-Action-Gateway hop; v0.1.3 live baseline, newer integration capabilities require fixture/live qualification)
2. **"I need to operate my AI use cases: budgets, reliability, one policy, session visibility."**
   - Cost: [Cap AI spend per agent](guides/cost-governance-by-agent.md)
   - Reliability: [Provider fallback chains](reference/configuration.md#provider-fallback-chains-error-driven-failover)
   - Policy: [Policy cookbook](guides/policy-cookbook.md) · [Policy packs](guides/policy-packs.md)
   - Sessions: [Governing coding agents](guides/governing-coding-agents.md) · [Manual governed session](tutorials/manual-governed-session.md)
   - Objects and lifecycles: [Talon object model](reference/object-model.md)
   - The big picture: [Talon as a control plane](explanation/control-plane.md) · architecture: [Control-plane boundaries](reference/control-plane-boundaries.md)
3. **"I already have an app calling OpenAI/Anthropic and want controls fast."**
   - Start: [Add Talon to your existing app](guides/add-talon-to-existing-app.md)
   - On n8n: [five ready-to-import n8n workflow templates](guides/n8n-templates.md), each its own use case under one company policy
   - Tools of an MCP server: [Governed MCP tools](guides/mcp-governed-tools.md)
4. **"I need to prove what happened — to a customer, auditor, or my own board."**
   - Start: [Sample auditor pack](../examples/auditor-pack/README.md)
   - Learn the flow: [Turnkey compliance reports](tutorials/turnkey-compliance-reports.md) — init with EU policy packs to a downloaded RoPA in ~15 minutes
   - Verify everything: [How to verify turnkey compliance reports](guides/verify-turnkey-compliance-reports.md) — full checklist before a demo or release
   - Then: [How to export evidence for auditors](guides/compliance-export-runbook.md) · [How to clear DECLARATION MISSING blocks](guides/ropa-declarations.md)
5. **"I want to understand exactly what Talon enforces."**
   - Start: [What Talon does to your request](explanation/what-talon-does-to-your-request.md)
   - Then: [Why not just a PII proxy?](explanation/why-not-a-pii-proxy.md)

---

## Documentation index

### Tutorials (learning-oriented)

| Doc | Pillar | Description |
|-----|--------|-------------|
| [60-Second Demo (no API key)](tutorials/quickstart-demo.md) | Integrate | Docker Compose demo with mock provider — see the full pipeline in action in 60 seconds. |
| [Exact-action proof (no provider key)](tutorials/action-gateway-proof.md) | Actions | Run the counting-target HTTP Action Gateway smoke: denial, approval, exactly one claim-dispatch, replay and signed lifecycle verification. |
| [Evidence integrity 5-minute proof](tutorials/evidence-integrity-demo.md) | Proof | End-to-end tamper-evidence demo: verify via API, export signed evidence, tamper one field, verify failure with CLI. |
| [Your first governed agent](tutorials/first-governed-agent.md) | Integrate | Install → init → run → see evidence. Native Talon (requires Go + API key). |
| [Manual governed session](tutorials/manual-governed-session.md) | Sessions | Reproduce a governed session by hand: tools, enforcement, sovereignty, session budgets, tamper check. |
| [Turnkey compliance reports](tutorials/turnkey-compliance-reports.md) | Proof | Init with EU policy packs → coverage over the compliance API → signed RoPA / Annex IV exports, each leaving evidence. No API key needed. |

### How-to guides (goal-oriented)

| Doc | Pillar | Description |
|-----|--------|-------------|
| [Cap AI spend for a Slack/support bot in 10 minutes](guides/cost-governance-by-agent.md) | Cost | Fast path to agent-level daily/monthly admission caps (estimate-based, fail-closed, not invoice ceilings), budget-deny proof, and evidence-backed cost attribution. |
| [How to run a first-line support agent with Talon](guides/internal-support-agent.md) | Cost | Ticket summarization with PII and cost controls. |
| [Incident response playbook](guides/incident-response-playbook.md) | Reliability | Common operational scenarios when running AI agents. |
| [How to govern coding agents](guides/governing-coding-agents.md) | Sessions | Govern a fleet of coding agents; orchestration metadata contract, session attribution, cost rollups. |
| [Claude Code integration](guides/claude-code-integration.md) | Sessions | Route Claude Code through Talon: setup, session attribution, limits. |
| [Codex CLI integration](guides/codex-cli-integration.md) | Sessions | Route Codex CLI through Talon: setup, conformance notes, limits. |
| [How to govern OpenClaw with Talon](guides/openclaw-integration.md) | Policy | Route OpenClaw LLM traffic through the gateway. |
| [How to govern ChatGPT/Claude Desktop (enterprise)](guides/desktop-app-governance.md) | Policy | Route desktop app traffic through the gateway with an agent key (DNS/TLS interception is not implemented). |
| [How to offer Talon to multiple customers (multi-tenant/MSP)](guides/multi-tenant-msp.md) | Policy | Tenant isolation, agent keys, and per-tenant agents. |
| [EU policy packs](guides/policy-packs.md) | Policy | Ready-made policy baselines with framework annotations (GDPR/NIS2/DORA/EU AI Act) as proof-layer metadata. |
| [Air-gapped deployment](guides/air-gapped-deployment.md) | Policy | Provable in-region / offline operation: egress guard, local models, sovereignty posture. |
| [Local scanner engines](guides/local-scanner-engines.md) | Policy | Run PII scanning on a local LLM (Ollama) or Presidio sidecar — no data leaves the host. |
| [How to verify memory is used](guides/memory-verification.md) | Policy | CLI steps to confirm memory is written and injected into prompts (optional layer). |
| [How to test and operate Plan Review](guides/plan-review-operators.md) | Policy | Human oversight gate for native agents (optional layer): configure, trigger, approve, dispatch, verify evidence. |
| [Plan Review E2E test case](guides/plan-review-e2e-testcase.md) | Policy | Feature inventory (F1–F30) and phased testcase TC-PR-001–012 with pass criteria. |
| [How to choose your integration path](guides/choosing-integration-path.md) | Integrate | Choose between model gateway, MCP, exact HTTP actions, native and OpenShell delegated boundaries. |
| [Migrate to MCP 2026-07-28 and enforced policy](guides/mcp-2026-migration.md) | Integrate | Breaking protocol, config and governance error-contract migration checklist. |
| [Governed MCP tools](guides/mcp-governed-tools.md) | Integrate | Declare an MCP server as a trusted action source; every `tools/call` on `POST /mcp` is an Action Gateway operation. Migration from the removed MCP proxy. |
| [Add Talon to your existing app](guides/add-talon-to-existing-app.md) | Integrate | Register an AI use case, connect an existing SDK app, and verify effective policy and traffic. |
| [n8n workflow templates](guides/n8n-templates.md) | Integrate | Five importable n8n workflows (chat agent, email assistant, lead qualification, PDF analyzer, resilient support), each its own use case; tested on self-hosted n8n and n8n Cloud. |
| [Govern n8n refunds with human approval](guides/n8n-refund-approvals.md) | Actions | Import an n8n workflow, apply company and use-case argument rules, route allowed/approved actions through Talon and verify signed outcomes. |
| [Operate AI use cases](guides/operate-ai-use-cases.md) | Operate | Inspect fleet state and next steps, investigate denials, replace credentials and stop a use case safely. |
| [Investigate a denied or failed action](guides/investigate-an-action.md) | Operate | One page: from an operation id or an n8n execution to the rule, the reviewer, claim and dispatch, UNKNOWN reconciliation and the next step, with the CLI and the Console. |
| [Operations Console](guides/operations-console.md) | Operate | Read-only installation readiness, effective policy, approvals, sessions, costs and signed evidence. |
| [Production pilot runbook](guides/production-pilot.md) | Operate | Connect a model application and governed business action; verify the whole lifecycle and recovery steps. |
| [Docker primer: OpenClaw + Talon (cloud-ready)](guides/openclaw-talon-primer/docker-openclaw-talon-primer.md) | Integrate | Predefined Docker setup to run Talon gateway for OpenClaw; deploy in the cloud. |
| [Slack bot integration](guides/slack-bot-integration.md) | Integrate | Route your Slack bot's LLM calls through Talon for cost caps, PII controls, and an audit trail. |
| [How to run governed LLM calls in CI/CD](guides/cicd-pipeline-governance.md) | Integrate | Use Talon from GitHub Actions or GitLab CI. |
| [How to export evidence for auditors](guides/compliance-export-runbook.md) | Proof | Export, verify, and hand off audit evidence. |
| [How to verify turnkey compliance reports](guides/verify-turnkey-compliance-reports.md) | Proof | End-to-end checklist: policy packs, compliance API, metrics cross-checks, auth matrix, smoke section 34. |
| [How to clear DECLARATION MISSING blocks in RoPA exports](guides/ropa-declarations.md) | Proof | Fill `talon.config.yaml` and `agent.talon.yaml` declarations; regenerate RoPA/Annex IV without placeholders. |

### Reference (technical description)

**Protocol and enforcement compatibility:** the one governed MCP endpoint, `POST /mcp`, implements **MCP `2026-07-28` only** (#447). No older protocol, `initialize` or protocol-level session is accepted. The HTTP Action Gateway and governed MCP `tools/call` (#431) share one action spine; native execution convergence (#430), Tasks and external action execution are targets. Global shadow/log-only/passthrough policy postures were removed (#442): active policy is always enforced.

| Doc | Description |
|-----|-------------|
| [Provider registry](reference/provider-registry.md) | Supported providers with jurisdiction and EU-region metadata that routing policy acts on. |
| [Talon object model](reference/object-model.md) | Canonical agents, sessions, native runs, logical operations, approvals, attempts, evidence, metadata and lifecycle boundaries. |
| [Control-plane boundaries](reference/control-plane-boundaries.md) | Living architecture reference for ADR-004: component ownership, model vs action governance, execution profiles, continuation ownership, MCP 2026-07-28, OpenShell DELEGATE, identity classes, provenance, current-surface disposition and shipped-vs-target status. |
| [MCP governance extension](reference/mcp-governance-extension.md) | `io.dativo.talon/governance`: stable governance codes shared across HTTP/MCP, retryability, placement in error.data / result _meta, committed evidence references, protocol-vs-governance boundary. |
| [Action Gateway](reference/action-gateway.md) | The shipped exact-action spine: declaring actions and trusted MCP sources, immutable operations, approver decisions, at-most-once `talon_forwarded` dispatch, outcome truth table. |
| [NVIDIA OpenShell composition](integration/openshell.md) | Request-side DELEGATE, opt-in PRE_RETURN response governance, actual-usage settlement and sandbox-to-HTTP-action hop; fixture versus live validation and bypass limits. |
| [Configuration and environment](reference/configuration.md) | Environment variables, crypto keys, and config reference. |
| [Evidence integrity specification](reference/evidence-integrity-spec.md) | Normative signed-record spec: fields, canonical serialization, HMAC-SHA256 signing, and the independent verification procedure. |
| [Presidio compatibility matrix](reference/presidio-compatibility-matrix.md) | Scanner boundary contract: Presidio-shaped result ingress, canonical mapping, and byte-offset normalization rules. |
| [Threat model](reference/threat-model.md) | STRIDE-style attack surface, trust boundaries, threats/mitigations, and key-management assumptions for the gateway path. |
| [Data inventory](reference/data-inventory.md) | What Talon reads, sends and stores, where, how it is protected and for how long; each statement marked as observed on an installation, read from code or taken from documentation. |
| [Reliability profile](reference/reliability-profile.md) | How Talon fails, what it costs in latency and resources, and how it is restored: a first local profile with its method, not an SLA. |
| [Governance control matrix](reference/governance-control-matrix.md) | Which controls run on each entry path (runner, gateway, governed MCP endpoint, graph adapter), by-design limitations, and the parity contract that prevents posture drift. |
| [Conformance suite & count](reference/conformance.md) | What counts as a conformance test for the evidence + policy paths, and how to reproduce the published count with `make conformance`. |
| [Reproducible benchmarks](reference/benchmarks.md) | Gateway pipeline overhead, PII scan latency, and evidence write throughput (`make benchmarks`). |
| [Authentication and key scopes](reference/authentication-and-key-scopes.md) | Which keys authenticate which endpoint families (gateway vs control plane vs metrics). |
| [Gateway metrics API](reference/gateway-metrics-api.md) | Metrics JSON/SSE endpoints, snapshot fields, CLI parity, and authentication. |
| [Legacy dashboard migration map](reference/legacy-dashboard-migration-map.md) | What the removed dashboards showed, the Go projection or route that owns each number, the CLI surface today, and the recorded gaps for the console epic (#533). |
| [Operations console](guides/operations-console.md) | The six read-only pages, where each number comes from, how to read unavailable versus zero, decision versus dispatch, fixed cost windows, and what the console does not do. |
| [Production pilot runbook](guides/production-pilot.md) | From a published release to one governed AI use case and a governed business action, local approval, verified evidence, backup and a second use case; with the customer acceptance checklist. |
| [Single-node production profile](guides/single-node-production.md) | The supported pilot deployment: layout, keys, systemd, what a restart preserves, `talon backup create|verify`, the restore procedure, behaviour when something is unavailable, upgrade, rollback-is-restore, and limits. |
| [Upgrading from v1.16 to v1.17](guides/upgrading-to-1.17.md) | Removed dashboards and dashboard API, admin-key carriers, the unresolvable-agent-key start-up refusal, starting and pairing the console, the WAL mount rule, running the published image, and how to verify the upgrade. |
| [Console process and browser access](reference/console-access.md) | `talon ui` / `talon ui serve` / `talon ui pair` (#536): fail-closed resolution, read-only store, loopback default, Compose `talon-ui`; one-time pairing and the read-only browser session (#537): code, exchange, cookie, host/origin checks, what the credential can and cannot reach, threat model, tests. |
| [Console read contract: concept map](reference/console-read-contract.md) | Target contract for the OSS operations console (#535): each operational concept, the Go projection that owns it, its CLI and HTTP surface today, the console DTO, known discrepancies and the parity test plan. |
| [Operational control plane](reference/operational-control-plane.md) | Run management (list/kill/pause/resume), tenant lockdown, runtime overrides, tool approval gates. |

### Explanation (understanding-oriented)

| Doc | Description |
|-----|-------------|
| [Talon as a control plane](explanation/control-plane.md) | What the control plane for AI use cases means: four pillars, proof layer, vocabulary, what Talon is not. |
| [Architecture decision records](adr/README.md) | Index of accepted ADRs, including ADR-004 (one modular in-process control plane and runtime boundaries). |
| [What Talon does to your request](explanation/what-talon-does-to-your-request.md) | Full request lifecycle: every check, every byte transformation, latency budget. |
| [Why not just a PII proxy?](explanation/why-not-a-pii-proxy.md) | Five failure scenarios: what a PII-only proxy misses, what Talon does, and how to verify. |
| [Evidence store](explanation/evidence-store.md) | Evidence record structure, session_id, HMAC signing (TALON_SIGNING_KEY), progressive disclosure, storage, and export (CSV/JSON columns). |
| [Roadmap & focus](../ROADMAP.md) | Shipped-vs-target status by pillar, the active MVP roadmap, and public anti-goals. |
| [Persona guides](PERSONA_GUIDES.md) | Who uses Talon (DevOps, Compliance, CTO, SecOps, FinOps) and what they do. |
| [Memory governance](MEMORY_GOVERNANCE.md) | Governed agent memory, categories, and retention. |
| [Agent planning](AGENT_PLANNING.md) | Execution plans and plan review gate. |
| [Observability](OBSERVABILITY.md) | Logging, tracing, and metrics. |

### Proof Pack (trust and verification)

| Doc | Description |
|-----|-------------|
| [Limitations](../LIMITATIONS.md) | What Talon does and does not control or prove, by boundary. |
| [What Talon does to your request](explanation/what-talon-does-to-your-request.md) | Pipeline, latency, threat boundaries, and reproducible checks. |
| [Why not just a PII proxy?](explanation/why-not-a-pii-proxy.md) | Control-plane vs scrubber differentiation with proof commands. |
| [Evidence store](explanation/evidence-store.md) | HMAC integrity model and verification flow. |
| [Evidence integrity specification](reference/evidence-integrity-spec.md) | Byte-exact spec so a third party can independently verify a record. |
| [Conformance suite & count](reference/conformance.md) | Reproducible passing-test count for the evidence + policy paths (`make conformance`). |
| [Reproducible benchmarks](reference/benchmarks.md) | `make benchmarks` — gateway overhead, PII scan, evidence write on your hardware. |
| [Roadmap & focus](../ROADMAP.md) | Shipped-vs-target honesty table and published anti-goals — what Talon will not build. |
| [Sample auditor pack](../examples/auditor-pack/README.md) | Generated signed export + compliance report + RoPA + Annex IV pack for handoff review. |
| [Evidence integrity 5-minute proof](tutorials/evidence-integrity-demo.md) | Fast proof moment for auditors/operators, including offline signed-export verification. |
| [Threat model](reference/threat-model.md) | Attack surface, trust boundaries, and what the HMAC signature does and does not prove. |
| [Security policy](../SECURITY.md) | Vulnerability reporting process and security scope. |
| [Docker Compose demo](../examples/docker-compose/README.md) | Fastest no-key proof loop. |

### Policy reference

| Doc | Description |
|-----|-------------|
| [Policy cookbook](guides/policy-cookbook.md) | Copy-paste policy snippets for common needs. |
| [Starter policy library](../examples/policies/README.md) | Reference Rego policies for cost, PII, model allowlists, data residency (custom Rego loading is a v2 surface; the equivalent shipped controls live in `.talon.yaml`). |

### Community / internal

| Doc | Description |
|-----|-------------|
| [Comment playbook (Reddit/HN)](community/comment-playbook.md) | Internal: human-written response guidance with evidence-first links. |

### Release reliability

- [CHANGELOG.md](../CHANGELOG.md): includes the "why this matters" framing for notable changes.
- [Release workflow](../.github/workflows/release.yml): GoReleaser + GHCR publish path.
- [CodeQL workflow](../.github/workflows/codeql.yml) and [security workflow](../.github/workflows/security.yml): continuous supply-chain/security checks.

### EU controls mapping (proof layer)

Talon's evidence layer supports these control objectives; it is not a compliance certification by itself.

| Framework | Example Talon support |
|-----------|-----------------------|
| GDPR Art. 30 | Evidence export and processing records |
| NIS2 Art. 21 | Policy enforcement, incident evidence, risk visibility |
| DORA | ICT risk evidence, agent-level cost and control telemetry |
| EU AI Act (9/13/14) | Risk controls, transparency logs, human-oversight gates |

### Examples

| Example | Description |
|---------|-------------|
| [Docker Compose demo](../examples/docker-compose/README.md) | Full demo stack with mock provider — no API key needed. |
| [Gateway minimal](../examples/gateway-minimal/README.md) | Smallest working LLM gateway config. |
| [Governed MCP](../examples/mcp-governed/README.md) | One AI use case whose MCP server is a trusted action source, governed through `POST /mcp`. |
| [Plan review](../examples/plan-review/README.md) | Human-in-the-loop demo (EU AI Act Art. 14). |
| [Starter policies](../examples/policies/README.md) | Reference OPA/Rego policies for common governance scenarios (not auto-loaded; v2 surface). |
| [Observability stack](../examples/observability/README.md) | Local OTel Collector + Prometheus + Grafana with a Talon dashboard. It receives nothing from this version: Talon has no OTLP exporter. |
