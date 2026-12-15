# Talon Documentation

Talon runs between your applications and their model providers. Each application calls Talon with its own key instead of calling the provider; Talon applies your company's policy (allowed models, personal-data rules, budgets), forwards what the policy allows, refuses the rest before it reaches the provider, and writes a signed record of each decision.

> **Version.** These pages describe `main`, the next release. Running **v1.18.3**? Read the documentation of your release: the [v1.18.3 tag](https://github.com/dativo-io/talon/tree/v1.18.3/docs) is that documentation as released; the [`fix/v1.18.x` branch](https://github.com/dativo-io/talon/tree/fix/v1.18.x/docs) is where reviewed corrections to it are merged; the [documentation site](https://dativo.io/talon/docs/) publishes a released version and names it. Sections marked *Unreleased* are not in v1.18.3: [what `main` adds](reference/unreleased-on-main.md).

<a id="new-here"></a><a id="start-here-jobs-to-be-done"></a>

## Start here

| I want to… | Start with |
|---|---|
| **Try Talon** on my machine, no provider key | [Quick Start](QUICKSTART.md#try-talon-in-five-minutes) |
| **Connect an existing application** (OpenAI-compatible SDK, n8n) | [Connect an existing application](guides/add-talon-to-existing-app.md) |
| **Configure policy and budgets** | [Policy cookbook](guides/policy-cookbook.md) · [Cap AI spend per use case](guides/cost-governance-by-agent.md) · [Configuration reference](reference/configuration.md) |
| **Operate and investigate** AI use cases | [Operate AI use cases](guides/operate-ai-use-cases.md) · [Operations Console](guides/operations-console.md) · [Investigate a denied or failed action](guides/investigate-an-action.md) |
| **Evaluate Talon for production** | [Evaluate Talon](guides/evaluate-talon.md) · [Single-node production](guides/single-node-production.md) · [Integration inventory](guides/choosing-integration-path.md#integration-inventory) · [Limitations](../LIMITATIONS.md) |

Three terms you will meet everywhere:

- **AI use case**: one application or workflow you govern, with its own key, owner and policy file. The CLI and configuration call it an `agent`.
- **Company policy**: the settings in `talon.config.yaml` that every use case inherits. A use case may **replace** the default budgets and retry settings (higher or lower, within any company ceiling); it can only **tighten** the personal-data and tool actions; it can only **narrow** the mandatory constraints and ceilings, never lift them; attachment handling is **company-owned**. Details: [registering an application](guides/add-talon-to-existing-app.md#2-register-the-application).
- **Evidence record**: the signed record Talon writes for a decision; `talon audit verify` shows the record is unchanged since Talon signed it, not that the set of records is complete or what happened after the request left Talon.

Trying Talon uses a **synthetic provider** (fixed answers from a script on your machine: no model, no key, nothing charged); the policy decisions and evidence records are real. Connecting your application uses **your provider key and real, billed calls**. Only traffic you route through Talon is governed: calls an application makes directly to a provider, and actions it runs itself, are not ([Limitations](../LIMITATIONS.md)).

### The onboarding journey

1. **Try Talon:** [Quick Start](QUICKSTART.md#try-talon-in-five-minutes). Three use cases under one company policy, allowed and refused requests, signed evidence, the read-only console.
2. **Connect an existing application** with your provider key: [Connect an existing application](guides/add-talon-to-existing-app.md).
3. **Verify** that its traffic reached Talon and which rule applies from which layer: [5. Verify](guides/add-talon-to-existing-app.md#5-verify).
4. **Connect the next application** under the same company policy: [6. Connect the next application](guides/add-talon-to-existing-app.md#6-connect-the-next-application).
5. **Operate and investigate:** [Operate AI use cases](guides/operate-ai-use-cases.md), the [Operations Console](guides/operations-console.md), [Investigate a denied or failed action](guides/investigate-an-action.md).

For consequential business actions (a refund, a ticket), continue with [Govern n8n refunds with human approval](guides/n8n-refund-approvals.md) or the [exact-action proof](tutorials/action-gateway-proof.md). How each step is tested, and on which release: [documentation acceptance](contributor/documentation-acceptance.md). What Talon is not building: [Roadmap & focus](../ROADMAP.md).

<a id="evaluator-15-minutes"></a>

### Evaluator

1. The fleet quickstart above (step 1): no key, synthetic provider.
2. [Evaluate Talon](guides/evaluate-talon.md): the evaluation pack, a bounded pilot scope and the acceptance scorecard.
3. [Evidence integrity 5-minute proof](tutorials/evidence-integrity-demo.md): verify, export, tamper, watch verification fail. No API key.
4. Optional, with real provider calls: the [product demo](../examples/product-demo/README.md) (three use cases on real providers, about $0.02–0.05, `make product-demo`) and the [governed session demo](../examples/governed-session/README.md) (a recorded walkthrough to read with no keys, or a run with your own keys, about $0.03).

For an auditor or customer review, continue with the [sample auditor pack](../examples/auditor-pack/README.md) (`make auditor-pack`).

### Builder (native binary, cold start)

1. [Installation](QUICKSTART.md#install-native-binary): `make install` or `go install` on macOS/arm64; linux/amd64 release tarball or install script.
2. Set `TALON_SECRETS_KEY`, then `talon init --scaffold --name my-agent`, then `talon run --dry-run "hello"`.
3. [Your first governed agent](tutorials/first-governed-agent.md): a live run with your provider key (real calls) and its audit trail.

`make verify-newcomer` (from the repo root) checks step 2 only: scaffold and dry run, no provider call.

Native runs enforce budgets more weakly than the gateway today: spend is summed across the tenant, a failed spend read admits the run, and the session cap is not evaluated ([limitations](../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)). Put workloads that rely on a per-use-case or session cap behind the gateway.

### By goal

- **Apply company policy and authorize consequential actions before execution:** [Integration paths](guides/choosing-integration-path.md) · [Action Gateway](reference/action-gateway.md) · [Policy cookbook](guides/policy-cookbook.md) · [Control-plane boundaries](reference/control-plane-boundaries.md) · containment with [OpenShell](integration/openshell.md).
- **Operate AI use cases (budgets, reliability, one policy, sessions):** [Cap AI spend per use case](guides/cost-governance-by-agent.md) · [Provider fallback chains](reference/configuration.md#provider-fallback-chains-error-driven-failover) · [Policy packs](guides/policy-packs.md) · [Governing coding agents](guides/governing-coding-agents.md) · [Talon object model](reference/object-model.md).
- **Put an app that already calls OpenAI/Anthropic behind controls:** [Connect an existing application](guides/add-talon-to-existing-app.md) · [n8n workflow templates](guides/n8n-templates.md) · [Governed MCP tools](guides/mcp-governed-tools.md).
- **Prove what happened to a customer, auditor or board:** [Sample auditor pack](../examples/auditor-pack/README.md) · [Turnkey compliance reports](tutorials/turnkey-compliance-reports.md) · [Export evidence for auditors](guides/compliance-export-runbook.md).
- **Understand exactly what Talon enforces:** [What Talon does to your request](explanation/what-talon-does-to-your-request.md) · [Limitations](../LIMITATIONS.md).
- **Use an AI coding agent to operate Talon safely:** [Working with AI coding agents](guides/working-with-ai-coding-agents.md).

## Open-source and corporate adoption

Talon OSS retains the complete local enforcement, exact-action approval and signed evidence kernel. The commercial edition is being developed for integration with corporate identity/domain systems, SIEM/SOC, external approval workflows, cross-team operations and selected supported production profiles. Those features are **planned, not shipped**. See [OSS vs Enterprise boundaries](explanation/oss-enterprise-boundary.md) and the [public editions overview](https://dativo.io/enterprise/).

---

## Documentation index

Every page, filed by what it is for ([Diátaxis](https://diataxis.fr/)): **tutorials** to learn by doing, **how-to guides** to reach a goal, **reference** for exact facts (commands, configuration, API), and **explanation** for context and design.

### Tutorials (learning-oriented)

| Doc | Pillar | Description |
|-----|--------|-------------|
| [Quick Start: the fleet quickstart](QUICKSTART.md) | Integrate | Three use cases under one company policy, synthetic provider, signed evidence; Docker one-liner or native with the console. No provider key. |
| [Exact-action proof (no provider key)](tutorials/action-gateway-proof.md) | Actions | Run the counting-target HTTP Action Gateway smoke: denial, approval, one claim and one dispatch, replay and signed lifecycle verification. |
| [Evidence integrity 5-minute proof](tutorials/evidence-integrity-demo.md) | Proof | End-to-end tamper-evidence demo: verify via API, export signed evidence, tamper one field, verify failure with CLI. |
| [OpenAI proxy quickstart (tutorial)](tutorials/proxy-quickstart.md) | Integrate | `talon serve --proxy-quickstart`: the drop-in OpenAI-compatible shape on your own machine, one local identity, no company policy, no gateway YAML. Facts in the [proxy quickstart reference](reference/proxy-quickstart.md). |
| [Your first governed agent](tutorials/first-governed-agent.md) | Integrate | Install → init → run → see evidence. Native Talon (requires Go and a provider key; real calls). |
| [Manual governed session](tutorials/manual-governed-session.md) | Sessions | Reproduce a governed session by hand: tools, enforcement, sovereignty, session budgets, tamper check. |
| [Turnkey compliance reports](tutorials/turnkey-compliance-reports.md) | Proof | Init with EU policy packs → coverage over the compliance API → signed RoPA / Annex IV exports, each leaving evidence. No API key needed. |
| [Try Talon without an API key (v1.17.0)](tutorials/quickstart-demo.md) | Integrate | **Historical:** a v1.17.0 walkthrough (published image, then a Docker Compose stack with a mock provider). For current releases use the Quick Start. |

### How-to guides (goal-oriented)

**Connect and integrate**

| Doc | Pillar | Description |
|-----|--------|-------------|
| [Add Talon to your existing app](guides/add-talon-to-existing-app.md) | Integrate | Register an AI use case, connect an existing SDK app with your real provider key, and verify effective policy and traffic. |
| [How to choose your integration path](guides/choosing-integration-path.md) | Integrate | Choose between model gateway, MCP, exact HTTP actions, native and OpenShell delegated boundaries; the integration compatibility inventory. |
| [n8n workflow templates](guides/n8n-templates.md) | Integrate | Five importable n8n workflows, each its own use case. Real client execution (source build) on self-hosted n8n 2.49.5 (`n8n-compat.yml`); manually verified on n8n Cloud with v1.18.0. |
| [Govern n8n refunds with human approval](guides/n8n-refund-approvals.md) | Actions | Import an n8n workflow, apply company and use-case argument rules, route allowed/approved actions through Talon and verify signed outcomes. |
| [Governed MCP tools](guides/mcp-governed-tools.md) | Integrate | Declare an MCP server as a trusted action source; every `tools/call` on `POST /mcp` is an Action Gateway operation. Migration from the removed MCP proxy. |
| [Migrate to MCP 2026-07-28 and enforced policy](guides/mcp-2026-migration.md) | Integrate | Breaking protocol, config and governance error-contract migration checklist. |
| [LangChain and LangGraph](integration/langchain-langgraph.md) | Integrate | Two tracks: LangChain through the OpenAI-compatible gateway, and LangGraph graph governance. Documented, not tested. |
| [Slack bot integration](guides/slack-bot-integration.md) | Integrate | Route your Slack bot's LLM calls through Talon for cost caps, PII controls, and an audit trail. |
| [How to run governed LLM calls in CI/CD](guides/cicd-pipeline-governance.md) | Integrate | Use Talon from GitHub Actions or GitLab CI. |
| [Docker primer: OpenClaw + Talon (cloud-ready)](guides/openclaw-talon-primer/docker-openclaw-talon-primer.md) | Integrate | Predefined Docker setup to run Talon gateway for OpenClaw; deploy in the cloud. |
| [How to govern OpenClaw with Talon](guides/openclaw-integration.md) | Policy | Route OpenClaw LLM traffic through the gateway. |
| [How to govern CoPaw with Talon](guides/copaw-integration.md) | Integrate | Route CoPaw's LLM traffic through the gateway; a [Docker primer](guides/copaw-talon-primer/docker-copaw-talon-primer.md) too. Documented, not tested. |
| [How to govern ChatGPT/Claude Desktop (enterprise)](guides/desktop-app-governance.md) | Policy | Why ChatGPT/Claude Desktop are not governed (subscription logins; custom base URL unverified; no DNS/TLS interception) and what to route instead. |
| [How to govern coding agents](guides/governing-coding-agents.md) | Sessions | Govern a fleet of coding agents; orchestration metadata contract, session attribution, cost rollups. |
| [Claude Code integration](guides/claude-code-integration.md) | Sessions | Route Claude Code through Talon: setup, session attribution, limits. |
| [Codex CLI integration](guides/codex-cli-integration.md) | Sessions | Route Codex CLI through Talon: setup, conformance notes, limits. |
| [How to govern GitHub Copilot CLI](guides/github-copilot-cli-governance.md) | Sessions | **Historical:** the action plane was verified only against the removed MCP proxy; for current releases the model-plane steps apply and tool calls go through [Governed MCP tools](guides/mcp-governed-tools.md). |
| [Working with AI coding agents](guides/working-with-ai-coding-agents.md) | Operate | Using an AI coding agent to operate Talon safely. |

**Operate and deploy**

| Doc | Pillar | Description |
|-----|--------|-------------|
| [Operate AI use cases](guides/operate-ai-use-cases.md) | Operate | Inspect fleet state and next steps, investigate denials, replace credentials and stop a use case safely. |
| [Investigate a denied or failed action](guides/investigate-an-action.md) | Operate | From an operation id or an n8n execution to the rule, the reviewer, claim and dispatch, UNKNOWN reconciliation and the next step, with the CLI and the Console. |
| [Operations Console](guides/operations-console.md) | Operate | The seven read-only pages (Overview, AI Use Cases, Approvals, Sessions, Costs, Configuration, System) plus evidence detail: where each number comes from, unavailable versus zero, decision versus dispatch, and what the console does not do. |
| [Production pilot runbook](guides/production-pilot.md) | Operate | From a published release to one governed AI use case and a governed business action, local approval, verified evidence, backup and a second use case; with the acceptance checklist. |
| [Single-node production profile](guides/single-node-production.md) | Operate | The supported pilot deployment: layout, keys, systemd, what a restart preserves, `talon backup create|verify`, restore, behaviour when something is unavailable, upgrade, rollback-is-restore, and limits. |
| [Upgrading from v1.16 to v1.17](guides/upgrading-to-1.17.md) | Operate | Removed dashboards and dashboard API, admin-key carriers, the unresolvable-agent-key start-up refusal, starting and pairing the console, the WAL mount rule, and how to verify the upgrade. |
| [Incident response playbook](guides/incident-response-playbook.md) | Reliability | Common operational scenarios when running AI agents. |
| [How to offer Talon to multiple customers (multi-tenant/MSP)](guides/multi-tenant-msp.md) | Policy | Tenant isolation, agent keys, and per-tenant agents. |
| [Air-gapped deployment](guides/air-gapped-deployment.md) | Policy | Provable in-region / offline operation: egress guard, local models, sovereignty posture. |

**Policy, cost and data**

| Doc | Pillar | Description |
|-----|--------|-------------|
| [Cap AI spend for a Slack/support bot in 10 minutes](guides/cost-governance-by-agent.md) | Cost | Agent-level daily/monthly admission caps (estimate-based, fail-closed, not invoice ceilings), budget-deny proof, and evidence-backed cost attribution. |
| [How to run a first-line support agent with Talon](guides/internal-support-agent.md) | Cost | Ticket summarization with PII and cost controls. |
| [Policy cookbook](guides/policy-cookbook.md) | Policy | Copy-paste policy snippets for common needs. |
| [EU policy packs](guides/policy-packs.md) | Policy | Ready-made policy baselines with framework annotations (GDPR/NIS2/DORA/EU AI Act) as proof-layer metadata. |
| [Local scanner engines](guides/local-scanner-engines.md) | Policy | Run PII scanning on a local LLM (Ollama) or Presidio sidecar: no data leaves the host. |
| [How to verify memory is used](guides/memory-verification.md) | Policy | CLI steps to confirm memory is written and injected into prompts (optional layer). |
| [How to test and operate Plan Review](guides/plan-review-operators.md) | Policy | Human oversight gate for native agents (optional layer): configure, trigger, approve, dispatch, verify evidence. |
| [Plan Review E2E test case](guides/plan-review-e2e-testcase.md) | Policy | Feature inventory (F1–F30) and phased testcase TC-PR-001–012 with pass criteria. |

**Proof and compliance evidence**

| Doc | Pillar | Description |
|-----|--------|-------------|
| [Evaluate Talon for your organisation](guides/evaluate-talon.md) | Proof | The evaluation pack, a bounded pilot scope and the acceptance scorecard. |
| [How to export evidence for auditors](guides/compliance-export-runbook.md) | Proof | Export, verify, and hand off audit evidence. |
| [How to verify turnkey compliance reports](guides/verify-turnkey-compliance-reports.md) | Proof | End-to-end checklist: policy packs, compliance API, metrics cross-checks, auth matrix, smoke section 34. |
| [How to clear DECLARATION MISSING blocks in RoPA exports](guides/ropa-declarations.md) | Proof | Fill `talon.config.yaml` and `agent.talon.yaml` declarations; regenerate RoPA/Annex IV without placeholders. |

<a id="persona-guides"></a>**Role guides**

| Doc | Description |
|-----|-------------|
| [Persona guides](PERSONA_GUIDES.md) | Role-based command overview: what DevOps, FinOps, engineering leadership, SecOps and Compliance run and which configuration affects them. |

### Reference (technical description)

**Protocol and enforcement compatibility:** the one governed MCP endpoint, `POST /mcp`, implements **MCP `2026-07-28` only**. No older protocol, `initialize` or protocol-level session is accepted. The HTTP Action Gateway and governed MCP `tools/call` share one action spine; native execution convergence, Tasks and external action execution are targets, not shipped. There are no non-enforcing global policy postures: active policy is always enforced.

| Doc | Description |
|-----|-------------|
| [Provider registry](reference/provider-registry.md) | Supported providers with jurisdiction and EU-region metadata that routing policy acts on. |
| [Talon object model](reference/object-model.md) | Canonical agents, sessions, native runs, logical operations, approvals, attempts, evidence, metadata and lifecycle boundaries. |
| [Control-plane boundaries](reference/control-plane-boundaries.md) | Living architecture reference for ADR-004: component ownership, model vs action governance, execution profiles, continuation ownership, MCP 2026-07-28, OpenShell DELEGATE, identity classes, provenance, current-surface disposition and shipped-vs-target status. |
| [MCP governance extension](reference/mcp-governance-extension.md) | `io.dativo.talon/governance`: stable governance codes shared across HTTP/MCP, retryability, placement in error.data / result _meta, committed evidence references, protocol-vs-governance boundary. |
| [Gateway error contract](reference/error-contract.md) | Every error the gateway returns on the OpenAI and Anthropic wire families: HTTP status, machine code, trigger and whether to retry. |
| [Action Gateway](reference/action-gateway.md) | The shipped exact-action spine: declaring actions and trusted MCP sources, immutable operations, approver decisions, at-most-once `talon_forwarded` dispatch, outcome truth table. |
| [NVIDIA OpenShell composition](integration/openshell.md) | Request-side DELEGATE, opt-in PRE_RETURN response governance, actual-usage settlement and sandbox-to-HTTP-action hop; fixture versus live validation and bypass limits. |
| [Configuration and environment](reference/configuration.md) | Environment variables, crypto keys, and config reference. |
| [Proxy quickstart reference](reference/proxy-quickstart.md) | `talon serve --proxy-quickstart`: supported and unsupported host-root endpoints and defaults. The step-by-step version is the [tutorial](tutorials/proxy-quickstart.md). |
| [What `main` has that v1.18.3 does not](reference/unreleased-on-main.md) | Every behaviour on `main` that the latest release does not have, by area (cost reporting, consumer principals, error codes, Console contract, evidence specification, configuration), with what the release does instead. |
| [Financial semantics](reference/financial-semantics.md) | **Unreleased:** on `main`, not in v1.18.3 or earlier. The one vocabulary for every financial fact (cost source, pricing, settlement) and its source of truth. |
| [Evidence integrity specification](reference/evidence-integrity-spec.md) | Normative signed-record spec: fields, canonical serialization, HMAC-SHA256 signing, and the verification procedure for a holder of the signing key, with what a signature does not prove (completeness, non-repudiation). |
| [Explanation catalog](explanation/explanation-catalog.md) | Every explanation code Talon writes into evidence records and the item schema. |
| [External scanner engines](reference/external-scanners.md) | The pluggable PII engine seam: Presidio sidecar, a custom detector on the same wire format, or a local LLM; the invariants every engine keeps. |
| [Presidio compatibility matrix](reference/presidio-compatibility-matrix.md) | Scanner boundary contract: Presidio-shaped result ingress, canonical mapping, and byte-offset normalization rules. |
| [PII semantic enrichment](reference/pii-semantic-enrichment.md) | Enriched placeholders (`<PII type="person" … />`) with policy-allowed attributes instead of type-only ones. |
| [Threat model](reference/threat-model.md) | STRIDE-style attack surface, trust boundaries, threats/mitigations, and key-management assumptions for the gateway path. |
| [Data inventory](reference/data-inventory.md) | What Talon reads, sends and stores, where, how it is protected and for how long; each statement marked as observed on an installation, read from code or taken from documentation. |
| [Reliability profile](reference/reliability-profile.md) | How Talon fails, what it costs in latency and resources, and how it is restored: a first local profile with its method, not an SLA. |
| [Governance control matrix](reference/governance-control-matrix.md) | Which controls run on each entry path (runner, gateway, governed MCP endpoint, graph adapter), by-design limitations, and the parity contract that prevents posture drift. |
| [Conformance suite & count](reference/conformance.md) | What counts as a conformance test for the evidence + policy paths, and how to reproduce the published count with `make conformance`. |
| [Reproducible benchmarks](reference/benchmarks.md) | Gateway pipeline overhead, PII scan latency, and evidence write throughput (`make benchmarks`). |
| [Authentication and key scopes](reference/authentication-and-key-scopes.md) | Which keys authenticate which endpoint families (gateway vs control plane vs metrics). |
| [Gateway metrics API](reference/gateway-metrics-api.md) | Metrics JSON/SSE endpoints, snapshot fields, CLI parity, and authentication. |
| [Legacy dashboard migration map](reference/legacy-dashboard-migration-map.md) | What the removed dashboards showed, the Go projection or route that owns each number, the CLI surface today, and the recorded gaps. |
| [Console process and browser access](reference/console-access.md) | `talon ui` / `talon ui serve` / `talon ui pair`: fail-closed resolution, read-only store, loopback default, Compose `talon-ui`; one-time pairing and the read-only browser session: code, exchange, cookie, host/origin checks, what the credential can and cannot reach, threat model, tests. |
| [Console read contract: concept map](reference/console-read-contract.md) | The current contract of the read-only operations console: each operational concept, the Go projection that owns it, its CLI and HTTP surface, the console DTO and the tests that pin it; pending contracts are listed separately. |
| [Operational control plane](reference/operational-control-plane.md) | Run management (list/kill/pause/resume), tenant lockdown, runtime overrides, tool approval gates. |

### Explanation (understanding-oriented)

| Doc | Description |
|-----|-------------|
| [Talon as a control plane](explanation/control-plane.md) | What the control plane for AI use cases means: four pillars, proof layer, vocabulary, what Talon is not. |
| [Architecture decision records](adr/README.md) | Index of accepted ADRs, including ADR-004 (one modular in-process control plane and runtime boundaries). |
| [What Talon does to your request](explanation/what-talon-does-to-your-request.md) | Full request lifecycle: every check, every byte transformation, latency budget. |
| [Why not just a PII proxy?](explanation/why-not-a-pii-proxy.md) | Five failure scenarios: what a PII-only proxy misses, what Talon does, and how to verify. |
| [Evidence store](explanation/evidence-store.md) | Evidence record structure, session_id, HMAC signing (TALON_SIGNING_KEY), progressive disclosure, storage, and export (CSV/JSON columns). |
| [OSS vs Enterprise boundaries](explanation/oss-enterprise-boundary.md) | What the open-source product contains and what is planned, not shipped, for the commercial edition. |
| [Case study: GitHub Copilot CLI](explanation/copilot-cli-case-study.md) | **Historical:** one signed session record from an unmodified Copilot CLI, run on a release that still shipped the removed MCP proxy; what the record answers and where the boundary ends. |
| [Roadmap & focus](../ROADMAP.md) | Shipped-vs-target status by pillar, the active MVP roadmap, and public anti-goals. |
| [Memory governance](MEMORY_GOVERNANCE.md) | Governed agent memory, categories, and retention. |
| [Agent planning](AGENT_PLANNING.md) | Execution plans and plan review gate. |
| [Observability](OBSERVABILITY.md) | Logging, tracing, and metrics. |

### Proof Pack (trust and verification)

A reading path through pages indexed above, for someone checking Talon's claims:

1. [Limitations](../LIMITATIONS.md): what Talon does and does not control or prove, by boundary.
2. [What Talon does to your request](explanation/what-talon-does-to-your-request.md) and [Threat model](reference/threat-model.md): pipeline, trust boundaries, and what the HMAC signature does and does not prove.
3. [Evidence store](explanation/evidence-store.md) and [Evidence integrity specification](reference/evidence-integrity-spec.md): enough to verify a record independently.
4. [Evidence integrity 5-minute proof](tutorials/evidence-integrity-demo.md) and the [sample auditor pack](../examples/auditor-pack/README.md): verification you run yourself.
5. [Conformance suite & count](reference/conformance.md) and [Reproducible benchmarks](reference/benchmarks.md): numbers you can reproduce.
6. [Roadmap & focus](../ROADMAP.md) for shipped versus target, and the [Security policy](../SECURITY.md) for vulnerability reporting.

### Policy reference

| Doc | Description |
|-----|-------------|
| [Policy cookbook](guides/policy-cookbook.md) | Copy-paste policy snippets for common needs. |
| [Starter policy library](../examples/policies/README.md) | Reference Rego policies for cost, PII, model allowlists, data residency (custom Rego loading is a v2 surface; the equivalent shipped controls live in `.talon.yaml`). |

### Contributors

| Doc | Description |
|-----|-------------|
| [Contributor documentation](contributor/README.md) | How the repository is developed and verified, including the engineering contract AI coding agents read. |
| [Documentation authoring contract](contributor/documentation.md) | How documentation is written: released versus unreleased, evidence classes, terminology, anchors. |
| [Documentation acceptance](contributor/documentation-acceptance.md) | Which test executes each documented example, and the last end-to-end run of each critical journey. |
| [Onboarding acceptance protocol](contributor/onboarding-acceptance-protocol.md) | Five developer journeys and the equivalent AI-coding-agent tasks, with success criteria and what to record; proposed targets, sessions not yet run. |
| [Adding a provider](contributor/adding-a-provider.md) | Add an LLM provider to the registry: scaffold, implement, test. |
| [Contributing](../CONTRIBUTING.md) | Contribution process and checks. |

### Community / internal

| Doc | Description |
|-----|-------------|
| [Comment playbook (Reddit/HN)](community/comment-playbook.md) | Internal: human-written response guidance with evidence-first links. |

### Release reliability

- [CHANGELOG.md](../CHANGELOG.md): includes the "why this matters" framing for notable changes.
- [Release workflow](../.github/workflows/release.yml): GoReleaser + GHCR publish path.
- [CodeQL workflow](../.github/workflows/codeql.yml) and [security workflow](../.github/workflows/security.yml): continuous supply-chain/security checks.

### EU controls mapping (proof layer)

Talon's evidence layer provides supporting controls and evidence for these control objectives; it does not make a deployment compliant and is not a compliance certification.

| Framework | Example Talon support |
|-----------|-----------------------|
| GDPR Art. 30 | Evidence export and processing records |
| NIS2 Art. 21 | Policy enforcement, incident evidence, risk visibility |
| DORA | ICT risk evidence, agent-level cost and control telemetry |
| EU AI Act (9/13/14) | Risk controls, transparency logs, human-oversight gates |

### Examples

| Example | Description |
|---------|-------------|
| [Product demo](../examples/product-demo/README.md) | Three AI use cases on **real providers** (real, billed calls, about $0.02–0.05): failover, PII redaction, a tool boundary, a budget stop, the fleet view and a signed export verified offline. |
| [Governed session demo](../examples/governed-session/README.md) | One real session under budget caps, policy, sovereignty routing and session-level audit; read the recorded walkthrough without keys or run it with your own (real calls). |
| [Docker Compose demo](../examples/docker-compose/README.md) | Demo stack with a **mock provider** (no model, no API key) and fixed public demo keys: not for real data. |
| [Gateway minimal](../examples/gateway-minimal/README.md) | Smallest working LLM gateway config. |
| [Governed MCP](../examples/mcp-governed/README.md) | One AI use case whose MCP server is a trusted action source, governed through `POST /mcp`. |
| [Plan review](../examples/plan-review/README.md) | Human-in-the-loop demo (EU AI Act Art. 14). |
| [Starter policies](../examples/policies/README.md) | Reference OPA/Rego policies for common governance scenarios (not auto-loaded; v2 surface). |
| [Observability stack](../examples/observability/README.md) | Local OTel Collector + Prometheus + Grafana with a Talon dashboard. It receives nothing from this version: Talon has no OTLP exporter. |
