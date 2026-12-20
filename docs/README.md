# Talon Documentation

Talon runs between your applications and their model providers. Each application calls Talon with its own key instead of calling the provider; Talon applies your company's policy (allowed models, personal-data rules, budgets), forwards what the policy allows, refuses the rest before it reaches the provider, and writes a signed record of each decision.

> **Version.** These pages describe `main`, the next release. Running **v1.18.5**? Read the documentation of your release: the [v1.18.5 tag](https://github.com/dativo-io/talon/tree/v1.18.5/docs) is that documentation as released; the [`fix/v1.18.x` branch](https://github.com/dativo-io/talon/tree/fix/v1.18.x/docs) is where reviewed corrections to it are merged; the [documentation site](https://dativo.io/talon/docs/) publishes a released version and names it. Sections marked *Unreleased* are not in v1.18.5: [what `main` adds](reference/unreleased-on-main.md).

<a id="new-here"></a><a id="start-here-jobs-to-be-done"></a>

## Start here

| I want to… | Start with |
|---|---|
| **Try Talon** on my machine, no provider key | [Quick Start](QUICKSTART.md#try-talon-in-five-minutes) |
| **Connect an existing application** (OpenAI-compatible SDK) | [Connect an existing application](guides/add-talon-to-existing-app.md) |
| **Connect n8n** (Cloud or self-hosted) | [Connect n8n](guides/connect-n8n.md) · [n8n workflow templates](guides/n8n-templates.md) |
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

Native runs enforce budgets more weakly than the gateway: caps are checked against settled spend with no in-flight ledger or session reservation, so concurrent runs can each be admitted past a cap ([limitations](../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)). Put workloads that run concurrently against one cap behind the gateway.

### By goal

- **Apply company policy and authorize consequential actions before execution:** [Integration paths](guides/choosing-integration-path.md) · [Action Gateway](reference/action-gateway.md) · [Policy cookbook](guides/policy-cookbook.md) · [Control-plane boundaries](reference/control-plane-boundaries.md) · containment with [OpenShell](integration/openshell.md).
- **Operate AI use cases (budgets, reliability, one policy, sessions):** [Cap AI spend per use case](guides/cost-governance-by-agent.md) · [Provider fallback chains](reference/configuration.md#provider-fallback-chains-error-driven-failover) · [Policy packs](guides/policy-packs.md) · [Governing coding agents](guides/governing-coding-agents.md) · [Talon object model](reference/object-model.md).
- **Put an app that already calls OpenAI/Anthropic behind controls:** [Connect an existing application](guides/add-talon-to-existing-app.md) · [Connect n8n](guides/connect-n8n.md) · [n8n workflow templates](guides/n8n-templates.md) · [Governed MCP tools](guides/mcp-governed-tools.md).
- **Prove what happened to a customer, auditor or board:** [Sample auditor pack](../examples/auditor-pack/README.md) · [Turnkey compliance reports](tutorials/turnkey-compliance-reports.md) · [Export evidence for auditors](guides/compliance-export-runbook.md).
- **Understand exactly what Talon enforces:** [What Talon does to your request](explanation/what-talon-does-to-your-request.md) · [Limitations](../LIMITATIONS.md).
- **Use an AI coding agent to operate Talon safely:** [Working with AI coding agents](guides/working-with-ai-coding-agents.md).

## Open-source and corporate adoption

Talon OSS retains the complete local enforcement, exact-action approval and signed evidence kernel. The commercial edition is being developed for integration with corporate identity/domain systems, SIEM/SOC, external approval workflows, cross-team operations and selected supported production profiles. Those features are **planned, not shipped**. See [OSS vs Enterprise boundaries](explanation/oss-enterprise-boundary.md) and the [public editions overview](https://dativo.io/enterprise/).

---

## Documentation index

<a id="documentation-index"></a><a id="tutorials-learning-oriented"></a><a id="how-to-guides-goal-oriented"></a><a id="reference-technical-description"></a><a id="explanation-understanding-oriented"></a><a id="proof-pack-trust-and-verification"></a><a id="policy-reference"></a><a id="contributors"></a><a id="community--internal"></a><a id="release-reliability"></a><a id="eu-controls-mapping-proof-layer"></a><a id="examples"></a><a id="persona-guides"></a>

Every page, filed by what it is for (tutorials, how-to guides, reference, explanation, proof pack, contributors, examples): [documentation index](documentation-index.md).
