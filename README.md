<p align="center">
  <img src="docs/assets/readme/talon-icon.svg" width="72" height="72" alt="Dativo Talon">
</p>

<h1 align="center">Dativo Talon</h1>

<p align="center">
  <strong>Spend less</strong> on AI.<br>
  <strong>Reduce AI</strong> risks.<br>
  <strong>Scale</strong> AI confidently.
</p>

<p align="center">
An open-source, self-hosted control plane for your company's AI use cases.<br>
Manage costs, data and business actions under one company policy, with signed evidence of its decisions.
</p>

<p align="center">
  <a href="https://github.com/dativo-io/talon/actions/workflows/ci.yml"><img src="https://github.com/dativo-io/talon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/dativo-io/talon/releases/latest"><img src="https://img.shields.io/github/v/release/dativo-io/talon" alt="Latest release"></a>
  <a href="https://pkg.go.dev/github.com/dativo-io/talon"><img src="https://pkg.go.dev/badge/github.com/dativo-io/talon.svg" alt="Go Reference"></a>
  <a href="https://app.codecov.io/gh/dativo-io/talon"><img src="https://codecov.io/gh/dativo-io/talon/branch/main/graph/badge.svg" alt="Coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
</p>

<p align="center">
  <a href="#try-talon"><strong>Try Talon</strong></a> ·
  <a href="docs/guides/add-talon-to-existing-app.md">Connect an application</a> ·
  <a href="docs/README.md">Documentation</a> ·
  <a href="https://dativo.io/">Website</a>
</p>

## Try Talon

<a id="try-it-in-60-seconds-no-api-key"></a><a id="quickstart"></a>

On Linux x86_64 or macOS (the published release is verified on Linux x86_64), with `bash`, `curl` and `perl`. No Docker, no provider key. The installer writes `talon` to `~/.local/bin`, **or replaces a `talon` already on your `PATH`**; the quickstart creates a configuration, generated keys (`talon.env`) and data in the new directory, and holds the terminal until you press Ctrl-C:

```bash
curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.6/install.sh | TALON_VERSION=v1.18.6 sh
mkdir talon-fleet && cd talon-fleet
talon init --pack fleet-quickstart
bash ./quickstart.sh
```

It registers three AI use cases under one company policy, sends seven requests through Talon and checks what happened (abridged output of the published v1.18.6 release):

```text
  PASS a request within the company policy is allowed and forwarded
  PASS a request carrying an IBAN and an email address is blocked (company policy: pii_action block)
  PASS the provider did not receive it
  PASS a model outside the company list (o1) is denied
  …
  PASS six evidence records verified
```

Then it opens the read-only Operations Console. **The model answers are synthetic; the policy decisions, the refusals before the provider and the signed evidence are real.** Step by step, with cleanup and what to do if it fails: [Quick Start](docs/QUICKSTART.md#try-talon-in-five-minutes).

No install? With Docker, the same checks in a throwaway container (no console):

```bash
curl -fsSL https://raw.githubusercontent.com/dativo-io/talon/v1.18.6/scripts/quickstart.sh | TALON_VERSION=1.18.6 bash
```

On Windows, or without installing anything locally: create a GitHub Codespace on this repository. Its dev container installs this release on Linux x86_64 with the installer above ([GitHub Codespaces](docs/installation.md#github-codespaces-and-dev-containers)).

For real model answers and redaction, run the [product demo](examples/product-demo/README.md) with your provider keys.

<a id="install"></a>Other ways to install, including the verified Linux installer, macOS, Docker and source builds: [installation](docs/QUICKSTART.md#install-native-binary).

**Govern business actions:** [prove exact-action approvals without a provider key →](docs/tutorials/action-gateway-proof.md) (builds from source with Go)

## How Talon works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme/talon-architecture-dark.svg">
    <img src="docs/assets/readme/talon-architecture-light.svg" width="600" alt="Your applications (n8n, coding agents, custom apps) send AI requests and actions through Dativo Talon, which applies cost, data and action controls under one shared policy, with reliability and signed evidence, before they reach OpenAI, Anthropic, local AI, MCP tools or APIs.">
  </picture>
</p>

Your applications keep their code, frameworks and providers. Each AI use case gets its own Talon key; the application points its OpenAI- or Anthropic-compatible base URL, or its MCP client, at Talon. Talon applies the company policy before a provider or tool is reached, and signs a record of each decision.

Talon governs requests and actions routed through its supported enforcement boundaries. Its evidence records whether Talon enforced a decision itself, delegated it to a runtime such as OpenShell, or only recorded an outcome it did not enforce. It is not an orchestrator, a router optimizer or an observability suite. [What Talon is and is not](docs/explanation/control-plane.md).

## What Talon provides

- **Cost control.** On the LLM gateway, budgets per use case and per session refuse a request that would exceed them, before the provider is called. They are admission caps on Talon's cost estimates, not limits on a provider's invoice. Native `talon run` budgets are weaker today ([limitations](LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- **Data protection.** Detect, redact or block sensitive data in model requests and responses and in governed MCP tool calls, according to your policy (HTTP actions are constrained by their schema and approvals, not scanned). Data-residency rules decide which providers may receive what.
- **Business-action control.** Declared HTTP and MCP actions are allowed, held for human approval, or denied. At-most-once dispatch per governed operation.
- **Reliable providers.** On timeouts, rate limits and server errors, Talon follows your fallback chain, trying only providers the policy allows. A policy denial is never retried around.
- **One company policy.** Defaults and mandatory limits for every use case. A use case can tighten data and tool rules, and set its own budget within the company's ceilings.
- **Visibility and evidence.** Cost and activity per use case and session, a read-only Operations Console, and HMAC-signed records: whoever holds the installation's signing key can check a record is unchanged (it does not prove completeness, and the key holder could also sign; [limits](docs/reference/evidence-integrity-spec.md#9-limitations)). The evidence supports reviews and audits; it is not a compliance certificate.

## How Talon differs from an AI gateway

AI gateways such as [LiteLLM](https://docs.litellm.ai/docs/proxy/virtual_keys) already route model traffic and give each key its budget and allowed models. Talon covers that layer too, built around your company's AI use cases:

- **One company policy** that every use case inherits, with defined rules for what a use case may replace, only tighten or never change.
- **Business actions**, not only model calls: declared HTTP and MCP actions with human approval and at-most-once dispatch.
- **Operational control**: which use cases are loaded, working, refused or near a budget, and why.
- **Signed decision records** with stated limits: integrity under your signing key, not completeness or non-repudiation.

None of these is unique on its own; Talon puts them in one self-hosted control plane.

## What Talon does not control

Calls an application makes directly to a provider, tools and actions it runs itself (shell, files, browser), and traffic that never reaches Talon are not governed or recorded. Some accepted settings have no effect, and native `talon run` budgets are weaker than the gateway's. Details: [Limitations](LIMITATIONS.md).

## Connect your applications

After [preparing Talon once](docs/guides/add-talon-to-existing-app.md#1-prepare-talon-once), register an AI use case, [start Talon](docs/guides/add-talon-to-existing-app.md#3-start-talon) and change two settings in the application:

```bash
talon agents add customer-support --owner support-engineering   # issues its key
# start the gateway as the guide's step 3 shows (talon serve --gateway, keys from talon.env)
# in the application: base URL <talon-url>/v1/proxy/openai/v1, API key = that key
```

- **n8n**, Cloud or self-hosted: change the OpenAI credential, keep the stock nodes. [Guide](docs/guides/connect-n8n.md) · [Workflow templates](https://dativo.io/integrations/n8n-templates/)
- **OpenAI and Anthropic applications**: [connect an existing application](docs/guides/add-talon-to-existing-app.md)
- **Claude Code and Codex CLI**: [Claude Code](docs/guides/claude-code-integration.md) · [Codex CLI](docs/guides/codex-cli-integration.md)
- **MCP tools** (protocol 2026-07-28): governed tool calls through Talon. [Guide](docs/guides/mcp-governed-tools.md)

OpenShell sandboxes, native Talon agents and every other path: [choose an integration path](docs/guides/choosing-integration-path.md).

## Trust and production

- [Limitations](LIMITATIONS.md) and [control-plane boundaries](docs/reference/control-plane-boundaries.md): what Talon governs, and what it does not
- [Threat model](docs/reference/threat-model.md)
- [Evidence integrity specification](docs/reference/evidence-integrity-spec.md) and [conformance suite](docs/reference/conformance.md)
- [Benchmarks](docs/reference/benchmarks.md)
- [Production pilot runbook](docs/guides/production-pilot.md), on the supported [single-node installation](docs/guides/single-node-production.md)

This repository is Talon Community, the Apache-2.0 open-source edition. What belongs to Enterprise, and its status: [edition boundaries](docs/explanation/oss-enterprise-boundary.md).

[Documentation](docs/README.md) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [Apache 2.0 license](LICENSE)

Evaluating Talon for production? [Discuss a pilot](https://dativo.io/pilot/).
