# Dativo Talon

**Scale and operate your AI use cases with confidence.**

Talon is an open-source, self-hosted AI control plane. Control model access, data and tool permissions, enforce budgets, handle provider failures, and investigate decisions with signed evidence — on the paths you route through Talon.

[![CI](https://github.com/dativo-io/talon/actions/workflows/ci.yml/badge.svg)](https://github.com/dativo-io/talon/actions/workflows/ci.yml)
[![CodeQL](https://github.com/dativo-io/talon/actions/workflows/codeql.yml/badge.svg)](https://github.com/dativo-io/talon/actions/workflows/codeql.yml)
[![Latest Release](https://img.shields.io/github/v/release/dativo-io/talon)](https://github.com/dativo-io/talon/releases/latest)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

**[Try it in 60 seconds](#try-it-in-60-seconds-no-api-key)** · [Connect an application](docs/guides/add-talon-to-existing-app.md) · [Connect n8n Cloud or self-hosted](docs/guides/add-talon-to-existing-app.md#n8n) · [n8n refund approvals](docs/guides/n8n-refund-approvals.md) · [Product demo](#product-demo--three-use-cases-one-control-plane) · [Documentation](https://dativo.io/talon/docs/) · [Website](https://dativo.io/)

[![Talon Operations Console: readiness, AI use cases, sessions, signed evidence, costs, configuration and system diagnostics](docs/assets/console/showcase.webp)](docs/guides/operations-console.md)

*Read-only Operations Console. Real UI screenshots using synthetic test data, including intentionally degraded runtimes.* [Explore the console →](docs/guides/operations-console.md)

## Where Talon can enforce today

| Boundary | Shipped behavior | Important limit |
|---|---|---|
| **LLM gateway** | Organization + per-use-case policy, PII and egress checks, budget denial before provider access, retries and policy-valid fallback, signed evidence | Only requests routed through Talon; active policy is always enforced (no global shadow/log-only) |
| **HTTP Action Gateway** | Trusted exact-action catalog, immutable operation/payload binding, authenticated human approval, at-most-once `talon_forwarded` HTTP dispatch, signed lifecycle evidence | Only actions declared in the use case's trusted catalog and sent through Talon; Plan Review and native runner actions are not on this spine yet (#430) |
| **MCP** | One governed `POST /mcp` (**2026-07-28 protocol only**): every `tools/call` to a declared MCP action source is an Action Gateway operation — company policy, approvals, at most one dispatch, signed lifecycle evidence ([guide](docs/guides/mcp-governed-tools.md)) | No previous MCP version or `initialize`; tools a client reaches without going through Talon are not governed |
| **OpenShell supervisor middleware (v0.1.3 validated baseline)** | Delegated request policy, opt-in `PRE_RETURN` response governance and actual-usage settlement, verified sandbox → HTTP Action Gateway hop, and the [customer showcase](examples/openshell/showcase/README.md) (SDK agent inside the sandbox, human approval, at-most-once refund dispatch) | OpenShell enforces delegated model decisions; Talon cannot attest that enforcement or provide model-path retry/fallback. Response/action additions are fixture-tested; check the dedicated live workflow for runtime verification (v0.1.4 remains experimental). |

Start with the [integration chooser](docs/guides/choosing-integration-path.md), [reproduce the exact-action proof](docs/tutorials/action-gateway-proof.md) (no provider key), the [Action Gateway reference](docs/reference/action-gateway.md), or the [OpenShell integration](docs/integration/openshell.md). For which state or operation Talon owns, see [Control-plane boundaries](docs/reference/control-plane-boundaries.md).

## Is this you?

Talon is for teams that **already have AI use cases in production** — or blocked on the way there — and need to answer:

- **How much is each use case spending, and how do we stop runaway spend?** (a cap that denies the request before the provider is called, not an alert after the bill)
- **What happens when a provider times out or rate-limits?** (one central failure behavior — policy-checked fallback — instead of N ad-hoc retry loops)
- **Which models, tools, and data destinations are actually allowed?** (central defaults with explicit exceptions, enforced before the model runs, not "should be")
- **What did that agent actually do — and can we prove it later?** (per-session visibility, backed by an HMAC-signed record; verifying it needs the installation's signing key, and a valid signature shows the record is unchanged, not that the record set is complete; see the [evidence integrity specification](docs/reference/evidence-integrity-spec.md#9-limitations))

If those are your questions, Talon sits in front of your existing OpenAI/Anthropic traffic and answers them at the boundary — no SDK change, same response shape.

---

## One control plane, four jobs

### 1. Cost control — stop disallowed spend before provider access

- Per-agent daily/monthly caps: admission checks settled spend plus in-flight estimates in the gateway process and denies requests that would exceed the cap *before* the provider call.
- Session budgets across providers use atomic reservation of each request's estimate, preventing concurrent requests from bypassing the admission cap. On the LLM gateway, budget checks fail closed when required budget state or pricing is unavailable; native `talon run` sums spend tenant-wide and does not evaluate the session cap ([limitations](LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)). Actual provider charges can exceed estimates: these are admission caps, not invoice ceilings (see [limitations](LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- Cache-aware, currency-labeled cost attribution by tenant/agent from an editable pricing table.

→ [Cap AI spend per agent](docs/guides/cost-governance-by-agent.md)

### 2. Reliability — one failure behavior, not N

- Error-driven provider fallback chains on timeouts, connection errors, 429s and 5xx — and every fallback candidate is re-checked against sovereignty, model, and budget policy before it is tried.
- Fail-closed on exhaustion: a policy denial or budget stop is never "retried around" to keep traffic up.

→ [Provider fallback chains](docs/reference/configuration.md#provider-fallback-chains-error-driven-failover)

### 3. Shared policy — central defaults, explicit exceptions

- PII scanning (regex, Presidio-compatible external engines, or local-LLM engines) on supported request and response paths; apply configured redact, block or warn rules. Governed MCP action arguments and results follow effective company policy. Embedded tool-related content in LLM requests is evidence-only by default, not preventive redaction; see [tool-governance boundaries](LIMITATIONS.md#3-tool-governance-boundary). EU identifiers include IBAN, VAT and national IDs, alongside email, phone, card, passport and IP.
- Tool allowlists and forbidden globs (`admin_*`): dangerous tools are stripped or blocked before the model ever sees them; MCP tool calls sent through Talon's governed `POST /mcp` to a declared action source are policy-checked before dispatch.
- Egress and sovereignty rules: `eu_strict` / `eu_preferred` / `global` routing and destination controls, air-gap friendly.

→ [Policy cookbook](docs/guides/policy-cookbook.md)

### 4. Session understanding — know what every use case did

- Session identity from `X-Talon-Session-ID`, vendor headers (Claude Code, Codex CLI), or a synthetic evidence-only ID — attribution boundaries kept honest.
- Session-scoped audit and cost rollups (`talon audit list --session`, `talon audit verify --session`); live metrics API, SSE stream, OpenTelemetry GenAI traces.

→ [Governing coding agents](docs/guides/governing-coding-agents.md)

### Underneath all four: verifiable evidence

Every decision — allow, deny, redact, fallback, budget stop — becomes an HMAC-SHA256-signed, tamper-evident record you can list, verify (including offline), and export to CSV/JSON/signed-JSON. This is the proof layer the pillars stand on, and what compliance reports (GDPR Art. 30 RoPA, EU AI Act Annex IV) are generated from — supporting evidence, not a compliance determination.

→ [Evidence store](docs/explanation/evidence-store.md) · [What Talon is (and is not)](docs/explanation/control-plane.md) · [Limitations](LIMITATIONS.md)

---

## Start with one AI use case

**Two ways to start. Pick the one you mean.**

| | Try Talon | Connect your existing application |
|---|---|---|
| For | seeing real policy decisions and signed evidence in a few minutes | putting an application you already run behind your company policy |
| Needs | Docker. No provider key, no application | Talon v1.17.0 or later and a provider key; the guide sets up the rest |
| Start | [Quickstart](docs/QUICKSTART.md) | [Connect an existing application](docs/guides/add-talon-to-existing-app.md) (one guide) |

After a one-time setup (three keys, one config file with your provider and company policy), connecting an application is one command and two settings, and every further application is the same command again:

```bash
talon agents add customer-support --owner support-engineering   # registers it, issues its key, says what to set
# in the application: base URL = <talon-url>/v1/proxy/openai/v1, API key = the issued use-case key
talon agents show customer-support                               # is it working, and what to do next
talon agents                                                     # every application on one screen
```

**n8n:** keep your workflows and use stock nodes. Connect n8n Cloud or self-hosted n8n by changing the OpenAI credential's Base URL and API Key (or using Header Auth for HTTP Request). Give each use case its own key and budget under one company policy. [Connect your first n8n workflow](docs/guides/add-talon-to-existing-app.md#n8n) · [Import reference workflows](https://dativo.io/integrations/n8n-templates/) · [Talon for n8n](https://dativo.io/solutions/n8n/).

Active policy is always enforced — there is no observe-and-forward posture — so you choose *what* the first policy does, not whether it applies: `pii_action: redact` keeps traffic flowing with PII replaced before the provider, `block` stops it, and spend caps, data residency and forbidden tools work the same way, one rule at a time. A denial at the gateway is real, signed, and costs nothing: the provider is never reached.

Day two is in [Operate AI use cases](docs/guides/operate-ai-use-cases.md) and the read-only [Operations Console](docs/guides/operations-console.md). To govern a consequential action in an existing automation, follow the [n8n refund approvals walkthrough](docs/guides/n8n-refund-approvals.md): allow, require human approval, or deny before Talon dispatches the bound action. Coding agents, MCP tools and native runs have distinct [integration paths](#integration-paths).

Trying first? [No key needed](#try-it-in-60-seconds-no-api-key). Then [open a pilot issue](https://github.com/dativo-io/talon/issues/new?title=Pilot%3A%20%3Cyour%20stack%3E&body=Current%20stack%3A%0AFirst%20control%20I%20need%20%28PII%20%2F%20spend%20%2F%20tools%20%2F%20data%20residency%29%3A) with your stack and the first control you need.

---

## Product demo — three use cases, one control plane

[![55-second terminal walkthrough of Talon enforcing policy across three AI use cases](docs/assets/talon_hero.gif)](examples/product-demo/)

*Watch real CLI and API calls demonstrate policy-valid failover, PII redaction, a forbidden tool denial, budget enforcement and signed evidence.*

A **live, evidence-backed product demo**: it operates **customer-support, coding-assistant, and document-summary** as three `agent.talon.yaml` files under one `agents_dir`, on real providers, and walks the four pillars in one operating period:

```bash
export OPENAI_API_KEY=sk-...  ANTHROPIC_API_KEY=sk-ant-...   # stop Ollama first
make product-demo
```

You watch, in one gateway: a downed local model trigger a **policy-valid failover** that *skips* a provider this use case isn't allowed to use; an email + IBAN **redacted before the provider**; a destructive `admin_*` tool **rejected by a company-wide boundary** the agent can't weaken; a use case's next call **denied on projected cost before it spends**; the `talon agents` fleet view flag the exhausted use case as `blocked` after a live budget edit; and a **signed export verified offline**. Every headline is asserted against Talon's own signed evidence before it's rendered. Real, paid provider calls — ≈ $0.02–0.05/run of Talon-accounted cost (denials cost $0), no Docker. Full walk-through: [examples/product-demo](examples/product-demo/README.md).

---

## Try it in 60 seconds (no API key)

The bundled Docker Compose stack runs Talon plus a mock provider, so the full pipeline (policy, PII, cost, evidence) runs without any real LLM key.

```bash
git clone https://github.com/dativo-io/talon && cd talon
cd examples/docker-compose && docker compose up
```

In another terminal, send a request containing an email and an IBAN. Every request names its AI use case by that use case's key; `talon-demo-key` is the demo's:

```bash
curl -X POST http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Authorization: Bearer talon-demo-key" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"My email is jan@example.com and my IBAN is DE89370400440532013000. Help me reset my password."}]}'
```

You get a standard OpenAI-compatible JSON response — and Talon still ran every governance check. Inspect the signed evidence:

```bash
docker compose exec talon /usr/local/bin/talon audit list
docker compose exec talon /usr/local/bin/talon audit show <evidence-id>
```

The record shows the PII detected (email, IBAN), the data tier, the policy decision, the cost, and a verifiable HMAC signature.

The same stack starts the read-only operations console as its own service: open <http://127.0.0.1:8787/> and enter the one-time pairing code from `docker compose logs talon-ui` (no admin key in the browser; see [console access](docs/reference/console-access.md)). Both the console and the API are published on the host's loopback only; the demo API has no admin key, so do not expose it to a network as is.

> **Why did the request still succeed?** The demo config sets `pii_action: redact` — the enforced policy keeps traffic flowing but the provider never sees the raw values. The mock provider receives `[IBAN]` (and `[EMAIL]`) in place of the detected PII, and the signed record shows `pii_redacted: true` alongside the detections. The [product demo](#product-demo--three-use-cases-one-control-plane) shows the same redaction against real providers. Change one line to `pii_action: block` and the same request is denied before the provider is reached — a real denial that costs nothing. There is no shadow/observe-only posture (#442): whatever action a rule declares is what happens.

Full walk-through: [60-second demo](docs/tutorials/quickstart-demo.md).

---

## Governed session demo (real providers)

Watch one AI use case operate under a cross-provider session budget, central policy, and per-session visibility — a **real** agent session with an Anthropic planner and OpenAI executors through the same gateway, bring-your-own keys (≈ $0.03/run, cheap models, session-capped):

```bash
export ANTHROPIC_API_KEY=sk-ant-... OPENAI_API_KEY=sk-...
make governed-session
cd examples/governed-session && ./demo.sh all
```

![Talon governed-session demo — 11 acts across Anthropic + OpenAI + a local model, one signed session](docs/assets/talon_demo.gif)

```
session begins ──▶ Anthropic orchestrates (prompt-cache write, then read); ChatGPT executes the plan
               ──▶ forbidden admin_* tool stripped · email redacted · model-allowlist deny
               ──▶ IBAN probe denied before any provider call
               ──▶ confidential data → US model rejected by policy → local Llama runs it (routed)
               ──▶ real cross-provider spend reaches the session cap → 403 session_budget_exceeded
               ──▶ money story from the signed export; flipping a signed field makes audit verify report INVALID
               ──▶ talon audit verify --session → N valid, 0 invalid; talon compliance ropa → GDPR Art. 30 pack
```

The sovereignty act shows **data classification driving execution placement**: confidential input is refused by the US model and runs locally instead — the same IBAN the gateway blocks outright elsewhere, because policy (not the data alone) decides the outcome. Every decision is a signed evidence record in one session trail: supporting controls and evidence for GDPR and EU AI Act reviews, not a compliance guarantee.

Recorded with [asciinema](https://asciinema.org) ([cast](docs/assets/talon_demo.cast) · [`scripts/record-governed-session.sh`](scripts/record-governed-session.sh)). Full walk-through: [governed-session demo](examples/governed-session/README.md). The sovereignty-routing act needs a local Ollama (opt-in `routing-demo` compose profile).

---

## What Talon does to every request

Each request flows through one governed pipeline before (and after) it reaches a provider:

```mermaid
sequenceDiagram
    participant Client
    participant Talon
    participant Provider
    Client->>Talon: OpenAICompatibleRequest
    Talon->>Talon: IdentityRateLimitPIIScanPolicyToolChecks
    Talon->>Provider: ForwardIfAllowed
    Provider-->>Talon: ProviderResponse
    Talon->>Talon: ResponseScanEvidenceCost
    Talon-->>Client: GovernedResponse
```

Resolve agent → rate limit → parse model/text/tools → **PII scan** → classify data tier → **OPA policy decision** (allowlist, cost, tier, provider) → **tool governance** → redact/block → forward with the vault key → response scan → **signed evidence + cost**. Pipeline overhead is typically under 15ms excluding upstream latency (`make benchmarks`).

Full byte-level breakdown: [What Talon does to your request](docs/explanation/what-talon-does-to-your-request.md) · [Benchmarks](docs/reference/benchmarks.md).

---

## Capabilities by pillar

| Pillar | What you get | Details |
|--------|--------------|---------|
| **Cost control** | Estimate-based admission before provider access; per-agent daily/monthly caps with a process-local in-flight ledger; atomic session reservations across providers; fail-closed budget checks on the gateway (native runs differ). Actual charges can exceed estimates ([limitations](LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)). Cache-aware, currency-labeled cost attribution by tenant/agent. | [Cap AI spend per agent](docs/guides/cost-governance-by-agent.md) |
| **Reliability** | Error-driven, policy-valid provider fallback chains; connect/response-header timeout controls; provider-native error shapes; OTel GenAI traces. | [Fallback chains](docs/reference/configuration.md#provider-fallback-chains-error-driven-failover) · [Observability](docs/OBSERVABILITY.md) |
| **Shared policy** | Presidio-compatible input/output PII scanning (EU identifiers + email, phone, card, passport, IP) with redact/block/warn; tool allowlists/forbidden globs filtered before the model; egress and sovereignty rules. | [Policy cookbook](docs/guides/policy-cookbook.md) |
| **Session understanding** | Session identity (explicit/vendor/synthetic), session-scoped audit + cost rollups, metrics API + SSE stream with session drill-down. | [Governing coding agents](docs/guides/governing-coding-agents.md) · [Gateway metrics API](docs/reference/gateway-metrics-api.md) |
| **Proof layer (cross-cutting)** | HMAC-SHA256 signed record per request; verify online/offline; export to CSV/JSON/signed-JSON; compliance report generators (GDPR Art. 30 RoPA, EU AI Act Annex IV) built on the evidence. | [Evidence store](docs/explanation/evidence-store.md) · [Conformance](docs/reference/conformance.md) |
| **Differentiators** | Single self-hosted binary; provider registry with jurisdiction + EU-region metadata; `eu_strict` / `eu_preferred` / `global` routing enforced by OPA; air-gap deployment mode. | [Provider registry](docs/reference/provider-registry.md) · [Air-gapped deployment](docs/guides/air-gapped-deployment.md) |

**447 passing conformance tests** across the evidence + policy paths — reproduce the current count with `make conformance`.

---

## Supported providers

Talon proxies **OpenAI**, **Anthropic**, **AWS Bedrock**, **Azure OpenAI**, **local Ollama**, plus **Mistral**, **Vertex**, **Cohere**, **Qwen**, and any `generic-openai`-compatible endpoint. Every provider carries jurisdiction and region metadata that routing policy can act on — EU-capable options include Azure OpenAI (westeurope, swedencentral, francecentral, uksouth), AWS Bedrock (eu-central-1, eu-west-1, eu-west-3), Mistral (EU), Vertex (europe-west1/4/9), and local Ollama.

Full table with regions and notes: [Provider registry](docs/reference/provider-registry.md). Inspect live: `talon provider list`, `talon provider info <type>`, `talon provider allowed`.

---

## Integration paths

| Path | When | How |
|------|------|-----|
| Existing app | You already call OpenAI/Anthropic | Change the base URL and present its use-case key. See [Add Talon to your existing app](docs/guides/add-talon-to-existing-app.md). |
| Slack bot | A bot calls an LLM SDK | Route the OpenAI SDK through Talon. See [Slack bot integration](docs/guides/slack-bot-integration.md). |
| OpenClaw | You run OpenClaw | Point its provider base URL at the gateway. See [OpenClaw integration](docs/guides/openclaw-integration.md). |
| Coding agents | You run Claude Code or Codex CLI | `talon init --pack coding-agents`, point the tool's base URL at the gateway. See [Claude Code](docs/guides/claude-code-integration.md), [Codex CLI](docs/guides/codex-cli-integration.md), [Governing coding agents](docs/guides/governing-coding-agents.md). |
| Governed MCP tools | An MCP client calls consequential tools of an MCP server | Declare the server as a trusted action source of the use case; the client calls `POST /mcp` with the use case's key. See [Governed MCP tools](docs/guides/mcp-governed-tools.md) and [`examples/mcp-governed`](examples/mcp-governed/). |
| Native Talon agent | Greenfield agent | Run governed agents directly with `talon run`. See [Your first governed agent](docs/tutorials/first-governed-agent.md). |

---

## Where Talon fits

Routers optimize a single call; observability tools tell you what already happened. Talon operates the **AI use cases routed through it**: budget caps and policy decided *before* the request reaches the model, policy-valid fallback when providers fail, and a per-session trail of what each use case did — with every decision leaving a verifiable, signed record. One layer instead of per-app plumbing.

What "control plane" means here — and what Talon deliberately is not: [Talon as a control plane](docs/explanation/control-plane.md). Why a PII-redaction proxy isn't enough: [Why not a PII proxy](docs/explanation/why-not-a-pii-proxy.md).

---

## Built for teams that must prove it

Operating AI is the job; proving it is often the trigger. Talon is a single self-hosted binary (on-prem, EU cloud, or air-gapped — no required SaaS), with `eu_strict` routing to keep confidential data in-region or on local models, and signed evidence behind every decision. From that evidence, Talon generates supporting documentation for reviews: GDPR Art. 30 RoPA and EU AI Act Annex IV packs — **supporting controls and evidence, not a compliance determination**.

→ [Policy packs](docs/guides/policy-packs.md) · [Turnkey compliance reports](docs/tutorials/turnkey-compliance-reports.md) · [Air-gapped deployment](docs/guides/air-gapped-deployment.md) · [Provider registry](docs/reference/provider-registry.md)

---

## Install

**Running a production pilot?** Follow the [production pilot runbook](docs/guides/production-pilot.md): published release → console → first AI use case → one governed business action with local approval → verified evidence → backup and restore → second use case, with a customer acceptance checklist. The supported topology is [one single-node installation](docs/guides/single-node-production.md).

**Published binary (linux/amd64, the verified installer path):** the installer downloads the release archive, checks its sha256 against the release's published digest, checks that the executable reports exactly the requested version, prints both digests and only then installs. It never builds from source and fails closed on anything it cannot verify. Pin a version with `TALON_VERSION`.

```bash
# v1.18.3: the installer published with the release, pinned to it
curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.3/install.sh | TALON_VERSION=v1.18.3 sh
# system-wide, as root (the installer never runs sudo itself)
curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.3/install.sh | sudo TALON_VERSION=v1.18.3 INSTALL_DIR=/usr/local/bin sh
# the latest published release instead (moves with every release)
curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh
```

Where it installs is decided before anything is downloaded: `INSTALL_DIR` when you set it; otherwise the `talon` already on your `PATH` is upgraded in place; otherwise `$HOME/.local/bin`, which needs no privileges. A destination it cannot write stops it with the choices spelled out, and nothing is downloaded or changed. Afterwards it says which `talon` your shell runs: how to add the directory to `PATH` for your shell when it is not there (it edits no profile), and a warning when another `talon` comes first on `PATH`. The default release is the latest stable one; a pre-release is installed only when `TALON_VERSION` names it.

Releases after v1.17.0 also publish this script as the release asset `install.sh` (with `install.sh.sha256`), byte-identical to `scripts/install.sh` at the release's tag, so from v1.18.0 on `https://github.com/dativo-io/talon/releases/latest/download/install.sh` is the installer of the latest stable release (v1.17.0 has no such asset: that URL answers 404 while v1.17.0 is the latest).

**What the installer requests.** Every download is an anonymous request to `github.com`, which redirects it to GitHub's asset host. With the installer in this source tree, a pinned installation (`TALON_VERSION=vX.Y.Z`) needs nothing else: it builds the asset URLs from the tag and makes no `api.github.com` request, so GitHub's limit on anonymous API requests per network address (often used up behind a CI runner, NAT or a corporate proxy) cannot stop it. A tag without a published release answers 404 at those URLs, and so does a draft; nothing is installed then. A `TALON_VERSION` that is not a tag name is refused before any request. `latest` makes one `api.github.com` request to learn the newest stable release; when GitHub refuses it (HTTP 403 or 429), nothing is installed: retry later, set `GH_TOKEN` (sent with that one request only), or pin a version. Checksum and version verification are unchanged. The installer published with v1.18.3 and earlier reads the release's metadata from `api.github.com` for a pinned version too, so the same refusal stops a pinned installation there: retry later or set `GH_TOKEN`.

Verify any published release yourself, from the public artifacts only (checksums, executable version and commit against the tag, OpenShell showcase manifest and bundle, anonymous image pulls): `scripts/verify-release.sh --tag vX.Y.Z` (`make verify-release TAG=vX.Y.Z`; needs curl, jq, tar, sha256sum — no Go, no token). It prints `PASS verify-release: vX.Y.Z` or names the asset and the reason.

Other paths — macOS and arm64 Linux need **CGO** (SQLite) and Go 1.26+; the darwin archives on the release page are best effort (per-file `.sha256`, also installable with the script) and each release's **Platform assets** section states whether this version ships them:

```bash
git clone https://github.com/dativo-io/talon && cd talon && make install     # from source (macOS: sets system clang)
go install github.com/dativo-io/talon/cmd/talon@latest                        # or go install
docker pull ghcr.io/dativo-io/talon:latest                                    # or Docker (public image)
```

Release assets are on [Releases](https://github.com/dativo-io/talon/releases/latest). Platform matrix and the macOS `!tapi-tbd` workaround: [Quickstart install guide](docs/QUICKSTART.md); how a release is verified before and after publication: [CONTRIBUTING](CONTRIBUTING.md#release-artifact-verification-maintainers).

**First run:** connect your first application with [the guide](docs/guides/add-talon-to-existing-app.md). Building a new agent on Talon's own runtime instead? `talon init --scaffold` creates its files: [your first governed agent](docs/tutorials/first-governed-agent.md).

---

## Configuration

Short examples below; full schemas in the [Policy cookbook](docs/guides/policy-cookbook.md) and [Configuration reference](docs/reference/configuration.md).

```yaml
# agent.talon.yaml — block on PII, cap spend
policies:
  data_classification: { input_scan: true, block_on_pii: true }
  cost_limits: { daily: 10.00, monthly: 200.00 }
```

```yaml
# talon.config.yaml — forbid dangerous tools, enforce EU-strict routing
gateway:
  organization_policy:
    constraints:
      forbidden_tools: ["delete_*", "admin_*", "bulk_*"]
llm:
  routing:
    data_sovereignty_mode: eu_strict
```

```yaml
# talon.config.yaml — fallback on transient failures, cap a session's spend
gateway:
  providers:
    openai:
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
      fallback:
        - provider: "mistral-eu"        # tried in order on timeout/429/5xx — policy-checked first
```

```yaml
# agent.talon.yaml — one file per AI use case; its vault-bound key is the traffic identity
agent:
  name: support-bot
  key:
    secret_name: "support-bot-talon-key"   # talon secrets set support-bot-talon-key ...
policies:
  session_limits:
    max_cost: 0.50          # session cap: estimates reserved at admission, denied before the provider once exhausted
```

---

## Proof Pack (trust & verification)

Artifacts a skeptical reviewer can grep in one session:

- [Limitations](LIMITATIONS.md) — what Talon does and does not prove
- [Threat model](docs/reference/threat-model.md) — attack surface and trust boundaries
- [Evidence integrity specification](docs/reference/evidence-integrity-spec.md) — byte-exact signing and verification
- [Conformance suite](docs/reference/conformance.md) — `make conformance` (evidence + policy paths)
- [Benchmarks](docs/reference/benchmarks.md) — `make benchmarks` on your hardware
- [Sample auditor pack](examples/auditor-pack/README.md) — signed export + compliance report + GDPR Art. 30 RoPA + EU AI Act Annex IV pack (`make auditor-pack`)
- [Roadmap & focus](ROADMAP.md) — shipped-vs-target status, active MVP roadmap, and public anti-goals

---

## Docs

**Open source and Enterprise:** Talon OSS is a complete Apache-2.0 enforcement and evidence core. A separate Enterprise edition is in development; corporate identity, SIEM and external approval integrations are not released Enterprise features. See [edition boundaries](docs/explanation/oss-enterprise-boundary.md) and the [editions overview](https://dativo.io/enterprise/).

[Documentation index](docs/README.md) ·
[60-second demo](docs/tutorials/quickstart-demo.md) ·
[Your first governed agent](docs/tutorials/first-governed-agent.md) ·
[Limitations](LIMITATIONS.md) ·
[What Talon does to your request](docs/explanation/what-talon-does-to-your-request.md) ·
[Policy cookbook](docs/guides/policy-cookbook.md) ·
[Provider registry](docs/reference/provider-registry.md) ·
[Evidence store](docs/explanation/evidence-store.md) ·
[Conformance](docs/reference/conformance.md) ·
[Roadmap](ROADMAP.md) ·
[Gateway metrics API](docs/reference/gateway-metrics-api.md)

---

## Pilot Talon on a real AI use case

The fastest way to know if Talon fits: put **one** dev or internal use case behind it with a deliberately chosen first rule (`pii_action: redact` keeps traffic flowing; `block` stops it) and read the signed evidence it produces. Common first controls:

| AI use case | First control |
|----------|--------------|
| OpenAI support bot | Block customer PII before the provider |
| OpenClaw / coding agent | Control which tools and models are allowed; signed execution evidence |
| Regulated app | Keep confidential data on a local/EU model |
| Any app with a growing bill | Cap spend before the request, not after |
| A growing number of internal AI use cases | Budget caps and central policy defaults across all of them, with per-session visibility |

**[Open a pilot issue →](https://github.com/dativo-io/talon/issues/new?title=Pilot%3A%20%3Cyour%20stack%3E&body=Current%20stack%3A%0AFirst%20control%20I%20need%20%28PII%20%2F%20spend%20%2F%20tools%20%2F%20data%20residency%29%3A)** with your current stack and the one control you need first — we'll help you get it running.

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
