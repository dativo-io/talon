# Evaluate Talon for your organisation

This page is the entry point for an engineer who is checking whether Talon meets their organisation's requirements in a pilot, and for the platform team, the security team and the owners of the applications involved. It links to the documents that answer each question: what Talon controls, what data it handles, how it fails, how to verify it, and how to decide whether the pilot met its acceptance criteria.

## What Talon is, in one paragraph

Talon is a self-hosted control layer for a company's AI use cases. Applications you already run (an n8n workflow, a service using an OpenAI-compatible SDK, a script calling a provider) send their model requests, and optionally their consequential business actions, through Talon instead of directly to the provider or the business system. There, one company policy applies to every use case: allowed providers and models, personal-data handling, budgets, forbidden tools, and an independent human approval for actions such as refunds. Every request Talon evaluates under a use case's policy, allowed or denied, leaves a signed record you can verify. A request refused before that point (an unknown key, a malformed request) leaves none, and neither does one refused while the evidence store cannot be written ([data inventory](../reference/data-inventory.md)). **Talon governs only the traffic routed through it.** Registering an application does not redirect its traffic, and requests that go directly to a provider are neither seen nor controlled ([threat model](../reference/threat-model.md)).

## Three ways in

| You want to | Do this | Takes |
|---|---|---|
| See what it does, with no provider key and no application | [Quickstart](../QUICKSTART.md): with the native binary and no Docker, `talon init --pack fleet-quickstart` and the script it writes; or one command that runs the same script in a container of the published image. Either way Talon registers three example use cases under one company policy and handles seven requests: three the policy allows, forwarded to a labeled synthetic provider on the same machine (no model is called, nothing leaves it), and four refused before any provider (a personal-data block, a model outside the company list, a model outside one use case's stricter list, and an unknown key). You verify the signed evidence of six decisions, an allowed and a denied one for each use case; the unknown-key refusal leaves no record. It shows no real model answer. The pack ships from v1.18.0; the v1.17.0 quickstart is the earlier one, with one use case and three requests (two signed decisions). The container image is linux/amd64 only and starts no console; the native path shows the console | minutes; the container path depends on the image download |
| Connect an application you already run | [Add Talon to an existing application](add-talon-to-existing-app.md): one guide, from install to a second independent use case | a working session; the automated path itself runs in seconds |
| Run a company-controlled pilot | [Production pilot runbook](production-pilot.md) on one Linux host, with [single-node production](single-node-production.md) for backup, restore, upgrade and rollback | one to two weeks, scoped below |

## The evaluation pack

| Question | Read |
|---|---|
| What is it, and what does it not do? | [README](../../README.md), [LIMITATIONS.md](../../LIMITATIONS.md) |
| How do I try it? | [Quickstart](../QUICKSTART.md) |
| How do I connect an existing application? | [Add Talon to an existing application](add-talon-to-existing-app.md) |
| Which integration profiles are supported and tested? | [Choosing an integration path](choosing-integration-path.md); for an n8n workflow's consequential actions, [n8n refund approvals](n8n-refund-approvals.md) |
| How is a pilot deployed? | [Production pilot runbook](production-pilot.md), [single-node production](single-node-production.md) |
| What are the trust boundaries and credentials? | [Threat model](../reference/threat-model.md), [authentication and key scopes](../reference/authentication-and-key-scopes.md) |
| What data does Talon read, store and send? | [Data inventory](../reference/data-inventory.md) |
| How are vulnerabilities reported? | [SECURITY.md](../../SECURITY.md) |
| What does a signature prove, and what not? | [Evidence integrity](../reference/evidence-integrity-spec.md) |
| Is the release I install the published one? | `scripts/verify-release.sh --tag vX.Y.Z` (step 1 of the [runbook](production-pilot.md#1-install-and-verify-the-release)) |
| What has been tested, on which versions? | the compatibility and acceptance CI lanes of the release, and the [reliability profile](../reference/reliability-profile.md) |
| What happens when something fails? How is it restored? | [Reliability profile](../reference/reliability-profile.md), [single-node production](single-node-production.md) |
| How do we decide whether the pilot succeeded? | [Pilot acceptance scorecard](production-pilot.md#pilot-acceptance-scorecard) |

## What a pilot adds to your environment

State these in the pilot plan.

- **A new dependency in the request path.** While Talon is down, the applications routed through it receive connection errors. Provider fallback covers provider failures, not Talon's own. From v1.18, Talon also refuses model requests (`503 store_unavailable`, nothing sent to the provider) while its evidence store refuses writes, for example on a full disk; v1.17.0 kept forwarding them without records ([reliability profile](../reference/reliability-profile.md#operations)).
- **One node.** The supported deployment is a single host with local SQLite stores. There is no high availability, automatic failover or multi-node operation; several processes sharing one store are not a supported distributed setup.
- **Restart boundaries.** New or changed use-case files are picked up while running, within the re-scan interval. The company policy (the `gateway:` block of `talon.config.yaml`) is read at start, so changing it needs a restart.
- **Credentials with distinct owners.** The provider key stays in Talon's encrypted vault; each application holds only its own use-case key; the admin key belongs to the operator. Losing the vault key or the signing key makes the vault, or the verification of old evidence, unusable. Back them up as described in the runbook.
- **Tool content in requests is enforced only in one API format.** Personal data in a Chat Completions tool result is blocked or redacted like prompt text. Tool-call arguments, Responses API tool outputs and Anthropic tool content sent in a request are recorded, not prevented ([LIMITATIONS.md](../../LIMITATIONS.md#3-tool-governance-boundary)). For n8n's AI Agent, the *Use Responses API* setting decides which applies. On the response side, v1.18 scans the tool-call arguments a model returns under `response_pii_action` `block` or `redact`; v1.17.0 delivered them unscanned.
- **Budgets are admission controls, not invoice ceilings.** Talon prices each request before dispatch with an estimate and records observed usage afterwards. It does not guarantee a maximum bill, and usage outside Talon's route is unobserved.

## Preventing unintended bypass during a pilot

Talon sees only the requests sent to it. Use the infrastructure you already run to make the governed path the only path:

1. **A dedicated provider key for Talon,** stored only in Talon's vault (`talon secrets set`, on stdin). Revoke the provider keys application teams held before; applications get only their use-case key. A use-case key is refused by the provider, and a provider key is refused by Talon.
2. **Egress control** with your existing proxy, firewall, security groups or NetworkPolicy: provider API hosts are reachable from the Talon host only, not from application hosts or n8n workers.
3. **Provider-side scoping:** where your provider offers key scoping or IP allowlists, bind Talon's key to Talon's egress address.
4. **Independent reconciliation:** compare the provider's usage for Talon's key with Talon's evidence counts per day. Model-list calls (v1.18) reach the provider without an evidence record, so exclude them. Usage on any other key of the account is bypass.
5. **One credential in every workflow:** keep every AI node and every fallback model on the Talon credential. A direct provider credential in a workflow is a policy violation.

## A bounded pilot

| | |
|---|---|
| Duration | one to two weeks |
| Deployment | one Talon you operate on one Linux host, installed from a verified published release |
| Use cases | two existing workflows with separate use-case keys under one company policy: **Document Processing** first (governed inference, personal-data handling, spend), then **Customer Support** with a **synthetic** consequential action (allow, independent approval, deny) |
| Data | synthetic or non-sensitive at first |
| Explicitly excluded | real financial dispatch; business-critical production traffic without separate approval; high availability; SSO-backed reviewers; any compliance determination |
| Rollback | stop routing: point the applications back at the provider (two settings each), stop the service, keep the cold backup for the evidence |
| Decision | the [acceptance scorecard](production-pilot.md#pilot-acceptance-scorecard), filled in with the release version and evidence for each criterion |

**Choosing the first control.** Put one use case behind Talon with one deliberately chosen rule, then read the signed evidence it produces. `pii_action: redact` keeps traffic flowing with personal data replaced; `block` stops it. Common starting points:

| AI use case | First control |
|---|---|
| OpenAI support bot | Block customer personal data before the provider |
| Coding agent | Control which tools and models are allowed, with signed execution evidence |
| Regulated application | Keep confidential data on a local or EU model |
| Any application with a growing bill | Cap spend before the request, not after |
| A growing number of internal AI use cases | Budget caps and central policy defaults across all of them, with per-session visibility |
