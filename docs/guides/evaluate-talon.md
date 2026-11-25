# Evaluate Talon for your company

This page is the entry point for an engineer who is deciding whether to recommend Talon for an internal pilot, and for the colleagues they will share it with: an engineering manager, the platform team, the security team and the owners of the applications involved. It links to the documents that answer each question. Nothing here is an endorsement by any customer.

## What Talon is, in one paragraph

Talon is a self-hosted control layer for a company's AI use cases. Applications you already run (an n8n workflow, a service using an OpenAI-compatible SDK, a script calling a provider) send their model requests, and optionally their consequential business actions, through Talon instead of directly to the provider or the business system. There, one company policy applies to every use case: allowed providers and models, personal-data handling, budgets, forbidden tools, and an independent human approval for actions such as refunds. Every decision becomes a signed record you can verify. **Talon governs only the traffic routed through it.** Registering an application does not redirect its traffic, and requests that go directly to a provider are neither seen nor controlled ([threat model](../reference/threat-model.md)).

## Three ways in

| You want to | Do this | Takes |
|---|---|---|
| See what it does, with no provider key and no application | [Quickstart](../QUICKSTART.md): one command with a published, version-pinned image. Talon makes two decisions before any provider call (a personal-data block and a model-policy denial), and you verify their signed evidence. There is no provider in this setup, so it shows no model answer | minutes, depending on the image download |
| Connect an application you already run | [Add Talon to an existing application](add-talon-to-existing-app.md): one guide, from install to a second independent use case, including [n8n](add-talon-to-existing-app.md#n8n) | a working session; the automated path itself runs in seconds |
| Run a company-controlled pilot | [Production pilot runbook](production-pilot.md) on one Linux host, with [single-node production](single-node-production.md) for backup, restore, upgrade and rollback | one to two weeks, scoped below |

## The evaluation pack

| Question | Read |
|---|---|
| What is it, and what does it not do? | [README](../../README.md), [LIMITATIONS.md](../../LIMITATIONS.md) |
| How do I try it? | [Quickstart](../QUICKSTART.md) |
| How do I connect an existing application? | [Add Talon to an existing application](add-talon-to-existing-app.md) |
| Which integration profiles are supported and tested? | [Choosing an integration path](choosing-integration-path.md); the n8n profile and its pinned CI lane in the [guide's n8n section](add-talon-to-existing-app.md#n8n) |
| How is a pilot deployed? | [Production pilot runbook](production-pilot.md), [single-node production](single-node-production.md) |
| What are the trust boundaries and credentials? | [Threat model](../reference/threat-model.md), [authentication and key scopes](../reference/authentication-and-key-scopes.md) |
| What data does Talon read, store and send? | [Data inventory](../reference/data-inventory.md) |
| How are vulnerabilities reported? | [SECURITY.md](../../SECURITY.md) |
| What does a signature prove, and what not? | [Evidence integrity](../reference/evidence-integrity-spec.md) |
| Is the release I install the published one? | `scripts/verify-release.sh --tag vX.Y.Z` (step 1 of the [runbook](production-pilot.md#1-install-and-verify-the-release)) |
| What has been tested, on which versions? | the compatibility and acceptance CI lanes of the release, and the [reliability profile](../reference/reliability-profile.md) |
| What happens when something fails? How is it restored? | [Reliability profile](../reference/reliability-profile.md), [single-node production](single-node-production.md) |
| How do we decide whether the pilot succeeded? | [Customer acceptance scorecard](production-pilot.md#customer-acceptance-scorecard) |

## What a pilot adds to your environment

Be explicit about this in any recommendation.

- **A new dependency in the request path.** While Talon is down, the applications routed through it receive connection errors. Provider fallback covers provider failures, not Talon's own.
- **One node.** The supported deployment is a single host with local SQLite stores. There is no high availability, automatic failover or multi-node operation; several processes sharing one store are not a supported distributed setup.
- **Restart boundaries.** New or changed use-case files are picked up while running, within the re-scan interval. The company policy (the `gateway:` block of `talon.config.yaml`) is read at start, so changing it needs a restart.
- **Credentials with distinct owners.** The provider key stays in Talon's encrypted vault; each application holds only its own use-case key; the admin key belongs to the operator. Losing the vault key or the signing key makes the vault, or the verification of old evidence, unusable. Back them up as described in the runbook.
- **Tool content is protected only in some API formats.** Personal data in a Chat Completions tool result is blocked or redacted like prompt text. Tool-call arguments, Responses API tool outputs and Anthropic tool content are recorded, not prevented, and tool-call arguments a model returns reach the client unscanned ([LIMITATIONS.md](../../LIMITATIONS.md)). For n8n's AI Agent, the *Use Responses API* setting decides which applies.
- **Budgets are admission controls, not invoice ceilings.** Talon prices each request before dispatch with an estimate and records observed usage afterwards. It does not guarantee a maximum bill, and usage outside Talon's route is unobserved.

## Preventing unintended bypass during a pilot

Talon sees only the requests sent to it. Use the infrastructure you already run to make the governed path the only path:

1. **A dedicated provider key for Talon,** stored only in Talon's vault (`talon secrets set`, on stdin). Revoke the provider keys application teams held before; applications get only their use-case key. A use-case key is refused by the provider, and a provider key is refused by Talon.
2. **Egress control** with your existing proxy, firewall, security groups or NetworkPolicy: provider API hosts are reachable from the Talon host only, not from application hosts or n8n workers.
3. **Provider-side scoping:** where your provider offers key scoping or IP allowlists, bind Talon's key to Talon's egress address.
4. **Independent reconciliation:** compare the provider's usage for Talon's key with Talon's evidence counts per day. Model-list calls (v1.18) reach the provider without an evidence record, so exclude them. Usage on any other key of the account is bypass.
5. **One credential in every workflow:** keep every AI node and every fallback model on the Talon credential. A direct provider credential in a workflow is a policy violation.

## A bounded pilot (proposal)

| | |
|---|---|
| Duration | one to two weeks |
| Deployment | one customer-controlled Talon on one Linux host, installed from a verified published release |
| Use cases | two existing workflows with separate use-case keys under one company policy: **Document Processing** first (governed inference, personal-data handling, spend), then **Customer Support** with a **synthetic** consequential action (allow, independent approval, deny) |
| Data | synthetic or non-sensitive at first |
| Explicitly excluded | real financial dispatch; business-critical production traffic without separate approval; high availability; SSO-backed reviewers; any compliance determination |
| Rollback | stop routing: point the applications back at the provider (two settings each), stop the service, keep the cold backup for the evidence |
| Decision | the [acceptance scorecard](production-pilot.md#customer-acceptance-scorecard), filled in with the release version and evidence for each criterion |

## Recommendation memo (template)

Adapt this for your organisation. It is a template, not an assessment of your environment; replace every bracket and remove what does not apply. State the limitations as clearly as the benefits.

> **Subject:** Proposal to pilot Talon for [two named AI workflows]
>
> **Problem.** We run [N] AI workflows that call [providers] directly. Each implements its own model choices, personal-data handling and spending limits, or none; consequential actions such as [refunds] are executed by [the workflow itself]. We cannot answer centrally which models are used, what is spent per workflow, or who approved an action.
>
> **Proposal.** Route [workflow A] and [workflow B] through one self-hosted Talon on [host], under one company policy, for [one to two weeks], with [synthetic / non-sensitive] data.
>
> **Why Talon.** Open source and self-hosted; works with the applications we already run (OpenAI-compatible base URL, n8n's stock nodes, an HTTP action interface); one company policy with per-workflow overrides that cannot weaken mandatory constraints; budget admission before dispatch; independent approval bound to the exact action; signed records we can verify ourselves.
>
> **Expected value.** [Per-workflow observed spend and token usage; requests with personal data prevented from reaching the provider; one consequential action with independent approval; investigation of a denial within minutes.]
>
> **New dependency and risks.** Talon sits in the request path of both workflows: if it is down, they fail. Single node, no HA. Budgets are estimate-based admission controls, not invoice ceilings. It governs only routed traffic; [state how provider keys and network access prevent bypass in our setup]. Evidence is tamper-evident (a modified record fails verification), not immutable: holders of the signing key can create records, and a deleted record leaves no trace. [Personal data in tool content is prevented only in Chat Completions tool results; check whether that matters for workflow B.]
>
> **Deployment and ownership.** Platform team: [name], operates the host, holds the admin, vault and signing keys. Policy owner: [name]. Application owners: [names], hold their use-case keys. Reviewer for actions: [name/team]. Security: [name], reviews the data inventory and threat model.
>
> **Scope and exclusions.** In scope: [...]. Excluded: real financial dispatch, business-critical traffic, HA, SSO.
>
> **Acceptance criteria.** The [customer acceptance scorecard](production-pilot.md#customer-acceptance-scorecard), with the release version and evidence for each line.
>
> **Rollback.** Point both workflows back at their providers, stop the service, keep the cold backup.
>
> **Open questions.** [Data residency of the provider; retention of evidence records; who owns policy changes after the pilot; ...]
