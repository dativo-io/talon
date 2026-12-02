# Roadmap & focus

Talon is an Apache-2.0, self-hosted control plane for company AI use cases. It applies shared company policy and use-case restrictions to model calls and consequential actions at supported boundaries, controls budget admission and provider failures, and records attributable operational evidence. The AI use case is the stable operating object. External runtimes own their own orchestration.

This is the public OSS engineering roadmap, not a feature announcement. See [README](README.md), [CHANGELOG](CHANGELOG.md), [releases](https://github.com/dativo-io/talon/releases), [LIMITATIONS](LIMITATIONS.md) and [control-plane boundaries](docs/reference/control-plane-boundaries.md) for shipped behavior and explicit limits. Issues describe work, not availability. The public [engineering tracker #265](https://github.com/dativo-io/talon/issues/265) and linked release trackers govern scope.

## Current baseline: v1.17.0 (2026-11-24)

- Published first production pilot release: local use-case registration under shared policy, read-only Operations Console, exact-action HTTP and governed MCP dispatch, single-node backup/restore with recovery hold, and streaming response contract.
- Model governance: PII and egress checks on supported paths, budget admission (estimate-based, not an invoice ceiling), policy-valid retries/fallback, per-use-case attribution and signed evidence.
- Action governance: trusted catalog, argument-aware authorization, immutable operation binding, authenticated approval separate from dispatch, at-most-once Talon dispatch within the supported durable boundary; ambiguous outcomes remain unknown. Governed MCP uses the documented protocol and catalog.
- Evidence is tamper-evident and verifiable, not immutable or a guarantee of completeness or legal compliance. Off-path execution is not governed; delegated and observed facts are not Talon-enforced facts. See LIMITATIONS for protocol, recovery, identity and streaming boundaries.

## Release plan and authority

| Release | Authority | Engineering scope |
|---|---|---|
| v1.18 | [#579](https://github.com/dativo-io/talon/issues/579) | Frozen: [#575](https://github.com/dativo-io/talon/issues/575) connect two existing applications, [#576](https://github.com/dativo-io/talon/issues/576) repeatable n8n/HTTP action integration, [#577](https://github.com/dativo-io/talon/issues/577) investigate action failure/denial, [#580](https://github.com/dativo-io/talon/issues/580) instance and use-case cost/token visibility. [#578](https://github.com/dativo-io/talon/issues/578) remains optional and gated. |
| v1.19 | [#581](https://github.com/dativo-io/talon/issues/581) | Comparable cost receipts #583, provider-native cache economics #584, matched cost-per-successful-task benchmark #598, structured-format benchmark #585. No speculative optimizer. |
| v1.20 | [#582](https://github.com/dativo-io/talon/issues/582) | At most two opt-in improvements only after matched evidence of net billed-cost benefit, accepted task quality and safe host boundary. If no candidate qualifies, scope must be reconsidered. No unconditional optimizer or release date. |
| v2.0 candidate | [#616](https://github.com/dativo-io/talon/issues/616) | Post-v1.20 technical candidate only: supported defaults, proven provider replacement where selected, selected demonstrated integration, governance or compatibility improvements. No assigned date or guaranteed feature set. Continue 1.x if a major version is not justified. |

v1.18 acceptance remains as specified in #579: pinned self-hosted n8n profile, stock HTTP, bounded native OpenAI-compatible inference and queue safety, documented Cloud experiment (successful connectivity not a release gate); two n8n acceptance templates, local CLI/API review and existing read-only Console. Usability targets are hypotheses: <=5 min first governed request from prepared working installation, <=3 min second prepared use case, <=1 min investigation. Security and published-artifact verification are mandatory; customer activation is not a publication gate.

## Engineering boundaries

- Preserve public [ADR-004](docs/contributor/adr/ADR-004-modular-control-plane-and-runtime-boundaries.md), one canonical policy/application kernel, the [object model](docs/reference/object-model.md) and explicit INTERCEPT/DELEGATE/COMPILE/VERIFY provenance. No parallel policy or state machine.
- Keep OSS standalone and supported defaults usable. Integrate external implementations through the smallest necessary documented interface, after a demonstrated need and conformance proof. No generic plugin platform or obligation to support arbitrary providers.
- Existing native context/memory and runtime remain supported within documented boundaries. External integrations do not imply blanket compatibility or new capabilities. No speculative memory, retrieval, semantic, workflow or observability engine development.
- Existing follow-up engineering issues include native parity #430/#432, lifecycle evidence #146, policy preview #459, protocol compatibility #469, generic OTLP #475, management permissions #446 and conformance #435. These are not added to frozen release scope by this document. Parked work stays parked per [#116](https://github.com/dativo-io/talon/issues/116).
- Public implementation issues must specify concrete user problems, affected boundaries, scoped acceptance and negative tests; distinguish shipped from planned. No publication promise for unapproved work.

## Current execution

[#575](https://github.com/dativo-io/talon/issues/575) is the first active outcome: integrate and verify existing onboarding PRs before opening additional unrelated changes. [#579](https://github.com/dativo-io/talon/issues/579) retains all four frozen workstreams, including #590 within #577 and optional gated #578. Review existing PRs in dependency order; #606 is stacked on #592/#603. One primary outcome at a time; independent bounded maintenance only when review capacity exists. No new release scope or weakening of acceptance. Release receipts distinguish built artifacts, tests and actual user outcomes; record observed onboarding/verification timings separately from targets and controlled fixtures.

## Post-v1.20 — select the next demonstrated user outcome

[#616](https://github.com/dativo-io/talon/issues/616) is a conditional v2.0 candidate, not an ordered feature commitment. Resolve the v1.20 evidence decision; negative or inconclusive research is valid and may justify canceling/rescoping with maintainer approval. Continue 1.x if a major version is not justified. Select the smallest independently useful outcome and its real consumer, then establish required implementation/compatibility work. No new dates or automatic intermediate versions.

### Target technical capabilities (2026-12-02)

The use case remains stable while selected external harnesses, inference providers and execution environments may change. The following are engineering direction and proof targets, not shipped capabilities, automatic issue activation or an unconditional v2.0 feature bundle. Choose the smallest demonstrated outcome through #616; preserve all frozen 1.x acceptance.

| Target | Reference foundation | Minimum target proof, if selected |
|---|---|---|
| Independent harnesses | ADR-004, #435, #430/#432 | Same use case through two independent, version-pinned harnesses, same accountable identity, equivalent applicable governance and correlated evidence. No generic harness SDK or promise of migrating live runtime state. |
| Policy-constrained dynamic model selection | Existing provider governance, #583/#584/#598, evidence-gated #582 | Two hosted providers and one local model in a named workload; select by proven quality/cost/latency and capability within privacy, eligibility and budget constraints; recheck every attempt, no fallback around denial. No speculative optimizer. |
| External execution isolation | #482 OpenShell, #435 | One named supported sandbox profile; test applicable filesystem/process/network containment and governed egress, prohibited effects, required-hook failure and bypass scenarios. Sandbox owns containment; distinguish delegated decisions, runtime assertions and Talon prevention. |
| Central security, privacy and engineering governance | ADR-004, #430/#432/#435/#446 | Consistent effective policy, exact-action authorization, versioned configuration/generation, validation, safe activation/rollback and evidence across selected paths; preserve authority boundaries. |
| Token economics and task outcomes | #580, #583/#584/#598 | Request/session/use-case attribution, provider-reported input/output/cache categories and supported purpose breakdowns; correlate total attempt cost with independently accepted task outcomes using trustworthy sources; distinguish observed, estimated, unknown and off-path. No inferred per-token business value, hypothetical savings or unsupported completeness claims. |

Common acceptance: standalone install, no governance regression, positive/negative/failure tests, explicit provenance, documented compatibility and migration. These proofs are targets for the capability when selected; #616 must record selection/defer decisions and justify any major version. Governed context and scoped memory remain optional complementary candidates with source authorization and provenance; do not make harness portability depend on them.

### Existing candidate work

| Candidate | Issues | Activation evidence |
|---|---|---|
| Replaceable infrastructure | #617 | Named actual replacement problem and alternate provider; minimal consumer contract, default parity and real conformance. |
| Governed context read | #618 | Concrete application/source and permission model; confirm current capability availability and approved public scope first. Reuse existing integration; can itself prove provider seam. |
| Scoped external memory read | #619 | Independent demonstrated need and source authorization; optional, no mandatory dependency on context if not applicable. |
| Governance consistency | #430 #432 #435 | Demonstrated discrepancy or required supported-path proof; smallest native/runtime slice. |
| Trust and compatibility | #446 #373 #469 #467 | Actual authorization, evidence, client or migration requirement; preserve mandatory release checks. |

Do not build a generic provider layer before the concrete vertical slice. Application composition (bounded first-party Go constructor/lifecycle), provider replacement (specific typed consumer contract), external integration (documented protocol/adapter) and runtime governance (actual enforcement boundary) are distinct. No speculative SDK, dynamic plugins, parallel policy or new specialist memory/search/semantic/workflow engine. Existing supported defaults remain functional; only selected provider substitutions require actual replacement conformance. Verify source ACLs, credentials/audience, scope isolation, revocation/freshness, minimization, provenance and safe failure where applicable. Maintain existing governance guarantees, standalone install and tested compatibility/migration; publish only verified capabilities. A major version requires justified compatibility rationale. No external adoption prerequisite for OSS publication.

## Live issue and release views

| Placement | Live view | Authority |
|---|---|---|
| v1.18 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.18) | #579 frozen |
| v1.19 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.19) | #581 four measurement tasks; #583 common receipt/baseline, coordinate #371 overlap without scope expansion |
| v1.20 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.20) | #582 conditional at most two improvements |
| v2.0 candidate | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av2.0) | #616 outcome-based selection |
| Maintenance | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Amaintenance) | Bounded non-feature queue; no numbered release promise |
| Parked | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Aparked) | Unscheduled; explicit approval to activate |

#265 is the overall index. Use live issue labels rather than static counts or duplicate inventories. Every open issue has exactly one release placement or parked, one priority and one status. `release:maintenance` is an explicit non-artifact allocation; before a runtime change, select the appropriate actual patch/release and verify acceptance. Existing mandatory security, correctness and publication gates still apply regardless of issue placement.

### Execution and maintenance

Status: `status:planned` tracker, `status:ready` authorized (claim only after dependencies met), `status:in-progress` active work, `status:review` integration/verification pending, `status:blocked` named blocker/next step, `status:gated` not authorized, `status:parked` unscheduled. Assign owner on claim; active issues link PRs and next step. Do not equate PR creation with completion. Distinguish planning links, actual prerequisites and acceptance dependencies. Use concise current instructions and GitHub edit history for superseded text; keep applicable technical acceptance. Stop new unrelated PRs if integration/review capacity is constrained.

Verified security/correctness risks are assessed promptly; reproducible defects blocking approved acceptance can be fixed within that boundary. Other demonstrated recurring maintenance may be allocated in one small independent stream with maintainer review, time-box and evidence; use patch release where justified, not a speculative feature release. #591 is a bounded CI-only maintenance candidate, not a v1.18 gate. No unauthorized runtime changes or safety exception. Parked work remains unscheduled absent approval. Review active status/blocked work weekly or when evidence changes; update durable docs only for changed decisions. GitHub tags/releases are verified artifacts, not planning placeholders.

## Contribute

See [CONTRIBUTING](CONTRIBUTING.md), [AGENTS](AGENTS.md) and [open issues](https://github.com/dativo-io/talon/issues). Propose a reproducible user problem and supported integration path; do not assume parked work or a new abstraction is approved. Report vulnerabilities via [SECURITY](SECURITY.md).
