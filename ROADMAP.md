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
| v1.19 | [#581](https://github.com/dativo-io/talon/issues/581) | Comparable receipts #583, provider-native cache #584, cost-per-accepted-task benchmark #598, structured-format benchmark #585; [#644](https://github.com/dativo-io/talon/issues/644) principal attribution and [#645](https://github.com/dativo-io/talon/issues/645) canonical economics/adoption projections in CLI and Console; [#647](https://github.com/dativo-io/talon/issues/647) matched coding-agent optimization benchmark. No production optimizer. |
| v1.20 | [#582](https://github.com/dativo-io/talon/issues/582) | [#646](https://github.com/dativo-io/talon/issues/646) management-grade reporting; committed opt-in [#586](https://github.com/dativo-io/talon/issues/586) TokenEconomizer and [#648](https://github.com/dativo-io/talon/issues/648) governed bulk-read delegation, subject to independent and combined evidence, host/security approval and artifact proof. Failed gates require explicit owner rescope. No release date. |
| v2.0 candidate | [#616](https://github.com/dativo-io/talon/issues/616) | Post-v1.20 technical candidate only: supported defaults, proven provider replacement where selected, selected demonstrated integration, governance or compatibility improvements. No assigned date or guaranteed feature set. Continue 1.x if a major version is not justified. |

v1.18 acceptance remains as specified in #579: pinned self-hosted n8n profile, stock HTTP, bounded native OpenAI-compatible inference and queue safety, documented Cloud experiment (successful connectivity not a release gate); two n8n acceptance templates, local CLI/API review and existing read-only Console. Usability targets are hypotheses: <=5 min first governed request from prepared working installation, <=3 min second prepared use case, <=1 min investigation. Security and published-artifact verification are mandatory; customer activation is not a publication gate.

## AI economics and adoption — approved 2026-12-03

Management questions are release acceptance, not independent dashboards. The accountable object remains the AI use case; initiating human/service principal is a distinct authenticated identity. OSS supplies locally managed stable principals, individual Talon-issued keys bound to the principal and authorized use case, manually maintained department/team metadata and scoped reporting. Corporate identity/directory integrations are not required for OSS. Shared/legacy keys remain use-case-only unless a trusted principal is proven. Rotation, revocation, transfers and retired use cases preserve historical attribution; unknown/unallocated is explicit.

| Capability | v1.18 (frozen) | v1.19 | v1.20 |
|---|---|---|---|
| Spend and budgets | Recorded instance/use-case/provider/model totals, effective caps and threshold warnings | Historical trends, prior-period comparison, volume/model/rate/cache drivers | Labeled month-end run-rate, planning allocation vs actual, management exceptions |
| Identity and attribution | Use-case keys; no human inference | Stable human/service principals, local keys, manual department/team mapping, individual spend | Historical principal/team/department comparisons, distributions, budget exceptions only where effective limits exist |
| Adoption | Registered vs observed active use cases | Activity trends and distinct authenticated human DAU/WAU/MAU; service/unknown separate | New/returning/inactive humans; adoption rate only with explicit eligible population; spend per active user |
| Economics and value | Session/request cost and evidence | Comparable cost receipts, cache economics, retry/failure costs, accepted-task benchmarks and minimal outcome contract | Supported production accepted-task economics, quality/volume, matched optimization comparisons where qualified |
| Management UX | Existing CLI/Console, attention warnings | Both interfaces expose canonical projections and structured export, time/scope filters and drill-down | Same facts in management summary and export; no external reporting API requirement |

**Definition of done for observability:** one authoritative backend fact and typed projection per metric; same authorized scope, snapshot/as-of, filters, time zone/window, currency, aggregation, source and unknown semantics in CLI structured JSON and Operations Console. No independent frontend calculations, second analytics store or edition-specific metric engine. Reuse existing read models and evidence; add only bounded contracts suitable for future authorized API consumption (not a public SDK/API promise). Automated same-snapshot parity, isolation, migration, missing/duplicate/unpriced and historical identity tests are mandatory. Keep individual data minimized and scoped; spend is not productivity. Distinguish usage-price estimates, invoices, fixed subscriptions, measured/estimated hosting, hypothetical equivalent and unknown/off-path. No mixed currency totals, inferred outcomes, double counts or per-token ROI.

**Sequencing:** #583 baseline, #644 identity, #645 canonical spend/adoption/economics projections; existing #584/#598/#585 measurements feed projections and #647 supplies the matched host study. #646 is independently deliverable management reporting; #586/#648 are both committed v1.20 optimization targets, evidence-gated before implementation/publication. Failed evidence is a valid research outcome but requires explicit owner rescope of release acceptance. #587 implementation is parked; #585 research remains. No v1.18 expansion or external adoption gate. Detailed questions and proof are in #580/#581/#582 and implementation issues.

**Beyond v1.20:** #616 may deepen the same economic facts across selected independent harnesses, dynamic policy-valid model selection, observable context/tool categories and measured local inference/sandbox integrations. Do not defer core management spend/adoption to 2.0; select only demonstrated paths, with no universal telemetry or per-token business value. Out of scope: general FinOps/ERP/accounting/chargeback engine, arbitrary BI/tracing platform, subscription procurement, employee productivity surveillance, automatic ROI and off-path visibility claims. Prefer bounded structured exports and interoperability over building those platforms.

## Coding-agent optimization — approved 2026-12-04

- **v1.19 #647:** pin one supported coding host (Claude Code first); compare baseline with native cache controls, TokenEconomizer only, governed delegation only and both combined. Measure whole-session actual billed cost per independently accepted task, all worker/frontier attempts, cache classes, retries/rework, correctness, latency and safety. Distinguish subscription quota/marginal charges from hypothetical API-equivalent spend. No production optimizer or unapproved paid experiment.
- **v1.20 #586:** production-quality integration of Microsoft TokenEconomizer for one supported host, scoped default-off config, company policy, verified runtime activation, safe disable/rollback and published installation proof.
- **v1.20 #648:** bounded read-only bulk-file delegation to policy-approved cheaper or local workers, external harness owns orchestration, all routed worker calls use Talon, source and egress checks before dispatch, bounded results with source references, same accountable use case and correlated costs. No worker write tools, generic routing or arbitrary prompt mutation.
- Independent and combined modes require real host/security review, repeatable net benefit, correctness and negative tests; no double-counted savings, no off-path control claim. Both targets must pass or receive explicit owner rescope. Keep #646 independently deliverable and one primary execution outcome at a time.

## Canonical quickstart environments — approved 2026-12-05

[#659](https://github.com/dativo-io/talon/issues/659) records the binding product constraint and staged v1.25 completion target. Exactly two public quickstart templates are maintained:

- **Fleet Quickstart (#652):** normal gateway/registered use cases, protected installation keys, loopback synthetic provider and existing Console. Native invocation and published-image wrapper are delivery methods of the same implementation. Keep the fixed no-key baseline small; add capabilities as separate scenarios.
- **Docker Quickstart:** version-pinned Docker + OpenShell + Talon package for governed isolated execution, evolving the existing #482 showcase and a selected #528 real-harness compatibility slice. Complete the package and supported day-two experience by v1.25.

Quickstarts own installation, credentials, baseline, service lifecycle and diagnostics. Capability demonstrations own scenario inputs, policy deltas, prerequisites, external apps and expected results. Each new demonstrable OSS capability names one canonical base, reproducible steps and positive/negative acceptance proof. No independent framework/industry installation scaffold or third quickstart without explicit owner approval. Normal gateway/native initialization, gateway-only production Docker/systemd deployment, n8n workflow JSON, integration recipes, reusable policy fragments and internal test fixtures are not extra quickstarts. Preserve native runtime, production behavior, historical evidence and unique regression coverage; retire legacy modes and packs only after consumer, compatibility and migration review. Both templates are first-class versioned artifacts with secure defaults, compatibility, restart/cleanup/upgrade checks, published-artifact acceptance and one authoritative guide.

| Target | Migration / demonstration package |
|---|---|
| v1.18 | #652: Fleet retains optional v1.18/v1.19 allocation; no new committed workstream or publication gate. |
| v1.19 | [#661](https://github.com/dativo-io/talon/issues/661): Fleet-based gateway/minimal/fleet-ops, PII/economics scenarios; de-link duplicate Compose onboarding and nonfunctional observability; industry pack deprecation notice. Supporting only. |
| v1.20 | [#662](https://github.com/dativo-io/talon/issues/662): coding-agent/session and qualified optimization scenarios on Fleet; deprecate coding pack after parity. Supporting only. |
| v1.21 | [#663](https://github.com/dativo-io/talon/issues/663): OpenShell/real coding-harness preview, industry/generic policy and native scenario migration, legacy proxy deprecation. |
| v1.22 | [#664](https://github.com/dativo-io/talon/issues/664): Docker preview, Compose/showcase migration, preserve published proof. |
| v1.23 | [#665](https://github.com/dativo-io/talon/issues/665): qualified second harness/model recipe, framework primer migration and approved pack retirement. |
| v1.24 | [#666](https://github.com/dativo-io/talon/issues/666): combined business/action/compliance proofs, retire approved legacy proxy and redundant native initialization variations. |
| v1.25 | [#667](https://github.com/dativo-io/talon/issues/667): final two-template acceptance, documentation, release assurance; no bulk migration. |

Each slice migrates capabilities before retiring its duplicate installation surface, with consumer inventory, compatibility/deprecation notice, negative tests and preserved unique CI proof. Finish substantive migrations by v1.24; blockers require explicit individual rescope instead of silent carryover. v1.19/v1.20 slices are supporting work after committed outcomes, not additional publication gates.

**Content-first ecosystem acquisition (owner-approved):** n8n remains the primary acquisition experiment; coding-agent economics and governance is the complementary content-led adoption opportunity. Prefer a blog post, existing configuration recipe, policy fragment, upstream documentation or existing demo invocation to new engineering. One or two distribution assets per release are CCO/DevRel activities, not additional engineering deliverables or publication gates. Reuse existing tests, benchmark evidence and fixtures; add only unique missing mandatory coverage or a reproduced compatibility/security/activation blocker with the smallest reviewed fix. No plugin, GitHub App, dedicated dashboard, new installer, registry tooling or speculative integration for discovery alone. A scenario need not be a new executable package; keep useful internal fixtures and compatible aliases where cheaper than rewriting, with explicit exceptions to public retirement. Qualify one alternative harness and one local-model profile on existing interfaces, not an ecosystem certification matrix. Preserve approved core engineering, two canonical quickstarts, mandatory proof and third-party boundary truth.

The post-v1.20 sequence is a target plan, not automatic activation of parked work or a release date. Assign real release labels and approve concrete scope at pickup; preserve #579/#581/#582 and one-primary-outcome discipline. No sandbox engine, duplicate lifecycle API/UI, scheduler or generic plugin platform.

**Edition boundary:** external managed OTLP export and collector/Prometheus/Grafana deployment integration are Enterprise-owned (successor of OSS #475). OSS retains its existing instrumentation, local metrics, Operations Console, economics and signed evidence; external export failure must never weaken governance. The currently nonfunctional OSS observability stack must not be presented as a supported onboarding path. Track migration and removal in #659 without deleting shipped functionality.

## Engineering boundaries

- Preserve public [ADR-004](docs/contributor/adr/ADR-004-modular-control-plane-and-runtime-boundaries.md), one canonical policy/application kernel, the [object model](docs/reference/object-model.md) and explicit INTERCEPT/DELEGATE/COMPILE/VERIFY provenance. No parallel policy or state machine.
- Keep OSS standalone and supported defaults usable. Integrate external implementations through the smallest necessary documented interface, after a demonstrated need and conformance proof. No generic plugin platform or obligation to support arbitrary providers.
- Existing native context/memory and runtime remain supported within documented boundaries. External integrations do not imply blanket compatibility or new capabilities. No speculative memory, retrieval, semantic, workflow or observability engine development.
- Existing follow-up engineering issues include native parity #430/#432, lifecycle evidence #146, policy preview #459, protocol compatibility #469, management permissions #446 and conformance #435. These are not added to frozen release scope by this document. Parked work stays parked per [#116](https://github.com/dativo-io/talon/issues/116).
- Public implementation issues must specify concrete user problems, affected boundaries, scoped acceptance and negative tests; distinguish shipped from planned. No publication promise for unapproved work.

## Current execution

[#575](https://github.com/dativo-io/talon/issues/575) is the first active outcome: integrate and verify existing onboarding PRs before opening additional unrelated changes. [#579](https://github.com/dativo-io/talon/issues/579) retains all four frozen workstreams, including #590 within #577 and optional gated #578. Review existing PRs in dependency order; #606 is stacked on #592/#603. One primary outcome at a time; independent bounded maintenance only when review capacity exists. No further v1.18 scope expansion or weakening of acceptance. Release receipts distinguish built artifacts, tests and actual user outcomes; record observed onboarding/verification timings separately from targets and controlled fixtures.

## Post-v1.20 — select the next demonstrated user outcome

[#616](https://github.com/dativo-io/talon/issues/616) is a conditional v2.0 candidate, not an ordered feature commitment. Resolve the v1.20 evidence decision; negative or inconclusive optimization research is valid; #646 remains independently deliverable, but any failed committed target #586/#648 requires explicit owner rescope. After verified delivery, evaluate a second harness and bounded task profiles/isolated workers only under #616's existing selection gates. Continue 1.x if a major version is not justified. Select the smallest independently useful outcome and its real consumer, then establish required implementation/compatibility work. No new dates or automatic activation of intermediate releases; see the v1.25 target plan in #659.

### Target technical capabilities (2026-12-02)

The use case remains stable while selected external harnesses, inference providers and execution environments may change. The following are engineering direction and proof targets, not shipped capabilities, automatic issue activation or an unconditional v2.0 feature bundle. Choose the smallest demonstrated outcome through #616 and the canonical quickstart plan #659; preserve frozen v1.18 and amended v1.19/v1.20 acceptance.

| Target | Reference foundation | Minimum target proof, if selected |
|---|---|---|
| Independent harnesses | ADR-004, #435, #430/#432 | Same use case through two independent, version-pinned harnesses, same accountable identity, equivalent applicable governance and correlated evidence. No generic harness SDK or promise of migrating live runtime state. |
| Policy-constrained dynamic model selection | Existing provider governance, #583/#584/#598, evidence-gated #582 | Two hosted providers and one local model in a named workload; select by proven quality/cost/latency and capability within privacy, eligibility and budget constraints; recheck every attempt, no fallback around denial. No speculative optimizer. |
| External execution isolation | #482 OpenShell, #435 | One named supported sandbox profile; test applicable filesystem/process/network containment and governed egress, prohibited effects, required-hook failure and bypass scenarios. Sandbox owns containment; distinguish delegated decisions, runtime assertions and Talon prevention. |
| Central security, privacy and engineering governance | ADR-004, #430/#432/#435/#446 | Consistent effective policy, exact-action authorization, versioned configuration/generation, validation, safe activation/rollback and evidence across selected paths; preserve authority boundaries. |
| Token economics and task outcomes | #580, #583/#584/#598, #644/#645/#646 | Extend pre-2.0 management economics across selected harness/model/context/tool and measured infrastructure paths; correlate total attempt cost with independently accepted task outcomes using trustworthy sources; distinguish observed, estimated, unknown and off-path. No inferred per-token business value, hypothetical savings or unsupported completeness claims. |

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
| v1.19 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.19) | #581 measurements including #647 + #644/#645; #583 common baseline, coordinate #371 overlap |
| v1.20 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.20) | #582 #646 + committed #586/#648, evidence-gated delivery |
| v2.0 candidate | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av2.0) | #616 outcome-based selection |
| Maintenance | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Amaintenance) | Bounded non-feature queue; no numbered release promise |
| Parked | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Aparked) | Unscheduled; explicit approval to activate |

#265 is the overall index. Use live issue labels rather than static counts or duplicate inventories. Every open issue has exactly one release placement or parked, one priority and one status. `release:maintenance` is an explicit non-artifact allocation; before a runtime change, select the appropriate actual patch/release and verify acceptance. Existing mandatory security, correctness and publication gates still apply regardless of issue placement.

### Execution and maintenance

Status: `status:planned` tracker, `status:ready` authorized (claim only after dependencies met), `status:in-progress` active work, `status:review` integration/verification pending, `status:blocked` named blocker/next step, `status:gated` not authorized, `status:parked` unscheduled. Assign owner on claim; active issues link PRs and next step. Do not equate PR creation with completion. Distinguish planning links, actual prerequisites and acceptance dependencies. Use concise current instructions and GitHub edit history for superseded text; keep applicable technical acceptance. Stop new unrelated PRs if integration/review capacity is constrained.

Verified security/correctness risks are assessed promptly; reproducible defects blocking approved acceptance can be fixed within that boundary. Other demonstrated recurring maintenance may be allocated in one small independent stream with maintainer review, time-box and evidence; use patch release where justified, not a speculative feature release. #591 is a bounded CI-only maintenance candidate, not a v1.18 gate. No unauthorized runtime changes or safety exception. Parked work remains unscheduled absent approval. Review active status/blocked work weekly or when evidence changes; update durable docs only for changed decisions. GitHub tags/releases are verified artifacts, not planning placeholders.

## Contribute

See [CONTRIBUTING](CONTRIBUTING.md), [AGENTS](AGENTS.md) and [open issues](https://github.com/dativo-io/talon/issues). Propose a reproducible user problem and supported integration path; do not assume parked work or a new abstraction is approved. Report vulnerabilities via [SECURITY](SECURITY.md).
