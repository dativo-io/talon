# Roadmap & focus

Talon is an Apache-2.0, self-hosted control plane for company AI use cases. It applies shared company policy and use-case restrictions to model calls and consequential actions at supported boundaries, controls budget admission and provider failures, and records attributable operational evidence. The AI use case is the stable operating object. External runtimes own their own orchestration.

This is the public OSS engineering roadmap, not a feature announcement. See [README](README.md), [CHANGELOG](CHANGELOG.md), [releases](https://github.com/dativo-io/talon/releases), [LIMITATIONS](LIMITATIONS.md) and [control-plane boundaries](docs/reference/control-plane-boundaries.md) for shipped behavior and explicit limits. Issues describe work, not availability. The public [engineering tracker #265](https://github.com/dativo-io/talon/issues/265) and linked release trackers govern scope.

## Released foundation • v1.18

- [Published v1.18.0](https://github.com/dativo-io/talon/releases/tag/v1.18.0) extends the v1.17 pilot foundation with gateway onboarding, action investigation, cost/token visibility and bounded n8n qualification. Independent onboarding measurement is tracked separately in #670. Release acceptance stays with #579. The five example workflows in #672 are integration artifacts, not additional quickstarts.

- v1.17 first production pilot foundation: local use-case registration under shared policy, read-only Operations Console, exact-action HTTP and governed MCP dispatch, single-node backup/restore with recovery hold, and streaming response contract.
- Model governance: PII and egress checks on supported paths, budget admission (estimate-based, not an invoice ceiling), policy-valid retries/fallback, per-use-case attribution and signed evidence.
- Action governance: trusted catalog, argument-aware authorization, immutable operation binding, authenticated approval separate from dispatch, at-most-once Talon dispatch within the supported durable boundary; ambiguous outcomes remain unknown. Governed MCP uses the documented protocol and catalog.
- Evidence is tamper-evident and verifiable, not immutable or a guarantee of completeness or legal compliance. Off-path execution is not governed; delegated and observed facts are not Talon-enforced facts. See LIMITATIONS for protocol, recovery, identity and streaming boundaries.

## Release plan and authority

| Release | Authority | Engineering scope |
|---|---|---|
| v1.18 | [#579](https://github.com/dativo-io/talon/issues/579) | Frozen: [#575](https://github.com/dativo-io/talon/issues/575) connect two existing applications, [#576](https://github.com/dativo-io/talon/issues/576) repeatable n8n/HTTP action integration, [#577](https://github.com/dativo-io/talon/issues/577) investigate action failure/denial, [#580](https://github.com/dativo-io/talon/issues/580) instance and use-case cost/token visibility. [#578](https://github.com/dativo-io/talon/issues/578) remains optional and gated. |
| v1.18.1 | [#679](https://github.com/dativo-io/talon/issues/679) | Approved bounded maintenance: existing monetary presentation, pricing diagnostics, #672 n8n artifacts, applicable private security review; conditional presentation-only policy-status correction and optional #591 test hygiene. No publication authorization. |
| v1.19 | [#581](https://github.com/dativo-io/talon/issues/581) | Verify a model change, fallback and rollback across two use cases on Fleet ([#661](https://github.com/dativo-io/talon/issues/661)). Measure independent onboarding ([#670](https://github.com/dativo-io/talon/issues/670)), distinguish active policy from historical traffic (#674, #692) and verify cost and identity evidence (#583, #584, #644, #645). |
| v1.20 | [#582](https://github.com/dativo-io/talon/issues/582) | Primary outcome open. Qualify error and fallback diagnostics (#675, #676). Readiness checks (#466) and reporting (#646) are gated. No assigned optimizer or release date. |
| v1.21 | [#265](https://github.com/dativo-io/talon/issues/265) | Execution understanding: [#518](https://github.com/dativo-io/talon/issues/518) correlation, [#401](https://github.com/dativo-io/talon/issues/401) session semantics, bounded [#469](https://github.com/dativo-io/talon/issues/469) client qualification; preserve #663 staged migration. |
| v1.22 | [#265](https://github.com/dativo-io/talon/issues/265) | Fleet operations: [#478](https://github.com/dativo-io/talon/issues/478) record-class correctness, [#677](https://github.com/dativo-io/talon/issues/677) evidence-gated incident diagnosis/recovery; preserve #664 staged migration. |
| v1.23 target | [#659](https://github.com/dativo-io/talon/issues/659) | #665 staged framework migration; further reliability/efficiency work only if validated and explicitly scoped. |
| v1.24 target | [#659](https://github.com/dativo-io/talon/issues/659) | #666 staged business/action/compliance proofs and approved legacy retirement; repeatable deployment improvements only if validated and explicitly scoped. |
| v1.25 target | [#659](https://github.com/dativo-io/talon/issues/659) | #667 final two-template assurance, documentation and release proof; no bulk migration or major new functionality. |
| v2.0 candidate | [#616](https://github.com/dativo-io/talon/issues/616) | Conditional technical candidate only: supported defaults, proven provider replacement where selected, selected demonstrated integration, governance or compatibility improvements. No assigned date or guaranteed feature set. Continue 1.x if a major version is not justified. |

v1.18 acceptance remains as specified in #579: pinned self-hosted n8n profile, stock HTTP, bounded native OpenAI-compatible inference and queue safety, documented Cloud experiment (successful connectivity not a release gate); two n8n acceptance templates, local CLI/API review and existing read-only Console. Usability targets are hypotheses: <=5 min first governed request from prepared working installation, <=3 min second prepared use case, <=1 min investigation. Security and published-artifact verification are mandatory; customer activation is not a publication gate.

## Verify a model change • v1.19

[#265](https://github.com/dativo-io/talon/issues/265) D95 amends the earlier schedule. A workflow owner can choose a lower-priced approved model, check what happens if its provider fails and restore the old configuration. Talon applies policy only to routed calls. The application still selects the model.

| Deliverable | Why it matters | Review evidence |
| --- | --- | --- |
| [#670](https://github.com/dativo-io/talon/issues/670) independent onboarding | A prepared demonstration can hide an installation or diagnosis problem. | Run the original tasks on a published build with at least three unfamiliar engineers. Record the first and second use cases and denial diagnosis separately. Ask about model choice, failure and rollback afterwards. Human measurement is independent of release publication. |
| [#661](https://github.com/dativo-io/talon/issues/661) Fleet exercise | An allowed request alone cannot establish that the rule prevents unwanted dispatch. | Keep the seven-request no-key baseline. In an optional exercise show a changed rule, permitted recovery, zero calls to a prohibited fallback, a working second caller and verified rollback. Reuse the [n8n validation](docs/guides/n8n-templates.md#validation) and independent upstream counters. |
| [#674](https://github.com/dativo-io/talon/issues/674) and [#692](https://github.com/dativo-io/talon/issues/692) policy status | A signed decision about older traffic cannot establish which rule is loaded now. | Distinguish loaded, pending, rejected and unknown policy from last observed traffic and service health. Use one scoped projection in CLI and existing Console views. Keep broader layout and branding changes outside the release. |
| [#751](https://github.com/dativo-io/talon/issues/751), #714 and #715 correctness | An incorrect currency or ineffective setting can mislead an operator. | Check amount and unit against the recorded source. Preserve compatible warnings, historical evidence and explicit approval for breaking changes. |
| #583, #644, #645 and #584 release verification | Cost comparisons require comparable usage, attribution and cache accounting. | Reconcile source and published-artifact checks per issue. Preserve pricing provenance, all charged attempts, independent task acceptance, unknowns, isolation and same-snapshot parity. |

Compare the original model, the lower-priced configuration alone and that same choice with the policy applied. Hold inputs, independent acceptance criteria and cache conditions constant. Include failed attempts, retries, rework and latency. If no task is accepted, the comparison fails. Label missing information and estimates. Synthetic upstreams demonstrate behavior only. This exercise cannot qualify the full #598 study.

The full studies #598, #585 and #647 and the scanner comparison #651 are parked. #582 keeps the reporting decision independent. #586, #648, #662 and #693 have no assigned release. A reproduced blocker may justify the smallest reviewed correction under #581. Record a separate decision before changing scope or activating parked work.

## Bounded v1.18.1 maintenance • historical scope

[#679](https://github.com/dativo-io/talon/issues/679) records the bounded patch and its acceptance. The following requirements describe that patch only.

- Required: narrow monetary formatting correction from #645, distinguishing true zero from nonzero amounts with correct currency and unchanged structured values; narrow missing/invalid pricing catalogue diagnostic correction from #466, preserving existing fallback behavior; verify/package the five existing n8n workflow artifacts from #672, without new workflows or quickstarts.
- Complete applicable security/correctness assessment and disposition through [SECURITY.md](SECURITY.md)'s private process. Maintain supported defaults and preventive guarantees. No new detection engine, external scanner requirement or default change. Scanner research has separate placement. No sensitive findings, reproductions or private artifacts in public trackers.
- Conditional: #674 presentation-only policy-status correction using existing authoritative facts, preserving current activation proof and historical evidence. If identity/digest, activation semantics, state model or broader refactoring is required, defer explicitly to v1.19. Optional #591 test-only UTC fixture hygiene; return to maintenance if deferred.
- Required release readiness: exact candidate diff and SHA; targeted regression and negative proof; mandatory CI/security/release checks; supported native/OCI and n8n artifact qualification; upgrade/restart from v1.18.0 preserving vault, config, state and signed evidence; verified documentation and release receipt with explicit PASS/FAIL/NOT RUN and optional INCLUDE/DEFER dispositions. No waiver of safety or frozen acceptance. Publication requires implementation and verification complete and explicit owner release approval; no tag or release until then.

Reuse verified patch results. D95 and the linked trackers govern subsequent placements.

## Operational trust and execution understanding

The v1.18 five-use-case n8n qualification motivates bounded improvements to scanner qualification, decision explanations, financial presentation, policy activation status and correlation. It is not proof of independent adoption, faster operator diagnosis, production-scale capacity, exact billing or comprehensive PII coverage. Use release-pinned reproduction and existing public artifacts, not unqualified performance or effectiveness claims.

| Decision | Delivery and acceptance |
|---|---|
| D7/D8 — scanner responsibility | [#651](https://github.com/dativo-io/talon/issues/651), parked research. If selected, compare built-in, Presidio and Presidio + Newmean through existing scanner contract, including structured identifier formatting and contextual PERSON false positives. Talon owns policy, canonical mapping, transformation, fail-closed egress and evidence; specialist scanners own detection. Keep supported standalone default, assess material correctness defects promptly; no dedicated detection engine, mandatory dependency, default change or automatic #617 activation. |
| D9 — operational correctness | #645 owns monetary presentation (positive values never shown as zero, explicit currency/unknown/unpriced, legacy JSON compatibility); #583 owns matched real-provider reconciliation; #581 records residual validation of competing reservations from closed #371. The original signed receipt project remains out of scope. #674 qualifies/fixes active vs historical policy verification and health; preserve exact provenance and signatures. |
| D10 as amended by D95 | Keep independent, combined, host, security and artifact gates for any later optimization. The full studies and implementation targets are parked. Reactivation requires an explicit owner decision. |
| D11 — actionable decisions | v1.20 #675 qualifies existing provider-compatible errors and safe references; #676 qualifies existing skipped-fallback evidence and smallest production/projection gap; #466 gated pricing/credential diagnostics. Distinguish intentional enforcement, provider failure and client retries. No new routing/retry engine. |
| D12 — v1.21 execution understanding | #518/#401/#469: qualify existing request/session/workflow metadata on pinned clients first, then extend only needed gaps. Show exact concurrent execution-to-decision/attempt investigation where supported; caller assertions are not authenticated identity or workflow outcome proof. Keep historical evidence, compatibility, scope isolation and shared projections. |
| D13 — v1.22 fleet operations | #478 correct record-class counters; #677 blind operator tasks first, then smallest justified improvements to attention, diagnosis and recovery verification. Separate expected policy enforcement, recovered and unrecovered failures, current vs historical facts and unknowns. Read-only existing Console/CLI; no separate dashboard or automated remediation. |
| D14 — independent onboarding | #670 P1 ready now: measure first/second use-case activation and denial diagnosis with unfamiliar engineers on published artifacts; record friction and limitations. Reuse #672 five examples as optional scenarios under #661, with two formal n8n acceptance templates unchanged. Independent user activation is not a publication gate. |
| D15 — canonical environments | Preserve #659/#661–#667, staged migration/pickup and retirement guardrails. No third quickstart, duplicated installation or automatic unpark. |

Keep one primary outcome and one bounded maintenance stream. Address verified correctness defects promptly. Qualify existing behavior before adding functionality. Preserve support and migration checks. Conditional work requires a recorded decision and a release placement.

## AI economics and adoption

The table distinguishes existing and planned evidence from reporting options awaiting selection. The accountable object remains the AI use case; initiating human/service principal is a distinct authenticated identity. OSS supplies locally managed stable principals, individual Talon-issued keys bound to the principal and authorized use case, manually maintained department/team metadata and scoped reporting. Corporate identity/directory integrations are not required for OSS. Shared/legacy keys remain use-case-only unless a trusted principal is proven. Rotation, revocation, transfers and retired use cases preserve historical attribution; unknown/unallocated is explicit.

| Capability | v1.18 foundation | v1.19 verification | Conditional reporting under #646 |
|---|---|---|---|
| Spend and budgets | Recorded instance/use-case/provider/model totals, effective caps and threshold warnings | Historical trends, prior-period comparison, volume/model/rate/cache drivers | Labeled month-end run-rate, planning allocation vs actual, management exceptions |
| Identity and attribution | Use-case keys; no human inference | Stable human/service principals, local keys, manual department/team mapping, individual spend | Historical principal/team/department comparisons, distributions, budget exceptions only where effective limits exist |
| Adoption | Registered vs observed active use cases | Activity trends and distinct authenticated human DAU/WAU/MAU; service/unknown separate | New/returning/inactive humans; adoption rate only with explicit eligible population; spend per active user |
| Economics and value | Session/request cost and evidence | Comparable cost receipts, cache economics, retry/failure costs, request and caller-defined session economics with attribution coverage, external acceptance on matched fixtures | External joins of session receipts with independently established outcomes for two reference workflows, quality/volume, matched optimization comparisons where qualified |
| Management UX | Existing CLI/Console, attention warnings | Both interfaces expose canonical projections and structured export, time/scope filters and drill-down | Same facts in management summary and export; no external reporting API requirement |

**Business outcomes (D43–D55).** A session groups related AI operations for cost attribution, governance and execution investigation; applications can supply their own execution identifier, and request-level economics need none. Business outcomes are defined and evaluated outside Talon. Community exposes execution economics for external analysis; native production business-outcome reporting belongs exclusively to Enterprise ([edition boundary](docs/explanation/oss-enterprise-boundary.md#execution-economics-and-business-outcomes)).

**Definition of done for observability:** one authoritative backend fact and typed projection per metric; same authorized scope, snapshot/as-of, filters, time zone/window, currency, aggregation, source and unknown semantics in CLI structured JSON and Operations Console. No independent frontend calculations, second analytics store or edition-specific metric engine. Reuse existing read models and evidence; add only bounded contracts suitable for future authorized API consumption (not a public SDK/API promise). Automated same-snapshot parity, isolation, migration, missing/duplicate/unpriced and historical identity tests are mandatory. Keep individual data minimized and scoped; spend is not productivity. Distinguish usage-price estimates, invoices, fixed subscriptions, measured/estimated hosting, hypothetical equivalent and unknown/off-path. No mixed currency totals, inferred outcomes, double counts or per-token ROI.

Use #583 receipts, #644 attribution and #645 projections as the foundation. #584 qualifies cache usage and pricing. #646 requires a concrete reporting gap, an approved scope and verified foundation artifacts. The two reference joins under D55 remain external. #585 and #587 require separate decisions.

**Beyond v1.20:** #616 may deepen the same economic facts across selected independent harnesses, dynamic policy-valid model selection, observable context/tool categories and measured local inference/sandbox integrations. Select only demonstrated paths, with no universal telemetry or per-token business value. Out of scope: general FinOps/ERP/accounting/chargeback engine, arbitrary BI/tracing platform, subscription procurement, employee productivity surveillance, automatic ROI and off-path visibility claims. Prefer bounded structured exports and interoperability over building those platforms.

## Coding-agent optimization • parked

- [#647](https://github.com/dativo-io/talon/issues/647) — pin one supported coding host (Claude Code first); compare baseline with native cache controls, TokenEconomizer only, governed delegation only and both combined. Measure whole-session actual billed cost per independently accepted task, all worker/frontier attempts, cache classes, retries/rework, correctness, latency and safety. Distinguish subscription quota/marginal charges from hypothetical API-equivalent spend. No production optimizer or unapproved paid experiment.
- [#586](https://github.com/dativo-io/talon/issues/586) — production-quality integration of Microsoft TokenEconomizer for one supported host, scoped default-off config, company policy, verified runtime activation, safe disable/rollback and published installation proof.
- [#648](https://github.com/dativo-io/talon/issues/648) — bounded read-only bulk-file delegation to policy-approved cheaper or local workers, external harness owns orchestration, all routed worker calls use Talon, source and egress checks before dispatch, bounded results with source references, same accountable use case and correlated costs. No worker write tools, generic routing or arbitrary prompt mutation.
- Preserve independent and combined qualification, a real host, security review, repeatable net benefit, correctness checks and negative cases. A favorable study alone does not activate either integration. No double-counting or off-path enforcement claim.

## Canonical quickstart environments — approved 2026-12-05

[#659](https://github.com/dativo-io/talon/issues/659) records the binding product constraint and staged v1.25 completion target. Exactly two public quickstart templates are maintained:

- **Fleet Quickstart (#652):** normal gateway/registered use cases, protected installation keys, loopback synthetic provider and existing Console. Native invocation and published-image wrapper are delivery methods of the same implementation. Keep the fixed no-key baseline small; add capabilities as separate scenarios.
- **Docker Quickstart:** version-pinned Docker + OpenShell + Talon package for governed isolated execution, evolving the existing #482 showcase and a selected #528 real-harness compatibility slice. Complete the package and supported day-two experience by v1.25.

Quickstarts own installation, credentials, baseline, service lifecycle and diagnostics. Capability demonstrations own scenario inputs, policy deltas, prerequisites, external apps and expected results. Each new demonstrable OSS capability names one canonical base, reproducible steps and positive/negative acceptance proof. No independent framework/industry installation scaffold or third quickstart without explicit owner approval. Normal gateway/native initialization, gateway-only production Docker/systemd deployment, n8n workflow JSON, integration recipes, reusable policy fragments and internal test fixtures are not extra quickstarts. Preserve native runtime, production behavior, historical evidence and unique regression coverage; retire legacy modes and packs only after consumer, compatibility and migration review. Both templates are first-class versioned artifacts with secure defaults, compatibility, restart/cleanup/upgrade checks, published-artifact acceptance and one authoritative guide.

| Target | Migration / demonstration package |
|---|---|
| v1.18 | #652: Fleet retains optional v1.18/v1.19 allocation; no new committed workstream or publication gate. |
| v1.19 | [#661](https://github.com/dativo-io/talon/issues/661) owns the Fleet exercise above. Supporting migration covers gateway and fleet operations, PII and economics, duplicate links and the industry pack deprecation review. Preserve existing behavior and unique tests. |
| Parked | [#662](https://github.com/dativo-io/talon/issues/662) collects coding-agent and session scenarios and any qualified optimization examples. Defer coding pack deprecation until a verified replacement exists. |
| v1.21 | [#663](https://github.com/dativo-io/talon/issues/663): OpenShell/real coding-harness preview, industry/generic policy and native scenario migration, legacy proxy deprecation. |
| v1.22 | [#664](https://github.com/dativo-io/talon/issues/664): Docker preview, Compose/showcase migration, preserve published proof. |
| v1.23 | [#665](https://github.com/dativo-io/talon/issues/665): qualified second harness/model recipe, framework primer migration and approved pack retirement. Coding pack removal additionally requires #662 parity. |
| v1.24 | [#666](https://github.com/dativo-io/talon/issues/666): combined business/action/compliance proofs, retire approved legacy proxy and redundant native initialization variations. |
| v1.25 | [#667](https://github.com/dativo-io/talon/issues/667): final two-template acceptance, documentation, release assurance; no bulk migration. |

Each slice migrates capabilities before retiring its duplicate installation surface, with consumer inventory, compatibility and deprecation notice, negative tests and preserved unique CI proof. Target substantive migrations by v1.24. If a replacement is deferred, hold the affected removal and record the unresolved dependency.

Use an existing guide, configuration snippet, policy fragment or test invocation when it proves the scenario. Reuse existing fixtures and develop only missing unique coverage or the smallest fix to a demonstrated compatibility, safety or activation problem. Preserve useful internal fixtures and compatible aliases where needed. No extra installer, dashboard or general-purpose integration framework.

The quickstart post-v1.20 sequence remains a staged target plan, not automatic activation of parked work or a release date. D12/D13 activate only the named primary v1.21/v1.22 product workstreams; #663–#667 retain scoped pickup and retirement approval. Assign real release labels and approve concrete migration scope at pickup; preserve #579/#581/#582 and one-primary-outcome discipline. No sandbox engine, duplicate lifecycle API/UI, scheduler or generic plugin platform.

**Edition boundary:** external managed OTLP export and collector/Prometheus/Grafana deployment integration are Enterprise-owned (successor of OSS #475). OSS retains its existing instrumentation, local metrics, Operations Console, economics and signed evidence; external export failure must never weaken governance. The currently nonfunctional OSS observability stack must not be presented as a supported onboarding path. Track migration and removal in #659 without deleting shipped functionality.

## Engineering boundaries

- Preserve public [ADR-004](docs/contributor/adr/ADR-004-modular-control-plane-and-runtime-boundaries.md), one canonical policy/application kernel, the [object model](docs/reference/object-model.md) and explicit INTERCEPT/DELEGATE/COMPILE/VERIFY provenance. No parallel policy or state machine.
- Keep OSS standalone and supported defaults usable. Integrate external implementations through the smallest necessary documented interface, after a demonstrated need and conformance proof. No generic plugin platform or obligation to support arbitrary providers.
- Existing native context/memory and runtime remain supported within documented boundaries. External integrations do not imply blanket compatibility or new capabilities. No speculative memory, retrieval, semantic, workflow or observability engine development.
- Existing follow-up engineering issues include native parity #430/#432, lifecycle evidence #146, policy preview #459, protocol compatibility #469, management permissions #446 and conformance #435. Except the bounded v1.21 #469 qualification approved above, these are not activated by this document; none expands frozen v1.18 scope. Parked work stays parked per [#116](https://github.com/dativo-io/talon/issues/116).
- Public implementation issues must specify concrete user problems, affected boundaries, scoped acceptance and negative tests; distinguish shipped from planned. No publication promise for unapproved work.

## Current execution

Start #670 on a published release. Use #661 for the primary exercise and #674 for status correctness. Keep the #579 and #679 release records intact. Follow #581 for technical and published-artifact acceptance. A source change, a verified release and a measured human result are separate observations.

## Post-v1.20 — execution understanding, fleet operations and conditional candidates

[#616](https://github.com/dativo-io/talon/issues/616) is a conditional v2.0 candidate. Follow the v1.21 and v1.22 outcomes above under their existing approvals. Resolve #582 before selecting a major milestone. Parked optimizations remain independent of that decision. Choose the smallest independently useful outcome and the consumer that needs it. Continue 1.x if a major version is unjustified. See #659 for packaging targets.

### Target technical capabilities (2026-12-02)

The use case remains stable while selected external harnesses, inference providers and execution environments may change. The following are engineering direction and proof targets, not shipped capabilities, automatic issue activation or an unconditional v2.0 feature bundle. Choose the smallest demonstrated outcome through #616 and the canonical quickstart plan #659; preserve frozen v1.18 and amended v1.19/v1.20 acceptance.

| Target | Reference foundation | Minimum target proof, if selected |
|---|---|---|
| Independent harnesses | ADR-004, #435, #430/#432 | Same use case through two independent, version-pinned harnesses, same accountable identity, equivalent applicable governance and correlated evidence. No generic harness SDK or promise of migrating live runtime state. |
| Policy-constrained dynamic model selection | Existing provider governance, #583/#584/#598, conditional #616 selection | Two hosted providers and one local model in a named workload; select by proven quality/cost/latency and capability within privacy, eligibility and budget constraints; recheck every attempt, no fallback around denial. No speculative optimizer. |
| External execution isolation | #482 OpenShell, #435 | One named supported sandbox profile; test applicable filesystem/process/network containment and governed egress, prohibited effects, required-hook failure and bypass scenarios. Sandbox owns containment; distinguish delegated decisions, runtime assertions and Talon prevention. |
| Central security, privacy and engineering governance | ADR-004, #430/#432/#435/#446 | Consistent effective policy, exact-action authorization, versioned configuration/generation, validation, safe activation/rollback and evidence across selected paths; preserve authority boundaries. |
| Token economics and task outcomes | #580, #583/#584/#598, #644/#645/#646 | Extend verified economics across selected harness/model/context/tool and measured infrastructure paths; correlate total attempt cost with independently accepted task outcomes evaluated outside Talon; distinguish observed, estimated, unknown and off-path. No inferred per-token business value, hypothetical savings or unsupported completeness claims. |

Common acceptance: standalone install, no governance regression, positive/negative/failure tests, explicit provenance, documented compatibility and migration. These proofs are targets for the capability when selected; #616 must record selection/defer decisions and justify any major version. Governed context and scoped memory remain optional complementary candidates with source authorization and provenance; do not make harness portability depend on them.

### Existing candidate work

| Candidate | Issues | Activation evidence |
|---|---|---|
| Replaceable infrastructure | #617 | Named actual replacement problem and alternate provider; minimal consumer contract, default parity and real conformance. |
| Governed context read | #618 | Concrete application/source and permission model; confirm current capability availability and approved public scope first. Reuse existing integration; can itself prove provider seam. |
| Scoped external memory read | #619 | Independent demonstrated need and source authorization; optional, no mandatory dependency on context if not applicable. |
| Governance consistency | #430 #432 #435 | Demonstrated discrepancy or required supported-path proof; smallest native/runtime slice. |
| Trust and compatibility | #446 #373 #467; #469 broader scope | Actual authorization, evidence, client or migration requirement; bounded #469 qualification is v1.21, broader work remains gated; preserve mandatory release checks. |

Do not build a generic provider layer before the concrete vertical slice. Application composition (bounded first-party Go constructor/lifecycle), provider replacement (specific typed consumer contract), external integration (documented protocol/adapter) and runtime governance (actual enforcement boundary) are distinct. No speculative SDK, dynamic plugins, parallel policy or new specialist memory/search/semantic/workflow engine. Existing supported defaults remain functional; only selected provider substitutions require actual replacement conformance. Verify source ACLs, credentials/audience, scope isolation, revocation/freshness, minimization, provenance and safe failure where applicable. Maintain existing governance guarantees, standalone install and tested compatibility/migration; publish only verified capabilities. A major version requires justified compatibility rationale. No external adoption prerequisite for OSS publication.

## Live issue and release views

| Placement | Live view | Authority |
|---|---|---|
| v1.18 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.18) | #579 frozen |
| v1.18.1 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.18.1) | #679 bounded maintenance; #591 optional |
| v1.19 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.19) | #581 governs #661, #670, #674, #692, cost and warning checks, artifact verification and residual #371 validation |
| v1.20 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.20) | #582 outcome open, #675 and #676 planned, #466 and #646 gated |
| v1.21 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.21) | #265: #518/#401 primary, #469 supporting |
| v1.22 | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.22) | #265: #478 and gated #677 |
| v2.0 candidate | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av2.0) | #616 outcome-based selection |
| Maintenance | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Amaintenance) | Bounded non-feature queue; no numbered release promise |
| Parked | [Issues](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Aparked) | Unscheduled; explicit approval to activate |

#265 is the overall index. Use live issue labels rather than static counts or duplicate inventories. Every open issue has exactly one release placement or parked, one priority and one status. `release:maintenance` is an explicit non-artifact allocation; before a runtime change, select the appropriate actual patch/release and verify acceptance. Existing mandatory security, correctness and publication gates still apply regardless of issue placement.

### Execution and maintenance

Use `status:planned` for planning, `status:ready` for authorized work with prerequisites, `status:in-progress` for active work, `status:supporting` for bounded support, `status:release-audit` for remaining artifact verification, `status:gated` for conditional work and `status:parked` for unscheduled work. Assign an owner on claim and link PRs and blockers. Preserve applicable technical acceptance. Stop new unrelated PRs if review capacity is constrained.

Verified security/correctness risks are assessed promptly; reproducible defects blocking approved acceptance can be fixed within that boundary. Other demonstrated recurring maintenance may be allocated in one small independent stream with maintainer review, time-box and evidence; use patch release where justified, not a speculative feature release. No unauthorized runtime changes or safety exception. Parked work remains unscheduled absent approval. Review active status/blocked work weekly or when evidence changes; update durable docs only for changed decisions. GitHub tags/releases are verified artifacts, not planning placeholders.

## Contribute

See [CONTRIBUTING](CONTRIBUTING.md), [AGENTS](AGENTS.md) and [open issues](https://github.com/dativo-io/talon/issues). Propose a reproducible user problem and supported integration path; do not assume parked work or a new abstraction is approved. Report vulnerabilities via [SECURITY](SECURITY.md).
