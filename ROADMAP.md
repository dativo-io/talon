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

| v2.0 candidate | [#616](https://github.com/dativo-io/talon/issues/616) | Post-v1.20 technical candidate only: supported defaults, one proven replaceable provider, selected governed context/memory and conformance improvements. No assigned date or guaranteed feature set. Continue 1.x if a major version is not justified. |

v1.18 acceptance remains as specified in #579: pinned self-hosted n8n profile, stock HTTP, bounded native OpenAI-compatible inference and queue safety, documented Cloud experiment (successful connectivity not a release gate); two n8n acceptance templates, local CLI/API review and existing read-only Console. Usability targets are hypotheses: <=5 min first governed request from prepared working installation, <=3 min second prepared use case, <=1 min investigation. Security and published-artifact verification are mandatory; customer activation is not a publication gate.

## Engineering boundaries

- Preserve public [ADR-004](docs/contributor/adr/ADR-004-modular-control-plane-and-runtime-boundaries.md), one canonical policy/application kernel, the [object model](docs/reference/object-model.md) and explicit INTERCEPT/DELEGATE/COMPILE/VERIFY provenance. No parallel policy or state machine.
- Keep OSS standalone and supported defaults usable. Integrate external implementations through the smallest necessary documented interface, after a demonstrated need and conformance proof. No generic plugin platform or obligation to support arbitrary providers.
- Existing native context/memory and runtime remain supported within documented boundaries. External integrations do not imply blanket compatibility or new capabilities. No speculative memory, retrieval, semantic, workflow or observability engine development.
- Existing follow-up engineering issues include native parity #430/#432, lifecycle evidence #146, policy preview #459, protocol compatibility #469, generic OTLP #475, management permissions #446 and conformance #435. These are not added to frozen release scope by this document. Parked work stays parked per [#116](https://github.com/dativo-io/talon/issues/116).
- Public implementation issues must specify concrete user problems, affected boundaries, scoped acceptance and negative tests; distinguish shipped from planned. No publication promise for unapproved work.

## Post-v1.20 engineering plan — v2.0 candidate

The following is a conditional, independently actionable OSS engineering plan, not an announcement of shipped capabilities. The exact release scope and compatibility implications must be approved before implementation; v1.18–v1.20 remain unchanged. No intermediate release numbers or dates are reserved. [#616](https://github.com/dativo-io/talon/issues/616) owns the candidate selection and release gate.

| Sequence | Issue | Smallest supported outcome | Activation / boundary |
|---|---|---|---|
| A — Composable foundation | [#617](https://github.com/dativo-io/talon/issues/617) | One existing infrastructure implementation can be replaced by a real alternative through a minimal consumer-owned contract. Bundled defaults still work standalone. | Named independent OSS use case, actual alternative, demonstrated gap and common conformance; no speculative public kernel extraction. |
| B — Governed external context | [#618](https://github.com/dativo-io/talon/issues/618) | One existing external application reads one authorized versioned resource from an authoritative source; source permissions, classification and evidence retained. | Select actual source and trust model; reuse A's contract if same vertical slice. No catalog, new data store, retrieval engine or implicit entitlement change. |
| C — External memory interoperability | [#619](https://github.com/dativo-io/talon/issues/619) | Optional scoped read-only external memory integration; preserve native memory behavior and no policy elevation. | Independent demonstrated need, after context/provider proof as applicable. Shared mutations, autonomous learning and specialist engine out of scope. May defer. |
| D — Governance consistency | [#430](https://github.com/dativo-io/talon/issues/430), [#432](https://github.com/dativo-io/talon/issues/432), [#435](https://github.com/dativo-io/talon/issues/435) | Selected native action/model and supported runtime conformance slices. | Select the applicable path and smallest fixture. No blanket all-runtime parity claims or compulsory full parity program. |
| D — Trust and compatibility | [#446](https://github.com/dativo-io/talon/issues/446), [#373](https://github.com/dativo-io/talon/issues/373), [#469](https://github.com/dativo-io/talon/issues/469), [#467](https://github.com/dativo-io/talon/issues/467) | Selected explicit management authorization, bounded evidence verifier, pinned client smoke and state/config/evidence upgrade proof. | Applicable gaps and exact versions selected during release review; existing mandatory checks remain independent. |

Provider contract discipline: start with a concrete alternative, prove the smallest integration and then extract only what is required. Keep interfaces internal unless an actual supported consumer establishes a need for a bounded exported contract. External HTTP/MCP/other documented protocols are distinct from first-party Go composition. No generic SDK, dynamic executable plugin or universal provider registry. Record actual supported operations, source authority, authentication/attribution, failure semantics, conformance and limitations.

### Candidate release acceptance

- One canonical governance implementation; preserve all existing supported policy, model, action, data, budget, reliability, local review and signed-evidence semantics.
- Independently usable default installation; at least one actual replacement provider with common positive, negative and failure-path conformance. No new required external service.
- Any selected context or memory read path proves scope isolation, source permissions, credential audience, revocation/freshness, minimization, provenance and safe provider failure. Required checks do not silently fail open.
- Real released-artifact checks, documented supported clients/versions and compatibility, migration/recovery and rollback where supported. Explicit PASS/FAIL/NOT RUN for untested paths. Existing mandatory release/security checks unchanged.
- Maintainer documents selected scope, deferred candidates and why a major version is justified. If not justified, continue 1.x. No automatic release on passing a planning checklist and no commercial acceptance dependency.

## Complete open issue allocation (2026-11-30)

Exactly one delivery placement per open issue: release label or `parked`. The placement identifies approved scope or conditional planning, never availability. Each issue's current delivery contract gives outcome, dependencies/activation, acceptance and status. Retained detailed technical requirements remain binding. [#265](https://github.com/dativo-io/talon/issues/265) is the overall index, currently placed with v1.18; each release tracker owns its specific scope.

| Placement | Open issues | Scope |
|---|---|---|
| `release:v1.18` | #265 #579 #575 #576 #577 #580 #578 #590 | 8; #579 owns the four frozen workstreams, #590 is part of #577; #578 optional and gated. |
| `release:v1.19` | #581 #583 #584 #585 #598 | 5; four measurement workstreams after v1.18 baseline. |
| `release:v1.20` | #582 #586 #587 | 3; evidence-gated optimization, at most two activated candidates. |
| `release:v2.0` | #616 #617 #618 #619 #430 #432 #435 #446 #373 #469 #467 | 11; all gated candidate work; select smallest useful scope, explicitly defer others. |
| `parked` | 30 issues | Unscheduled; see thematic index below. |

Live views: [v1.18](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.18), [v1.19](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.19), [v1.20](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av1.20), [v2.0 candidate](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Arelease%3Av2.0), [parked](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Aparked). Counts at triage: 57 open, 27 release-allocated (including gated candidates), 30 parked. Closed issues remain historical; published releases and CHANGELOG describe shipped functionality.

### Parked engineering backlog (not release scope)

| Theme | Existing issues | Revisit when |
|---|---|---|
| Governance, policy and evidence | #517 native failure disable; #478 record-class projections; #459 policy preview; #423 toggle classification; #401 session semantics; #383 lifecycle events; #371 signed cost receipt; #312 redaction preview; #301 secret deletion | Concrete correctness or operator problem; compatible smallest slice; explicit release assignment. |
| Runtime and action ecosystem | #570 advanced action authorization; #528 OpenShell/Claude Code; #514 deferred tool search; #498 OpenClaw; #487 MCP catalog drift; #455 Pi; #451 Hermes; #448 MCP Tasks/MRTR | Named supported client and version, actual enforcement/compatibility gap and reproducible test. No speculative adapter portfolio. |
| Operations and usability | #591 deterministic CI clock; #518 structured logs; #475 generic OTLP; #466 doctor; #314 catalog startup; #315 directory examples | Reproducible user/CI need; no duplicate metrics, projections or release workstream. |
| Installation and distribution | #496 Docker Hub; #470 Homebrew; #468 minimal Helm; #464 OCI hardening | Verified artifact and target installation path; preserve existing release obligations independently. |
| Additional integration surfaces | #520 artifact provenance; #513 external Agent Skills assignments; #474 workload credential federation | Named source/consumer and credential/trust proof; no general registry or identity platform. |

Parking is a scheduling decision, not a cancellation of documented requirements or a removal of existing functionality. Existing mandatory security, correctness and publication gates still apply. A reproducible blocker to approved acceptance can be escalated for explicit reclassification; do not activate unrelated backlog work by implication.

### Issue and release lifecycle

Status labels: `status:planned` for current release/index trackers; `status:ready` for scoped work eligible after dependencies and sequencing; `status:gated` for conditional candidates; `status:parked` for unscheduled work. Preserve one priority and area labels. Ready is not permission to change frozen acceptance. Before activating gated or parked work, record concrete need, smallest scope, exact target versions, dependencies, relevant positive/negative tests and owner approval; update the issue, label and release tracker together. Keep the overall index and this roadmap aligned.

GitHub release objects/tags are actual built artifacts, not planning placeholders. Use release-labeled issues for future plans. Create an RC or stable release only after its existing verification process; record exact tag, artifact evidence and release notes. Do not equate release allocation with publication.

## Contribute

See [CONTRIBUTING](CONTRIBUTING.md), [AGENTS](AGENTS.md) and [open issues](https://github.com/dativo-io/talon/issues). Propose a reproducible user problem and supported integration path; do not assume parked work or a new abstraction is approved. Report vulnerabilities via [SECURITY](SECURITY.md).
