# Talon object model

This page defines the canonical objects Talon uses to operate AI use cases and the boundaries between their lifecycles. It is the vocabulary contract for the CLI, APIs, documentation, shared projections and the active approval/action roadmap.

Talon deliberately keeps these objects separate. A session is not a generic workflow state machine, an approval is not an execution attempt, and evidence is not mutable operational state.

## Relationship overview

```text
organization baseline
        |
        v
agent / AI use case
        |
        +--> sessions: correlation, cost and activity timeline
                |
                +--> native runs: Talon-owned executable lifecycle
                |
                +--> logical operations: exact governed side effects
                         |
                         +--> approvals: authorization decisions
                         |
                         +--> execution attempts: transport/business attempts

Every decision and observed/asserted result can append signed evidence.
```

Not every session has a native run. An external system such as n8n may manage the session and own the workflow lifecycle while using Talon for model governance, action authorization, operation tracking and evidence.

## Agent / AI use case

An **AI use case** is the public product term. An **agent** is the corresponding Talon configuration and CLI object.

One `agent.talon.yaml` represents one operated AI use case and provides:

- Talon traffic identity;
- one explicit policy override over the organization baseline;
- budgets and provider/model constraints;
- a trusted action catalog;
- declared operating metadata and accountable contacts;
- the parent identity for sessions, runs, operations and evidence.

The agent is not an executing process instance. Runtime activity appears in sessions, runs and operations.

## Session

> **Released behavior (v1.17.0).** The session store exposes `status` values `active`, `pending_approval`, `executing`, `completed`, `failed`, `timed_out` and source values `talon`, `client_asserted`, `vendor_asserted`. The stored external identity is scoped to the authenticated use case and tenant. There is no `managed_by` field in this release. See [manual session inspection](../tutorials/manual-governed-session.md) and [control-plane boundaries](control-plane-boundaries.md).
>
> **Target design only.** The following session status, manager and transition descriptions are the proposed #401 contract, not a client API contract for the released store. Do not implement clients against `open` or `managed_by` yet. [Track #401](https://github.com/dativo-io/talon/issues/401).

A **session** groups related AI operations for cost attribution, governance and execution investigation. Applications can supply their own execution identifier. Talon provides request-level economics without session identifiers; identified sessions enable session-level economics and applicable budget controls. A request without one carries a synthetic request-only ID in evidence (`session_source: synthetic`), which is an evidence reference, not a session. A session supports:

- request and action timelines;
- cost and token rollups;
- retries, fallbacks, denials and policy-intervention summaries;
- links to native runs, logical operations, approvals and evidence;
- operator attention projections.

A session is not a universal workflow lifecycle and not a business task. Session identity does not establish authorization, idempotency or business acceptance, and Talon never infers sessions or business outcomes heuristically ([session and request economics](financial-semantics.md#session-and-request-economics)).

### Session status

The canonical field is named `status`. There is no separate `session.state` field.

Under the target design, a session has exactly two statuses:

```text
open | completed
```

| Status | Meaning |
|---|---|
| `open` | Talon has observed the session and no explicit completion has been recorded. This does not prove that the managing runtime or workflow is currently executing. |
| `completed` | The runtime or orchestrator named by `managed_by` explicitly declared that no more activity is expected for this session. This says nothing about success, failure or approval outcome. |

The only transition is:

```text
open -> completed
completed -> completed
```

Completion is explicit, terminal and idempotent. Talon does not infer completion from inactivity. A completed external session ID cannot be reopened or reused for a new lifecycle; the caller must provide a new session ID.

### Session identity source

`source` records only how Talon obtained the session identity:

```text
talon | client_asserted | vendor_asserted
```

`source` is provenance. It is not a lifecycle-manager or ownership field and must not be used to derive or expose a second owner concept.

### Session manager

`managed_by` is the single session field naming the runtime or orchestrator responsible for the broader lifecycle, including declaring completion. Examples:

```text
talon | n8n | claude-code | codex | custom-client | unknown
```

Population rules:

- native Talon uses `talon`;
- official adapters use a normalized name such as `n8n`;
- recognized vendor integrations use their normalized adapter name;
- generic gateway clients reuse `X-Talon-Client`;
- the first non-empty manager value wins for the stored session;
- later conflicting claims do not silently rewrite the session manager;
- request-level conflicting claims may still appear in evidence;
- missing attribution is presented as `unknown`.

Do not add, persist or derive a separate `lifecycle_owner` field. `managed_by` is sufficient for both native and external sessions.

`managed_by` is attribution only. It does not authenticate the caller, authorize an approver, grant administrative rights or change policy.

### Session attention and failures

A session may require attention while its status remains `open`.

Examples of session-linked attention facts include:

- pending Plan Review or action approvals;
- an unresolved logical operation;
- an unknown downstream outcome requiring reconciliation;
- an unrecovered final provider/request failure.

These are shared projections over canonical run, approval, operation and evidence records. They are not additional session statuses and do not require a generic conditions store.

Provider/request failures are divided into:

- **recovered failures** — a retry or policy-valid fallback later succeeded;
- **unrecovered failures** — all configured retries/fallbacks were exhausted and the final request failed.

Recovered failures remain visible but do not trigger the fleet failure signal. Unrecovered final failures contribute to the evidence-derived `sessions_with_recent_failures` metric.

Policy denials, budget denials, approval rejection and inactivity are not classified as failed sessions.

## Native run

A **run** is a Talon-owned executable lifecycle created by the native runtime. Because Talon owns and observes this lifecycle, the run may have authoritative statuses such as:

```text
running
waiting_for_plan_approval
waiting_for_action_approval
executing
completed
failed
timed_out
cancelled
```

The exact run state machine is defined by the native runtime contract. Durable checkpoints must survive restart.

Run status is separate from session status:

- a run can wait for approval while its session remains open;
- a run can fail while the session remains open for further activity or explicit closure;
- completing a run does not redefine session completion as success.

## Logical operation

A **logical operation** is one exact governed side effect, such as creating a refund request with a bound ticket, amount and currency.

An operation owns:

- stable `operation_id`;
- exact action and normalized payload digest;
- policy/action-catalog binding;
- linked approval when required;
- one or more execution attempts;
- final or unknown outcome;
- downstream idempotency identity;
- observed versus client-asserted result provenance.

Canonical operation statuses are separate from approval decisions:

```text
awaiting_approval | authorized | executing | succeeded | failed | unknown | cancelled | denied
```

`denied` records a policy `DENY` at establishment: the operation exists as a fact and can never be attempted.

One approval authorizes one unchanged logical operation, not an arbitrary later request and not one transport attempt. Reusing an operation ID with changed bound input is a conflict.

An operation failure or unknown outcome does not automatically complete or fail the enclosing session.

## Approval

An **approval** is an authorization decision over one immutable subject:

- a specific native plan version; or
- one exact logical operation.

Canonical approval decision statuses are:

```text
pending | approved | rejected | expired | cancelled | invalidated
```

The shipped action domain writes `pending | approved | rejected | expired | invalidated`; `cancelled` (a withdrawn pending request) is target vocabulary owned by [#426](https://github.com/dativo-io/talon/issues/426). There is no `consumed` status: whether an approved operation was attempted is operation and attempt state, never a rewrite of the approval.

Approval status is not execution status:

- approval permits an exact operation to proceed;
- it does not prove that execution started or succeeded;
- a plan approval never pre-authorizes later side effects;
- `DENY` cannot be overridden by an approval.

Pending approval is presented as human attention linked to the session, run or operation. It never becomes `session.status = pending_approval`.

## Execution attempt

An **execution attempt** is one transport or business-system attempt under a logical operation.

Typical attempt states are:

```text
started | succeeded | failed | unknown
```

Multiple failed transport attempts may occur under one approved logical operation when retries are safe and the operation identity/payload remain unchanged. A successful logical operation is permanently closed. An unknown outcome blocks automatic retry until reconciled.

## Evidence

**Evidence** is the signed record of a Talon decision, transition or observed/asserted result. It is the proof layer under the operational objects, not their mutable source of workflow commands.

Evidence makes provenance explicit (vocabulary in the [evidence integrity specification](evidence-integrity-spec.md) and [Control-plane boundaries](control-plane-boundaries.md#14-provenance-vocabulary)):

- `talon_enforced` (implicit) for decisions Talon enforced at its own boundary, with attempt results `observed | not_dispatched | unknown`;
- `delegated_expected` for decisions a trusted runtime enforces (OpenShell);
- `external_asserted` for imported facts Talon did not enforce or verify;
- `client_asserted` for outcomes reported by an external runtime;
- session identity source and client attribution where relevant.

External silence, stopped polling or inactivity is not evidence that the external orchestrator failed.

HMAC signatures make evidence tamper-evident and verifiable; they do not make storage immutable.

## Operator projection

CLI, API, console and reviewer surfaces must consume one shared projection and keep object statuses separate.

Illustrative target session view (not current CLI output):

```text
Session:              refund-workflow-8912
Status:               Open
Managed by:           n8n
Identity source:      Client asserted
Last activity:        12 minutes ago
Attention required:   Yes
Pending approvals:    1
Waiting on:           create_refund_request
Recovered failures:   2
Unrecovered failures: 1
Last issue:           Provider attempts exhausted
Requests:             8
Cost:                 $0.014
```

The linked operation and approval views then show their own canonical statuses and exact authorization/execution facts.

## Integration rules

These are architectural rules and target lifecycle behavior; manager attribution and explicit completion in the #401 design are not a shipped session API. For released external integrations, use the stable asserted session ID and authenticated use-case key documented for the chosen route. Do not send a `managed_by` field or assume an external completion endpoint.

### Native Talon

- creates `source = talon` sessions;
- uses `managed_by = talon`;
- owns run lifecycle and checkpoints;
- may explicitly complete the session according to the native lifecycle contract.

### External workflows and adapters

- provide or persist a stable external session ID;
- identify the manager using `X-Talon-Client` or an official normalized adapter value;
- own their workflow waiting and resumption;
- explicitly complete the session when the external lifecycle is definitively finished;
- use a new session ID for a new lifecycle;
- keep `operation_id` separate from session, trace, run and tool-call identifiers;
- report outcomes with honest client-asserted provenance;
- never rely on inactivity or stopped polling as a failure signal.

### Provider/model failures

- individual failures remain request/evidence facts;
- retry/fallback recovery is visible;
- only an unrecovered final request failure contributes to session/fleet failure attention;
- provider failure does not automatically close the session.

### Upstream action failures

- Talon-observed connection/transport failures belong to operation attempts and evidence;
- downstream `unknown` outcome remains an operation state requiring reconciliation;
- external workflow failure reports remain client-asserted;
- operation outcomes do not redefine session status.

## Design constraints

To keep Talon lightweight:

- no generic workflow engine;
- no universal conditions framework for sessions;
- no inferred session timeout from inactivity;
- no automatic session generations;
- no separate persisted or derived `lifecycle_owner` field;
- no duplication of run/operation/approval statuses onto sessions;
- no policy or authorization decisions based on `managed_by`;
- no claim of control over activity that bypasses Talon gateways/adapters.

See also:

- [Control-plane boundaries](control-plane-boundaries.md) and [ADR-004](../contributor/adr/ADR-004-modular-control-plane-and-runtime-boundaries.md)
- [Talon as a control plane](../explanation/control-plane.md)
- [Operational control plane](operational-control-plane.md)
- [Evidence integrity specification](evidence-integrity-spec.md)
- [Limitations](../../LIMITATIONS.md)
- GitHub issues [#401](https://github.com/dativo-io/talon/issues/401), [#424](https://github.com/dativo-io/talon/issues/424), [#426](https://github.com/dativo-io/talon/issues/426), [#430](https://github.com/dativo-io/talon/issues/430) and [#434](https://github.com/dativo-io/talon/issues/434)
