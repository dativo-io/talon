# Investigate a denied or failed action

One page for the operator who is told "this refund did not happen" or "this call was refused" and has one identifier. Everything below reads Talon's signed records; nothing here changes, retries or approves anything.

## 1. Find it: one command or one search

| You have | CLI on the installation's host | Read-only Operations Console |
|---|---|---|
| the **operation id** the application used (in every Action Gateway answer as `operation.operation_id`; in the n8n reference it is `refund-<ticket>`) | `talon audit verify --operation <id>` (add `--tenant <t> --agent <use-case>` when more than one use case used the id; the error names them) | paste the id in the search box: it opens the operation's newest record |
| the **n8n execution id**, when the workflow sends it (step 5) | `talon audit list --session n8n-<execution>` | search `n8n-<execution>`: its session lists the operation's records |
| only the **AI use case** | `talon audit list --agent <name>` | AI Use Cases › the use case › *Sessions & Activity* › *Recent decisions* |

Any record of a governed action opens the whole operation: in the Console, the evidence page has an **Operation** card; on the CLI, `talon audit show <evidence-id>` prints the operation id and the `talon audit verify --operation <id> --tenant <t> --agent <use-case>` command to run.

## 2. Read the answer

`talon audit verify --operation` and the Console's Operation card print the same lines, worded once by Talon from the same records:

| Question | Line | What it rests on |
|---|---|---|
| What happened? | the headline | the recorded operation and approval status and attempt facts |
| Which use case and tenant? | *Use case* | the identity Talon resolved from the use-case key |
| Which session, n8n execution or workflow? | *Correlation* | what the application asserted when it established the operation: attribution, not authentication; *none supplied* when it sent none |
| Which rule decided? | *Decision* | verdict, rule id, layer (**company** `talon.config.yaml` or **use-case** agent file) and the signed reason; never an argument value |
| Who reviewed it? | *Review* | the authenticated approver: registered name, group, principal, time; the reviewer's own reason only with `talon approvals show <approval-id>` |
| Did the application claim it? | *Claim* | attempts; whether dispatch was armed; a refused claim with its code |
| Did anything leave Talon? | *Dispatch* | not dispatched, dispatched (with the HTTP status Talon observed) or UNKNOWN |
| What does only the destination know? | *Destination*, *Downstream* | the destination and the `Idempotency-Key` Talon sent: look the effect up there |
| Can I rely on these facts? | *Evidence* | every signature checked and the lifecycle verified (`Lifecycle: VALID`) |
| What do I do now? | *Next* | a fixed mapping from the facts above (table below) |

The Console reads at most 50 records of an operation. When there are more, its card states no outcome, dispatch or verification from the part it read: it says more signed records exist and gives the `talon audit verify --operation` command, which reads and verifies all of them.

## 3. Outcomes and the next step

| Headline | It means | Next step |
|---|---|---|
| Denied before dispatch by **company** / **use-case** rule *X* | a policy rule refused it; nothing was sent | if it should be allowed, change rule *X* (company: `talon.config.yaml`, applied at restart; use case: the agent file, applied at the next reload) and send a **new** operation; `talon agents show <use-case> --effective` |
| Waiting for a reviewer of *group* | nothing is sent until a reviewer approves and the application claims | a reviewer: `talon approvals show <approval-id>` |
| Rejected by *reviewer* / Approval expired / Approval invalidated | closed; nothing was sent | a new operation (new `operation_id`) if the action is still wanted |
| Approved — not claimed / Allowed — not claimed | Talon authorized it; the application never claimed it, so nothing was sent | check the application or workflow; it claims with `POST /v1/action-operations/<id>/attempts`, and Talon re-checks policy and binding first |
| Failed before dispatch | the request never left Talon (for example the destination was unreachable) | fix the cause, then claim the same operation again: at most one dispatch, same `Idempotency-Key` |
| Outcome **UNKNOWN** | the request may have reached the destination; Talon has no trustworthy result and will not retry | **reconcile downstream**: look the effect up in the destination by the `Idempotency-Key`; if it does not exist, send a new operation with a new `operation_id`. UNKNOWN is never a denial |
| Dispatched — answered within the success contract | done | nothing in Talon |
| The signed lifecycle does not verify | a record changed after signing | do not act on it; `talon audit verify --operation <id>` |

## 4. Denied requests, budget denials, denied governed actions

Three different numbers, never added together:

- **Denied requests**: LLM and tool requests Talon refused (request-class records).
- **Budget denials**: the part of the denied requests a spending cap refused (`budget_exceeded`: a daily or monthly cap; `session_budget_exceeded`), counted by the same rule as the cap denials of `talon costs`. A request the pricing table cannot price under a binding cap (`pricing_unavailable`) is a denied request, not a budget denial, and a budget state Talon could not read (`budget_unavailable`) is an operational failure.
- **Denied governed actions**: distinct Action Gateway operations a policy rule denied before dispatch. One operation counts once, however many lifecycle records it has; a reviewer's rejection, a failure before dispatch and an UNKNOWN outcome are not denials.

Where: the use case's *Sessions & Activity* and the Overview in the Console; `talon agents show <name>` (*Traffic*, *Actions*); `talon agents --json` (`denied`, `budget_denied`, `denied_actions`). A count that could not be read is shown as *unavailable*, never as zero.

## 5. Let n8n send its execution and workflow ids

The reference workflow ([`examples/n8n-refund`](../../examples/n8n-refund/README.md)) sends these headers from the HTTP Request node that establishes the operation (`POST /v1/action-operations`); in a workflow of your own, add them to that node:

```text
X-Talon-Session-ID: n8n-{{ $execution.id }}
X-Correlation-ID:   n8n-{{ $workflow.id }}
```

These two are the only identifiers this route reads. Values are at most 128 bytes of letters, digits and `!#$%&'*+-.^_`|~`. A malformed one never refuses the action: it is not recorded (the operation reads as if it was not sent) and Talon logs one warning naming the header, never its value. They are recorded on every lifecycle record of the operation the request establishes and found by the tenant-scoped search; they are not echoed back. They are untrusted correlation metadata: never authorization, never part of the approval binding, and never the operation's identity, so keep `operation_id` stable for one business action (a retried execution keeps the attribution of the execution that established it). n8n's OpenAI Chat Model node sends no per-execution header (its credential offers one fixed custom header; n8n 2.49.5): model requests of a workflow are found by the use case, not by an n8n execution id.

## What this does not tell you

- What the destination did beyond the answer Talon recorded, and anything that bypassed Talon. There is no reconciliation command: UNKNOWN is resolved in the destination system.
- A request with a key no use case holds is refused before any record is written, so it appears in no use case's view; the LLM gateway counts those refusals in the instance-level metric `talon.gateway.errors.total` with `error_type="auth"` ([observability](../OBSERVABILITY.md)).

Related: [Action Gateway reference](../reference/action-gateway.md) · [Operations Console](operations-console.md) · [Operate AI use cases](operate-ai-use-cases.md) · [n8n refund approvals](n8n-refund-approvals.md)
