# Governance Control Matrix

This matrix covers four of Talon's entry paths: which governance controls
run on each, which limitations are **by design** (and why), and how parity
across these paths is checked. It does not cover the HTTP Action Gateway or
OpenShell-delegated decisions (see [choosing an integration
path](../guides/choosing-integration-path.md)), and it does not list every
limitation: where it and [LIMITATIONS.md](../../LIMITATIONS.md) differ,
LIMITATIONS.md is authoritative. A matrix covering all six paths, with
every cell pinned to a test, is planned to replace this page.

Audience: operators preparing audits, contributors adding new entry paths,
and reviewers assessing claims made in RoPA / Annex IV exports.

## Entry paths

| # | Path | How it is invoked | What Talon sees |
|---|------|-------------------|-----------------|
| 1 | **Agent runner** | `talon run`, cron triggers, webhooks | Full prompt, attachments, tool calls, response |
| 2 | **LLM gateway** | `talon serve --gateway` (OpenAI-compatible HTTP proxy) | Full request/response bodies in transit |
| 3 | **Governed MCP endpoint** | `talon serve` → `POST /mcp` with the use case's key; tools of an MCP server declared as the use case's action source ([guide](../guides/mcp-governed-tools.md)) | Full tool arguments and results in transit to and from the trusted source |
| 4 | **Graph adapter** | `POST /v1/graph/events` (LangGraph, LangChain, SDKs) | **Governance events only** — content never transits Talon |

Tools a client reaches without going through `POST /mcp` are not on any of these paths and are not governed.

## Control × path matrix

Legend: ✅ enforced · ⚠️ limited by design (see notes) · — not applicable

| Control | Agent runner | LLM gateway | Governed MCP endpoint | Graph adapter |
|---|---|---|---|---|
| Policy evaluation (OPA) | ✅ | ✅ | ⚠️ Action Gateway policy (6) | ⚠️ default policy file only (9) |
| Provider, model and egress rules | ✅ on `main` (10) | ✅ | — no LLM call | ⚠️ N/A (1) |
| PII classification — input | ✅ prompt + attachments | ✅ request body | ✅ tool args, before binding | ⚠️ N/A (1) |
| PII classification — output | ✅ response | ✅ response body | ✅ tool result | ⚠️ N/A (1) |
| Data-flow evidence (`data_flow`) | ✅ every egress | ✅ every egress | ⚠️ lifecycle evidence instead (7) | ⚠️ orchestrator-reported (2) |
| Destination region resolution | ✅ provider registry | ✅ provider registry | ⚠️ not recorded (7) | ⚠️ always `unknown` (3) |
| Cost tracking / budgets | ⚠️ known defects (8) | ✅ per use case, fail-closed | — no LLM call | ⚠️ self-reported cost (4) |
| Signed evidence (HMAC) | ✅ | ✅ | ✅ | ✅ |
| Explanations on every record | ✅ | ✅ | ✅ | ✅ |
| Blocked traffic also recorded | ✅ `blocked` disposition | ✅ | ✅ | ✅ denied run/step records |

### By-design notes

1. **Graph adapter — no content classification.** External runtimes
   (LangGraph etc.) call their model providers directly; only governance
   events reach Talon. No prompt or response content is available to
   classify. Records on this path carry an empty `detector` and no entity
   types — they never claim a scan that did not run.
2. **Graph adapter — orchestrator-reported flows.** When the runtime
   reports a model (or non-zero cost), Talon records one
   `prompt → external:<framework>` flow item marked
   `source_detail: orchestrator-reported`. When there is no sign any model
   call happened (no model, zero cost), **no** flow is recorded — claiming
   one would overstate. Routing the traffic through the Talon gateway
   upgrades this path to fully observed, classified data flow.
3. **Graph adapter — region `unknown`.** Talon never guesses
   jurisdictions. The external runtime's provider region is not declared
   anywhere Talon can verify, so it is `unknown` — which surfaces in RoPA
   Section 6 as an unresolved transfer, deliberately prompting the operator
   to gateway the traffic or accept the gap.
4. **Graph adapter — self-reported cost.** Cost arrives in run events from
   the orchestrator. Talon signs what was reported; it cannot independently
   meter calls it does not proxy.
5. **Governed MCP endpoint — no cost tracking.** Tool calls involve no LLM
   spend on Talon's side; cost controls are exercised on the runner and
   gateway paths.
6. **Governed MCP endpoint — action policy, not an OPA tool path.** Every
   `tools/call` is an Action Gateway operation: the company action policy
   and the use case's own rules, `capabilities.forbidden_tools`, approvals
   and at most one dispatch, the same as on `/v1/action-operations`.
7. **Governed MCP endpoint — lifecycle evidence.** A governed call is
   recorded as signed `action_lifecycle` records of its operation
   (`talon audit verify --operation <id>`); the trusted source's endpoint
   is part of the action definition, and no region is recorded for it. A
   `data_flow` section is written only on the endpoint's PII records
   (arguments redacted or refused, results redacted or withheld).
8. **Agent runner — budgets are not the gateway's.** Daily, monthly and
   session caps are checked against settled spend with no in-flight ledger
   or session reservation (`internal/agent/runner.go`), so concurrent runs
   can each be admitted past a cap. Since v1.18.4 a failed read under a
   binding cap denies the run `budget_unavailable`; v1.18.3 and earlier
   admit a run whose spend read failed. On `main`, the spend is the use
   case's own and `session_limits.max_cost` is evaluated against the joined
   session's total; v1.18.6 and earlier sum the whole tenant's spend and do
   not evaluate the session cap.
   See [LIMITATIONS](../../LIMITATIONS.md).
9. **Graph adapter — default policy file only.** Graph events are evaluated
   against the default policy file, not each use case's file
   ([LIMITATIONS §8](../../LIMITATIONS.md#8-fleet-boundaries-267--multi-agent-runtime-shipped-these-edges-remain)).
10. **Agent runner — the gateway's destination rules.** On `main` a native
    run and a gateway request of one use case get the same answer for the
    same provider entry, model and data tier: the company's and the use
    case's provider lists, model lists and egress rules. v1.18.6 and earlier
    apply them to gateway requests only. The paths still choose the model
    differently, and the company's budgets, PII actions and tool rules do
    not bind a native run
    ([destination rules of native runs](configuration-agent.md#destination-rules-of-native-runs)).

## The parity contract

Every record stored through `evidence.Store.Store` must satisfy:

1. `tenant_id` and `correlation_id` are set.
2. `explanations` is non-empty (hard requirement — store fails otherwise).
3. **Model call ⇒ data flow**: any record with `execution.model_used` set
   carries a `data_flow` section saying where the data went (or that it was
   blocked). Exemptions: the graph adapter's `unknown_graph_model`
   placeholder when no model call was observed, and legacy control-plane
   `mode_change:` markers (no longer written since #442; historical records
   only — no data egressed on a mode change).
4. A present `data_flow` section has at least one item.

Enforced in three layers:

| Layer | Mechanism | Failure mode |
|---|---|---|
| Runtime | `evidence.ValidateGovernedRecord` runs on every store; violations log `governance_parity_violation` warnings (fail-open — evidence is never dropped) | Drift visible in logs/OTel immediately |
| Unit tests | `TestGovernanceParity_EntryPathContract` (`internal/evidence/parity_test.go`) enumerates all entry paths; per-path packages assert their own data-flow shape | CI fails |
| Smoke tests | Section 29 verifies black-box that model-call records in the live evidence DB carry `data_flow` | Release gate fails |

## Adding a new entry path

A new evidence-producing path (e.g. A2A in Phase 2) must, before merge:

1. Evaluate policy before any egress or execution.
2. Classify input and output content **if the content transits Talon**;
   otherwise document the by-design limitation here.
3. Record `data_flow` on every record that represents data movement,
   including blocked movement (`disposition: blocked`).
4. Resolve destination region from declared/registered facts only — never
   guess; use `unknown` otherwise.
5. Add a row to `TestGovernanceParity_EntryPathContract` and to the matrix
   above.

The runtime guardrail will flag any path that ships without step 3.
