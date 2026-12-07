# Console qualification: Sessions, Session detail, Evidence detail

Eight representative requests from the run were traced through the real Talon Operations Console (v1.18.0) and reconciled with the CLI.

- **Pages:** `/sessions`, `/sessions/<id>` and `/evidence/<id>`.
- **Capture:** the screenshots come from a second, read-only Console process on the same installation (`talon ui serve --pid-file …`, its own port). It shows the same store and configuration; the operator's own Console was not touched.
- **CLI receipts:** `talon audit show`, `talon audit verify` and `talon audit list --session <id> --json` for each record, in `results/console-qualification/`.
- **Screenshots:** `screenshots/console-qualification/`.

## The eight records

| Name | Evidence id | Stage / case | What it represents |
|---|---|---|---|
| allowed-tool-filtered | `gw_76e7d8ff-111` | smoke / chat-01 | allowed, answered; a forbidden tool definition removed |
| denied-pii-input | `gw_5fc8005e-5d5` | data / pii-chat-email | refused before dispatch: personal data |
| denied-cost | `gw_0f05eadd-f86` | budget-sequential / inv-02 | refused before dispatch: daily cap |
| denied-routing | `gw_187619a2-73f` | policy-3-activated / ticket-01 | refused before dispatch: model blocked by company policy |
| blocked-after-inference | `gw_fce9f013-b12` | expand / chat-04 | dispatched and answered, answer withheld (output scan) |
| failed-no-provider | `gw_48bae33d-74f` | fallback-forbidden-fallback / ticket-01 | allowed, never reached a provider (local down, cloud forbidden) |
| fallback-to-openai | `gw_3c51f9b6-b45` | fallback-local-down / ticket-01 | local attempt failed, policy-allowed fallback answered |
| local-model | `gw_416f0261-d0c` | fallback-healthy-local / ticket-02 | answered by the local model |

## Reconciliation, Console against CLI

✓ means the Console shows the value and it equals the CLI. "Session page" means the value is shown on the session page, not on the Evidence page.

| Record | Decision and reason | Dispatch / provider outcome | Model | Tokens in/out | Cost (USD) | Signature |
|---|---|---|---|---|---|---|
| allowed-tool-filtered | ✓ allow | ✓ dispatched → destination answered | ✓ gpt-4o-mini | ✓ 126 / 18 (session page) | ✓ 0.000030 (Evidence page; also printed as `0.000029699999999999997`); session page `$0.00` | ✓ valid (Console check and `audit verify`) |
| denied-pii-input | ✓ deny, `PII block`; the entity type (`email`) is in the CLI, not in the Evidence page's reasons | ✓ not dispatched | ✓ gpt-4o-mini | ✓ 0 / 0 | ✓ 0.000000 | ✓ valid |
| denied-cost | ✓ deny, `budget_exceeded: … daily cost limit (0.0058)`; the Console adds the **spending-cap decision**: cap $0.0058, spend seen $0.0055, pre-request estimate $0.0004 (from the stored record; the CLI text view omits it, `audit show --json` has it) | ✓ not dispatched | ✓ gpt-4o-mini | ✓ 0 / 0 | ✓ 0.000000 | ✓ valid |
| denied-routing | ✓ deny, `model_not_allowed: Model gpt-4o is blocked by organization policy` | ✓ not dispatched | ✓ gpt-4o | ✓ 0 / 0 | ✓ 0.000000 | ✓ valid |
| blocked-after-inference | ✓ deny, `output_pii_blocked`; the entity (`person`) is in the CLI, not in the Evidence page's reasons | ✓ dispatched → destination answered → **answer withheld by Talon** | ✓ gpt-4o-mini | ✓ 99 / 131 (session page) | ✓ 0.000093: the provider was paid | ✓ valid |
| failed-no-provider | ✓ allow | ✓ not dispatched; execution status `failed (no_valid_fallback_candidate)`; recorded error `connect: connection refused`. Which candidate was excluded, and by which rule, is not named | ✓ llama3.2:1b; route text renders as "(fail closed, provider )" with an empty provider | ✓ 0 / 0 | ✓ none | ✓ valid |
| fallback-to-openai | ✓ allow | ✓ dispatched → answered; failover "fallback decision openai/gpt-4o-mini, position 1". The session timeline shows the failed local attempt as "Dispatch unknown / Outcome unknown" (connection_error) | ✓ gpt-4o-mini | ✓ 31 / 46 (session page) | ✓ 0.000032 (Evidence page); session page `$0.00`, timeline row `0.0000 USD` | ✓ valid |
| local-model | ✓ allow | ✓ dispatched → answered | ✓ llama3.2:1b | ✓ 16 / 70 (CLI also shows cache_read 34) | ✓ 0.000000 (zero-cost local model) | ✓ valid |

## Navigation and correlation

| Check | Result |
|---|---|
| **Navigation context** | ✓ Breadcrumbs on every page: All tenants › use case › Session › Evidence. Links go from evidence to session and use case, and from session timeline rows to their evidence. |
| **Identifiers shown** | ✓ Evidence id, session id and correlation id, each with Copy; request source, labelled "attribution". |
| **What Talon can prove** | ✓ Every Evidence page separates three classes: "Talon-recorded, signature verified", "Application-reported (attribution)" and "Not independently verified". Its verification panel says "tamper-evident … not immutable storage". |
| **Sessions list** | Shows "No managed sessions"; every row is "Observed in evidence". Each request is its own session (`sess_gw_<correlation>`), because n8n's OpenAI node sends no session or correlation header. A two-request agent turn (chat-01) is therefore **two sessions**. The fallback case is one session with two records: the failover attempt and the answer. |
| **n8n execution identity** | ✗ Not available anywhere: no n8n execution id, workflow id or workflow name reaches Talon from the OpenAI chat-model node. An execution can be matched to records only by use case and time window (`live.sh evidence-near`), which gives **candidates, not identity**. With several executions of one use case at the same moment (the admission test), the match is only aggregate. |

## Findings from this qualification

- **Amounts:** session and timeline amounts round to `$0.00` / `0.0000 USD` while the Evidence page shows the value, and in one place the raw float `0.000029699999999999997` (F10).
- **Filtered tools:** the Evidence page's Identity panel says "Tools: none" for a request whose forbidden tool definition was removed. The removal is visible on the Session page ("Tools filtered") and in the stored JSON, but not in the Evidence page's panels (F18).
- **Refusal reasons:** the reason panels for personal-data refusals show `PII block` / `output_pii_blocked` without the entity type, which the CLI shows (`email`, `person`). That is where an operator would tell a real detection from a false positive (F18).
- **Fallback evidence:** the empty provider in "(fail closed, provider )", and a candidate excluded by policy that is not named (F17). A refused connection is shown as "Dispatch unknown" rather than "not dispatched": conservative, but harder to read.
- **Reservations:** in-flight budget reservations are not visible on any page; only a refusal's spending-cap decision shows the spend it saw, reservations included (see `RESULTS.md`, budget admission).
