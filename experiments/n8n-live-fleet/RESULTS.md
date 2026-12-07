# Results: live n8n AI fleet on Talon v1.18.0

**Version.** This run used the published Talon v1.18.0. It is not the verification of the v1.18.1 patch, which is qualified separately under #679; this record is not updated to v1.18.1.

**Run:** 2026-12-07, one operator, owner testing (not a first-time user study).

**Status.** Complete: the fleet results (phases A–G), the bounded concurrent admission test, the Console qualification and Talon's side of the cost reconciliation. Open:

| Item | Status | Exact missing prerequisite |
|---|---|---|
| Original workflow entry points (the shipped triggers) | **BLOCKED** | The owner's n8n Cloud session: read the execution ids of the first manual pass from n8n's Executions list, and run the lead form submission and the support run, which left no Talon record. See `OPERATOR_NOTES.md` section B. |
| Blind operator incident drills | **NOT RUN (0 valid)** | 4 rounds were injected and none counts (`results/INCIDENTS.md`); the remaining rounds were not run, at the owner's decision. A valid measurement needs an operator who has not seen the answers and time for several rounds; the gate stays in #677. |
| Provider-side billing reconciliation | **PARTIAL** | Totals agree at cent precision: OpenAI USD 0.05 vs Talon about USD 0.0509 including the drill traffic. For an exact comparison: the per-model request and token counts from OpenAI's usage export (owner). See `COST_RECONCILIATION.md`. |

No claim in the article depends on these three items.

Related documents:
- [`PLAYBOOK.md`](PLAYBOOK.md): how to reproduce;
- [`FINDINGS.md`](FINDINGS.md): every defect and gap;
- [`results/SUMMARY.md`](results/SUMMARY.md): generated tables;
- [`CONSOLE_MATRIX.md`](CONSOLE_MATRIX.md), [`COST_RECONCILIATION.md`](COST_RECONCILIATION.md), [`COMPARISON.md`](COMPARISON.md): the Console qualification, the cost reconciliation and the operator comparison.

## In one paragraph

Five real n8n Cloud workflows ran through one installation of the published Talon v1.18.0 against real OpenAI and a real local model (Ollama), for a Talon-estimated **USD 0.0456** through the admission test (16:05 UTC; the later drill traffic adds to it). Each workflow had its own key, owner and budget under one company policy.
- **Budgets:** a runaway workflow was refused before dispatch by its own budget while the other four kept working. A fresh cap facing six simultaneous requests admitted three and refused three, and spend stayed under the cap.
- **Policy:** one central model block took effect with a 2-second restart, with no workflow edited.
- **Fallback:** the policy-allowed cloud fallback answered when the local model was down, and nothing reached the cloud where policy forbade it.
- **Visibility:** the Console showed configured vs active policy, budget state, fallbacks and a signed record for every decision.
- **Two real gaps in personal-data detection:** a coverage gap in the built-in detector (details handled privately under SECURITY.md), and benign answers occasionally refused as names.
- **Correlation:** an n8n execution cannot be linked exactly to Talon's records.

## Results by phase

| Phase | Verdict | Headline |
|---|---|---|
| A. Environment | **PASS** | Verified release; five use cases; HTTPS front with only the model route public; Console on loopback |
| B. Functional, real model | **PASS** | 120 executions: 118 as expected, 2 partial (one PDF field); PDF fields 136/138 exact |
| C. Workload | **PASS** | 132 executions up to 10 at a time (starts were staggered, F21), none failed; Talon ≤ 2.6% CPU, ≤ 82 MB |
| D. Budget isolation | **PASS** | First run: all 10 runaway executions refused before dispatch, others 4/4 answered. Bounded concurrent test: 3 of 6 simultaneous requests admitted, 3 refused, spend under the cap, others 4/4 |
| E. Central policy change | **PASS** | File vs active policy visible; 2.07 s restart; only the affected use case refused; no workflow edited |
| F. Data protection | **PARTIAL** | Detected personal data refused before dispatch; two detection-coverage cases not detected (F5, handled privately); about 1% of benign answers refused as names (F7) |
| G. Local model and fallback | **PASS** | 11/11 as expected: healthy, down, forbidden, restored, back |
| H. Blind incident drills | **NOT RUN (0 valid)** | 4 rounds injected, none counted (reasons below); remaining rounds not run |
| Original entry points (manual) | **BLOCKED** | Talon candidates exist for 8 of 11 checks from a first pass; the n8n execution ids and the lead and support runs need the owner's n8n session |
| I. Console qualification | **PASS with findings** | Sessions list, Session detail and Evidence detail traced for 8 representative requests and reconciled with the CLI (`CONSOLE_MATRIX.md`) |

### How to read these numbers

- **Executions vs model requests.** An execution is one run of an n8n workflow. A model request is one call through Talon; an agent turn can make two, and a retry adds one.
- **Expected outcome vs model answer.** PASS means what the stage was designed to cause happened. That is either a model answer that passed its check, or a refusal or failure the stage deliberately caused. They are counted separately below; a refusal is never counted as a model success.
- **Provider attempts vs evidence records.** Talon writes one signed record per model request, plus records that are not requests: failover attempts, budget-threshold alerts, configuration reloads. Requests are counted from Talon's own index (`invocation_type`).
- **Signed observations vs independent verification.** "Refused before dispatch" and "no request reached OpenAI" rest on Talon's signed records; with a real provider there is no independent upstream counter in this run. The earlier synthetic runs (#672) proved it with counting stand-in providers.
- **Concurrent submission vs concurrent arrival.** Six requests released together reached Talon spread over about 1.5 s (F16). The earlier "concurrent" workload stages started staggered (F21).
- **Estimated spend vs provider billing.** Amounts are Talon's estimate from provider-reported tokens and the released price list. Budgets admit on a fixed pre-request estimate. The provider's dashboard agrees at cent precision; request and token counts have not been compared.
- **Automated qualification vs human usability.** Everything here was driven by the harness or by the owner as operator. No independent user was observed, and no blind drill produced a valid measurement (0 of 4 rounds).
- **Adapted test workflows vs original entry points.** The harness drove copies whose Manual/Form triggers were replaced by webhooks. The shipped triggers are a separate, open check.

### Expected outcomes vs model answers (acceptance stages)

The acceptance stages are phases A–G plus the admission test. They exclude the drills' background traffic and their probes, whose failures are injected on purpose.

| | Executions |
|---|---:|
| Acceptance executions | 314 |
| **Expected outcome happened** | **309** |
| … a model answered and the answer passed its check | 282 |
| … an expected refusal or failure happened (budget, personal data, blocked model, forbidden fallback, admission) | 27 |
| Not as expected: two detection-coverage cases (F5) | 2 FAIL |
| Not as expected: wrong PDF document number | 2 PARTIAL |
| Not as expected: a draft the keyword check could not judge | 1 REVIEW |

Talon recorded **373** records joined to these executions. **361** were model requests:
- 333 dispatched, including 3 answers refused after the provider replied;
- 22 refused before dispatch;
- 6 that never reached a provider.

The other 12 were failover and alert records. The admission test's 6 requests are counted per signed record in `results/budget-admission.json`: 3 admitted, 3 refused.

## Setup

| | |
|---|---|
| Talon | published **v1.18.0**, sha256 `afb046b4156150416df21f57a983a7539e2de0a8a0fa544934024f70f98553e8`, commit `09c68796`; one installation, `talon serve --gateway` on 127.0.0.1 |
| n8n | n8n Cloud 3.5.3: five test copies (driven by the harness), the five shipped originals (by hand), a local-model variant of support |
| Providers | OpenAI (`gpt-4o-mini` for four workflows, `gpt-4o` for support), dedicated project and key in Talon's vault; Ollama v0.40.21 with `llama3.2:1b` on CPU |
| Reachability | Caddy 2.11.9 with a Let's Encrypt certificate; forwards only `/v1/proxy/*` (plus import files during setup) |
| Console | `talon ui serve` on 127.0.0.1:8797 through an SSH tunnel; a second read-only Console process for the qualification screenshots |
| Host | Ubuntu 24.04, 2 vCPU, 8 GB RAM |
| Company policy | personal data blocked; tools `delete_*` forbidden; four premium models blocked; per use case at most USD 2/day and 10/month; each use case USD 1/day, 5/month |

## A. Environment

All five use cases appeared as *Waiting for its first request* before any traffic and as *Working* after their first request, and readiness was OK on every dimension.

<img src="screenshots/checkpoints/cp-00-use-cases-waiting.png" width="760" alt="Five use cases waiting for their first request">

## B. Functional validation with a real model

| | Executions | As expected | Notes |
|---|---:|---:|---|
| Smoke (3 per workflow + one personal-data case each) | 20 | 20 | personal data refused before dispatch in every workflow |
| Expanded (20 per workflow) | 100 | 98 | 2 partial: `inv-05` document number returned as `Invoice #TP-1203` for `TP-1203` |

- **PDF extraction:** 136 of 138 fields exact over 23 executions.
- **Lead qualification:** every labelled urgency matched.
- **Chat agent:** arithmetic correct through the calculator; the `delete_customer_record` tool definition was filtered in every tool-using request.
- **Email assistant:** relevant drafts, but one asserts facts the workflow cannot know (F1). Drafts need human review.

<img src="screenshots/checkpoints/cp-01-use-cases-working.png" width="760" alt="All five use cases working">

## C. Workload and overhead

| Profile | Executions | As expected | Requests | p50 | p95 |
|---|---:|---:|---:|---:|---:|
| Sequential | 20 | 20 | 24 | 2.12 s | 3.52 s |
| "5 concurrent" | 10 | 10 | 12 | 2.32 s | n<20 |
| "10 concurrent" | 20 | 20 | 24 | 3.65 s | 5.09 s |
| Sustained, 2 × 10 min | 82 | 81 (+1 review) | 94 | 2.77 s | 3.85 s |

- **Times** are end to end through n8n Cloud.
- **Concurrency:** in the "concurrent" profiles each job ran CLI lookups before sending, so starts were staggered and real concurrency was lower than the label (F21). These rows show stability and throughput, not exact simultaneity.
- **Overhead** (15 alternating pairs, direct vs through Talon): medians 0.656 s and 0.754 s; paired median +76 ms, mean −16 ms, standard deviation 455 ms. That is **within noise**, with no finer claim.
- **Talon's resources:** CPU median 0.4%, maximum 2.6%; memory at most 82 MB.

## D. Budget isolation

### First run: a runaway against a nearly exhausted cap

| | Executions | Outcome |
|---|---:|---|
| 6 in a row, then 4 at once | 10 | **all refused before dispatch** (`POLICY_DENIED_COST`) |
| The other four workflows meanwhile | 4 | all answered |
| After raising the budget | 1 | admitted |

- **Why all 10 were refused:** pdf-analyzer had spent USD 0.005540 that day, and its cap was set to USD 0.00581. The USD 0.00027 left was below Talon's admission estimate of USD 0.000375 per request (a fixed 500/500-token guess), so nothing was admitted.
- **The two "allowed" zero-token records** in the first execution are signed budget-threshold alerts, not requests. *An earlier version said "2 admitted, then refused"; that was wrong (F14).*
- **No retries:** n8n did not retry the refusals; there were 10 executions and 10 denials.

<img src="screenshots/checkpoints/cp-04-use-cases-budget-blocked.png" width="760" alt="pdf-analyzer blocked, daily budget exhausted; others working">

These blocked views were captured after the stage, with the cap lowered to USD 0.000001 to hold the state. They are diagnostic evidence of what the Console shows. **The displayed `$0.0000` is not the workload cap.**

### Bounded concurrent admission test (fresh cap)

- **Setup:** a cap of USD 0.007169, which is today's spend (0.006232) plus 2.5 admission estimates. Nothing was exhausted beforehand.
- **Load:** six pdf-analyzer requests, built in advance and released together at a barrier, while each other workflow ran once.

| | Result |
|---|---|
| Workflow answers | 3 answered (HTTP 200), 3 refused (HTTP 422) |
| Talon's records | 3 admitted, 3 refused before dispatch: consistent with the workflow answers |
| Admission estimate per request | USD 0.000375 (from the signed records) |
| Settled cost of the 3 admitted | USD 0.000322 (vs 0.001125 estimated: the estimate is about 3.5× the real cost) |
| Spend the refusals saw | USD 0.0068227 = today's spend + two settled requests (0.0001078 + 0.0001083) + **one in-flight reservation (0.000375)** |
| Spend after | USD 0.006554, **under the cap** |
| The other four workflows | all answered |
| Recovery | budget restored; the next request admitted |

- **Why 3, not 2:** n8n Cloud delivered the six simultaneous executions to Talon spread over about 1.5 s (F16). The third admitted request arrived after the first had settled.
- **How admission works, observed:** Talon held the full estimate for in-flight requests and released the difference at settlement.
- **What the Console showed:** one second after release, recorded spend only ("daily budget 86% of cap"); in-flight reservations are not visible. Afterwards: *Working*, "91% of cap ($0.0066 / $0.0072)", 3 denied, the others unaffected. Each refusal's Evidence page shows the spending-cap decision: cap, spend seen, pre-request estimate.

<img src="screenshots/checkpoints/cp-04c-admission-after.png" width="760" alt="After the concurrent test: pdf-analyzer working, flagged 91% of cap, 3 denied; others working">

## E. Central policy change

| State | Executions | Outcome |
|---|---:|---|
| 1. Before | 5 | all answered |
| 2. File blocks `gpt-4o`, not restarted | 2 | answered under the loaded policy; the Console says the file changed since it was loaded |
| 3. Activated (restart **2.07 s**) | 5 | support refused before dispatch (`POLICY_DENIED_ROUTING`); the other four answered |
| 4. Restored | 5 | all answered |

The checksums of all workflow files were identical before and after.

<img src="screenshots/checkpoints/cp-06-config-file-changed.png" width="760" alt="Configuration: file changed since it was loaded">

## F. Data protection

| Case | Outcome |
|---|---|
| Email in chat, phone in email, email in lead and support, PDF with personal data | refused before dispatch |
| Benign control | answered |
| Two detection-coverage cases | **not detected**, dispatched (synthetic values). Details are handled through SECURITY.md's private process (F5). |

On the output side, 3 of 356 OpenAI answers were refused as containing a person's name (F7). n8n retried silently, and the provider was paid for each refused answer. "Not dispatched" rests on Talon's signed record; with a real provider there is no independent counter.

## G. Local model with cloud fallback

| Situation | Executions | Answered by | Time |
|---|---:|---|---|
| Local model healthy | 2 | `local-llama/llama3.2:1b` | 11.9–17.8 s |
| Local model stopped (port verified closed) | 2 + 1 personal-data case | `openai/gpt-4o-mini` (fallback); the personal-data case refused before either | 1.7–2.5 s |
| Cloud fallback forbidden | 2 | nobody: failed, **no request reached OpenAI**; 3 attempts per execution (n8n's retries), none dispatched | 4.3–4.8 s |
| Cloud allowed again | 2 | `openai/gpt-4o-mini` | 2.1–2.5 s |
| Local model back | 2 | `local-llama/llama3.2:1b` | 6.8–12.5 s |

<img src="screenshots/checkpoints/cp-09-support-fallbacks.png" width="760" alt="support-fallback: working, flagged for 4 fallbacks in 1h">

## Console qualification (Sessions, Session detail, Evidence detail)

Eight representative requests were traced in the real Console and reconciled with the CLI: allowed, refused for personal data, refused by the cap, refused by a blocked model, refused after inference, failed without a provider, fallback, local model.

**Agreed** (Console and CLI, all eight): decision and reason, dispatch state and provider outcome, model, cost, signature (valid in both), navigation (breadcrumbs, links between evidence, session and use case) and identifiers (evidence, session, correlation).

**Gaps:**
- amounts rounded to zero on session pages (F10);
- the filtered tool and the personal-data entity type are missing from the Evidence page (F18);
- the excluded fallback candidate is not named (F17);
- **no n8n execution id is available anywhere**, and each request is its own session (F19).

Details: [`CONSOLE_MATRIX.md`](CONSOLE_MATRIX.md).

## Spend

**Talon side:**
- Talon recorded **USD 0.045605** for 424 request records. OpenAI received 313 gpt-4o-mini and 58 gpt-4o requests through Talon; the rest were refused before dispatch or went to the local model.
- With the 15 direct baseline requests, OpenAI should show **328 gpt-4o-mini and 58 gpt-4o requests**, about 71,852 / 12,555 and 1,786 / 2,287 tokens, about USD 0.0457.

**OpenAI side:** the usage page showed USD 0.05 for the month, which matches Talon's month-to-date total including the drill traffic (about USD 0.0509) at that precision. Per-model request and token counts are not yet compared (`COST_RECONCILIATION.md`).

## Acceptance-check counts of the template suite (40 → 44)

The earlier report stated 40 self-hosted checks; the template catalogue states 44. Both are correct for their dates.

`scripts/n8n-examples-acceptance.sh` executes one check per call site, plus one check per use case inside a loop. Two changes to the PDF analyzer's error handling on 2026-12-07 each replaced one check and added two:

| Date (UTC) | Suite | Executed checks |
|---|---|---:|
| 2026-12-06 22:09 | original | 40 |
| 2026-12-07 10:39 | + the PDF analyzer answers 502 for a provider failure; "Talon recorded a provider error, not a denial" | 42 |
| 2026-12-07 11:28 | + a provider's 400 is answered 422 with no policy claim; "that request was still dispatched" | 44 |

Receipts: `results/acceptance-receipts/`, the PASS lines of each run. All are against the published v1.18.0 with synthetic providers.

## H. Blind incident drills (0 valid exercises)

| Round | Scenario | Counted |
|---|---|---|
| 1 | a use case's budget lowered below one request | no: no operator notes or times |
| 2 | a use case disabled | no: answer revealed one second after injection (pasted block) |
| 3 | configured ≠ active | no: answer revealed seconds after injection; placeholder text accepted as the diagnosis |
| 4 (repeat of round 1's scenario, another use case) | a use case's budget lowered below one request | no: the operator noticed it 16 s after injection, recorded no diagnosis, and gave up after 33 min |

The harness now enforces the procedure:
- a healthy fleet before each round;
- a diagnosis in the operator's own words before reveal, no earlier than 5 minutes after injection;
- marks for the times, wrong diagnoses, corrective action, pages and commands;
- verified recovery;
- repeats shuffled into the queue;
- a report only when every round is done.

The three spent scenarios were requeued as repeats and shuffled in with the four unseen ones. After round 4 the owner ended the drills; the queued rounds were not run. **Valid exercises: 0 of 4 rounds** (`results/INCIDENTS.md`, `results/incident-drills.json`).

The drills' background traffic behaved as an injected incident should. During round 4, every ai-chat-agent execution (7, about every five minutes) was refused before dispatch with `POLICY_DENIED_COST`, while the other use cases answered. These are the injected symptom, not acceptance failures; drill traffic is excluded from the acceptance totals. No conclusion about operator speed or usability is drawn.

## Original entry points (blocked on the owner's n8n session)

Section B of `OPERATOR_NOTES.md` lists 11 checks of the shipped triggers. A first manual pass at 14:12–14:17 UTC left Talon records for chat (2 answered requests + 1 refusal), email (answered + refusal), lead (refusal) and PDF (answered + refusal). Those records are pre-filled as **time-window candidates**. Still needed:
- the n8n execution ids;
- the lead form submission and the support run, which left no Talon record and must be redone;
- the chat page in a private window and the PDF call without a header, which are n8n-side checks.

The adapted webhook copies are not counted as proof of the original paths.

## Screenshots

Kept in the repository: focused crops of the moments that matter (`screenshots/checkpoints/`) and the Console qualification pages (`screenshots/console-qualification/`: the Sessions list, eight Evidence pages, two Session pages). A run produces the full pages itself (`live.sh shots` and the stages); they are not kept, because the crops carry what they show. In the Configuration crops the installation directory is masked with a grey box; nothing else is altered.

| Checkpoint | Moment |
|---|---|
| `cp-00-*` | configured, no traffic: five use cases waiting, readiness OK |
| `cp-01-*` | after the functional run: five working, Overview |
| `cp-04-*` | first budget run, pdf-analyzer blocked. The cap was lowered to USD 0.000001 after the stage to hold the state, so these are diagnostic and not the workload cap |
| `cp-04c-*` | the bounded concurrent admission test: during, after, a refusal's spending-cap decision |
| `cp-06-*`, `cp-07-*` | policy change: file changed, activated, newest request under the earlier policy |
| `cp-09-*` | after the fallback phase |

## Results files

| File | Content |
|---|---|
| `results/<stage>.jsonl` | one line per execution: case, use case, start, HTTP status and duration, output (truncated), joined Talon records (with type and outcome from Talon's index), verdict and reason |
| `results/SUMMARY.md`, `summary.json` | generated per-stage tables (`live.sh report`) |
| `results/budget-admission.json` | the concurrent admission test, per signed record |
| `results/cost-talon-side.json`, `talon-audit-index.json` | the cost reconciliation and Talon's index receipt (ids, types, outcomes, costs; no prompts or keys) |
| `results/console-qualification/` | the eight records' CLI receipts |
| `results/acceptance-receipts/` | the template suite's three runs |
| `results/*-attempt-*` | runs invalidated by experiment-tooling defects, kept |
