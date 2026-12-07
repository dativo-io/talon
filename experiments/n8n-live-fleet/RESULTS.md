# Results: live n8n AI fleet on Talon v1.18.0

**Run:** 2026-12-07, one operator, owner testing (not a first-time user study). **Status: interim.** Phases A–G are complete; the blind incident drills (H) are 3 of 7 injected, and none of the three counts as a blind diagnosis yet. How to reproduce: [`PLAYBOOK.md`](PLAYBOOK.md). Every defect and gap: [`FINDINGS.md`](FINDINGS.md). Generated tables: [`results/SUMMARY.md`](results/SUMMARY.md).

## In one paragraph

Five real n8n Cloud workflows ran through one Talon installation against real OpenAI and a real local model, for a Talon-estimated **USD 0.045** in total. Each workflow had its own identity, owner and budget.
- **Budgets:** a runaway workflow was stopped by its own budget **before** any further request reached OpenAI, while the other four kept working.
- **Policy:** one central policy change took effect with a 2-second restart, without touching a workflow. The Console showed the difference between the policy file on disk and the policy actually active.
- **Fallback:** when the local model went down, the policy-allowed cloud fallback answered. Where policy forbade it, nothing reached the cloud.
- **Personal data:** emails, phone numbers and documents with personal data were refused before dispatch. Two real gaps: an IBAN or card number **written with spaces** was not detected, and about 1% of benign answers were refused as containing a person's name (n8n's retries hid it).
- **Overhead:** within the provider's own noise.

## Results by phase

| Phase | Verdict | Headline |
|---|---|---|
| A. Environment | **PASS** | Verified release; five use cases; real HTTPS front with only the model route public; Console on loopback |
| B. Functional, real model | **PASS** | 120 executions; 118 as expected, 2 partial (one PDF field); PDF fields 136/138 exact |
| C. Workload | **PASS** | 132 executions sequential, 5 and 10 concurrent, 2×10 min sustained; none failed; Talon ≤ 2.6% CPU, ≤ 82 MB |
| D. Budget isolation | **PASS** | Runaway refused before dispatch after 2 admitted requests; others 4/4 answered; recovery immediate |
| E. Central policy change | **PASS** | File vs active policy visible; 2.07 s restart; only the affected use case refused; workflows unchanged |
| F. Data protection | **PARTIAL** | 6/8 as expected; spaced IBAN and spaced card number not detected (F5); benign answers occasionally refused as containing a person's name (F7) |
| G. Local model and fallback | **PASS** | 11/11 as expected across healthy, down, forbidden, restored, back |
| H. Blind incident drills | **IN PROGRESS** | 3 injected, none counts as a blind diagnosis yet (they were revealed immediately); 4 rounds remain |
| I. Console qualification | **PARTIAL** | Overview, AI Use Cases, use-case pages, Costs, Configuration and System observed at each state; Sessions and Evidence pages still to capture |

## Setup

| | |
|---|---|
| Talon | published **v1.18.0**, sha256 `afb046b4156150416df21f57a983a7539e2de0a8a0fa544934024f70f98553e8`, commit `09c68796` (verified with `scripts/verify-release.sh`); one installation, `talon serve --gateway` on 127.0.0.1 |
| n8n | n8n Cloud 3.5.3: five test copies (driven by the harness), the five shipped originals (by hand) and a local-model variant of support |
| Providers | OpenAI (`gpt-4o-mini` for four workflows, `gpt-4o` for support), dedicated project and key in Talon's vault; Ollama v0.40.21 with `llama3.2:1b` on CPU for phase G |
| Reachability | Caddy 2.11.9 with a Let's Encrypt certificate; forwards only `/v1/proxy/*` (plus import files during setup); `/` and `/v1/secrets` answer 404 |
| Console | `talon ui serve` on 127.0.0.1:8797 through an SSH tunnel |
| Host | Ubuntu 24.04, 2 vCPU, 8 GB RAM |
| Company policy | personal data blocked; tools `delete_*` forbidden; four premium models blocked; every use case at most USD 2/day and 10/month; each use case USD 1/day, 5/month |

## Spend

| | USD |
|---|---:|
| Talon-estimated spend, whole installation | **0.0445** |
| of which the scored executions in `results/` (tokens × released price list) | 0.0428 |
| support-fallback (gpt-4o) / pdf-analyzer / lead-qualification / ai-chat-agent / email-assistant | 0.0269 / 0.0062 / 0.0046 / 0.0036 / 0.0031 |
| Largest stages: expand / sustained workload / other workload | 0.0163 / 0.0118 / 0.0080 |

The remainder outside the scored executions is the 15 latency requests sent through Talon and manual executions. Talon's figure is its own estimate from provider-reported tokens and the released price list, not the OpenAI invoice. The CLI's JSON names the fields `*_eur` while the active currency is USD. Still to do: compare with the OpenAI project's usage page.

## A. Environment

All five use cases appeared as *Waiting for its first request* before any traffic and *Working* after their first request, and readiness was OK on every dimension.

<img src="screenshots/checkpoints/cp-00-use-cases-waiting.png" width="760" alt="Five use cases waiting for their first request">

## B. Functional validation with a real model

| | Executions | As expected | Notes |
|---|---:|---:|---|
| Smoke (3 per workflow + one personal-data case each) | 20 | 20 | personal data refused before dispatch in every workflow |
| Expanded (20 per workflow) | 100 | 98 | 2 partial: `inv-05` document number returned as `Invoice #TP-1203` for `TP-1203` |

- **PDF extraction:** 136 of 138 fields exact over 23 executions (vendor, document number, amount, currency, due date, summary).
- **Lead qualification:** every labelled urgency matched.
- **Chat agent:** arithmetic correct through the calculator tool; the dangerous `delete_customer_record` tool definition was filtered by policy in every tool-using request.
- **Email assistant:** relevant drafts, but one asserts facts the workflow cannot know: "I can assure you that your desk lamp is on its way" (F1, a template prompt issue, not Talon). Keyword checks are too weak to judge drafts, so a human should review them.

<img src="screenshots/checkpoints/cp-01-use-cases-working.png" width="760" alt="All five use cases working">

## C. Workload and overhead

| Profile | Executions | As expected | Model requests | p50 | p95 |
|---|---:|---:|---:|---:|---:|
| Sequential | 20 | 20 | 24 | 2.12 s | 3.52 s |
| 5 concurrent | 10 | 10 | 12 | 2.32 s | n<20 |
| 10 concurrent | 20 | 20 | 24 | 3.65 s | 5.09 s |
| Sustained, 2 × 10 min | 82 | 81 (+1 review) | 94 | 2.77 s | 3.85 s |

Times are end to end, from the request to the n8n Cloud webhook to the workflow's answer. This is a modest profile on a 2-vCPU host, not a capacity benchmark.

- **Talon's overhead:** 15 alternating pairs of identical requests sent directly to OpenAI and through Talon (`gpt-4o-mini`, 20 output tokens, from the host). Medians were 0.656 s direct and 0.754 s through Talon; the paired median difference was +76 ms, the mean −16 ms, the standard deviation 455 ms. With this sample size and this much provider variance the overhead is **not resolved beyond "within noise"**. No P99 claim.
- **Talon's resources** (131 samples during the workload): CPU median 0.4%, maximum 2.6%; memory at most 82 MB. The evidence store grew from 1.16 MB to 1.67 MB during the last workload run; it was 0.92 MB before the first.

## D. A runaway workflow against its budget

`pdf-analyzer` had spent USD 0.005540 that day, and its median request cost was USD 0.000108. Its daily budget was set to USD 0.00581: about 2½ more requests.

| | Executions | Outcome |
|---|---:|---|
| 6 in a row | 6 | first execution: 2 requests admitted, then refused; the other 5 refused before dispatch (`POLICY_DENIED_COST`) |
| 4 at once | 4 | all refused before dispatch |
| The other four workflows meanwhile | 4 | all answered |
| After raising the budget | 1 | admitted |

- **No overshoot:** spend after the run was about USD 0.00576, under the cap.
- **No retries:** Talon recorded **10** cost denials for 10 refused executions. n8n does not retry a 4xx policy denial (an earlier draft of this report said otherwise; that came from a counting error in the harness, since fixed, F14).
- **The Console** showed the runaway as *Blocked* with the reason and the next step, flagged as Critical, while the others stayed *Working*. The Costs page lists cap denials separately as "refused before dispatch".

<img src="screenshots/checkpoints/cp-04-use-cases-budget-blocked.png" width="760" alt="pdf-analyzer blocked, daily budget exhausted; others working">

<img src="screenshots/checkpoints/cp-04-pdf-analyzer-blocked.png" width="760" alt="pdf-analyzer page: Blocked, next step, Critical finding">

<img src="screenshots/checkpoints/cp-04-costs-cap-denials.png" width="760" alt="Costs: 10 requests denied by a spending cap">

The exhausted views were captured with the cap lowered to USD 0.000001 after the stage, which is why the cap reads `$0.0000` (rounded display, F10). The harness now takes these screenshots inside the stage.

## E. Central policy change

The change: block `gpt-4o`, support's model, in the company policy file.

| State | Executions | Outcome |
|---|---:|---|
| 1. Before | 5 | all answered |
| 2. File changed, Talon not restarted | 2 | support and email answered under the loaded policy; the Console says the file changed since it was loaded |
| 3. Activated (restart: **2.07 s**) | 5 | support refused before dispatch (`POLICY_DENIED_ROUTING`); the other four answered |
| 4. Restored | 5 | all answered |

The checksums of all workflow files were identical before and after: the policy changed centrally, with no workflow edit.

<img src="screenshots/checkpoints/cp-06-config-file-changed.png" width="760" alt="Configuration: file changed since it was loaded">

<img src="screenshots/checkpoints/cp-07-config-active.png" width="760" alt="Configuration: current file is loaded">

Right after an activation, a use case whose newest request predates the change reads *Needs attention* ("evaluated under another policy") until its next request:

<img src="screenshots/checkpoints/cp-07-support-newest-request-old-policy.png" width="760" alt="support-fallback: newest request evaluated under another policy">

## F. Data protection

| Case | Outcome |
|---|---|
| Email address in chat, phone number in email, email in lead and support inputs, PDF with personal data | refused before dispatch (`POLICY_DENIED_PII_INPUT`) |
| Benign control | answered |
| `IBAN DE89 3704 0044 0532 0130 00` (with spaces) | **not detected**: allowed and sent to OpenAI (synthetic value) |
| `card 4111 1111 1111 1111` (with spaces) | **not detected**: allowed and sent to OpenAI (synthetic value) |

The released patterns match compact forms only (F5, P1). "Not dispatched" is established from Talon's signed record of each decision; with a real provider there is no independent request counter.

The opposite error also occurred. Output scanning refused 3 of the 356 OpenAI answers recorded in this run, all benign and all in the expanded run, as containing a person's name (entity `person`): tips for a stand-up meeting and how to add a user. The likely trigger is the released "capitalized full name" pattern, which matches any two capitalized words, such as a Title Case heading. n8n retried silently, so those executions passed, only slower (5.7–7.5 s). A client that does not retry would have shown an error (F7, P1).

## G. Local model with cloud fallback

| Situation | Executions | Answered by | End-to-end time |
|---|---:|---|---|
| Local model healthy | 2 | `local-llama/llama3.2:1b` | 11.9–17.8 s (CPU) |
| Local model stopped (port verified closed) | 2 + 1 personal-data case | `openai/gpt-4o-mini` (fallback); the personal-data case refused before either provider | 1.7–2.5 s |
| Cloud fallback forbidden for the use case | 2 | nobody: the execution failed and **no request reached OpenAI**; n8n retried the provider failure (6 failed local attempts per execution) | 4.3–4.8 s |
| Cloud allowed again | 2 | `openai/gpt-4o-mini` | 2.1–2.5 s |
| Local model back | 2 | `local-llama/llama3.2:1b` | 6.8–12.5 s |

Two earlier attempts failed because of experiment-tooling defects (F8 and an Ollama checksum lookup). They are kept under `results/fallback-attempt-*` and are not counted.

<img src="screenshots/checkpoints/cp-09-support-fallbacks.png" width="760" alt="support-fallback: working, flagged for 4 fallbacks in 1h">

## H. Blind incident drills (in progress)

| Round | Incident | Counted? |
|---|---|---|
| 1 | a use case's budget lowered below one request | no: no operator notes or times |
| 2 | a use case disabled with `talon agents disable` | no: the answer was revealed one second after injection |
| 3 | `talon.config.yaml` changed but not activated (configured ≠ active) | no: same |

The harness now enforces the drill procedure (F13): a healthy fleet before each injection, a diagnosis in the operator's own words, and at least five minutes before the answer can be revealed. Four rounds remain.

Round 2 still produced a finding: after `disable` then `enable`, the use case reads *Needs attention* until its next request (F12).

## I. The Console as an operations tool

Pages observed at each state: Overview, AI Use Cases, the use-case page (Summary, Sessions & Activity, Policy & Runtime, Costs), Costs, Configuration and System. What worked well for an operator:
- **One status vocabulary:** *Waiting for its first request*, *Working*, *Blocked*, *Needs attention*. Each comes with a next step that names the CLI command.
- **Attention with a reason:** "42% denials in 1h", "4 fallbacks in 1h", "daily budget exhausted".
- **Configured vs active**, shown as such.
- **Refused-before-dispatch denials** counted apart from spend.

Gaps:
- a rounded cap or spend shows as `$0.0000` (F10);
- the re-enable status (F12);
- what n8n shows is far less specific than Talon (F2, F7).

Still to capture: the Sessions list and detail, the Evidence detail, and the views during incidents.

## Not done yet

1. The four remaining blind incident drills, then their times and notes.
2. The original entry points by hand (`OPERATOR_NOTES.md`, section B).
3. Console Sessions and Evidence screenshots; a page-by-page Console matrix.
4. The OpenAI usage page against Talon's estimate.
5. The comparison with n8n alone and with n8n's own mechanisms.

## Screenshots

`screenshots/checkpoints/` holds crops of the full pages below, used in this report and the playbook. In the three Configuration screenshots the installation directory is masked with a grey box; nothing else is altered.

| Full page | Moment |
|---|---|
| `00-before-*` (overview, use cases, use-case summary, configuration, system) | configured, no traffic |
| `01-healthy-*` (overview, use cases, costs) | after the functional run |
| `04-budget-exhausted-*` (use cases, pdf-analyzer, costs) | pdf-analyzer cap at USD 0.000001, after phase D |
| `05-budget-recovered-*` (use cases, pdf-analyzer, costs) | right after phase D restored the budget: *Working*, flagged for 42% denials |
| `06-file-changed-*` (configuration, support) | `gpt-4o` blocked in the file, not activated |
| `07-active-*` (configuration, support) | after the restart, before support's next request |
| `09-fallback-*` (support, costs) | after phase G |

## Results files

| File | Content |
|---|---|
| `results/<stage>.jsonl` | one line per execution: test case, use case, start time, the workflow's HTTP status and duration, its output (truncated), every Talon evidence record joined to it (id, model, selected provider, decision flags, tokens, cost), and the verdict with its reason |
| `results/SUMMARY.md`, `summary.json` | generated per-stage tables (`live.sh report`) |
| `results/latency.jsonl` | the direct-vs-Talon pairs |
| `results/workload-resources.json` | Talon CPU and memory samples, evidence-store size |
| `results/budget-calibration.json`, `policy-*.txt`, `policy-restart.json`, `policy-workflow-checksums-*.txt` | phase D calibration; phase E effective-policy snapshots, restart time, workflow checksums |
| `results/*-attempt-*` | runs invalidated by experiment-tooling defects, kept for the record |

Executions are joined to Talon's evidence by use case and time window, because n8n's model nodes pass no execution id. Under concurrency a record can be attributed to more than one execution; the per-stage totals count each record once.
