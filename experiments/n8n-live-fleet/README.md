# Live AI fleet operations: Talon × n8n (experiment)

**Version.** This run used the published Talon v1.18.0. It is not the verification of the v1.18.1 patch, which is qualified separately under #679; this record is not updated to v1.18.1.

**Experimental and opt-in.** This is a research record, not a supported installation path; it is never run by CI.

**Question:** does Talon make a portfolio of production n8n AI workflows easier and safer to operate? The question is not whether five workflows return answers. Failures, confusing behaviour and operational gaps count as results.

**Setup:** five published n8n workflows (`examples/n8n/catalogue.json`) ran on n8n Cloud through one Talon v1.18.0 installation, under one company policy. The traffic was real OpenAI plus a real local model (Ollama), and the fleet was operated from the Talon Operations Console.

**To connect your own n8n workflows,** you don't need this experiment: follow the canonical [onboarding guide](../../docs/guides/add-talon-to-existing-app.md) and the [n8n templates guide](../../docs/guides/n8n-templates.md). The customer-facing write-up is [`ARTICLE.md`](ARTICLE.md).

<img src="screenshots/checkpoints/cp-04c-admission-after.png" width="760" alt="After six simultaneous requests against a fresh cap: the PDF analyzer flagged at 91% of its cap with three refused requests; the other four working">

*Six simultaneous requests against a fresh budget: three admitted, three refused before reaching OpenAI. The other four workflows kept working.*

## Results

The acceptance stages are phases A–G plus the bounded admission test. Definitions are in [`RESULTS.md`](RESULTS.md#how-to-read-these-numbers).

| | |
|---|---|
| Functional, real model | 314 executions; 309 with the expected outcome: 282 model answers that passed their check, 27 expected refusals or failures. PDF fields 136/138 exact |
| Workload | 132 executions, none failed; Talon ≤ 2.6% CPU, ≤ 82 MB. Overhead within the provider's variance in 15 pairs (not a general claim) |
| Budget isolation | runaway refused before dispatch, others unaffected. A fresh cap facing 6 simultaneous requests admitted 3, refused 3, and spend stayed under the cap |
| Central policy change | 2.07 s activation, no workflow edited; file vs active policy visible in the Console |
| Data protection | detected personal data refused before dispatch. **Gaps:** two detection-coverage cases (handled privately under SECURITY.md); about 1% of benign answers refused as names |
| Local model + cloud fallback | 11/11 as expected, including "fallback forbidden → nothing reaches the cloud" |
| Console | 8 representative requests traced through the Sessions, Session and Evidence pages and reconciled with the CLI; no exact link to an n8n execution |
| Spend | USD 0.0456 by Talon's estimate through the admission test. With the later drill traffic, Talon's month total (about USD 0.0509) matches OpenAI's dashboard (USD 0.05) at cent precision |
| **Open** | original entry points: **BLOCKED** (owner's n8n session). Blind incident drills: **NOT RUN**, 0 valid exercises of 4 rounds (remaining rounds not run). Billing reconciliation: **PARTIAL** (cent-level agreement; per-model request and token counts not compared) |

Full account: **[RESULTS.md](RESULTS.md)**. Every defect and gap, mapped to the roadmap: **[FINDINGS.md](FINDINGS.md)**.

## Reproduce it

**[PLAYBOOK.md](PLAYBOOK.md)** walks through every step with the expected output and a Console checkpoint, and covers the safety rules. It needs:
- a Linux host with a public HTTPS name;
- an n8n Cloud workspace;
- a dedicated OpenAI project with explicit spending authorization.

The harness's spending checks are best-effort experiment stop thresholds, not an invoice ceiling.

Self-tests (no network, no provider):
```
python3 -m unittest experiments/n8n-live-fleet/harness/tests/test_driver_gate.py
bash experiments/n8n-live-fleet/harness/tests/test_live_safety.sh
```

## What is here

| | |
|---|---|
| [`ARTICLE.md`](ARTICLE.md) | customer-facing engineering article |
| [`PLAYBOOK.md`](PLAYBOOK.md) | step-by-step reproduction with checkpoints, safety rules and troubleshooting |
| [`RESULTS.md`](RESULTS.md) | results phase by phase, how to read them, open items |
| [`FINDINGS.md`](FINDINGS.md) | findings about Talon, the integration and the templates, mapped to existing issues; experiment-tooling defects (fixed) |
| [`CONSOLE_MATRIX.md`](CONSOLE_MATRIX.md) | Sessions, Session and Evidence pages traced and reconciled with the CLI |
| [`COST_RECONCILIATION.md`](COST_RECONCILIATION.md) | Talon's records by source and outcome; the expected provider figures |
| [`COMPARISON.md`](COMPARISON.md) | operating the five workflows in n8n alone vs with Talon (documented vs exercised) |
| [`EXPERIMENT_PLAN.md`](EXPERIMENT_PLAN.md) | design: baseline, environments, spending model, phases, outputs |
| [`OPERATOR_NOTES.md`](OPERATOR_NOTES.md) | the operator's notes (original entry points, incident drills) |
| [`config/`](config), [`datasets/`](datasets) | the company policy used; synthetic inputs with expected results |
| [`harness/`](harness) | `live.sh` (every command), `driver.py` (stages, scoring, spending checks), `incidents.sh` (blind drills), `capture.js` (screenshots), `tests/` |
| [`results/`](results) | one JSON line per execution, generated summaries, receipts; attempts invalidated by tooling defects are kept as a research record and excluded from the totals |
| [`screenshots/`](screenshots) | `checkpoints/` (crops used in the documents) and `console-qualification/` |

Keys stay in Talon's vault inside the experiment's own directory. Nothing secret is committed, and all input data is synthetic. Security-relevant details are handled through [SECURITY.md](../../SECURITY.md)'s private process.
