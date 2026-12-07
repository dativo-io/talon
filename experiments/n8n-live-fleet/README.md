# Live AI fleet operations: Talon × n8n

**Question:** does Talon make a portfolio of production n8n AI workflows easier and safer to operate? The question is not whether five workflows return answers. Failures, confusing behaviour and operational gaps count as results.

Five shipped n8n workflows (`examples/n8n/catalogue.json`) run on n8n Cloud through one Talon v1.18.0 installation, under one company policy. The traffic is real OpenAI plus a real local model (Ollama), and the fleet is operated from the Talon Operations Console. Never run by CI.

<img src="screenshots/checkpoints/cp-04-use-cases-budget-blocked.png" width="760" alt="The Console during the budget phase: one workflow blocked by its own budget, the other four working">

*One runaway workflow blocked by its own budget, before any further request reached OpenAI. The other four keep working.*

## Results so far

| | |
|---|---|
| Functional, real model | 118 of 120 executions as expected; PDF fields 136/138 exact |
| Workload | 132 executions up to 10 concurrent, none failed; Talon ≤ 2.6% CPU, ≤ 82 MB; overhead within the provider's noise |
| Budget isolation | runaway refused before dispatch; the other four unaffected; immediate recovery |
| Central policy change | 2.07 s activation, no workflow edited; file vs active policy visible in the Console |
| Data protection | detected personal data refused before dispatch; **gaps:** IBAN and card numbers written with spaces not detected; about 1% of benign answers refused as containing a name |
| Local model + cloud fallback | 11/11 as expected, including "fallback forbidden → nothing reaches the cloud" |
| Blind incident drills | in progress (4 of 7 rounds remain) |
| Spend | **USD 0.045** in total (Talon's estimate) |

Full account with screenshots: **[RESULTS.md](RESULTS.md)**. Every defect and gap: **[FINDINGS.md](FINDINGS.md)**.

## Run it yourself

**[PLAYBOOK.md](PLAYBOOK.md)** walks through every step with the expected output and a Console screenshot at each checkpoint. Budget about 3½ hours and a few US cents of OpenAI usage.

## What is here

| | |
|---|---|
| [`PLAYBOOK.md`](PLAYBOOK.md) | step-by-step guide with checkpoints and troubleshooting |
| [`RESULTS.md`](RESULTS.md) | results of our run, phase by phase, with screenshots |
| [`FINDINGS.md`](FINDINGS.md) | findings about Talon, the integration and the templates; experiment-tooling defects (fixed) |
| [`EXPERIMENT_PLAN.md`](EXPERIMENT_PLAN.md) | design: baseline, environments, spending model, phases, outputs |
| [`OPERATOR_NOTES.md`](OPERATOR_NOTES.md) | the operator's notes template (manual entry points, incident drills) |
| [`config/talon.config.template.yaml`](config/talon.config.template.yaml) | the company policy used |
| [`datasets/`](datasets) | synthetic inputs with expected results (`invoices/truth.json` is the PDF ground truth) |
| [`harness/`](harness) | `live.sh` (every command), `driver.py` (stages and scoring), `incidents.sh` (blind drills), `capture.js` (screenshots) |
| [`results/`](results) | one JSON line per execution, `SUMMARY.md` (generated), attempts invalidated by tooling defects |
| [`screenshots/`](screenshots) | full Console pages per moment; `checkpoints/` holds the crops used in the guides |

Keys stay in Talon's vault inside the experiment's own directory. Nothing secret is committed, and all input data is synthetic.
