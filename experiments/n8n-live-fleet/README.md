# n8n live AI fleet operations experiment

Does Talon make a portfolio of n8n AI workflows easier and safer to operate? Five shipped n8n workflows (`examples/n8n/catalogue.json`), one Talon v1.18.0 installation, one company policy, real OpenAI (and, in Phase G, a real local model through Ollama), the real Operations Console, and an owner acting as operator in blind incident drills.

**Status: authorized (up to USD 5, 2026-12-07); ready for the owner runbook.** No paid request has been made yet.

| File | |
|---|---|
| [`EXPERIMENT_PLAN.md`](EXPERIMENT_PLAN.md) | question, baseline artifact, environments, spending model and hard stops, phases A–I, outputs |
| [`OWNER_RUNBOOK.md`](OWNER_RUNBOOK.md) | the owner's steps, in order, with expected results |
| [`config/talon.config.template.yaml`](config/talon.config.template.yaml) | the experiment's company policy (released schema) |
| [`datasets/`](datasets) | synthetic inputs with expected results; `invoices/truth.json` is the PDF ground truth |
| [`harness/live.sh`](harness/live.sh) | opt-in harness; paid stages require `LIVE_PROVIDER=1` and `SPEND_AUTHORIZED_USD` (≤ 5) and stop at the hard limits |
| `results/` | sanitized machine-readable results (written by the harness) |

Never run by CI. Keys stay in Talon's vault in the experiment's own directory; nothing secret is committed.
