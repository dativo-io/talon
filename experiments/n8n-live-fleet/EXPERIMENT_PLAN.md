# Live AI fleet operations: experiment plan

**Question:** does Talon make a portfolio of production n8n AI workflows easier and safer to operate? Not: do five workflows return answers. Failures, confusing behaviour and operational gaps are results.

**Baseline artifact:** the published Talon v1.18.0 executable, sha256 `afb046b4156150416df21f57a983a7539e2de0a8a0fa544934024f70f98553e8`, `Talon 1.18.0`, commit `09c68796` (verified with `scripts/verify-release.sh`). No unreleased product change is used; a product fix, if one is needed, is a separate patch with its own qualification.

**Workloads:** the five shipped exports listed in `examples/n8n/catalogue.json` (PR #672), unchanged: `ai-chat-agent` (Internal IT), `email-assistant` (Customer Support), `pdf-analyzer` (Finance), `lead-qualification` (Sales Operations), `support-fallback` (Customer Support).

**Result vocabulary:** PASS (an observed result is referenced), FAIL, BLOCKED (a prerequisite is missing), NOT RUN, NOT SUPPORTED (the released product cannot do it; the exact limitation is named).

## Environments

| | Primary | Secondary |
|---|---|---|
| n8n | the owner's n8n Cloud workspace (3.5.3 at last check) | self-hosted n8n 2.49.5 (the pinned release), for automation and diagnosis |
| Talon | one dedicated installation on the host (`~/talon-n8n-live`), 127.0.0.1 only | the same executable |
| Reachability | Caddy 2.11.9, public HTTPS name, valid certificate, forwards only `/v1/proxy/*` | loopback |
| Providers | real OpenAI (a dedicated project and key, in Talon's vault); real Ollama on 127.0.0.1 for Phase G | the counting stand-ins for deterministic regression |
| Console | `talon ui serve` on 127.0.0.1:8797, reached through an SSH tunnel (`ssh -L 8797:127.0.0.1:8797`) | — |

## Spending model and safety

- Models: `gpt-4o-mini` for chat, email, PDF and lead; `gpt-4o` as support's primary (the shipped workflow's model). Both are priced in the released catalogue.
- Estimate (Talon's price list, assumption 1,200 input and 250 output tokens per request; agent turns take two requests): ~400 `gpt-4o-mini` requests ≈ $0.15; ~100 `gpt-4o` requests ≈ $0.50; comparison and fallback ≈ $0.10. **Expected total ≈ $0.75; requested authorization: $5.00** (the suggested allowance), an experimental allowance, not an invoice guarantee.
- Harness stop thresholds (best effort), checked before every paid execution against Talon's month-to-date accounting plus a ledger of direct baseline requests, with a reserve per execution in flight (USD 0.01, 4 requests, 4,000 tokens): USD 3.00 (or the authorization, if lower), 800 model requests, 1,500,000 tokens. Unavailable or incomplete accounting stops the run. Concurrency ≤ 10; n8n retries left at the node default and counted. Not a provider invoice ceiling: in-flight requests complete, and amounts are Talon's estimate.
- Provider side (owner): a dedicated OpenAI project, a project budget/alert at $5, a key used only here, revoked at the end.
- Emergency stop: `harness/live.sh stop` stops Talon (no further dispatch), the Console, the front, the background traffic and Ollama; then the owner revokes the key in the OpenAI console and unpublishes the n8n workflows.
- All inputs synthetic (`datasets/`); Gmail stays disabled; no email, payment or business record is created.

## Company policy (`config/talon.config.template.yaml`)

`pii_action: block` (default), `forbidden_tools: ["delete_*"]` and `blocked_models` (constraints), per-use-case budgets in each use case's file. Distinguished in the report: defaults vs constraints; use-case budgets vs organization ceilings (`constraints.max_daily_cost` / `max_monthly_cost`, which bind every use case individually, not an aggregate); model vs provider restrictions; configured vs proven-active policy (`talon agents show --effective`: `loaded_matches_file`).

Budgets: four use cases at $1.00/day, $5.00/month; the runaway use case (`pdf-analyzer`) calibrated in Phase D from observed request costs (initially $0.002/day).

## Phases (each independently runnable: `harness/live.sh <stage>`)

| Phase | What | Gate | Key observations |
|---|---|---|---|
| A prepare | executable verified; installation; OpenAI key (owner, stdin); five use cases; budgets; Console; HTTPS front; private routes refused; imports | none (no paid request) | status progression Not active → Waiting for its first request → Working, captured, not assumed |
| B smoke, then expand | 3, then ~20 real executions per workflow; quality per case (`datasets/`) | spend authorization | answer quality, tokens, Talon cost, latency, evidence ids; n8n execution vs model request kept apart |
| C workload | sequential; 5 concurrent; 10 concurrent if budget allows; 10–15 min sustained, bounded rate; direct-vs-Talon on a small alternating subset | authorization | success rate, P50/P95 (sample sizes stated), provider errors, CPU/RSS, evidence growth, Console freshness, retries |
| D budget isolation | runaway use case below / near / at cap, concurrent competition, denials; the other four continue; recovery after a raised budget | authorization | admission mechanism as implemented, admitted vs denied, variance estimate vs settled, any overshoot and why |
| E policy change | before; file changed not restarted; restarted (interruption measured); restore | authorization | configured vs active in CLI and Console; historical evidence still verifies; workflow checksums unchanged |
| F data protection | benign vs email/phone/identifiers in chat, email, PDF text, enquiry text; minimization as workflow behaviour | authorization | detected → refused, not dispatched (stand-in counter where independent; otherwise "Talon's signed dispatch record" says so); false positives/negatives |
| G fallback (P1) | Ollama primary (real local model), failure, OpenAI fallback (real), forbidden fallback, PII, budget, restore | owner approval to run Ollama | protocol fit (Chat Completions vs n8n's Responses API), local latency/CPU, selected provider/model in evidence |
| H incidents | I1–I7 injected one at a time; owner diagnoses blind; answer key kept outside the repo until the exercise ends | owner time | detect / identify / cause / evidence / recover times; pages, commands, wrong turns |
| I Console | Overview, AI Use Cases, Summary, Costs, Policy & Runtime, Sessions, Evidence, Configuration, System, reconciled with CLI | — | page-by-page matrix (to be filled) |

## Outputs

`results/*.jsonl` (sanitized, one line per execution: test case, use case, model/provider, outcome, quality, tokens, Talon cost, durations, evidence ids), `results/SUMMARY.md` (generated), `screenshots/` with provenance, `FINDINGS.md`, `RESULTS.md`; the step-by-step guide is `PLAYBOOK.md`. No key, token, cookie or raw log with secrets is committed.
