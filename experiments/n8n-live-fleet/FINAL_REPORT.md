# n8n live AI fleet operations: report (interim, 2026-12-07)

**Status:** Waves 1–2 complete; Phase G (real local-to-cloud fallback) **PASS** on the third attempt (the first two were blocked by harness defects, kept as records); Phase H (blind drills) **IN PROGRESS**: 2 of 7 injected, neither counts as a blind diagnosis (I1 without notes; I6 revealed one second after injection because the commands were pasted as one block; the harness now refuses that sequence); 5 blind rounds remain. Owner/operator testing only.

**Baseline:** published Talon v1.18.0, sha256 `afb046b4156150416df21f57a983a7539e2de0a8a0fa544934024f70f98553e8`, commit `09c68796`. n8n Cloud 3.5.3 (`dativo-talon` workspace). Real OpenAI (`gpt-4o-mini`; `gpt-4o` for support), dedicated project, authorization USD 5. Ollama v0.40.21 (verified archive), `llama3.2:1b`, CPU only. Host: Ubuntu 24.04, 2 vCPU, 8 GB. Front: Caddy 2.11.9, Let's Encrypt, only `/v1/proxy/*` (plus import files during setup).

**Spend:** Talon-estimated **USD 0.0434** for the whole run (support-fallback 0.0263, pdf-analyzer 0.0061, lead-qualification 0.0045, ai-chat-agent 0.0034, email-assistant 0.0031); the CLI's JSON names the fields `*_eur` while `currency` is USD (known finding). Talon's estimate, not the OpenAI invoice; compare with the project's usage page.

## Results by phase

| Phase | Result | Evidence (results/) |
|---|---|---|
| A environment | **PASS**: verified executable; five use cases with owners and budgets; real OpenAI through the HTTPS front; `/v1/secrets` and `/` 404; Console on loopback via SSH tunnel; status progression observed: all five *Waiting for its first request* before traffic, *Working* after | `screenshots/00-before-*`, `01-healthy-*` |
| B functional, real model | **PASS** with one quality finding: smoke 20/20; expand 100 executions, 98 as expected + 2 partial | `smoke.jsonl`, `expand.jsonl` |
| C workload | **PASS** (modest profile, not a capacity benchmark): sequential, 5 and 10 concurrent, 10-min sustained (two runs); no failed execution | `workload-*.jsonl`, `workload-resources.json`, `latency.jsonl` |
| D budget isolation | **PASS**: admission behaves as the released contract describes (denied before dispatch when the remaining budget does not cover the estimate); the other four continued; recovery after raising the budget. Console at exhaustion: pdf-analyzer **Blocked** "daily budget exhausted", the others Working | `budget-*.jsonl`, `budget-calibration.json`, `screenshots/04b-exhausted-*` |
| E central policy change | **PASS**: configured vs active distinguished in CLI and Console; activation by restart in 2.07 s; affected use case denied before dispatch, others continued; workflow files unchanged (checksums equal) | `policy-*.jsonl`, `policy-*.txt`, `screenshots/06-*`, `07-*` |
| F data protection | **PARTIAL**: 6/8 as expected; spaced IBAN and spaced card number not detected (allowed and dispatched; synthetic values) | `data.jsonl` |
| G real fallback | **PASS**: real `llama3.2:1b` (Ollama, CPU) answered as primary; with Ollama stopped (port verified closed) real `gpt-4o-mini` answered as the policy-valid fallback; detected personal data refused before either provider; with `allowed_providers: ["local-llama"]` the fallback was never used (no OpenAI dispatch) and the run failed; restore and local-back as expected. Not exercised here: a budget denial with the local primary (Phase D covered budget denial before dispatch) | `fallback-*.jsonl`, `screenshots/09-*`; earlier attempts in `fallback-attempt-1-blocked/`, `fallback-attempt-2-ollama-not-stopped/` |
| H blind incidents | **IN PROGRESS**: I1 and I6 injected and recovered without a blind diagnosis (no times); 5 rounds remain, with times recorded by `incident mark` | `/tmp/.../private/` (answer key and marks, private until the drills end) |
| I Console | **PARTIAL**: Overview, AI Use Cases, Costs, Configuration, System, use-case pages captured at several states; Sessions/Evidence pages and incident views still to capture | `screenshots/` |

## Measurements

- **Answer quality (synthetic ground truth):** PDF extraction 23 executions, 136 of 138 fields exact; both misses are `document_number` returned as `Invoice #TP-1203` for `TP-1203` (prefix). Lead urgency: all labelled cases matched (smoke and expand). Chat arithmetic correct with the calculator; the `delete_customer_record` tool definition filtered in every tool-using request. Email drafts: relevant, but one states facts the workflow cannot know (F1); automatic keyword checks are too weak for drafts: human review recommended.
- **Workflow latency (n8n Cloud → Talon → OpenAI, end to end):** expand p50 1.95 s, p95 3.57 s (n=100); sustained p50 2.77 s, p95 3.85 s (n=82); 10 concurrent p50 3.65 s, p95 5.09 s (n=20).
- **Talon overhead (direct OpenAI vs through Talon, 15 alternating pairs, `gpt-4o-mini`, 20 output tokens, from the VM):** p50 0.656 s direct vs 0.754 s via Talon; paired median difference +76 ms, mean −16 ms, standard deviation 455 ms. With n=15 and provider variance this large, the overhead is **not resolved** beyond "tens of milliseconds, within noise"; no P99 claim.
- **Talon resources during workload:** CPU median 0.4 %, max 2.6 %; RSS ≤ 82 MB; evidence store 0.92 MB → 1.67 MB over the run.
- **Budget (pdf-analyzer):** spent USD 0.005540 before; median request cost USD 0.000108; cap set to USD 0.00581 (2.5 requests' headroom). First execution: 2 requests admitted, the next denied (`POLICY_DENIED_COST`); all later sequential and concurrent executions denied before dispatch. No overshoot observed (spend after ≈ 0.00576 ≤ cap). n8n's OpenAI client retried each 403 three times, so 4 concurrent executions produced 16 denial records (F6). Unaffected use cases: 4/4 answered during exhaustion. Recovery: budget restored, next request admitted.
- **Fallback latency (support, n8n Cloud end to end):** local model 6.8–17.8 s (CPU, 2 vCPU); after a local failure, the OpenAI fallback answered in 1.7–2.5 s; the forbidden-fallback runs failed in 4.3–4.8 s after n8n's retries (6 local error records per execution).
- **Policy change:** state 2 (file blocks `gpt-4o`, not restarted): support and email still answered under the loaded policy; the Console's Configuration page shows "Gateway config: file changed since it was loaded" next to the active generation. State 3 (after a 2.07 s restart): support refused (`POLICY_DENIED_ROUTING`, no dispatch per Talon's record), the other four answered. State 4 restored: all five answered. Workflow export checksums identical before and after.

## What is still owed

2. Phase H: the five remaining blind drills (`incident mark` records the times; notes in `OPERATOR_NOTES.md` section H).
3. Console screenshots of Sessions and Evidence pages, and during incidents.
4. Original entry points by hand (section B of `OPERATOR_NOTES.md` is empty).
5. Comparative assessment (n8n alone vs n8n with native mechanisms vs Talon), the article and the starter kit, after the remaining evidence.

Findings: [`FINDINGS.md`](FINDINGS.md).
