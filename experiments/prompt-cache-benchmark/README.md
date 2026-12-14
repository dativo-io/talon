# Provider prompt-cache benchmark: recorded live run (#584)

One run of `TestE2E_PromptCacheBenchmark_Live` against the real Anthropic and OpenAI APIs, on 2026-12-13 from 15:22 to 15:29 UTC, run by the maintainer from their own shell. The harness, the plan and how to run it again are described in the [cost governance guide](../../docs/guides/cost-governance-by-agent.md#the-benchmark).

`TestE2E_PromptCacheBenchmark_RecordedEvidence` re-checks these files in CI, without a provider:

```
go test -count=1 -tags=e2e ./tests/e2e -run TestE2E_PromptCacheBenchmark_RecordedEvidence -v
```

## Files

| File | What it is | SHA-256 of the file as written by the run |
|---|---|---|
| `live-20261213T152252/live-20261213T152252-preflight.json` | Written before the first paid call: models, rates, pricing revision and digest, the bound of each workload's largest request, what the unbilled endpoints answered, the ledger before the run | `c1e4f02444a11f65d89333c0f64e22a662efae6102ea1fe23b4c3361abe896b6` |
| `live-20261213T152252/live-20261213T152252.json` | The results: every row's three results, tokens by class, hand and Talon amounts, latencies, provenance | `04afc09cfddd3d72a5d0237f7bedfe867bf67e9e2e23fd6fcd9712a78208256d` |
| `live-20261213T152252/spend-ledger.jsonl` | The experiment's whole aggregate ledger: the run of 2026-12-12 (previous harness) and this run, every reservation and settlement | `ba7bd4e586848aef1b0be60d6c26328bac2d3fac42510e1d956d191aebb1d35c` (unchanged) |

Sanitized: the absolute path of the pricing file on the run's host (`pricing.path`, once in the preflight and twice in the results) is replaced by `pricing/models.yaml`. Nothing else differs from the files the run wrote. They contain no credential, prompt or answer text: only counts, amounts, times, task ids of the synthetic datasets and call ids.

## Provenance

- Talon commit `b3c6d673864e92d348d2badf38803c8a2e52ff0c` (on this branch's history: `git merge-base --is-ancestor b3c6d673 HEAD`). The binary reports `dirty` because one file of the working tree was modified: `.claude/skills/cut-release/SKILL.md`, a skill document that is not compiled into the binary.
- Pricing revision `2026-12-12.2`, digest `sha256:9af3d8878e0cfe7a194dee54b329460c87505a59536126ad278b1d6b24742761`. The preflight confirmed the harness's rates equal the catalogue's: `claude-haiku-4-5` input 1.00, output 5.00, cache read 0.10, cache write 1.25, extended cache write 2.00; `gpt-5.4-mini` input 0.75, output 4.50, cache read 0.075 (USD per million tokens).
- Fixtures `sha256:be026143…` (the digest of the tasks and contexts sent; the test checks it against the tree), evaluator `live-fleet-score-adapted/2`, Anthropic API version `2023-06-01`, expiry wait 6 minutes.

## Results

**Accounting: 19 of 19 scenarios PASS** on the three APIs. 73 calls, all planned calls made, every response finished with readable usage, Talon's tokens by class equal to the reported usage in every scenario, and Talon's amount equal to the hand calculation for every call. Per call, the ledger settles the higher of the two amounts; the run's settlements add up to both totals (USD 0.2970349), which holds only if every call's two amounts are equal. Token counts are compared per scenario, not per call.

**Spend:** USD 0.2970349. Ledger: USD 0.7098025 before the run, USD 1.0068374 after, of the USD 10 cap. No call was above its token bound or its reservation; no reservation of this run is open. The 31 open reservations in the ledger are the Anthropic requests of 2026-12-12 that were refused with HTTP 401; they stay counted at their reservation.

**Tasks**, separate from accounting:

| API | Accepted | Note |
|---|---|---|
| Anthropic Messages, `claude-haiku-4-5` | 29 of 43 | All 14 rejections are invoice extractions: 0 of 5 without caching, 0 of 5 with the automatic control, 1 of 5 with the system-prompt breakpoint. The answers are not recorded, so which check failed is not known |
| OpenAI Chat Completions, `gpt-5.4-mini` | 15 of 15 | |
| OpenAI Responses, `gpt-5.4-mini` | 15 of 15 | |

**Cache, matched Anthropic arms** (same tasks; amount, change against no caching, USD per accepted task):

| Workload | No cache control | Automatic control | Breakpoint after the system prompt |
|---|---|---|---|
| Customer support, 4 one-shot tickets | 0.0243950, 0.0060988 per task | 0.0299570 (+22.8 %), 0.0074892 per task | 0.0110997 (−54.5 %), 0.0027749 per task |
| Document processing, 5 one-shot invoices | 0.0355300, no accepted task | 0.0439138 (+23.6 %), no accepted task | 0.0135054 (−62.0 %), 0.0135054 per task |
| Growing conversation, 4 turns | 0.0255550, 0.0063888 per task | 0.0117103 (−54.2 %), 0.0029276 per task | 0.0119740 (−53.1 %), 0.0029935 per task |

The automatic control wrote the prompt on every one-shot call and read nothing back. Repeated 6 minutes after the write, Anthropic's standard retention had expired (read 0, wrote 5,474 again); 1-hour retention read 5,473; OpenAI read 4,992 on both APIs. `gpt-5.4-mini` reported cache reads in all 8 of its scenarios.

Limits: one run, small samples, one model per provider. Amounts are list prices applied to the usage each provider reported, not a provider invoice.
