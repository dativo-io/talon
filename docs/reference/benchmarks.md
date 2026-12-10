# Reproducible Benchmarks

**Status:** stable · **Scope:** gateway pipeline overhead, PII scan latency, evidence write throughput.

The documented **under 15 ms excluding upstream latency** pipeline target ([what Talon does to your request](../explanation/what-talon-does-to-your-request.md)) applies to the small-payload, non-streaming mock-upstream benchmark; it is not a production performance guarantee. This document defines how to reproduce the micro-benchmarks behind that claim,
what each number measures, and what is intentionally out of scope.

The authoritative numbers for a given machine are whatever `make benchmarks` prints
when you run it locally. Results vary with CPU, Go version, SQLite build, and load;
do not treat a single snapshot as a SLA.

## Quick start

```bash
make benchmarks
```

Or with a saved snapshot file:

```bash
scripts/run-benchmarks.sh -o /tmp/talon-benchmarks.md
```

Requirements: the Go toolchain specified by the matching release's `go.mod` (Go 1.26.11 for v1.17.0; CI uses `go-version-file: go.mod`), CGO enabled (SQLite), repo root checkout.

## What we measure

| Metric | Go benchmark | Package | What it includes |
|--------|--------------|---------|------------------|
| **Gateway pipeline overhead** | `BenchmarkGatewayPipelineOverhead` | `internal/gateway` | One non-streaming `ServeHTTP` round trip: route, agent auth, request extract, PII scan, OPA policy evaluation, forward to a **local** `httptest` mock upstream, response PII scan, signed evidence write, metrics. Representative payload includes EU email + IBAN patterns. |
| **Gateway overhead — large Anthropic prompt** (informational) | `BenchmarkGatewayPipelineOverheadLargePrompt` | `internal/gateway` | Same non-streaming `ServeHTTP` round trip through the Anthropic wire format (`/v1/messages`), with a deterministic ~50KB system prompt built from a repeated fixed sentence containing a corpus email — exercises the PII scanner at large-prompt scale. |
| **PII scan latency** | `BenchmarkPIIScan` | `internal/classifier` | One `Scanner.Scan` on fixed text (email, IBAN, card). Isolates classifier cost without HTTP or SQLite. |
| **Session budget lookup** (#198) | `BenchmarkSessionBudgetLookup` | `internal/gateway` | The per-request cost the session budget check adds to the hot path: one agent-scoped tuple read (`GetByExternal`) + one stage-count read on a 200-session SQLite store. Budget: **< 1 ms** per op (measured ~0.03 ms on the reference laptop). |
| **Admission spend read** (#575, diagnostic) | `BenchmarkAdmissionSpendRead` | `internal/gateway` | The evidence-store read every request is admitted on (the use case's spend today and this month: one sum over that use case's records of the month, answered from the index `idx_evidence_tenant_agent_ts_cost` without reading records), on stores of 10,000 and 100,000 copies of one real gateway record spread over the month so far, in ten use cases or all in the requesting one. `tenant_wide` runs the two tenant-wide `CostByAgent` sums v1.17.0 admitted on, against the same (indexed) store. Not part of `scripts/run-benchmarks.sh`: it seeds the stores first (about a minute). Run it with `go test ./internal/gateway -run '^$' -bench BenchmarkAdmissionSpendRead -benchtime 15x`. |
| **Evidence write throughput** | `BenchmarkEvidenceStore` | `internal/evidence` | One `Generator.Generate` (HMAC-signed SQLite insert) per iteration. Isolates evidence path without gateway HTTP. |

> **Note:** `BenchmarkGatewayPipelineOverheadLargePrompt` is **informational**. It tracks
> large-prompt scaling on the Anthropic path (its numbers are expected to sit well above
> the 15 ms small-payload budget because the PII scan cost scales with input size) and
> does **not** join the benchmark regression gate yet.

### What is excluded

- **WAN upstream RTT** — the gateway benchmark uses an in-process mock server; add your provider latency separately.
- **Retry / fallback routing** — shipped, but excluded from this benchmark. Measure it independently under representative failure conditions.
- **Streaming responses** — benchmarks use non-streaming JSON completions only.
- **Attachment extraction / injection scan** — not in the default payload; add fixtures if you need that dimension.

## Method

1. **Toolchain:** `go test -bench=… -benchmem -benchtime=2s -count=5 -run=^$` over `./internal/gateway/...`, `./internal/classifier/...`, and `./internal/evidence/...`.
2. **Cache:** `-count=5` runs five iterations; the script reports the **last** `ns/op` line per benchmark (median-of-runs is a reasonable stability check; inspect raw output in stderr for spread).
3. **Hardware:** `scripts/run-benchmarks.sh` records `go version`, `uname`, and CPU model in the emitted table. Paste that block when publishing numbers externally.
4. **Comparison to the 15 ms budget:** See the step table in [What Talon does to your request](../explanation/what-talon-does-to-your-request.md). Gateway overhead should be **below 15 ms** on a modern laptop/desktop when upstream is local; production adds network, disk contention, and concurrent load.

### Admission spend read: v1.17.0 and after #575

`scoped` sub-benchmark, 15 iterations, on one shared 2-vCPU VM (other jobs running, so absolute figures vary between runs; each cell is the range of two runs). "v1.17.0" is the same benchmark run on the v1.17.0 code, whose admission read was two tenant-wide sums parsing every record of the tenant in the window.

| Records | Layout | v1.17.0 | After #575 |
|---|---|---|---|
| 10,000 | ten use cases | 83–86 ms | 0.4–1.3 ms |
| 10,000 | one use case | 44–75 ms | 6–12 ms |
| 100,000 | ten use cases | 621–978 ms | 3.8–4.2 ms |
| 100,000 | one use case | 331–684 ms | 61–80 ms |

The read no longer depends on the tenant's other use cases or older months; it remains linear in the use case's own records of the current month (here 0.6–0.8 µs per record). Building the index on the first start of #575 took 1.1–1.5 s for 100,000 records.

## Interpreting results

- **Gateway ms/req** — wall-clock per governed request with mock upstream. If this is consistently above 15 ms on your hardware, profile before citing the 15 ms target in customer-facing material.
- **PII ms/scan** — scales with input length and pattern density; the fixed benchmark string is a regression anchor, not a worst case.
- **Evidence writes/s** — inverse of `ns/op` for `BenchmarkEvidenceStore`; useful for capacity planning on evidence-heavy workloads.

## Source locations

- Gateway: [`internal/gateway/bench_test.go`](../../internal/gateway/bench_test.go)
- PII: [`internal/classifier/pii_test.go`](../../internal/classifier/pii_test.go) (`BenchmarkPIIScan`)
- Evidence: [`internal/evidence/store_test.go`](../../internal/evidence/store_test.go) (`BenchmarkEvidenceStore`)
- Runner: [`scripts/run-benchmarks.sh`](../../scripts/run-benchmarks.sh)

## Related proof-bar docs

- [Presidio compatibility matrix](./presidio-compatibility-matrix.md) — CI-enforced `BenchmarkPIIScan` regression gate (`make benchmark-regression`)
- [Conformance suite & count](conformance.md) — reproducible test count for evidence + policy paths
- [Evidence integrity specification](evidence-integrity-spec.md) — signed record format
- [Threat model](threat-model.md) — trust boundaries the benchmarks do not replace
