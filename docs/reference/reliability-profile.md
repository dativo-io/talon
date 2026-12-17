# Reliability profile

What to expect from one Talon in a request path: how it fails, what it costs in latency and resources, and how it is restored. It is written for an engineer evaluating a pilot ([Evaluate Talon](../guides/evaluate-talon.md)).

**Read this first.** Everything here was observed on 2026-11-25 and 2026-11-26 on one development VM (2 shared vCPUs, 7.9 GiB RAM, Ubuntu 24.04) with deterministic local mock providers. Client, mock provider and Talon ran on the same host over loopback. It covers the published v1.17.0 and a v1.18 development build. Where a later v1.18 fix changed the behaviour, the statement follows the fix, says what v1.17.0 did, and is read from the fix and its tests rather than re-measured here. The figures were taken by hand with a closed-loop client and mock providers that are not in this repository: no repository command reproduces them and no test or CI job checks them, and they were not measured again after later v1.18 changes. The exception is the admission read under [Latency and resources](#latency-and-resources), which `BenchmarkAdmissionSpendRead` measures ([benchmarks](benchmarks.md)). **None of it is a capacity statement, an SLA or a real-provider result.** Use the method below to measure your own workload.

## Deployment boundary

- **One process on one host** per data directory. There is no high availability, replication or automatic failover; two serving processes on one data directory are not supported.
- **A restart is a short outage.** Connections were refused for 0.4–1.6 s. Changes to the company policy, providers, pricing, scanner or rate limits need one.
- **Shutdown and crashes lose in-flight records.** A graceful stop lets requests in flight finish for up to 30 s; a longer one is cut and leaves no evidence record and no recorded spend. A crash loses every request in flight the same way.
- **Default rate limits are low:** 60 requests per minute per use case and 300 per minute per installation (`gateway.rate_limits`). A use case above one request per second sustained is answered `429 rate_limited`. Set them deliberately for a pilot.

Procedures: [single-node production](../guides/single-node-production.md).

## When the provider fails

| Situation | What the application receives |
|---|---|
| Connection refused, closed before any answer, or a response that breaks off before its body is complete | `502` with a gateway error body, or the answer of a permitted fallback provider. **v1.17.0 answers `200` with an empty body**; corrected in v1.18 |
| No connection to any provider was made (refused connection, DNS failure, failed TLS handshake) on every attempt, retries and fallback candidates included | `502`, as above. The request was sent to no provider, so v1.18 records it as `not_dispatched` and charges nothing. v1.17.0 recorded dispatch `unknown` and charged the estimate |
| Provider timeout (`request_timeout`, or a stream silent past `stream_idle_timeout` before its first event) | `504` (v1.17.0: an empty `200`) |
| The provider answers an error status (4xx or 5xx) | that status with the provider's own error body, or the answer of a permitted fallback provider when the status is transient (429, 5xx). v1.18 records it as dispatched and failed (`provider_error`) and settles it at zero |
| Every permitted provider unavailable | `502`, or the last provider's own error status when it answered one; the record says no valid fallback candidate existed |
| A stream interrupted after its first event (`response_pii_action` `allow` or `warn`) | what was delivered stays delivered. Anthropic gets `event: error`, the Responses API `response.failed`, and Chat Completions ends without `[DONE]`. Talon never adds a success marker |
| A stream interrupted under `block` or `redact` (the stream is held until the provider ends it, so nothing had been sent) | `502`/`504`, as for any failure before the answer; the partial content is not released. **v1.17.0 answers `200` with the partial, scanned content and no `[DONE]`**; corrected in v1.18 |
| A provider that answers a success status with no body, or a stream with no event | `502`, or the answer of a permitted fallback provider (v1.17.0: an empty `200`) |
| A well-formed `200` whose body is not a recognisable completion | under `response_pii_action` `allow` or `warn`: relayed unchanged and recorded as not fully observed. Under `block` or `redact`, v1.18 scans it as text: personal data in it is withheld (`451`) or redacted ([LIMITATIONS](../../LIMITATIONS.md)). v1.17.0 relayed it unscanned under every action |
| A request the policy denies | `400`/`403` before any provider call; never retried around the policy, and a fallback candidate is evaluated by the same policy |
| Budget state unreadable | `503 budget_unavailable`, nothing dispatched |

A failed provider call that may have reached the provider (the connection existed: it was dropped, timed out or answered nothing usable) is charged its pre-request estimate, because the provider may have processed it. A client retrying through such failures therefore consumes budget. In v1.18 a request that never got a connection to any provider is not charged; in v1.17.0 it was charged the estimate too. In v1.18 a provider's error answer (4xx or 5xx without usage) is settled at zero: that is Talon's accounting rule, not a check of the provider's invoice. With retries or a fallback chain each failed attempt has its own record with its own charge, and Talon sends no further retry or fallback once those charges plus the next attempt's estimate would exceed a cap: the application then receives the `502` or `504` of the attempt that failed ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).

## Latency and resources

**Method.** A closed-loop client sent a 965-byte Chat Completions request for 15 s after a 3 s warmup at each concurrency level, first directly to a mock provider and then through Talon. The streamed variant used 20 chunks 10 ms apart, measured for 25 s. Talon used the onboarding configuration: company `pii_action: block`, the built-in scanner, a fresh installation per level, and rate limits raised so that they did not throttle. Latency percentiles are reported only where the sample supports them.

| Concurrency | Direct: requests/s, p50 | Through Talon: requests/s | p50 / p95 | Talon CPU per request |
|---|---|---|---|---|
| 1 | 4,431, 0.16 ms | 41 | 23 ms / 39 ms | 13–14 ms |
| 4 | 8,416, 0.30 ms | 51 | 65 ms / 161 ms | 18 ms |
| 8 | 9,867, 0.58 ms | 54 | 86 ms / 452 ms | 19 ms |
| 16 | 6,900, 1.86 ms | 49 | 123 ms / 1.3 s | 18 ms |

- **Throughput here is bounded by CPU:** about 50 requests per second on two shared vCPUs, with no errors at any level. Above that, latency is queueing.
- **Memory:** 50 MB idle, up to about 120 MB under load.
- **Disk:** about 4–5 KB of evidence per request.
- **v1.17.0 measured the same** within what single runs on this host can resolve.

**Request cost grows with the evidence a use case has accumulated in the current month.** Every gateway request is admitted against the use case's daily and monthly spend, read from the evidence store (the company baseline always sets those caps).

- **v1.17.0, and the build measured above,** read the spend of the whole tenant by parsing every record of the month. At concurrency 4, as one tenant grew from 2 to 6,471 records, throughput fell from 54 to 14 requests per second and CPU per request rose from 20 ms to 113 ms. With 100,000 records, single requests took about a second on this host.
- **v1.18** reads only the requesting use case's spend of the current month, from an index. The [benchmark](benchmarks.md) measured that read at 3.8–4.2 ms with 100,000 records spread over ten use cases and 61–80 ms with all of them in the requesting use case (v1.17.0: 331–978 ms). It no longer depends on other use cases or older months, but it still grows with the use case's own records of the month.

Plan a pilot's volume with this in mind and measure with a store of the size you expect.

**To measure your own workload**, send the same requests directly to your provider and through Talon with any HTTP load tool, at the concurrency you expect. Compare latency percentiles, error rates, and Talon's CPU and memory.

## Streaming and response scanning

| `response_pii_action` | Time to first token through Talon | Preventive? |
|---|---|---|
| `allow`, `warn` | the provider's, plus about 13–26 ms here | no: `warn` observes after delivery and cannot recall what was sent |
| `redact`, `block` (inherited from `pii_action` when unset) | **the whole generation time**: the stream is held until the provider ends it | yes, for the content Talon scans: answer text and, from v1.18, tool-call arguments and bodies of an unrecognised shape ([LIMITATIONS](../../LIMITATIONS.md)) |

With `pii_action: block`, streamed answers arrive all at once when generation finishes (224 ms against 11 ms to first token in this profile). An external scanner adds two round trips per request and becomes a dependency: when it fails, requests are refused and Talon does not start.

## Operations

| Event | Observed | Recovery |
|---|---|---|
| Crash under traffic | the store stays consistent; requests in flight are lost from evidence | serving again 0.6–0.7 s after start |
| Evidence store cannot be written (disk full) | v1.18: requests already in flight complete and their records are held in memory (at most 1,000); every further model request is refused `503 store_unavailable` and nothing is sent to the provider. **v1.17.0 kept forwarding model traffic without records**, visible only in the error log. The Action Gateway refuses new work (`503 store_unavailable`) in both | without a restart: the first request after space returns writes the held records, which verify, and is served. A stop or crash before then loses the held records and their charges |
| Invalid use-case file while serving | the last good version keeps serving; `talon agents` and `talon doctor` name the file | fix the file: active at the next re-scan |
| Invalid company configuration while serving | no effect until the next start, which then fails | run `talon validate` or `talon doctor` after every edit |
| Another `TALON_SECRETS_KEY` at start | refuses to start | restore the key |

**Policy activation.**
- Use-case files apply while running, within the re-scan interval.
- The company policy (the `gateway:` block) applies at restart.
- A provider key change applies to the next request.
- After a restart that changed an action rule, approvals given under the old rule are invalid (`approval_binding_stale`) and nothing is dispatched for them. Operations already executed are never dispatched again.

## Backup, restore and rollback

- **Machine time for the tested procedure:** about 7 s for a small store and about 26 s for 100,000 records (cold backup, verification, restore, start).
- **Human time is on top:** reconciling the operations that were open has no fixed bound.
- **What a restore loses:** everything after the cold backup.
- **Recovery hold:** after a restore, Action Gateway dispatch is held until `talon backup resume --reconciled`. In the test every held claim answered `503 recovery_hold` and nothing was dispatched twice.
- **What the ledger cannot tell you:** a restored ledger does not show what happened after the backup. Compare with the destination system's records, by Idempotency-Key.
- **Upgrade and rollback:** the acceptance suite covers the upgrade from the immediately preceding stable release, and rollback on a restored store. Upgrades from older releases are not supported: upgrade one release at a time.

## Not covered

Real providers and network latency, TLS and proxies, HTTP/2 upstreams, systemd itself, long soak runs, a real full disk, multi-tenant fleets, and MCP action sources.
