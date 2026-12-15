# Release evidence: v1.18.3

The runs behind the v1.18.3 rows of [documentation acceptance](documentation-acceptance.md) and the "Tested" and "Real client execution" rows of the [integration inventory](../guides/choosing-integration-path.md#integration-inventory). This is a record, not process: re-read the runs for a later tag. Classes are the [authoring contract's](documentation.md#evidence-classes); a skipped test or an ignored failure counts as unverified, and a source-build pass is not a release pass.

## Runs

Read from the GitHub API on 2026-12-14 (job and step names and conclusions; job logs need authentication and were not read). They executed v1.18.3 code and the tests at the tag, not `main`, and prove nothing documented only on `main`.

- **Release**: `release.yml` run 49331597569 on tag commit `274f8ee8` (2026-12-14), all jobs passed: `release-pilot-acceptance` job 151806121101, `release-console-acceptance` job 151806121222, `release-verify` job 151810196764 (step 10: OpenShell v0.1.3 showcase on the released binary; step 17: Compose console on the released image; step 18: published-image quickstart). Audit re-run 49340396983 passed the same jobs.
- **Install smoke**: `install-smoke.yml` run 49340386844 passed 6 of 7 jobs; darwin/arm64 `fleet-quickstart` job 151833729344 failed while installing (see [darwin/arm64](#darwinarm64-install-failure)).
- **Source build**: `ci.yml` pull-request run 49371087111 (commit `436a72a3`) and push run 49339678367 (`main` `d9a0ce45`), both passed.
- **Task acceptance archive**: the 2026-12-15 runs installed `talon_1.18.3_linux_amd64.tar.gz` with the pinned installer (archive sha256 `0f1e9c46…`, checksum OK; `talon version` 1.18.3, commit 274f8ee8).

<a id="evidence-per-flow-for-v1183"></a>

## Evidence per flow

| # | Flow | Tested (source build) | Tested (published artifact) | Real client execution | Unverified |
|---|---|---|---|---|---|
| 1 | Native fleet quickstart | `fleet-quickstart` linux/amd64 and darwin/arm64, `browser`, `test` e2e (CI 49371087111); two source-build audit runs, [below](#audit-environment-record) | linux/amd64 only: install smoke 49340386844; `release.yml` does not run it | — | darwin/arm64; step 6 (flow 5) |
| 2 | Published Docker quickstart | `docker` on the release image shape | `release-verify` step 18 (`ghcr.io/dativo-io/talon:1.18.3`); pilot acceptance; install smoke `quickstart` ran README's `curl … \| bash` | — | — |
| 3 | Onboarding (marked blocks) | `browser` "Onboarding acceptance"; `go test ./tests` | pilot acceptance 151806121101 | OpenAI Node SDK 7.59.0, counting upstream | sections added on `main` after v1.18.3 and unmarked (admin-key `curl`, `talon ui`, "Stop or remove the installation", "Group related calls", the Python snippet); `TestE2E_Onboarding_ConsumerPrincipals` is not required by `scripts/onboarding-acceptance.sh` |
| 4 | Second application | `browser` onboarding; `fleet-quickstart` (three keys, unknown key) | pilot acceptance 151806121101 | OpenAI Node SDK 7.59.0 | the literal `talon agents` table of §6 |
| 5 | Effective policy and activation | `browser` (onboarding, console specs) | pilot 151806121101; Console 151806121222 | — | the fleet quickstart's step 6 (failure ignored) |
| 6 | Denied requests not dispatched | `test` e2e, `fleet-quickstart`, `browser` (counters) | pilot 151806121101 (`providerCalls`, `o.calls`, `refundCalls`); `release-verify` step 18 | — | budget denial (source build only) |
| 7 | Signed evidence | `test` e2e, `fleet-quickstart`, `docker`, `browser` | `release-verify` step 18; pilot; Console | — | signed-export tamper (smoke `10_audit` only); evidence integrity tutorial; `tests/e2e/audit_test.go` skips |
| 8 | Read-only Console | `test` console smoke, `browser`, `docker` Compose | Console 151806121222; `release-verify` step 17 | — | — |
| 9 | Governed action | `test` Action Gateway smoke and e2e; `browser` action evidence | pilot 151806121101 with the real n8n refund workflow, **single process**; Console | n8n 2.49.5 (queue mode only on source builds and v1.18.0) | queue mode on v1.18.3 |

No flow was manually verified for v1.18.3 except the [task acceptance runs](documentation-acceptance.md#task-acceptance-runs). Not proven by an automated v1.18.3 job: [Working with AI coding agents](../guides/working-with-ai-coding-agents.md); QUICKSTART's "Send a request of your own" block (run by hand on the published archive on 2026-12-15); any command or flag added on `main` after v1.18.3 ([unreleased differences](../reference/unreleased-on-main.md)).

<a id="inventory-evidence"></a>

## Inventory evidence

| Inventory row | Runs |
|---|---|
| OpenAI-compatible application, Node SDK | release 49331597569, pilot 151806121101; source CI 49371087111, job 151953928040 ("Onboarding acceptance") |
| Streaming; custom HTTP automation; official MCP Go SDK client; n8n refund reference (single process) | release 49331597569, pilot 151806121101 |
| n8n refund reference, queue mode | n8n-refund-live 48775425761 (`main`, 2026-12-11); 47574750855 (v1.18.0) |
| Self-hosted n8n, native model and stock HTTP nodes | n8n-compat 49371086914 (source); v1.18.0 published: 47574747319 |
| Claude Code inside OpenShell | OpenShell Live 49312283002 (commit `e630bda6`, same tree as v1.18.3) |
| OpenShell | release 49331597569, verify-and-publish 151810196764 (showcase); OpenShell Live 49312283002 |
| Linux amd64 single node; published Docker image / Compose | release 49331597569: pilot 151806121101, Console 151806121222, verify-and-publish 151810196764 (steps 17, 18) |
| Native fleet quickstart | install smoke 49340386844 (linux/amd64 passed; darwin/arm64 151833729344 failed); source CI `fleet-quickstart` |
| Anthropic route; orchestrator headers; graph events; CrewAI scaffold; Presidio contract; native Talon | source CI 49371087111, `Test` job |

## darwin/arm64 install failure

The installer's one metadata read of `api.github.com` is anonymous, as a customer's is; when the shared macOS runner address has no requests left, installation fails. For `v1.18.3-rc.1` on 2026-12-14 the job's diagnostic step showed `x-ratelimit-remaining: 0`, and the re-run failed at the same step (its log was not inspected). For stable v1.18.3 (job 151833729344) the leg failed while installing again; its log was not read, so the cause is not established. darwin/arm64 is unverified for v1.18.3.

## Audit environment record

- On 2026-12-14 the native fleet quickstart was run twice from a source build of `main` during the documentation audit; both passed (seven requests, six verified records). The commit was not recorded and the record is the audit's working notes, outside the repository: **source-built acceptance**, not published-release acceptance.
- The Docker path was not run there (no Docker socket); for v1.18.3 it is published-artifact tested by `release-verify` step 18 and install smoke.
