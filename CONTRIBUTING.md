# Contributing to Talon

Thanks for helping improve Talon.

## Start Here (30 seconds)

- New contributors: pick a [`good first issue`](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22)
- Want broader tasks: check [`help wanted`](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) and the [ready backlog](https://github.com/dativo-io/talon/issues?q=is%3Aissue+is%3Aopen+label%3Astatus%3Aready). Confirm dependencies and maintainer scope before claiming; gated or parked work is not authorized.
- Need context first: read [docs/README.md](docs/README.md)
- Unsure where to begin: open an issue and ask for a starter task

## Maintainer Response SLA (best effort)

- New issues: within 72 hours
- Pull requests: first review within 72 hours
- Security reports: see [SECURITY.md](SECURITY.md)

## Development Setup

1. Install Go 1.26.12+ (`go.mod` pins the toolchain; `GOTOOLCHAIN=auto` fetches it on an older install)
2. Install dependencies: `go mod download`
3. Build: `make build`
4. Test: `make test`
5. Lint: `make lint`

## Workflow

For planned work, record your claim and issue link before implementation; keep the issue's execution state, PRs and blockers current. Review existing changes before opening overlapping work. A ready label is not permission to bypass release scope or dependencies. See [ROADMAP.md](ROADMAP.md) and [AGENTS.md](AGENTS.md).


1. Fork the repository
2. Create a feature branch: `git checkout -b feat/my-feature`
3. Make changes following this guide
4. Run `make check` (lint, vet, unit + integration tests; must pass)
5. Optionally run `make test-e2e` or `make test-all` for full CI parity (e2e included)
6. Commit using conventional commits: `type(scope): description`
7. Push and create PR

## Commit Types

- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation
- `test`: Tests
- `chore`: Maintenance
- `refactor`: Code refactoring
- `perf`: Performance improvement

## Code Style

- Keep behavior changes accompanied by tests.
- Prefer clear, verifiable claims in docs (commands, source links, or test references).
- Write and change documentation by the [documentation authoring contract](docs/contributor/documentation.md) (page types, released versus unreleased, evidence classes, terminology, the checks that guard docs). Which test executes each documented behaviour is recorded in [documentation acceptance](docs/contributor/documentation-acceptance.md); update it when you change a test, a CI job or a canonical page it names.

### Compliance-claim discipline (required)

EU buyers distrust overclaiming, so every compliance reference must be under-claimed:

- **Always** phrase as "supporting controls / evidence for `<regulation/article>`" and pair a feature with the article it supports (e.g. "output PII scan → supporting control for GDPR Art. 32").
- **Never** claim a compliance *outcome*: avoid "GDPR compliant", "makes you compliant", "ensures/guarantees compliance", or "X to compliant". The operator remains responsible for the legal determination.
- See [LIMITATIONS.md](LIMITATIONS.md) for the compliance boundary and [`internal/compliance/mapping.go`](internal/compliance/mapping.go) for the built-in article mappings.

## Testing

- **Unit tests:** `go test -race -coverprofile=coverage.out ./internal/... ./cmd/...` (or `make test`, which also runs integration)
- **Integration tests:** `make test-integration` — runs `./tests/integration/...` with `-tags=integration`
- **E2E tests:** `make test-e2e` — runs `./tests/e2e/...` with `-tags=e2e` (builds binary in TestMain, 5m timeout)
- **All tiers:** `make test-all` — unit + integration + e2e
- **No-key smoke gates:** `make test-mcp-smoke` (MCP 2026-07-28 wire, #447), `make test-mcp-governance-smoke` (governance extension + signed evidence contract against the built binary, #372; also smoke section 37 and a PR CI step) `make test-action-catalog-smoke` (trusted catalog, #427), `make test-action-smoke` (exact governed action and the company action policy against the built binary, #458/#425; also smoke section 41 and a PR CI step) `make test-openshell-smoke` (OpenShell composition against the fixture supervisor incl. the SDK agent, #482; also smoke section 38 and a PR CI step) and `make test-console-smoke` (operations-console read contract: the console read model opened read-only on a live `talon serve --gateway` store equals the CLI's `--json` output across a restart and after the data plane stops, and `talon metrics` fails loudly without the admin key or server, #535; also smoke section 43 and a PR CI step) and `make test-browser-console` (the operations console in a real Chromium: pairing, every page's journey with CLI parity, decision vs dispatch, signature verification and delayed-response races against the built binary, #537/#539–#544; also smoke section 44, which reports each browser test as an assertion and fails below 20 tests, and the CI `browser` job; needs node >= 18) and `make test-people-analytics-live` (People Analytics over real processes: an HR MCP backend that counts the calls it receives as the use case's MCP action source, `talon serve` (governed `POST /mcp`) and `talon ui serve`; the forbidden export never reaches the backend, a backend rejection after dispatch is shown as unknown, console = CLI = Chromium, SIGKILL/restart, tamper and negative auth, #545; the process proof also runs in the CI `e2e` job, the Chromium leg in the `browser` job; needs node >= 18). `make test-smoke` is the full black-box suite against the real providers and needs **both** `OPENAI_API_KEY` and `ANTHROPIC_API_KEY` (plus `TALON_SECRETS_KEY`); section 42 sends real Anthropic Messages API requests (connectivity, streaming, `count_tokens`, provider-error relay, policy denials, signed evidence with provider-reported usage and pricing-table cost). A missing key is reported as a prerequisite, never skipped; `SMOKE_ONLY="42_anthropic"` reruns just that section with the Anthropic key, offline selections (37–41, 43, 44) need no key; section 44 needs node >= 18, reported as a prerequisite like the keys. Section 45 runs `talon run` at every provider `talon init` offers: against counting stand-ins always, and with real calls at each provider whose settings are in the environment; the others are printed as not run. `SMOKE_ONLY="45_native_providers" SMOKE_PROVIDERS="mistral azure-openai"` runs just these two, and then a missing setting is a failure; [the section](tests/smoke_sections/45_native_providers.sh) lists the settings. Section 35 (fallback chains) runs the requests that must stay on the entry that was asked against counting stand-ins always (`TestE2E_GatewayFallbackPortability` on the built binary, #778: embeddings and requests that name a previous response or an uploaded file never reach the fallback entry, and a chat request under the same fault does); `SMOKE_ONLY="35_failover"` without an OpenAI key runs just that and prints the two real OpenAI scenarios as not run. Section 46 (provider retention limit, #766) needs no key: `SMOKE_ONLY="46_provider_retention"` runs `TestE2E_ProviderRetention` and the `examples/provider-retention` demo on the built binary against counting stand-ins of one provider's workspaces.

Test layout:

- Unit tests live next to code in `internal/*` and `cmd/*` (no build tags).
- Integration tests are in `tests/integration/` and use `//go:build integration`.
- E2E tests are in `tests/e2e/` and use `//go:build e2e`; they run the real CLI against a mock LLM (set `OPENAI_BASE_URL` to a mock server).

CI runs all three tiers; coverage is computed from unit tests only. Coverage target: ≥65% (CI fails if below; goal 70%). The coverage run excludes `cmd/talon` (main), `internal/testutil` and `internal/llm/testutil` (test helpers), and `internal/openshell/proto/gen` (generated protobuf code). Reports: [Codecov](https://app.codecov.io/gh/dativo-io/talon).

## Release Notes Quality Bar

When your PR changes user-facing behavior, include a release-note friendly summary in your PR description:

- Problem solved
- Who should care
- How to verify
- Upgrade or migration impact

## Release Artifact Verification (maintainers)

The release workflow (`.github/workflows/release.yml`, #507, #359) is build → verify → publish:
GoReleaser creates the release as a **draft** (invisible to `releases/latest`, `install.sh`
and anonymous downloads), the showcase bundle and the darwin archives are added to the
draft, and `release-verify` downloads every asset from the draft and runs
`scripts/verify-release.sh` on it — the same verifier a customer runs: every digest, the
executable reports exactly `Talon <version>` and the commit the tag points at, the manifest's
`artifacts.talon.sha256` is the digest of the released executable, the bundle is consistent —
then runs the showcase **customer path** from the published artifacts (no checkout, real
OpenShell sandbox) and only then publishes the release and moves the Docker `latest` and
`<major>.<minor>` tags. After publication it runs the verifier again from the customer's
side: public downloads, no token, anonymous image pulls, `install.sh` under `sh` into a
scratch directory, the installed binary byte-identical to the verified one, the public
bytes identical to the draft's.

**The installer is a release asset (#575).** The release job uploads the tag's own
`scripts/install.sh` to the draft as `install.sh`, with `install.sh.sha256`. The verifier
(check 6) requires the digest to match and the asset to be byte-identical to
`scripts/install.sh` at the commit the tag points at, read from the tag's source; a release
whose source publishes the installer and that lacks the asset fails. `--install` then runs
that published asset. `https://gettalon.dev/install` redirects to
`https://github.com/dativo-io/talon/releases/latest/download/install.sh`, so no file in this
repository names a version: the installer served there is the one of the latest **stable**
release. A tag with a pre-release suffix is published only when its release carries the
pre-release flag, and as not-latest; after publication the workflow checks that a
pre-release did not become `releases/latest` and, for a stable release that is the latest,
that `releases/latest/download/install.sh` serves the bytes it verified. The installer
itself refuses a pre-release when resolving `latest`. Offline proof:
`make test-release-verify` (P4, P5, N18–N21, I1–I8).

**Which compiler built the release (#572).** `go.mod` names the Go version; the release build
(`scripts/release-build.sh`, GoReleaser in the `goreleaser-cross` image) compiles with exactly
that toolchain even when the image carries an older one. `release-verify` does not trust that:
it runs `scripts/release-toolchain-check.sh`, which reads the compiler out of every distributed
executable with `go version <file>` — `talon` in the linux archive and in the released image,
each helper in the showcase bundle, `support-agent` in the released agent image, a darwin
archive when present — and refuses to publish on a mismatch or an unreadable file. The
`Release build (snapshot)` workflow runs the same build without a tag and without publishing
when `go.mod`, `.goreleaser.yml`, the release Dockerfiles or the build script change
(`gh workflow run release-build-snapshot.yml --ref <branch>` on demand). Offline test:
`make test-release-verify`.

**Operations Console acceptance on the released artifacts (#533).** Before publication the
release workflow also proves the console on what customers get, not on a source build:

- `release-console-acceptance` takes the linux executable out of the draft's archive
  (checksum-verified) and runs `scripts/published-console-acceptance.sh` with it as the
  system under test: the packaged console in Chromium (pairing, session expiry, the six
  pages, read-only boundary, signature verification, tamper detection, tenant scoping), the
  People Analytics real-process contract (#545: allowed call dispatched, forbidden export
  never reaches the HR backend, backend rejection is not a Talon denial, console = CLI =
  browser), the console e2e, and the conditional-action acceptance (#205,
  `scripts/action-evidence-live.sh`: typed argument rules through the HTTP Action Gateway
  against a counting downstream service — allowed, approval required and decided through
  the approval API with an approver credential, denied — with the downstream call counts,
  `talon audit verify` of each lifecycle and the records in Chromium). That step fails
  unless the test executed, passed and used the released executable; a run that matched no
  test or skipped is a failed gate. Tests and fixtures come from the tag's checkout; Go
  compiles the test harness only.
- `release-verify` runs `scripts/console-compose-smoke.sh` against
  `ghcr.io/dativo-io/talon:<version>` (pairing from the container log, the pages' read
  endpoints, console/CLI signature parity, no legacy dashboard route, loopback-only
  publication, restart independence).

The Compose smoke runs the published-image path (`docker-compose.published.yml`: no Talon
build section, so a failed pull can never become a source build) and first proves that an
unresolvable image stops the stack and that both services run the named image. Contributors
keep the source build: plain `docker compose up` in `examples/docker-compose`.

**Releases that predate the console.** `scripts/release-capabilities.sh <tag>` is the
applicability rule: the console ships from v1.17.0 (candidates included). An audit of an
older release (`gh workflow run release.yml -f tag=v1.16.1`, or `install-smoke.yml`) reports
the console gates as NOT APPLICABLE in the job summary. The rule is the version, never the
presence of a file: on a console-enabled release a missing script or asset fails the gate.
In an audit the console's tests, fixtures and Compose stack are checked out from the audited
tag, not from the dispatching branch (`TestReleaseWorkflows_ConsoleGatesFollowTheApplicabilityRule`).

`release-verify` publishes only when both passed. After publication,
`gh workflow run install-smoke.yml -f tag=<tag>` repeats both from the customer's side
(`console-acceptance`: the archive downloaded anonymously; `console-compose`: the image
pulled anonymously). Locally: `scripts/published-console-acceptance.sh <talon-binary> [version]`.

**First Production Pilot acceptance on the released artifacts (#561).** `release-pilot-acceptance`
runs `scripts/pilot-acceptance.sh` with the draft's linux executable as the system under test:
the customer journey (`TestE2E_PilotJourney`: company baseline policy, `talon agents add`, model
traffic through a deterministic local provider, refund allow / approval / deny with an
independent counter, reviewers of another tenant or group refused, changed arguments, replayed
and concurrent claims, the paired console, evidence verification, restart, cold backup, an
operation executed and one created after the backup, restore with the recovery hold, resume, a
second use case and the replacement of its key), the same model requests through a real
application client (the official OpenAI Node SDK, pinned) for both use cases, the action,
registration and recovery suites, the in-place upgrade from the **immediately preceding stable
release**, the rollback safety check (that release on a restored, held store dispatches
nothing) and the pre-upgrade backup from it, the real n8n refund
workflow (`scripts/n8n-refund-live.sh`, pinned n8n) with the released executable as `TALON_BIN`,
and `scripts/quickstart.sh` against the released image. The job runs in release mode
(`PILOT_REQUIRE_ALL=1`): a missing input, a required test that skips, an n8n other than the
pinned one or a binary built from another commit than the checkout is a failure. `release-verify`
waits for it. `install-smoke.yml` (`pilot-acceptance`) repeats it on the published artifacts.
The preceding stable release is resolved from the published releases
(`scripts/previous-stable.sh <tag>`), so there is no version to bump. Upgrades from older
releases are not tested. A real-provider request is the one
optional check, reported `NOT RUN` unless `PILOT_LIVE_PROVIDER=1` and a key are set.

**Supported-platform guarantee (#359 MVP).** The gated installer path is **linux/amd64**: its
archive is required, verified before publication and installed by `install.sh`. The darwin
archives (arm64, amd64) are **best effort**: present when the macOS job built them, absent
otherwise, and the release never claims otherwise — `scripts/release-platform-report.sh`
classifies the darwin outcome from the run's jobs and its "Platform assets" table is appended
to the release notes and the job summary before publication. The classification matters: a
macOS runner that was never acquired (v1.15.4-rc.2: queued 15 minutes, `cancelled`, three
times) is a **warning** and does not block a Linux release; a **failed macOS build** is
reported as exactly that (`::error` annotation, "build FAILED at step …" on the release page),
is never described as an unavailable runner, and is fixed forward in the next version; a
darwin job that succeeded without leaving an archive **stops** the publication. This neither
promises darwin archives nor removes them: the installation guide (`docs/QUICKSTART.md`) has listed
linux/amd64 as the prebuilt platform since the first releases, and each release page now states which archives it ships.
Changing the guarantee (for example making darwin required, or shipping linux/arm64) is a
documented decision in the installation guide, this section and `release.yml`, not a side effect of a job. Talon releases form one ascending line of versions (fix forward):
publishing marks the release GitHub's latest, so `releases/latest`, `install.sh`
and both movable tags always follow the newest published version. A patch of the current
release line may be cut from a maintenance branch `fix/vX.Y.x` while `main` carries unreleased
work (v1.18.2 to v1.18.6 were cut from `fix/v1.18.x`); it must still be the highest published
version. Tagging a version lower
than the current latest is not a supported path — it would become latest everywhere. A
failed verification leaves a draft: fix forward and cut the next version. A published release is never modified (`scripts/release-guard.sh` refuses to build
or upload against one; enable **immutable releases** in the repository settings so GitHub
enforces the same and attaches attestations). All release runs share one concurrency group,
so two versions, or an audit and a release, never race over `releases/latest` and the movable
Docker tags; GitHub keeps one pending run per group and cancels an older pending one, so a run
queued behind two others must simply be re-run. Before publication the verify job also proves
both GHCR packages (`talon`, `talon-openshell-agent`) are pullable **without credentials**
(`scripts/check-image-public.sh`; a workflow-created package is private until its visibility is
set to Public once in the package settings — customers and OpenShell have no GHCR login), then
pulls and runs `ghcr.io/dativo-io/talon:<version>` — the image `latest` will point at.

**If the run fails after "Publish the release"** (alias promotion or the anonymous
re-download), the release is public and correct; nothing needs rewriting. Re-run the
verification in audit mode — it re-checks every published asset and re-applies the Docker
`latest` / `<major>.<minor>` tags when the tag is the repository's latest release:

```bash
gh workflow run release.yml -f tag=vX.Y.Z
```

**Rehearse pipeline changes with a pre-release.** Any change to `release.yml`,
`.goreleaser.yml` or the bundle script is exercised first by tagging `vX.Y.Z-rc.1`: the
same draft → verify → publish path runs for real, GoReleaser marks it a pre-release,
`releases/latest`, `install.sh` and the movable Docker tags ignore it, and a failure leaves
a draft. Only then tag `vX.Y.Z` on the same commit: GoReleaser is told the tag it builds and
the tag the release notes start after (the latest published release) explicitly, so the rc and
the final release both carry the full notes instead of the empty `rc.1..vX.Y.Z` range.

After the workflow has published the release:

```bash
LATEST=$(gh release view --json tagName -q .tagName)
gh release view "$LATEST" --json isDraft,assets -q '"draft=\(.isDraft)", .assets[].name'
gh api "/repos/dativo-io/talon/actions/workflows/release.yml/runs?per_page=1" -q '.workflow_runs[0].conclusion'
# the customer's verification, from the public artifacts only (no token, no Go):
# checksums, executable version + commit against the tag, manifest artifacts.talon.sha256,
# bundle, anonymous image pulls, install.sh into a scratch directory. Prints the digests
# to record (release tag, archive, executable, bundle, manifest, both image digests).
scripts/verify-release.sh --tag "$LATEST" --install /tmp/talon-verify-install --all-archives --summary-json /tmp/talon-verify.json
# the same, on a clean GitHub runner; artifacts carry the verdict and the summary json
gh workflow run install-smoke.yml -f tag="$LATEST"
docker pull ghcr.io/dativo-io/talon:latest
# re-run the full verification against any published release (audit mode, changes nothing)
gh workflow run release.yml -f tag="$LATEST"
```

OPA for the Rego policy tests comes from `make install-opa` (`scripts/install-opa.sh`: pinned version, the release's SHA-256 per asset for Linux x86_64/arm64 and macOS x86_64/arm64, HTTP status validated, bounded retries, reported version checked, atomic install into `~/.local/bin` by default); `make test-rego` runs `opa test internal/policy/rego/ -v` with it, and `make test-install-opa` is the installer's own failure-injection test (HTML 504 page, truncated download, checksum mismatch, wrong version — nothing installed). Bump the version and digest together in the script, copying the digest from the release's `opa_linux_amd64_static.sha256` asset.

The offline failure-injection test behind these scripts is `make test-release-verify`
(`scripts/test-verify-release.sh`, a PR CI step): a fake release built like the real one is
served from 127.0.0.1 and an altered binary (with and without regenerated checksums), a
modified or missing `artifacts.talon.sha256`, a version or commit mismatch, a private image,
a draft and an unknown version pin must each fail closed, for the verifier and for
`install.sh` run under `sh`. That test is source-only; the published artifact is proven by
`release-verify` and by `install-smoke.yml` against the real release.

**Minimal release checklist (one supported path: linux/amd64).**

1. `main` green, including `make test-release-verify` (verifier, installer and platform-report failure injection) and `make test-openshell-showcase-contract`.
2. `## [Unreleased]` complete; an unpublished earlier section (a tag that published nothing) is folded into the new one and named there.
3. Pipeline change since the last release (`release.yml`, `.goreleaser.yml`, `scripts/build-showcase-bundle.sh`, `scripts/verify-release.sh`, `scripts/install.sh`)? Tag `vX.Y.Z-rc.N` first and let it publish as a pre-release.
4. Tag the merged commit on `main` (or, for a patch of the current line, on its maintenance branch `fix/vX.Y.x`); `release.yml` must reach "Publish the release" and finish green (draft verification, platform assets report, image visibility, customer path, released image, publication, alias promotion, public re-verification). Read the "Platform assets" table in the job summary: an absent darwin archive must say why; a "build FAILED" is an issue to file and fix forward.
5. From a machine that is not the runner: `scripts/verify-release.sh --tag vX.Y.Z --install <dir>` → `PASS verify-release: vX.Y.Z`; then `gh workflow run install-smoke.yml -f tag=vX.Y.Z` → green.
6. Record the printed digests (archive, executable, bundle, manifest, both images) wherever the release is consumed (for example a demo's proof manifest). A FAIL anywhere is fixed forward in the next version, never by editing published assets.
7. The README quickstart is pinned to the latest published release (`vX.Y.Z` in the script URL, `X.Y.Z` in `TALON_VERSION`). Once steps 4 and 5 pass, this release is GitHub's latest: pin it, in README.md, docs/QUICKSTART.md and `.devcontainer/install-talon.sh` (the release GitHub Codespaces installs). The Docs workflow runs `scripts/check-readme-quickstart.sh`, which requires the pin to equal GitHub's latest published release and its image to be anonymously pullable. A failed or unpublished tag can never be pinned, and after a release, Docs runs (pull requests and pushes to `main` that touch the docs, and the weekly schedule) fail that check until the pin follows. On a maintenance branch `fix/vX.Y.x` the pin is the newest published stable release of that line.

Check that release notes link at least one share artifact (terminal recording, GIF, or migration snippet).

## Weekly Repo Quality Scorecard (maintainers)

- Broken markdown links: target `0`
- Missing contributor-path links: target `0`
- New trust/proof artifacts added this week
- `good first issue` count and freshness
- README quickstart and the install and proof commands in `docs/QUICKSTART.md` still reproducible
