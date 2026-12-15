# Follow-up product engineering backlog (deduplicated 2026-12-15)

Checked against every issue and PR opened up to #727 and against the open roadmap issues #659, #661 and #670. Nothing here has been posted and nothing is implemented in the documentation PRs.

Ordered by the requested priority: installer reliability, inert configuration, native budget correctness, quickstart budget enforcement, real application activation. Effort: S ≤ 2 days, M ≤ 1 week.

| Rank | Theme | Item | Existing issue | Action | Priority | Effort | Depends on |
|---|---|---|---|---|---|---|---|
| 1 | Installer reliability | A pinned install still calls the anonymous GitHub API (60 requests/hour per address); the darwin/arm64 install smoke failed on it for v1.18.3-rc.1 | none (#579 and #575 closed; #659 and #661 do not cover it) | **new issue** (text below) | P1 | S | — |
| 2 | Inert configuration | Warn or reject accepted settings that do nothing: `tool_policies`, `tool_governance`, `response_scanning`, `network_interception` | #714, #715 | amend both: warn in `talon validate`, `talon doctor` and at load in a patch release; reject or implement in the next minor | P0 | S (warn), M (reject or implement) | — |
| 3 | Native budget correctness | fail-open on a spend-read error; tenant-wide spend; session cap never evaluated | #712, #717, #718 | none (covered as written) | P0 / P1 / P1 | S / S / M | — |
| 4 | Quickstart budget enforcement | A preventive `budget_exceeded` refusal with a provider dispatch count of zero | #661 (fleet scenarios) | amend. **Conflict:** #661 keeps the baseline at exactly seven requests, so add this as a #661 capability scenario or get the owner's approval for an eighth baseline request | P1 | S | #712 for any native parity statement |
| 5 | Quickstart budget enforcement | Assess a fallback demonstration (an allowed fallback and a refused one) | #661 | amend: an assessment and a decision only | P2 | S | 4 |
| 6 | Real application activation | Fewer steps from the finished quickstart to the first real request; read commands must not create stores | #659; #723 | amend #659; #723 as written | P1 | M | #723 |
| 7 | Real application activation | A supported transition from the synthetic installation to a real one, or a recorded decision not to support it | #659 | amend | P1 | M | 6 |
| 8 | Real application activation | Run the onboarding protocol (`docs/contributor/onboarding-acceptance-protocol.md`, D1–D5) with unfamiliar developers on the published release | #670 | amend. **Conflict:** #670 says at least three engineers; the protocol and the earlier request say five sessions. The owner picks one number | P1 | M | #726 merged |
| 9 | Real application activation | Run the AI coding-agent protocol (A1–A6) with Claude Code, Codex CLI and one more agent | none | **new issue** (text below) | P1 | S | 8; an approved spending cap |
| 10 | Real application activation | A privacy-preserving baseline for how many people go from the demo to a real integration | none (#646 is spend reporting, not activation) | **new issue** (text below) | P2 | M | 8 |

## New issue texts

### 1 — fix(install): a pinned installation still depends on the anonymous GitHub API

- **Problem.** With `TALON_VERSION=vX.Y.Z`, `install.sh` still reads release metadata from `api.github.com` without a token. Shared CI and NAT addresses exhaust the anonymous limit (60 requests per hour), and the install then fails. The darwin/arm64 install smoke for v1.18.3-rc.1 failed with `x-ratelimit-remaining: 0`.
- **Proposed solution.** For an explicit version, build the asset URLs from the tag (`releases/download/<tag>/<asset>`) and verify them against the release's checksums file. Use the API only to resolve `latest`. Use `GITHUB_TOKEN` or `GH_TOKEN` when one is set.
- **Acceptance.**
  - A pinned install succeeds while `api.github.com` is refused (tested behind a proxy that blocks it).
  - Checksums are still verified.
  - `latest` keeps working.
  - The pinned install smoke passes on linux/amd64 and darwin/arm64.

### 9 — test(docs): run the AI coding-agent onboarding protocol

- **Problem.** The AI coding-agent guide and the version-matched documentation have never been tested with real agents.
- **Proposed solution.**
  - Run tasks A1–A6 with Claude Code, Codex CLI and one more agent.
  - Use a clean machine, the published release and a counting synthetic upstream.
  - The owner approves the spending cap and the credentials beforehand.
- **Acceptance.**
  - For each agent and task, record: pass or fail, interventions, invented commands, and exposed secrets (any exposed secret fails the task).
  - The results go into the acceptance record.
  - The decision on a documentation MCP server is taken from the result.

### 10 — measure: a privacy-preserving activation baseline

- **Problem.** Nothing measures how many quickstart users go on to connect a real application.
- **Proposed solution.** No product telemetry. Use only:
  - release download counts;
  - an opt-in feedback link printed after the quickstart's PASS line (nothing is sent automatically);
  - the moderated sessions of item 8.
- **Acceptance.** The owner reviews a written measurement plan that gives each signal's source and privacy note. The binary collects no new data.
