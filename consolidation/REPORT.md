# Final merge-readiness review: #709, #710, #711, #726, #727 (2026-12-15)

Scope: `dativo-io/talon` only. No runtime change, no restructuring beyond the approved consolidation, talon-www untouched, nothing merged, tagged or published.

## 1. Heads, CI and status

CI results are what the GitHub checks API returned for each head.

| PR | Base | Head on GitHub | Local head (to push) | CI observed on the GitHub head | Status |
|---|---|---|---|---|---|
| #709 | `main` | `cde955ad` | same | 14 passed, Epic skipped (full CI, CodeQL, Markdown Quality) | **GO** |
| #711 | `fix/v1.18.x` | `e78c8e90` | same | 12 passed, Epic skipped. The earlier Product-demo `apt-get` failure on `d1798e02` did not recur | **GO** |
| #710 | `main` | `1bcd1c3d` | same | 18 passed, Epic skipped. "Fleet quickstart acceptance (darwin/arm64)" **cancelled twice**: "The job was not acquired by Runner of type hosted even after multiple attempts" (macOS arm64 capacity) | **CONDITIONAL GO**: re-run that job until green |
| #726 | `docs/canonical-docs-batch-1` | `fdf5b78e` | `d8ee83a5` (+3) | Markdown Quality only. `ci.yml` runs only for PRs into `main`, `feat/**`, `fix/**`; CodeQL only for `main` | **NO-GO as targeted**. GO after #710 merges, retargeting to `main` and green full CI |
| #727 | `docs/changelog-1.18.x` | `a3e6f04f` | `1e77ebde` (+1) | Markdown Quality only (same trigger gap) | **NO-GO as targeted**. GO after #709 merges, retargeting to `main` and green full CI |

The stacked PRs have not had core CI. The local runs below are not a substitute for that CI.

Local verification on `d8ee83a5` (#726, which contains all of #710):
- `go test ./tests -count=1`: pass. This covers CLI invocations, anchors, vocabulary and word budgets.
- `go test -tags=e2e ./tests/e2e -run 'Onboarding|Quickstart|Fleet'`: 15 pass, 1 skip. `TestE2E_Onboarding_FirstAndSecondApplication` needs the pinned SDK directory that `scripts/onboarding-acceptance.sh` provides.
- `./internal/mcp -run Legacy` and `./internal/gateway -run Effective`: pass.
- `golangci-lint run ./tests/...`: 0 issues.
- `gofmt` and `git diff --check`: clean.
- `check-claim-discipline.sh` and `check-readme-quickstart.sh --offline`: pass.
- Anchors at `3c4ff905` compared with the working tree: none lost.

## 2. Remaining merge blockers

1. **#710:** the darwin/arm64 fleet-quickstart job must run. It is a runner-capacity failure, not a code failure. Re-run with `gh run rerun 49590296942 --failed`.
2. **#726 and #727:** full CI after retargeting to `main` (section 6).
3. **#726 publication, not the merge itself:** talon-www must map the new and re-slugged pages before its next docs sync from `main`. 104 of the 139 manifest rows set `downstream_publication_change`. The stable v1.18.3 site is unaffected.
4. **Owner decisions in the backlog, not merge blockers:**
   - #661 fixes the fleet quickstart's baseline at seven requests;
   - #670 asks for at least three engineers, against the protocol's five sessions.

## 3. Word budgets

The counter is `tests/docs_budget_test.go`, and `-v` prints every count. Per-page numbers are in `word-counts.json`.

| Page | Before | After | Cap |
|---|---:|---:|---:|
| README.md | 703 | 877 | 1,000 |
| docs/README.md | 3,376 | 904 | 1,200 |
| QUICKSTART.md (whole page / "Try Talon" section) | 2,409 / 431 | 1,415 / 402 | 1,500 / 500 |
| Existing-app guide (page / primary path) | 5,009 / 3,997 | 2,348 / 1,859 | 3,500 / 2,000 |
| LIMITATIONS.md | 16,131 | 4,791; 63 entries ≤ 150; openings ≤ 40 | 5,000 |
| openshell.md (excluding its compatibility table) | 9,103 | 2,379 | 2,500 |
| OpenClaw / Codex / Claude Code / coding agents | 3,265 / 3,263 / 2,818 / 2,920 | 1,612 / 1,663 / 1,426 / 2,352 | 2,500 |
| configuration.md plus 4 section pages | 11,791 | 1,101 / 1,919 / 2,930 / 2,531 / 3,186; every row ≤ 120 | 4,000 |
| documentation.md / documentation-acceptance.md | 3,666 / 3,365 | 1,453 / 1,419 | 1,500 |

- **Onboarding journey** (README + Quick Start + guide): 8,121 → 4,640 words.
- **Headroom:** every page is at least 3% below its cap; the closest is documentation.md, 47 words below.

**Checked automatically:**
- README, docs/README, the Quick Start and its "Try Talon" section;
- the existing-app guide and its primary path;
- every `docs/integration/*`, `*-integration.md`, `connect-n8n.md` and `governing-coding-agents.md` page;
- every `docs/contributor/*` page;
- every `configuration*.md` page and each of its rows;
- the LIMITATIONS total, each entry and each opening sentence.

**Reviewed by hand:** other how-to guides, `CONTRIBUTING.md`, and CHANGELOG entries.

**Exempt:** specifications, contracts, `*-validation.md`, `release-evidence-*` and the archive.

The authoring contract's budget table states this split row by row.

**Justified exceptions:**
- `CONTRIBUTING.md` (3,111 words; contributor cap 1,500) was outside the approved scope and is left for a later change.
- `openshell-validation.md` (5,775 words) and `release-evidence-v1.18.3.md` (813 words) are evidence records, exempt by rule.

## 4. Content integrity

- **Relocation:** `relocation-manifest.json` has 139 rows. Each gives the original file and anchor, the new file and anchor, whether the old anchor is still available (recomputed at HEAD; only two rows are false, both whole-page or new-section entries) and whether downstream publication changes.
- **LIMITATIONS traceability:** `limitations-traceability.json` traces all 112 original bullets and intros:

  | Status | Count |
  |---|---:|
  | merged | 66 |
  | shortened | 34 |
  | kept | 5 |
  | removed duplicate (still on the named page) | 4 |
  | relocated | 2 |
  | removed test inventory | 1 |

- **Material limitations still documented after consolidation**, checked by grep in LIMITATIONS.md:
  - **Security:**
    - inert `tool_policies`, `tool_governance`, `response_scanning` and `network_interception`;
    - no PII scan on the HTTP Action Gateway;
    - client headers reach the provider unscanned;
    - symmetric-key evidence: the key holder can sign, and verification proves neither completeness nor non-repudiation;
    - attribution is not authentication;
    - bypass of the enforcement boundary.
  - **Financial:**
    - budgets are admission caps on estimates;
    - native runs fail open, count the whole tenant's spend, and never evaluate the session cap;
    - streaming overshoot.
  - **Operational:**
    - single node;
    - partial `audit:` retention;
    - retention without erasure;
    - key-rotation limits.
  - **Compatibility:**
    - subscription and OAuth clients cannot be governed;
    - OpenShell delegated semantics;
    - Unreleased labels.
- **Configuration split:** `configuration-verification.json` holds the full comparison against the original page.
  - 630 of 640 inline-code tokens survive verbatim; the other 10 are reformatted.
  - 20 of 21 code blocks survive verbatim; the actions YAML example's every comment became a table row.
  - 203 sentences carrying enforcement, defaults, removals or restarts were compared: 27 reworded and verified one by one, none lost.
  - All "no effect" / "not enforced" statements kept; Unreleased labels 3 → 3.
  - Both schema statements say that schema acceptance is not enforcement.
  - Every original anchor resolves.
  - One fix against the code: `--owner` writes `agent.use_case.owners.technical`.
  - Six schema keys were undocumented before and remain undocumented. They are listed and not guessed.
- **n8n:** `docs/README.md`'s "Start here" table and goal list now link `docs/guides/connect-n8n.md` directly.

## 5. Handoffs (accessible, not only local)

Branch `chore/docs-review-handoff` holds only the handoff files. It is not meant for merge; the owner pushes it, and the PR bodies link its files.

- **`v1.18.3-errata/`:**
  - `errata-all.json`: 40 files, 148 hunks, each with `originalBlob`, `correctedBlob`, `sourceCommit` `e78c8e90…`, `lastChangedIn` and review pull/711.
  - `docs-publication.json`: the 30 published errata.
  - `talon-www-pr191.patch`: `git apply --check` passes on #191 `43557e6`.
  - A README with sha256 values and the validation output.
  - `tools/`: `generrata.py`, `handoff.sh`, the apply script. Regenerating with them reproduced all three files byte for byte.
- **`consolidation/`:** this report, `relocation-manifest.json`, `limitations-traceability.json`, `configuration-verification.json`, `word-counts.json` and `BACKLOG.md`.

## 6. Merge sequence and stacked branches

1. **#709**, then **#711**. Each is independent and its CI is green.
2. **#710**, after the darwin/arm64 re-run is green.
3. **#726:** move it onto `main` with only its own commits, retarget it, and wait for full CI. The repository rebase-merges, so #710's commits get new hashes on `main`. Do not let GitHub retarget #726 automatically while it still carries the old #710 commits; rebase before deleting #710's branch.
   ```bash
   git fetch origin
   git rebase --onto origin/main 1bcd1c3d docs/consolidation     # replays only #726's commits
   go test ./tests -count=1
   git push --force-with-lease origin docs/consolidation          # force-push: owner approval
   gh api -X PATCH repos/dativo-io/talon/pulls/726 -f base=main --silent
   ```
   Without a force-push: create `docs/consolidation-main` from `origin/main`, `git cherry-pick 1bcd1c3d..d8ee83a5`, open a new PR and close #726.
4. **#727:** the same procedure after #709 merges (`git rebase --onto origin/main cde955ad docs/changelog-archive`, then base `main`).
5. **After #726 merges:** talon-www maps the new pages before its next sync from `main`.

## 7. #727: CHANGELOG archival and outside links

- **What moved:** 59 of 59 release sections are verbatim, each exactly once; 58 of 58 compare links are kept; no entry was rewritten.
- **What still resolves:** the 58 release-section anchors are identical in `CHANGELOG-ARCHIVE.md`. The "Earlier releases" note now says that `CHANGELOG.md#<release>` becomes `CHANGELOG-ARCHIVE.md#<release>`.
- **No inbound links today:** nothing in the repository links an archived section, no GitHub release body links the changelog (64 checked), and the website does not link old-release anchors.
- **Website release notes:** after #727 merges and the next sync from `main`, `/talon/docs/release-notes` ends at v1.17.0. The website rewrites the archive link to a GitHub URL.
- **Unstable subsection anchors:** numbered anchors such as `#added-12` depend on position (136 of 152). They were never stable and they shift.
- **Release archives:** `release.yml` and `.goreleaser.yml` bundle only `CHANGELOG.md`, so future archives will not contain pre-v1.17 history, and the relative archive link will not resolve offline. Adding `CHANGELOG-ARCHIVE.md` to both is a packaging change and is left to the owner.

## 8. Backlog

`BACKLOG.md` has 10 items, deduplicated against every issue and PR up to #727.

- **Priority order:**
  1. installer reliability (new issue);
  2. inert configuration (amend #714 and #715);
  3. native budget correctness (#712, #717 and #718 as written);
  4. quickstart budget enforcement (amend #661);
  5. real application activation (#659, #723, #670, and two new issues).
- **Conflicts flagged for the owner:** #661's seven-request baseline, and #670's three-engineer minimum.
- Nothing was posted.

The documentation phase ends here. The next phase is product reliability and developer activation.
