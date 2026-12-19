# Documentation authoring contract

Binding on human contributors and AI coding agents. A rule's check is named; otherwise review enforces it. Registration checklists: [`contract-surfaces.md`](../../.claude/rules/contract-surfaces.md); process: [CONTRIBUTING.md](../../CONTRIBUTING.md); product invariants: [AGENTS.md](../../AGENTS.md); which test executes what: [documentation acceptance](documentation-acceptance.md).

<a id="1-page-types"></a><a id="2-guide-structure"></a>

## Page types

User documentation under `docs/` follows [Diátaxis](https://diataxis.fr/): one type per page, listed under it in the [documentation index](../documentation-index.md). Reclassify a misfiled page in the index; never move it.

| Type | Folder | Rule |
|---|---|---|
| Tutorial | `docs/tutorials/`, `docs/QUICKSTART.md` | Guaranteed result on a fixed, safe setup (synthetic provider, no paid calls unless stated); no alternatives; every step has an observable result; executed by a test if it can drift |
| How-to guide | `docs/guides/`, `docs/integration/` | One goal on the reader's installation, in order: outcome; scope (release, platform, evidence class); prerequisites; enforcement boundary; numbered steps; copy-ready commands; expected results; independent verification, not a success message; troubleshooting; limitations link; one next step |
| Reference | `docs/reference/` | Complete, neutral description of one surface, one row per field, code or route; no procedures |
| Explanation | `docs/explanation/` | Why and how it fits together; no steps |

`docs/contributor/` is outside the Diátaxis index.

<a id="3-integration-pages"></a>

An **integration page** (model: [OpenShell](../integration/openshell.md)) runs: why; supported versions with [evidence class](#evidence-classes); what Talon enforces, including inert fields; what stays outside (bypass); credentials and configuration; connect; verify (allowed, denied with a zero-dispatch upstream count, unknown key `401`, `talon audit verify`); limitations. Test records go to a `*-validation.md` page.

<a id="5-expected-output-and-executable-examples"></a>

## Code blocks and expected output

Every code block is one kind; say which when not obvious.

- **Runnable**: runs as written in the stated environment; no placeholders.
- **Template**: `<angle-bracket>` substitutions or variables; say what to substitute and from where. Secrets come from stdin or a file, never a block or an argument.
- **Output**: **verbatim** (real run, pinned by a test asserting those lines), **abridged** from a named release and artifact (`…` marks omissions), or labelled **summary**. Unlabelled, unpinned output is a defect.

New executable examples reuse the two existing mechanisms: blocks marked `<!-- onboarding-acceptance: <step> -->` in the [existing-app guide](../guides/add-talon-to-existing-app.md), run by `TestE2E_Onboarding_DocumentedSecureStartup`; and `TestE2E_QuickstartScript_LocalBinary`, which pins `scripts/quickstart.sh` output.

<a id="4-versions-and-releases"></a>

## Versions and releases

- `main` documents the next release. Behaviour in no published release carries, under its heading or before its paragraph, exactly this line with the latest published version:

  ```markdown
  > **Unreleased:** on `main`, not in v1.18.4 or earlier.
  ```

  Decide with `git show vX.Y.Z:<path>` or `git grep`, never memory. A release removes the labels it ships and updates the rest. Each labelled change also gets a row in [What `main` has that the latest release does not](../reference/unreleased-on-main.md).
- Never pin to an unpublished version or write "until v1.N" for one: write "in vX.Y.Z and earlier" with the published version, or the placeholder `vX.Y.Z`.
- **First-run pin.** README's and the Quick Start's first runnable path, and the release the dev container installs (`.devcontainer/install-talon.sh`), name a concrete published release, never `vX.Y.Z`. `scripts/check-readme-quickstart.sh` checks that every quickstart URL, installer URL and `TALON_VERSION` names one stable release and, online, that it is the latest (on `fix/vX.Y.x`: that line's newest) with an anonymously pullable image.
- A page about an older release states its version and that it is historical.

## Evidence classes

| Class | Meaning |
|---|---|
| Tested (published artifact) | a job ran the released binary, image or archive |
| Tested (source build) | a job ran Talon built from a commit; proves nothing about a release |
| Real client execution | the actual third-party client ran; say published artifact or source build |
| Wire-protocol fixture | replayed shapes; not evidence that the client works |
| Manually verified | one recorded manual run: what, version, when, where recorded |
| Documented, not tested | nothing executes it |
| Historical | verified on an older version or removed path |
| Unsupported | does not work, or bypasses the enforcement boundary |

A Tested or Real client execution class names **the run** that proved it, not the job that could. A skipped test, a job that did not run for that version, an ignored failure or a wire fixture is not evidence of a client's compatibility. The [integration inventory](../guides/choosing-integration-path.md) is the only compatibility table.

<a id="6-one-canonical-location-per-repeated-fact"></a>

## One canonical location per fact

Other pages link to it.

| Fact | Canonical location |
|---|---|
| Try Talon versus connect your application | [Start here](../README.md#start-here) |
| What the fleet quickstart does | [QUICKSTART, three use cases](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker) |
| Install command and platforms | [Install Talon](../installation.md) |
| Use-case status list | [Operate AI use cases](../guides/operate-ai-use-cases.md#how-do-i-know-it-is-working); codes in [console read contract](../reference/console-read-contract.md#29-use-case-status-575) |
| Integration compatibility | [integration inventory](../guides/choosing-integration-path.md) |
| Machine error codes | [error contract](../reference/error-contract.md#contract-table) |
| Credentials | [Three credentials](../guides/add-talon-to-existing-app.md#three-credentials-three-owners); [key scopes](../reference/authentication-and-key-scopes.md) |
| What Talon does not control or prove | [LIMITATIONS.md](../../LIMITATIONS.md) |

<a id="7-product-truth-and-terminology"></a><a id="glossary"></a><a id="8-issue-numbers"></a>

## Terminology and claims

- **AI use case** is the product object; `agent` is its CLI and configuration name.
- **Attribution, not authentication.** Client-asserted metadata is attribution; only a use-case key, admin or approver credential, or verified workload identity authenticates.
- **Tamper-evident and verifiable, not immutable.** Each record is signed and verified alone; records are not a chain and prove no completeness; a record that fails verification establishes nothing.
- **Budgets** are admission caps on Talon's estimates, not invoice ceilings.
- **Enforcement boundary.** Only traffic through a Talon boundary is governed; local shell, file and browser actions and direct provider calls bypass it.
- The **Operations Console** is read-only.
- **Supporting evidence, not compliance.** Write "supporting controls / evidence for `<article>`" (`scripts/check-claim-discipline.sh`).
- **Shipped versus target.** Never describe planned capability in the present tense.
- **Issue numbers** stay out of user-facing prose (allowed in `docs/contributor/**`, CHANGELOG, tests and code).
- **Name the quickstart**: proxy (`talon serve --proxy-quickstart`), fleet (`talon init --pack fleet-quickstart`), published-image (`scripts/quickstart.sh` from a tag) or the v1.17.0 demo page.

<a id="9-which-change-needs-which-documentation"></a><a id="10-screenshots"></a>

## Which change needs which documentation

| Change | Update | Enforced by |
|---|---|---|
| `talon` command or flag | reference and every page using it | `TestDocs_CLIInvocationsExist` (removed ones) |
| `--json` output | its reference; CHANGELOG upgrade impact | review |
| Configuration field | its `configuration*.md` page and examples | review |
| Machine code | `error-contract.md`, `mcp-governance-extension.md` | `TestErrorContract_*` (read the error-contract table) |
| Evidence field or signing rule | `evidence-integrity-spec.md` | review |
| Route or credential scope | `authentication-and-key-scopes.md` | review |
| Console page or number | `operations-console.md`, `console-read-contract.md`, real screenshots via [the baseline](../assets/console/README.md#refresh-the-published-images) | `console-screenshots.yml` |
| Onboarding commands | marked blocks of `add-talon-to-existing-app.md` | onboarding acceptance |
| Fleet quickstart or `scripts/quickstart.sh` | `QUICKSTART.md`, README summary | output pinned; prose: review |
| Integration version or evidence | its page and inventory row | review |
| Limitation | `LIMITATIONS.md` entry; the PR names the test that backs it | review |
| Heading renamed | keep `<a id="old-slug"></a>`; never move pages | `TestDocs_MarkdownAnchorsResolve` |
| Behaviour change | CHANGELOG `## [Unreleased]`; `Unreleased` labels | review |
| Release published | README, Quick Start and dev container pin; `Unreleased` labels | `check-readme-quickstart.sh` |

## Task acceptance for critical journeys

Each critical journey (try Talon, connect one and then a second application, a first governed action, verify evidence, an integration's reference path) keeps its last end-to-end run in [task acceptance runs](documentation-acceptance.md#task-acceptance-runs):

- release and artifact (or source build and commit);
- operating system, architecture, prerequisites;
- commands as published, and any named adaptation;
- expected and observed results, including negative ones;
- independent prevention check (an upstream count, not the refusal);
- cleanup, nothing left running;
- status: **successful**, **failed**, **skipped** or **unverified**. A skipped run, an unnamed adaptation or an ignored failure is never successful.

Changing a journey's page updates its record or marks it unverified.

<a id="11-checks-that-guard-documentation"></a>

## Checks that guard documentation

| Check | Enforces | Runs in |
|---|---|---|
| Link check (`.github/mlc_config.json`) | linked files and URLs exist | `docs.yml` |
| `check-claim-discipline.sh` | no compliance-outcome wording | `docs.yml` |
| `check-readme-quickstart.sh` | first-run pin | `docs.yml`, weekly |
| `TestDocs_CLIInvocationsExist` | documented command paths and flags exist | `go test ./tests` |
| `TestDocs_MarkdownAnchorsResolve` | anchors resolve | `go test ./tests` |
| `onboarding_guide_test.go` | marked, secure onboarding steps | `go test ./tests` |
| `legacy_nouns_test.go`, `posture_vocabulary_test.go`, `architecture_docs_test.go` | no removed vocabulary or rejected claims | `go test ./tests` |
| `docs_budget_test.go` | [word budgets](#word-budgets) | `go test ./tests` |
| Onboarding, fleet quickstart, quickstart-script acceptance | executable examples | `ci.yml`, release workflows |
| Screenshot baseline | screenshots match render inputs | `console-screenshots.yml` |

```bash
go test ./tests -count=1
bash scripts/check-claim-discipline.sh
bash scripts/check-readme-quickstart.sh --offline
```

<a id="what-the-cli-check-reads-and-what-it-does-not"></a>

### CLI check extraction boundary

It checks command paths and flag names of `talon` invocations (also behind `./`, `sudo`, `env`, `docker exec`, `kubectl exec`) in shell, console, text and unlabelled blocks and single-line inline code of README, CONTRIBUTING, LIMITATIONS, `docs/**` and `examples/**`. Review by hand what it skips:

- positional arguments and flag values;
- anything after a placeholder;
- non-shell blocks, workflows and scripts;
- container arguments without the binary name;
- wrapped inline code, HTML `<code>`, unformatted prose;
- `CHANGELOG.md` and ADRs.

A deliberate historical mention carries a marker naming the removed item in double quotes, then a reason. On a prose line it covers that line's inline code; alone on a line, the next fenced block. An empty marker, or an item no covered invocation fails on, is an error.

```markdown
| `talon serve --dashboard` is removed | … | <!-- docs-cli: removed "talon serve --dashboard": removed in v1.17 -->
```

## Word budgets

Prose words as `tests/docs_budget_test.go` counts them (no code, comments or link targets); `go test ./tests -run TestDocs_WordBudgets -v` prints each count. Split pages by reader task, never to meet a budget; stay below a cap, not at it.

| Page | Budget | Checked by |
|---|---|---|
| `README.md`; `docs/README.md` | 1,000; 1,200 | test |
| `docs/QUICKSTART.md` | 1,500; "Try Talon" section 500 | test |
| `add-talon-to-existing-app.md` | 3,500; up to "When it does not work" 2,000 | test |
| Other how-to guides | primary path 2,000; page 3,500 | review |
| `docs/integration/*`, `*-integration.md`, `connect-n8n.md`, `governing-coding-agents.md` | 2,500 plus one compatibility table | test |
| `LIMITATIONS.md` | 5,000; an entry 150; its opening sentence 40 | test |
| `docs/reference/configuration*.md` | 4,000; one key's table row 120 | test |
| `docs/contributor/*` | 1,500 | test |
| `CONTRIBUTING.md`; a CHANGELOG entry | 1,500 (`CONTRIBUTING.md` is 3,111: deferred maintenance); 120 plus a two-line release summary | review |
| Specifications, contracts, `*-validation.md`, `release-evidence-*`, archives | exempt | — |
