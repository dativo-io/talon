# Documentation authoring contract

How Talon's documentation is written, versioned and verified. It binds human contributors and AI coding agents alike. It is normative: "must" is a rule a reviewer enforces, and where a check enforces it, the check is named.

This page does not repeat the registration checklists of [`.claude/rules/contract-surfaces.md`](../../.claude/rules/contract-surfaces.md), the contribution process of [CONTRIBUTING.md](../../CONTRIBUTING.md) or the product invariants of [AGENTS.md](../../AGENTS.md); it links to them. Which test executes which documented behaviour is recorded in [documentation acceptance](documentation-acceptance.md).

## 1. Page types

User documentation under `docs/` follows [Diátaxis](https://diataxis.fr/). Every page has exactly one type, and the [documentation index](../README.md#documentation-index) lists it under that type. A page that is filed under the wrong type is **reclassified in the index, not moved**: file paths and heading anchors are links other pages, release notes and search results depend on.

| Type | Folder | Index section | Rule |
|---|---|---|---|
| Tutorial | `docs/tutorials/`, `docs/QUICKSTART.md` | Tutorials | A guided lesson with a guaranteed result on a fixed, safe setup (synthetic provider, fixture data, no paid calls unless stated). It decides everything for the reader; it does not offer alternatives or explain at length. Every step has an expected, observable result. If it can drift, it is executed by a test (section 5). |
| How-to guide | `docs/guides/`, `docs/integration/` | How-to guides | Directions to reach one goal the reader already has, on the reader's own installation. It assumes the reader knows what they want; it states prerequisites and scope, then steps, then how to verify. It follows the guide structure in section 2. |
| Reference | `docs/reference/` | Reference | Neutral, complete, accurate description of one surface: commands, configuration, HTTP shapes, codes, evidence fields. Structured like the thing it describes (one row per field, code or route). No procedures beyond a minimal example; no persuasion. |
| Explanation | `docs/explanation/`, root explanations such as `docs/PERSONA_GUIDES.md` | Explanation | Why and how it fits together: architecture, boundaries, design decisions, trade-offs. It may discuss alternatives and history; it gives no steps to follow. |

`docs/contributor/` holds contributor documentation (this page, ADRs, how to add a provider) and is not part of the Diátaxis user index; `docs/README.md` links it from its Contributors table. `docs/community/` is internal.

## 2. Guide structure

A how-to guide uses these parts, in this order, and omits a part only when it truly does not apply:

1. **What you will accomplish**: one or two sentences, the observable end state.
2. **Supported deployment and compatibility scope**: which release, platform and deployment shape the guide covers, and its evidence class (section 3).
3. **Prerequisites**: tools, versions, credentials, a running installation.
4. **Architecture or enforcement boundary**: which traffic passes through Talon on this path, and which does not.
5. **Numbered steps**.
6. **Copy-ready commands and configuration**: runnable as written, no elided lines inside a block, placeholders in `<angle-brackets>`, secrets from stdin or a file, never as an argument.
7. **Expected observable results** after the steps that change something (section 5 for how output is shown).
8. **Verification procedure**: how the reader proves the outcome independently (`talon audit verify`, an upstream count, `talon agents show <name>`), not by reading a success message.
9. **Troubleshooting**: the failures a reader actually meets, with the message and the fix.
10. **Security and operational limitations**: by link to [LIMITATIONS.md](../../LIMITATIONS.md), plus anything specific to this path.
11. **Next step**: one link.

This structure is not applied mechanically to reference or explanation pages, and a tutorial may merge parts 2 to 4 into one short paragraph.

## 3. Integration pages

An integration page (a client, runtime, workflow tool or sandbox connected to Talon) follows the model of [NVIDIA OpenShell](../integration/openshell.md) and has these parts:

1. **Status line and a claim table**: each claim the page makes in one row, with *how it is verified* (named test, script or CI job) in the second column. A claim with no verification says "documented, not tested".
2. **Connection method**: base URL, headers, protocol, which Talon endpoint.
3. **Who owns which credential**: a table in the form of [Three credentials, three owners](../guides/add-talon-to-existing-app.md#three-credentials-three-owners): credential, who holds it, what it authorizes, where it lives.
4. **Controls on this boundary**: which Talon controls apply to traffic on this path, and which configuration fields are accepted but have no effect here (inert fields are named, never implied to work).
5. **Bypass model**: what never transits Talon on this path (local shell, file and browser actions, direct provider calls, other tools of the client) and is therefore not governed.
6. **Tested versions and evidence class**: the client and runtime versions and one of these classes:

   | Class | Meaning |
   |---|---|
   | Tested (published artifact) | a job ran it against the released binary, image or archive (`release.yml` verification, pilot or Console acceptance, `install-smoke.yml`) |
   | Tested (source build) | a job ran it against Talon built from a commit (pull requests, `main`, a path-filtered workflow); says nothing about a release by itself |
   | Real client execution | the actual third-party client (SDK library, n8n, the `claude` executable, an OpenShell runtime) ran against Talon; say *published artifact* or *source build* |
   | Wire-protocol fixture | recorded or hand-authored request/response shapes replayed by a test client; no third-party client runs, so it is not evidence that the client works |
   | Manually verified | one recorded manual run: what, which version, when, and where it is recorded |
   | Documented, not tested | the path is described; nothing executes it |
   | Historical | verified on an older version or a removed path; not current |
   | Unsupported | does not work, or is outside the enforcement boundary |

   A "Tested" or "Real client execution" class names the run that proved it (a workflow run identifier, or a retained record in the repository), not only the job that could. A skipped test, a job that did not run for that version, or a command whose failure is ignored is not evidence. Never infer a client's compatibility from a provider-wire fixture or a scaffold test.

   The same facts appear as **one row** of the compatibility inventory in [How to choose your integration path](../guides/choosing-integration-path.md). That inventory is the only compatibility table; an integration page links to its row and does not keep a second table.
7. **Reproduce**: commands for an allowed request; a denied request together with an independent count showing zero upstream dispatch (a mock or counting upstream, not the denial status alone); a request with an unknown key answered `401`; and `talon audit verify <evidence-id>` on the resulting records.
8. **Limitations**: by link to the relevant [LIMITATIONS.md](../../LIMITATIONS.md) section; add only what is specific to this integration.
9. **Non-goals**: what this integration deliberately does not do.

## 4. Versions and releases

- Documentation on `main` describes the **next** release. Behaviour that is on `main` but in no published release carries this label line directly under the section heading (or before the paragraph, when only a paragraph is affected), with the latest published release's version in it:

  ```markdown
  > **Unreleased:** on `main`, not in v1.18.3 or earlier.
  ```

  Use exactly this text so the labels can be found with `grep`. Decide with `git show vX.Y.Z:<path>` or `git grep <term> vX.Y.Z -- <paths>`, never from memory. Released behaviour carries no label. When a release ships, its labels are removed from the sections it contains, and the remaining labels are updated to name the new latest release.
- Every change to `main` that alters behaviour a published release has also gets a row in [What `main` has that the latest release does not](../reference/unreleased-on-main.md), the one list of unreleased differences; at each release, the rows it ships are removed. A sentence written as "until v1.N" or "in v1.N" for an unpublished N is not allowed: write "in vX.Y.Z and earlier" with the published version.
- Never pin a page to an unpublished version: no future version written as if shipped, no install command for a tag that does not exist. Use the latest published release or a clearly marked placeholder (`vX.Y.Z`).
- The first-run commands of README and the Quick Start (the Docker quickstart and the release installer) are pinned to the latest published release (script URL `vX.Y.Z`, `TALON_VERSION=X.Y.Z`). `scripts/check-readme-quickstart.sh` enforces it: on `main` and feature branches the pin must equal GitHub's latest release and its image must be anonymously pullable; on a maintenance branch `fix/vX.Y.x` it must equal the newest published stable release of that line.
- A maintenance branch `fix/vX.Y.x` documents its own release line: its pages describe that line's releases, not `main`.
- A page that describes an older release (a recorded demo, an upgrade guide, a historical integration) states its version in the page and says that it is historical. Readers of a published release are pointed at the documentation of their tag: `https://github.com/dativo-io/talon/tree/vX.Y.Z/docs`.

## 5. Expected output and executable examples

Every code block is one of three kinds, and the sentence before it says which when it is not obvious:

- **Runnable**: copy it and it runs as written, in the environment the page states (platform, prerequisites, the directory and server of the previous step). No placeholders.
- **Template**: it contains `<angle-bracket>` substitutions or a variable the reader must set first (`USE_CASE_KEY`, `<name>`). Say what to substitute and where the value comes from; never put a secret in the block itself.
- **Output**: what a run printed. It is either **verbatim** (copied from a real run, pinned by a test that asserts the same lines) or **abridged** from a named run (`…` marks omissions; say which release and artifact produced it, for example "abridged output of the published v1.18.3 binary"), or explicitly labelled as a **summary**, which a reader must not diff against real output.

The first runnable path of a page (README, Quick Start) names a concrete published release, never `vX.Y.Z`; a template with `vX.Y.Z` may follow for other releases. `scripts/check-readme-quickstart.sh` keeps README and Quick Start on one release.

Unlabelled, unpinned output is a defect: it drifts silently.

Examples become executable in these ways, and new executable examples reuse them rather than add a new mechanism:

- **Marked blocks.** A fenced block preceded by `<!-- onboarding-acceptance: <step> -->` in [Connect an existing application](../guides/add-talon-to-existing-app.md) is extracted and run as written, each in a fresh shell with nothing sourced, by `TestE2E_Onboarding_DocumentedSecureStartup` (`tests/e2e/onboarding_secure_startup_test.go`; required steps `init`, `config`, `provider-key`, `register`, `register-output`, `start`, `check`, `next`). `scripts/onboarding-acceptance.sh` requires that test to pass, never skip; it runs in the CI `browser` job and in pilot acceptance. `tests/onboarding_guide_test.go` (in `go test ./tests`) fails as soon as a marked block is missing or a documented step stops being secure (a key as an argument, an unbound listener, a sourced key file).
- **The first-run pin.** `scripts/check-readme-quickstart.sh` checks that README.md and docs/QUICKSTART.md name one stable release in every Docker quickstart URL, release-installer URL and `TALON_VERSION` (templates spelled `vX.Y.Z` are ignored), and, online, that it is the newest release of the branch's line (section 4).
- **The quickstart script.** `TestE2E_QuickstartScript_LocalBinary` (`tests/e2e/quickstart_script_test.go`) runs `scripts/quickstart.sh` over a built binary and asserts its output lines (for example `PASS six evidence records verified` and six `PASS signature verified: gw_` lines) and that its next-step links exist in the tree. It pins the script's output, **not** the prose that describes it: a page that restates the output must say "summary" or quote lines the test asserts.

### Task acceptance for critical journeys

Command, flag and link checks prove that a page is well-formed, not that a reader can finish the task. For each critical journey (try Talon, connect an existing application, connect a second one, a first governed action, verify evidence, an integration's reference path), [documentation acceptance](documentation-acceptance.md#task-acceptance-runs) keeps a record of the last time the page was followed end to end:

- the Talon release and the artifact (published archive, image, or a source build with its commit);
- operating system, architecture and prerequisites;
- the commands executed **as published**, and any adaptation (for example a synthetic upstream instead of a real provider), named as such;
- expected and observed results, including the negative ones (a refusal, an unknown key);
- the independent prevention check (an upstream count, not the refusal alone);
- cleanup, and that nothing was left running;
- the status: **successful**, **failed**, **skipped** or **unverified**. A skipped run, an adapted run presented as unadapted, or a command whose failure is ignored is never "successful".

A change to a critical journey's page updates its record, or marks it unverified. The CLI guard (section 11) stays a reader of commands and flags; task acceptance is executed by people or by the existing executable mechanisms above, not by extending the guard into a shell interpreter.

## 6. One canonical location per repeated fact

A fact that more than one page needs lives in one place; every other page links to it. Copies drift (the audit behind this page found copies of the Try/Connect table, the fleet quickstart description and the use-case status list that already disagreed).

| Fact | Canonical location |
|---|---|
| Try Talon versus connect your application | [docs/README.md, Start here](../README.md#start-here) |
| What the fleet quickstart does (requests, records, outcomes) | [QUICKSTART.md, three use cases](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker) |
| Install command and supported platforms | [QUICKSTART.md, Install (native binary)](../QUICKSTART.md#install-native-binary) |
| Use-case status list (for operators) | [Operate AI use cases, How do I know it is working?](../guides/operate-ai-use-cases.md#how-do-i-know-it-is-working), with every code and its condition in [console read contract §2.9](../reference/console-read-contract.md#29-use-case-status-575) (code: `internal/effective/status.go`) |
| Integration compatibility and evidence class | [How to choose your integration path](../guides/choosing-integration-path.md) (one row per integration) |
| Machine error codes | [Gateway error contract](../reference/error-contract.md#contract-table) |
| Credentials and who holds them | [Three credentials, three owners](../guides/add-talon-to-existing-app.md#three-credentials-three-owners); key scopes per route in [authentication and key scopes](../reference/authentication-and-key-scopes.md) |
| What Talon does not control or prove | [LIMITATIONS.md](../../LIMITATIONS.md) |

The README is a landing page: it may show the one quickstart command and a labelled summary, and links here for the rest.

## 7. Product truth and terminology

These follow [AGENTS.md](../../AGENTS.md) ("Product and trust boundaries", "Documentation and claims"):

- The product object is the **AI use case**; `agent` is its name in the CLI and configuration (`talon agents`, `agent.talon.yaml`).
- **Attribution is not authentication.** Client-asserted metadata (session ids, orchestrator headers, MCP client info) is attribution. Only a use-case key, an admin or approver credential, or a verified workload identity authenticates.
- **Evidence** is tamper-evident and verifiable: each record carries its own HMAC-SHA256 signature and is verified on its own. Records are independent, not a chain; evidence does not prove completeness and is not immutable. A record that fails verification establishes nothing.
- **Budgets** are admission caps on Talon's cost estimates, checked before dispatch. They are not invoice ceilings.
- **Enforcement boundary and bypass.** Talon governs only traffic and actions that pass through one of its boundaries (LLM gateway, governed MCP endpoint, HTTP Action Gateway, native runner, OpenShell delegated boundary). Local shell, filesystem and browser actions, and direct provider calls, bypass Talon; every integration page says which.
- The **Operations Console** is read-only: it shows, it never changes state.
- **No compliance outcomes.** Talon provides "supporting controls / evidence for `<article>`"; the operator makes the legal determination ([CONTRIBUTING.md](../../CONTRIBUTING.md#compliance-claim-discipline-required), enforced by `scripts/check-claim-discipline.sh`).
- **Shipped versus target.** A planned or gated capability is described as planned, never in the present tense.

### Glossary

| Term | Meaning |
|---|---|
| AI use case | one application or workflow registered with Talon, with its own key, policy file and evidence (`talon agents add <name>`) |
| Company policy | `gateway.organization_policy` in `talon.config.yaml`: defaults each use case may tighten, and constraints no use case can lift |
| Effective policy | the policy that applies to one use case after the layers are combined, with the layer each rule comes from (`talon agents show <name> --effective`) |
| Use-case key | the application's bearer credential, `talon_uc_…`; authorizes that use case's requests, nothing administrative |
| Synthetic provider | a few lines of script that answer with fixed text so a quickstart runs with no provider key and no model call |
| **Proxy quickstart** | `talon serve --proxy-quickstart`: a local development profile with a host-root OpenAI-compatible proxy at `/v1/*` and no use-case registration; its records carry the `quickstart_mode` annotation and prove no identity ([tutorial](../tutorials/proxy-quickstart.md), [reference](../reference/proxy-quickstart.md)) |
| **Fleet quickstart** | the `fleet-quickstart` pack: `talon init --pack fleet-quickstart`, then the `quickstart.sh` it writes; three use cases under one company policy, a synthetic provider, seven requests, six verified records and the console. Ships from v1.18.0 ([QUICKSTART.md](../QUICKSTART.md#three-use-cases-under-one-company-policy-on-your-machine-no-docker)) |
| **Published-image quickstart** | `scripts/quickstart.sh`, fetched from a release tag: runs the fleet quickstart inside one container of the published image, without the console (README "Try Talon"). Releases before v1.18.0 ship a smaller script of their own |
| **Quickstart demo page** | `docs/tutorials/quickstart-demo.md` ("Try Talon without an API key"): the v1.17.0 published-image quickstart plus a Docker Compose walkthrough from a clone; it is pinned to v1.17.0 and is not the current quickstart |

Say which of the four you mean; never write "the quickstart" where more than one could be meant.

## 8. Issue numbers

Issue and pull request numbers (`#123`) do not appear in user-facing prose: they mean nothing to a reader and age badly. They are allowed in contributor documentation (`docs/contributor/**`), CHANGELOG traceability, test names and test records, and code comments.

## 9. Which change needs which documentation

The registration steps for machine codes, evidence annotations, pricing, configuration fields and smoke sections are in [`contract-surfaces.md`](../../.claude/rules/contract-surfaces.md); the release-note fields are in [CONTRIBUTING.md](../../CONTRIBUTING.md#release-notes-quality-bar). This table says where the documentation goes and what catches a miss. "Review" means no automated check exists.

| Change | Documentation to update | Check that enforces it |
|---|---|---|
| `talon` command or flag added, renamed or removed | the reference or guide that shows it; every page that uses it | `TestDocs_CLIInvocationsExist` catches a documented command or flag that no longer exists; a missing mention of a new one is review |
| Script-consumed CLI output (`--json`) | the reference that documents the shape; CHANGELOG upgrade impact | the command's own tests; docs are review |
| Configuration field | `docs/reference/configuration.md` row, examples that show it (contract-surfaces "Configuration field") | review |
| Machine error or governance code | `docs/reference/error-contract.md`, `docs/reference/mcp-governance-extension.md` (contract-surfaces "Machine code") | `TestErrorContract_DocumentedCodes` and `TestErrorContract_CodesRegisteredInGovcode` (`internal/gateway/errors_test.go`); they hold their own list and do not read the page |
| Evidence field, annotation or signing rule | `docs/reference/evidence-integrity-spec.md` (and its version mapping), the page of the code that sets it | the producing test; docs are review |
| HTTP route or credential scope | `docs/reference/authentication-and-key-scopes.md` and the route's reference | review |
| Console page or number | `docs/guides/operations-console.md`, `docs/reference/console-read-contract.md`, screenshots (section 10) | the `Console screenshots` workflow's baseline check |
| Onboarding commands | the marked blocks of `docs/guides/add-talon-to-existing-app.md` | `TestE2E_Onboarding_DocumentedSecureStartup`, `tests/onboarding_guide_test.go` |
| Fleet quickstart pack or `scripts/quickstart.sh` | `docs/QUICKSTART.md`; the README summary | the CI `fleet-quickstart` job and `TestE2E_QuickstartScript_LocalBinary` pin the script's output, not the prose: review the prose |
| Integration version or evidence | the integration page and its one inventory row | review |
| New or removed limitation | `LIMITATIONS.md`, with the test that backs it named | review (no check that a named test exists) |
| Heading renamed or page moved | keep the old anchor with `<a id="old-slug"></a>`; do not move pages | `TestDocs_MarkdownAnchorsResolve`, link check |
| Released behaviour change | `CHANGELOG.md` under `## [Unreleased]`; `Unreleased` labels (section 4) | review |
| A release published | README pin; remove or update `Unreleased` labels | `scripts/check-readme-quickstart.sh` |

## 10. Screenshots

Console images in `docs/assets/console/` are real screenshots of the packaged console over the synthetic browser fixture, never mockups. They are regenerated only through the existing baseline: the capture spec `tests/browser/03-screenshots.spec.js`, the renderer `scripts/generate-console-visuals.py`, and `scripts/console-visual-baseline.py` (`write` records the Git blob ids of the render inputs and curated assets in `baseline.json`; `check` fails when they are stale). The `Console screenshots` workflow (`.github/workflows/console-screenshots.yml`) runs on pull requests that touch the render inputs and on manual dispatch. The refresh procedure is in [docs/assets/console/README.md](../assets/console/README.md#refresh-the-published-images). Other screenshots state what they show and the version they were taken on.

## 11. Checks that guard documentation

| Check | What it enforces | Where it runs |
|---|---|---|
| Markdown link check (`.github/mlc_config.json`) | files and URLs that links name exist (not fragments) | `docs.yml` |
| `scripts/check-claim-discipline.sh` | no compliance-outcome wording | `docs.yml` |
| `scripts/check-readme-quickstart.sh` | the README quickstart pin (section 4) | `docs.yml` |
| `tests/docs_cli_reference_test.go` (`TestDocs_CLIInvocationsExist`) | the command path and flag names of documented `talon` invocations exist in the real command tree (extraction boundary below); a deliberately historical mention carries a marker naming what was removed | `go test ./tests` |
| `tests/docs_anchors_test.go` (`TestDocs_MarkdownAnchorsResolve`) | every cross-file and same-file Markdown anchor resolves to a heading or an explicit `<a id>` | `go test ./tests` |
| `tests/onboarding_guide_test.go` | the onboarding guide keeps its marked, secure steps | `go test ./tests` |
| `tests/legacy_nouns_test.go`, `tests/posture_vocabulary_test.go`, `tests/architecture_docs_test.go` | no removed vocabulary or rejected architecture claims; ADRs cross-linked and indexed | `go test ./tests` |
| Onboarding, fleet quickstart and quickstart-script acceptance | executable examples (section 5) | `ci.yml` (`browser`, `fleet-quickstart`, `test` e2e); release workflows |
| Console screenshot baseline | section 10 | `console-screenshots.yml` |

`go test ./tests` runs in the `test` job of `ci.yml` (pull requests to `main`, `feat/**` and `fix/**`, pushes to `main`, nightly). `docs.yml` runs on pull requests and pushes to `main` that touch Markdown, the quickstart and check scripts, the pack templates or its own configuration, and weekly, so a release published after the README pin is reported without waiting for a docs change. Run locally before a docs pull request:

```bash
go test ./tests -count=1
bash scripts/check-claim-discipline.sh
bash scripts/check-readme-quickstart.sh --offline
```

### What the CLI check reads, and what it does not

The CLI check is a documentation reader, not a shell parser, and passing it does not mean every command in the docs is correct. It reads `talon` invocations (also `./talon`, `./bin/talon`, `sudo`/`env` prefixes and `docker exec` / `kubectl exec … talon`) in shell, console, text and unlabelled fenced blocks, and in single-line inline code spans, in README.md, CONTRIBUTING.md, LIMITATIONS.md, `docs/**` and `examples/**`. For each it checks the subcommand path and the flag names, including persistent flags inherited from parent commands.

It does **not** check:

- positional arguments, their number, or flag values;
- anything after a placeholder in the command path (`talon <command> --flag`);
- commands in YAML, JSON, Dockerfile, Compose, systemd, Kubernetes or other non-shell blocks, in GitHub workflow files, or in scripts;
- container arguments where the binary name is not written (`docker run <image> serve --gateway`, a Compose `command:`);
- inline code that wraps across lines, HTML `<code>`, or commands in prose without code formatting;
- `CHANGELOG.md` and the ADR directories, which record history.

Review those by hand, and run the command when the page is an executable example (section 5). A Markdown file or directory under the scanned paths that cannot be read fails the check.

A deliberately historical mention of a removed command or flag carries a marker naming exactly what was removed, in double quotes, then a reason:

```markdown
| `talon serve --dashboard` is removed | … | <!-- docs-cli: removed "talon serve --dashboard": removed in v1.17 -->
```

An item is the command path plus the flag (`"talon serve --dashboard"`) or the unknown command path (`"talon enforce"`). On a prose line the marker covers that line's inline code; alone on a line it covers the next fenced block. Any other unknown command or flag in the covered example is still reported. A marker that names nothing, or an item that no covered invocation fails on, is an error, so markers cannot accumulate as exemptions.
