# Dativo Talon — Engineering Contract

Repository-wide guidance for AI coding agents and contributors using them.
Keep durable invariants here; implementation detail belongs in code, tests, docs, or GitHub issues.

## Authority

Before changing code, establish the relevant source of truth:

1. Explicit task instructions.
2. Current code and tests for shipped behavior.
3. The current GitHub issue, #265 and its linked release trackers for approved OSS engineering scope; public ADRs and contract references for technical design.
4. README.md, ROADMAP.md, LIMITATIONS.md, CONTRIBUTING.md, and docs/** for public product truth.
5. Historical issue text, demos, generated artifacts, and agent memory only as supporting context.

If sources conflict, surface the conflict. Do not silently reconcile it or implement stale roadmap behavior.

## Product and trust boundaries

The stable product object is the AI use case (`agent` in CLI/config).

Preserve these boundaries unless an active issue explicitly changes them:

- Talon controls only traffic/actions available through an actual enforcement boundary.
- Local shell, filesystem, browser, and direct API actions bypassing Talon are not controlled.
- Attribution is not authentication.
- Admin/operator, workload, approver, and session/run/operation identities are distinct.
- Evidence is tamper-evident/verifiable proof, not immutability, completeness proof, or a compliance determination.
- External runtimes own workflow/agent-loop lifecycle unless Talon explicitly owns a transition.
- Talon is not a generic orchestrator, workflow engine, router optimizer, observability suite, GRC platform, IdP, vector DB, or universal memory layer.
- Parked work is not an implicit dependency.

## Public OSS information boundary

This repository is for the independently deployable open-source product. Keep issues, PRs, branch names, commits, documentation and examples focused on public user problems, technical rationale, observable behavior, supported contracts, tests, limitations and approved OSS engineering scope. Do not include confidential business plans, commercial terms, customer research, competitive strategy, internal portfolio decisions or private repository dependencies. Never require private access to understand or implement an OSS issue.

Maintain the canonical governance implementation and supported standalone defaults. Prefer existing standard protocols and narrowly scoped provider contracts when a concrete integration needs them. Preserve governance guarantees and verify the actual replacement implementation before claiming compatibility. No speculative framework, broad public Go SDK, arbitrary in-process plugin execution or blanket provider refactor. Public interfaces do not imply support for every provider. Keep existing supported functionality working.

Use the current release tracker for acceptance; do not expand frozen scope or activate gated work without the recorded approval. External customer adoption and commercial activity are not release gates.

## Investigate before editing

Never speculate about code that has not been inspected.

For non-trivial work:
- read the complete current issue and linked dependencies;
- inspect affected implementation and nearest tests;
- identify the authoritative contract and existing source of truth;
- distinguish shipped behavior from target behavior;
- identify trust, persistence, compatibility, and failure boundaries;
- present a plan before editing when multiple packages or durable contracts are involved.

Small isolated fixes can proceed after focused inspection.

## Scope discipline

Implement the smallest coherent change that satisfies the active contract.

Do not:
- add unrelated cleanup or opportunistic refactors;
- create abstractions for hypothetical future requirements;
- preserve obsolete protocols unless explicitly required;
- duplicate a semantic model, policy path, state machine, or projection;
- create a second source of truth;
- revive parked capability because adjacent code exists.

Report unrelated technical debt in the handoff unless it blocks correctness.

## Contract surfaces

Treat these as compatibility-sensitive:
- SQLite schemas/migrations;
- signed evidence and verification;
- YAML configuration/defaults;
- HTTP/JSON shapes;
- machine reason/error codes;
- MCP/protocol behavior;
- provider request/response compatibility;
- script-consumed CLI output;
- exported Go APIs.

Before changing one, identify compatibility, migration, rollback, and historical-data implications.
Prefer unexported APIs unless a public surface is genuinely required.

## State and failure correctness

For state-changing features, reason explicitly about desired state, active runtime state, persistence, evidence, retry/idempotency, concurrency, crash recovery, and failures between transitions.

Do not call a multi-step operation atomic without the required transactional boundary.
Where risk warrants it, test failures between meaningful steps such as source-write→validation, validation→activation, activation→evidence, authorization→dispatch, or dispatch→result persistence.

## Preventive-control proof

When Talon's promise is preventive, prove the forbidden side effect did not occur.
A denial response alone is insufficient when the contract claims a provider, tool, or action was never reached.
Use mock invocation counts, upstream receipts, persisted attempt state, or equivalent boundary evidence.

## Security

Validate at trust boundaries. Treat request metadata, MCP/client metadata, external action schemas, provider responses, external workflow results, and input-derived paths as untrusted until validated.

- Never infer authority from attribution metadata.
- Never log/persist credentials, raw authorization tokens, signing keys, or vault keys.
- Never use substring checks as filesystem traversal protection.
- Bound work/allocation derived from untrusted input.
- Preserve fail-closed behavior where the active contract requires prevention.

For security-sensitive issues, identify who can trigger the behavior: remote caller, authenticated workload, MCP client, provider, external runtime, or local operator.

## Go implementation

Follow existing package conventions before introducing a new pattern.

- Propagate context across blocking/I/O boundaries.
- Preserve typed/domain errors when callers depend on them.
- Keep interfaces narrow and near consumers.
- Prefer explicit typed state over stringly-typed behavior.
- Avoid global mutable state.
- Preserve deterministic ordering where output becomes evidence/API/contract.
- Run gofmt on changed Go files.
- Comments explain non-obvious reasons/invariants, not what code already says.
- Follow existing telemetry semantics rather than adding instrumentation mechanically.

Before adding a dependency, establish that stdlib/existing modules are insufficient and account for binary-size, security, and maintenance cost.

## Operations Console UX

Talon is an Operations Console, not a documentation portal. Operators should understand what is happening and what requires attention within seconds.

- Every visible sentence must help the operator understand a state, make a decision, or take action. Remove redundant explanations, obvious labels and implementation details that serve none of these purposes.
- Lead with status/problems, meaningful metrics and trends, next actions and evidence links. Prefer concise, consistent labels and compact visual hierarchy over paragraphs.
- Disclose necessary technical explanations progressively through keyboard-accessible contextual help, expandable details or documentation. Keep material warnings, scope, financial provenance, unknown/unavailable states and actionable distinctions visible at the point of decision. Never rely on color alone or hide information to meet a word target.
- For Console PRs, review changed copy against this rule. For material UX/copy changes, capture comparable before/after screenshots and measure default-visible explanatory prose; preserve functionality, accessibility, authorization, financial correctness and shared backend facts. Report untested states honestly.
- Apply within the active issue's scope; this rule does not authorize a blanket redesign, new navigation or unrelated refactoring. See #645 for D17–D22 measurement targets and #677 for the later incident investigation gate.

## Generated and mirrored artifacts

Before editing a generated, embedded, mirrored, or derived artifact, identify its canonical source.
Change the canonical source and run the repository generator/check.
Do not fix drift by manually editing multiple generated copies unless both are explicitly hand-maintained.

## Testing

Tests prove contracts; they do not define product direction.

- Bug fixes should include a regression reproducing the bug.
- Contract changes test observable behavior, not implementation trivia.
- Prefer the closest existing table-driven suite over redundant test hierarchies.
- Never weaken/delete a valid test merely to make a change pass.
- Never hide failures with sleeps, retries, ignored errors, or fixture-specific branches.
- Performance claims require measurement/benchmarks.
- Smoke/E2E tests must exercise the claimed feature, not merely startup or HTTP 200.
- Enforcement tests prove the forbidden side effect did not happen when that is part of the claim.

Run narrow relevant tests during iteration and broader verification before PR/release handoff when warranted.
See `.claude/rules/testing.md` for Claude Code execution guidance.

## Git, GitHub, and external systems

Never discard work you did not create.

Without explicit user instruction, do not:
- run destructive reset/clean or force-push;
- delete branches/tags or rewrite published history;
- push commits;
- create/edit/close/comment on GitHub issues or PRs;
- create releases/tags;
- mutate cloud/infrastructure resources.

Local inspection and reversible edits are allowed. Do not commit unless the task permits commits.

Standing exception for Claude Code in this repository (`.claude/rules/github-workflow.md`): new work starts on its own feature branch, and verified checkpoints are committed and pushed to that branch autonomously. Pull requests, merges, tags, releases and issue/PR mutations remain gated on explicit instruction.

## Documentation and claims

Distinguish shipped behavior from target behavior.
Do not claim Talon makes a deployment compliant.
Use "supporting controls/evidence" for regulatory mappings.
Say tamper-evident/verifiable rather than immutable unless immutability truly exists.
Say attribution rather than authentication for client-asserted metadata.
State enforcement boundaries honestly.

Update relevant docs/examples/LIMITATIONS.md/CHANGELOG.md when the existing contribution contract requires it.
Write documentation by `docs/contributor/documentation.md` (page types, Unreleased labels, evidence classes, canonical locations, guarding checks).

## Completion

Before claiming completion:
- inspect the final diff;
- remove temporary/debug files;
- confirm no secrets or accidental artifacts were added;
- run required verification;
- compare the result with the issue acceptance criteria.

Handoff states what changed, which contract it satisfies, exact tests run/results, and unresolved limitations or risks.

## Backlog and delivery

Every open issue has one release placement or parked, one priority and one current status (planned, ready, in-progress, review, blocked, gated, parked). See ROADMAP.md for live queries and release authorities. Claim only authorized work after actual prerequisites are satisfied; assign yourself on claim and record PRs, next step and blockers. Do not mistake tracker/related links for implementation dependencies or final acceptance dependencies. Remove superseded active instructions; use GitHub edit history while retaining applicable technical acceptance. Do not reopen parked work by implication.

Finish #575's existing PR integration and unified acceptance before more unrelated work. Limit WIP to one primary outcome and one small justified maintenance stream, subject to review capacity. Security/correctness risks are assessed promptly; blocking defects remain within approved acceptance; other recurring maintenance needs bounded maintainer review and explicit placement (maintenance queue or actual patch/release). No frozen scope expansion.

Post-v1.20 #616 is a gated candidate, not a mandatory major release. Select user problem first; extract only needed contract, reuse concrete integration proof, and distinguish application composition, provider replacement, external protocols and actual enforcement. No change to existing capability availability without explicit approval. Use live labels and update tracker on approved change; no static counts. Never publish confidential information. Tags and releases represent verified artifacts, not plans.
