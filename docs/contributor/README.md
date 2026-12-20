# Contributor documentation

This directory holds documentation intended for **contributors and maintainers**, not end users.

- **[adding-a-provider.md](adding-a-provider.md)** — Step-by-step guide to add a new LLM provider (scaffold → implement → test → PR).
- **[documentation.md](documentation.md)** — The documentation authoring contract: page types, code-block kinds, released versus unreleased labels, evidence classes, canonical locations, terminology, required doc updates and the checks that guard docs.
- **[documentation-acceptance.md](documentation-acceptance.md)** — Traceability record: for each critical documented behaviour, the canonical page, the tests and CI jobs that execute it, its evidence class, how prevention is proven, task acceptance runs and known gaps.
- **[release-evidence-v1.18.3.md](release-evidence-v1.18.3.md)** — Evidence record for v1.18.3: the workflow runs and jobs behind each flow and each integration-inventory row.
- **[onboarding-acceptance-protocol.md](onboarding-acceptance-protocol.md)** — Onboarding acceptance protocol: five developer journeys and the equivalent AI-coding-agent tasks (Claude Code, Codex and one more agent), with success criteria and what to record. Human sessions and agent tasks not yet run.
- **[quickstart-migration-inventory.md](quickstart-migration-inventory.md)** — Older entry points (Compose demo, gateway examples, packs, observability assets): replacement, consumers, unique checks and what blocks retirement. Nothing is retired by it.
- **`adr/`** — Architecture Decision Records (ADRs). These capture design decisions, rationale, and consequences. For user-facing feature docs (e.g. how agent planning works), see the main [docs](../) folder (e.g. [Agent Planning](../AGENT_PLANNING.md)).

## Agentic development

AI coding agents (Claude Code and compatible tools) read the repository's engineering contract directly:

- **`AGENTS.md`** at the root and in `internal/<pkg>/` — durable invariants per subsystem (agent catalog, evidence, gateway, MCP, policy, pricing, session).
- **`.claude/rules/`** — always-on, path-scoped checklists: `testing.md`, `github-workflow.md`, `contract-surfaces.md` (where a machine code, evidence annotation, pricing entry, config field or smoke section must be registered).
- **`.claude/skills/`** — invoked workflows: `investigate-bug`, `architecture-review`, `implement-issue`, `verify-change` (local ladder and CI-job-to-command map), `prepare-pr`, `respond-to-review`, `cut-release`.

Human contributors can read the same files; they describe how the repository is actually verified and released. Machine-specific constraints (host resources, credentials, sandboxing) belong in an untracked `CLAUDE.local.md`, never in these files.
