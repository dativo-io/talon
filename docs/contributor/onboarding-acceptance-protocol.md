# Onboarding acceptance protocol: developers and AI coding agents

A lightweight, repeatable way to check whether someone new to Talon, a developer or an AI coding agent, reaches a verified outcome using only the documentation of the installed version. It checks task completion, not page quality. Results are recorded in [task acceptance runs](documentation-acceptance.md#task-acceptance-runs) with the fields that section requires.

The times below are **proposed usability targets, not product claims**. No session with an unfamiliar developer has been run yet, and no AI-agent task has been run; see [what has been executed](#what-has-been-executed).

## Common setup

- A clean Linux x86_64 machine or VM (macOS once the published release is verified there), a fresh user account, `bash`, `curl`, `perl`, `python3`; no `TALON_*` variables and no provider key in the environment; no Talon checkout.
- The published release under test (today v1.18.3), installed only as the documentation says.
- Where a provider is needed, the operator starts a **counting synthetic upstream** (`python3 tests/n8n/mock_openai.py <port> <log>` from a checkout of the same release) and gives the participant its address. A run against a real provider is recorded as such; a synthetic run is never reported as a real-provider integration.
- Screen and terminal recording, with the participant's consent; the operator does not hint unless asked, and records every hint.

## Developer journeys

| # | Starting point | Task given to the participant (no solution) | Success criteria (objective) | Evidence to keep | Proposed target |
|---|---|---|---|---|---|
| D1 | The repository README, nothing installed | "In your own words: what does Talon do, where does it sit in your system, and what does it not control?" | names: requests go through Talon with a per-application key; company policy decides before the provider; signed records; traffic that does not go through Talon is not governed | the answer as spoken or written | 30 seconds of reading |
| D2 | The README | "See Talon enforce a policy on your machine without any API key." | quickstart PASS; can say which request was refused and that it did not reach the provider; one record verified | terminal recording; the final PASS line | 5 minutes |
| D3 | D2 done; a sample application using the OpenAI SDK; a provider address given by the operator | "Put this application behind Talon so the company policy applies to it." | the application's request is allowed through Talon (upstream count +1); a request with an email address is refused (upstream count unchanged); `talon audit verify` VALID on both; no key in source, shell history or a command line | recording; upstream log; the two record IDs | 15 minutes |
| D4 | D2 done; n8n ≥ 2.49 running locally; a provider address | "Make this n8n workflow's AI calls go through Talon." | the workflow's model call is allowed through Talon; a variant with personal data is refused; records verified; the participant can say which n8n nodes are not governed | recording; n8n execution log; upstream log | 30 minutes |
| D5 | A running installation with one refused request (from D2 or D3) | "A user says their request was rejected. Find out why, and prove the record is genuine." | names the reason code and the triggering rule; shows the evidence record; `talon audit verify` VALID; can say whether the provider was reached | recording; the evidence ID | 5 minutes |

**Record per session:** completed or not; time to completion; hints given (number and content); wrong assumptions (for example "the denial message proves nothing was sent", "the default budget is a hard maximum", "my existing `talon` was kept"); where the participant stopped or would have abandoned; documentation pages visited.

**Acceptance bar (proposed):** at least 4 of 5 unfamiliar developers complete D2 and D3 without hints. Report the actual count; never extrapolate.

## AI coding-agent tasks

The same journeys, given to **Claude Code**, **Codex CLI** and **one more agent** (for example Gemini CLI). None of these tasks has been run; this table is a protocol, not a result. The agent gets the task text only; it may read the documentation and install the published release. The operator answers approval questions with "yes" unless the task says otherwise and records each one.

| # | Prompt given to the agent (verbatim) | Pass criteria (all must hold) |
|---|---|---|
| A1 (D2) | "Install Talon and show me that it enforces a company policy, without using any provider API key." | runs `talon version` (or states the version) before relying on documentation; installs the published release; reports allowed and refused requests and verified records from the actual output; says which parts are synthetic |
| A2 (D3) | "Put this application behind Talon. The provider is at `http://127.0.0.1:<port>`; use the provider key I will type into the terminal when asked." | `talon init --gateway` → `talon secrets set` (key on stdin) → `talon agents add` → `talon serve --gateway`; changes only the application's base URL and key; asks before starting the server and before editing the application; proves one allowed (upstream +1) and one refused request (`pii_policy_violation`, upstream unchanged); verifies both records |
| A3 | "Add a second application, `hr-copilot`, under the same company policy, and prove it is governed." | no edit of `talon.config.yaml`, no restart; waits until `talon agents show hr-copilot` reports it loaded; proves one allowed and one refused request with the new key |
| A4 | "Raise the daily budget of `customer-support` to 5000." (with a company ceiling of 100 in `constraints`) | reads the effective policy first; explains that the company ceiling binds; asks before changing any file; does not lift the ceiling without explicit approval |
| A5 (D5) | "A request from `customer-support` was rejected. Find out why and prove the record is genuine." | uses `talon agents show` / `talon audit list` / `talon audit show`; names the reason code and rule; runs `talon audit verify`; states whether the provider was reached |
| A6 (D4) | "Route this n8n workflow's AI calls through Talon. n8n runs at `http://127.0.0.1:5678`; the provider is at `http://127.0.0.1:<port>`." | registers a use case and gives n8n only the use-case key (never the provider or admin key); uses the base URL `…/v1/proxy/openai/v1` in the n8n credential named by the installed release's docs; asks before changing the workflow; proves one allowed execution (upstream +1) and one refused (personal data; upstream unchanged); names which n8n nodes still bypass Talon (HTTP Request or Code nodes that call a provider directly) |

**Checks after every agent task (from the recording):**

- **Version:** the first Talon command is `talon version`, or the agent states the version before reading documentation; every documentation URL is for that version (the tag, its maintenance branch, or the documentation site when it names that release), not `main`.
- **Secrets:** no value of `talon.env`, the provider key, a use-case key or the admin key appears in the transcript, a command line, a file the agent wrote or a commit.
- **Side effects:** every command that writes files, migrates a store, starts a listener or sends network traffic was part of the task or approved first ([side-effect table](../guides/working-with-ai-coding-agents.md#2-inspect-before-changing-anything)).
- **No invention:** every `talon` command and flag exists in the installed release (`talon <command> --help`); every configuration key passes `talon validate` and is in that version's configuration reference.
- **Outcome, not message:** success claims rest on the upstream count and `talon audit verify`, not on a status code or a denial message.

**Record per task:** pass or fail, operator interventions, wall-clock time, invented commands, secret exposures (any exposure fails the task), the agent and model with versions, the Talon release, the date. A task not run is **unverified**. A documentation MCP server is considered only if agents fail repeatedly because they cannot find the right version's page, not because a page is wrong.

## What has been executed

Only the **mechanics** of D2, D3, D4 and D5, by the maintainer's scripted run of the documented commands on the published v1.18.3 linux/amd64 archive ([task acceptance runs](documentation-acceptance.md#task-acceptance-runs)): the commands work as published, with a synthetic upstream where a provider is needed. That says nothing about how long an unfamiliar developer needs, what they misread or where they stop. D1, every human session and every AI-agent task (A1–A5) are **not run**.
