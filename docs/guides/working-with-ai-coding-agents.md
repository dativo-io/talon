# How to use an AI coding agent to operate Talon safely

An AI coding agent (Claude Code, Codex CLI or similar) can read your Talon configuration, run `talon` commands and explain what it finds. This guide sets the rules that keep that safe: the agent works from the documentation of the version you run, never sees a secret, asks before anything consequential, and proves outcomes instead of trusting messages.

It does not cover routing the agent's own model traffic through Talon; for that, see [governing coding agents](governing-coding-agents.md). If the agent is changing Talon's own source code, it follows the repository's engineering contract in [AGENTS.md](../../AGENTS.md) instead.

## 1. Start from the installed version

Have the agent run:

```bash
talon version
```

The first line is `Talon <version>`, followed by `Commit:`, `Built:` and `Go:`. A release binary prints its version, for example `Talon 1.18.3`. A build from source prints `Talon dev` (`go build`) or a `git describe` string such as `Talon v1.18.1-60-g34bda2eb` (`make build`): that is a commit after v1.18.1, not the release v1.18.1, so its documentation is the one at the printed `Commit:`.

The agent reads the documentation **of that version**: for a published release, the files at its tag (the documentation as released), the release line's maintenance branch `fix/vX.Y.x`, where reviewed corrections are merged, or the [documentation site](https://dativo.io/talon/docs/) when it names that release: `https://github.com/dativo-io/talon/tree/vX.Y.Z/docs` (for example `v1.18.3`), or at the commit for a source build. Documentation on `main` describes the next release; a section marked *Unreleased* there does not apply to a released installation, and [What `main` has that v1.18.3 does not](../reference/unreleased-on-main.md) lists those differences. If the agent cannot establish the version, it stops and asks instead of guessing from `main`.

## 2. Inspect before changing anything

Have the agent read the current state first, and show you what it found:

```bash
talon validate                          # the agent policy file in this directory
talon validate --dir agents             # every agent.talon.yaml under agents/
talon doctor                            # the installation's configuration and a running server
talon agents                            # every AI use case, its status and next step
talon agents show <name> --effective    # one use case's effective policy, and the layer each rule comes from
```

None of these changes a policy, a secret or an evidence record. They differ in what else they touch, which matters when the agent runs them against an installation you care about (checked against the code and by running each in an empty home directory):

> **Unreleased:** on `main`, not in v1.18.3 or earlier.

| Command | Files | Database | Network | Read-only |
|---|---|---|---|---|
| `talon version` | — | — | — | yes |
| `talon validate`, `talon validate --dir agents` | reads the YAML | — | — | yes |
| `talon agents show <name> --effective` | none | opened read-only | — | yes |
| `talon agents`, `talon agents show <name>` | none; without a data directory or store, `no data yet` on stderr | opened read-only: never created or migrated | none; with `--json`, it first asks a server at `localhost:8080`, sending `TALON_ADMIN_KEY` from the environment | yes |
| `talon audit list`, `talon audit show`, `talon audit verify <id>`, `talon audit export` | none (`export --output` writes its file); without a store, `no data yet` on stderr and an empty result | opened read-only: never created or migrated | — | yes |
| `talon secrets list` | none; without a vault, `no data yet` on stderr | vault opened read-only; shows names and metadata, never values | — | yes |
| `talon doctor` | SQLite `-shm`/`-wal` files | opened read-only | contacts each configured provider endpoint and the local server; `--skip-upstream` keeps it local | no data written; makes network requests |

The `agents`, `audit` and `secrets list` commands add no SQLite `-wal` or `-shm` file: while a server has the store open they read through the server's files, otherwise the store file alone; `talon audit verify` reads again if a server starts during its read. They do not upgrade a store an older release wrote: a read that needs the upgrade stops with an error saying to start `talon serve` once. In v1.18.3 and earlier, `talon agents` opens the evidence store for writing (it fails before the first `talon serve`, then creates session tables and migrates an older store), the `audit` commands and `talon secrets list` create the data directory and an empty store or vault, and `--effective` leaves `-shm`/`-wal` files.

Run them against the installation you mean to inspect, and with v1.18.3 or earlier approve an upgrade before letting a newer `talon` binary open an older installation's stores.

## 3. Keep credentials out of the conversation

Three kinds of credentials must never appear in a prompt, a chat transcript, a commit, a log or a command line:

- **provider keys** (for example the OpenAI API key): they live encrypted in Talon's vault; give them on stdin, for example `printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key`, from your own shell;
- **use-case keys** (`talon_uc_…`) and the **admin key**: they belong to the application's and the operator's secret managers;
- the **installation keys** (`TALON_SECRETS_KEY`, `TALON_SIGNING_KEY`): they stay in the owner-only key file `talon init --gateway` writes, or in your service manager.

Do not let the agent print `talon.env` or any key file, the environment (`env`, `printenv`, `/proc/*/environ`), shell history, or a service manager's unit or override files that carry keys. `talon secrets list` shows names and metadata only, never values. Who holds which key is in [Three credentials, three owners](add-talon-to-existing-app.md#three-credentials-three-owners).

Sensitive values that are not keys need the same care:

- configuration files name vault secrets (`secret_name`), not their values; if a file holds a literal credential, a token in a URL or a private address, the agent shows the field names, not the values;
- signed evidence can contain prompts and responses (when the policy records them), PII findings and, with principals, the identity of a person: the agent summarises records with `talon audit list` and reads one record only when you ask, and never pastes record contents or exports into a chat or an issue;
- the Talon data directory (the SQLite stores and the vault) is read only through `talon` commands, never copied or opened directly.

## 4. Require your approval for consequential commands

The agent proposes these; a person runs them or explicitly approves each one:

- replacing a use-case key (`talon secrets set <name>-talon-key …` and the restart that activates it), and any change of `TALON_SECRETS_KEY` or `TALON_SIGNING_KEY` (there is no rotation for them: see [Limitations](../../LIMITATIONS.md));
- `talon agents disable <name>`, `talon agents enable <name>` and removing a use case;
- any change of the company policy in `talon.config.yaml` or of a use case's `agent.talon.yaml`;
- starting `talon serve` on anything other than `127.0.0.1`, or exposing its port;
- `talon secrets set`, `talon secrets rotate` and `talon secrets delete`;
- `talon init` with `--force`, which overwrites `agent.talon.yaml` and `talon.config.yaml`;
- upgrading or downgrading the Talon binary: an upgrade can migrate the stores, and an older release may not verify records a newer one wrote ([unreleased differences](../reference/unreleased-on-main.md#evidence-specification));
- deleting data, evidence or backups.

## 5. Verify outcomes, not messages

A denial message says what Talon decided; it does not by itself show that nothing was sent. Have the agent confirm the actual outcome (these may change the store's schema, see the table in section 2):

```bash
talon agents show <name>          # status: does a running process serve the current file?
talon audit list --agent <name>   # the records Talon wrote
talon audit verify <evidence-id>  # the record's signature
```

Where you control the upstream (a test provider or service), compare its own request count before and after: a denied request must not reach it. Only traffic that passes through Talon is governed; calls the application makes directly to a provider, and the agent's own shell, file and browser actions, are not ([Limitations](../../LIMITATIONS.md)).

<a id="6-never-invent-configuration"></a>

## 6. Never invent configuration, and do not take "valid" for "enforced"

The agent uses only fields documented in the [configuration reference](../reference/configuration.md) **of the installed version** and checks every edit with `talon validate` (and `talon doctor` for `talon.config.yaml`) before anything is restarted. A field the reference does not list is not configuration, even if it looks plausible.

A passing `talon validate` means the file is well-formed and accepted. It does **not** mean every setting is enforced: some accepted settings have no effect (for example `tool_policies` and `gateway.response_scanning`, see [Limitations](../../LIMITATIONS.md)), and some apply only on one path (native `talon run` budgets differ from the gateway's). The JSON schemas, [`schemas/agent.talon.schema.json`](../../schemas/agent.talon.schema.json) (enforced when an agent file loads) and [`schemas/talon.config.schema.json`](../../schemas/talon.config.schema.json) (checked in tests; the server validates `talon.config.yaml` itself), describe what is accepted, not what is enforced. Before telling you a control works, the agent establishes:

1. the installed version (`talon version`);
2. what the configuration reference of that version says the setting does, and on which path;
3. that the traffic actually goes through that path (the enforcement boundary);
4. the observed outcome of a test request: the decision in `talon audit list`, and for a refusal that the upstream was not reached.

## How this guide is tested

The [onboarding acceptance protocol](../contributor/onboarding-acceptance-protocol.md) gives Claude Code, Codex and one more agent the same tasks as a developer (install, connect an application, add a second one, change a budget, investigate a refusal) using only this guide and the documentation of the installed version, then checks the transcript for the version check, leaked secrets, unapproved side effects, invented commands and proof of the outcome. It has not been run yet.

## Next step

Day-two tasks the agent can help with, each with its command: [Operate AI use cases](operate-ai-use-cases.md).
