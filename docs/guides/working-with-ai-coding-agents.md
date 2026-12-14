# How to use an AI coding agent to operate Talon safely

An AI coding agent (Claude Code, Codex CLI or similar) can read your Talon configuration, run `talon` commands and explain what it finds. This guide sets the rules that keep that safe: the agent works from the documentation of the version you run, never sees a secret, asks before anything consequential, and proves outcomes instead of trusting messages.

It does not cover routing the agent's own model traffic through Talon; for that, see [governing coding agents](governing-coding-agents.md). If the agent is changing Talon's own source code, it follows the repository's engineering contract in [AGENTS.md](../../AGENTS.md) instead.

## 1. Start from the installed version

Have the agent run:

```bash
talon version
```

The first line is `Talon <version>`, followed by `Commit:`, `Built:` and `Go:`. A build from source reports `Talon dev`.

The agent reads the documentation **of that version**, at its tag: `https://github.com/dativo-io/talon/tree/vX.Y.Z/docs` (for example `v1.18.3`). Documentation on `main` describes the next release; a section marked *Unreleased* there does not apply to your installation.

## 2. Inspect before changing anything

Have the agent read the current state first, and show you what it found:

```bash
talon validate                          # the agent policy file in this directory
talon validate --dir agents             # every agent.talon.yaml under agents/
talon doctor                            # the installation's configuration and a running server
talon agents                            # every AI use case, its status and next step
talon agents show <name> --effective    # one use case's effective policy, and the layer each rule comes from
```

These commands read files, runtime records and evidence; they change nothing.

## 3. Keep credentials out of the conversation

Three kinds of credentials must never appear in a prompt, a chat transcript, a commit or a command line:

- **provider keys** (for example the OpenAI API key): they live encrypted in Talon's vault; give them on stdin, for example `printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key`, from your own shell;
- **use-case keys** (`talon_uc_…`) and the **admin key**: they belong to the application's and the operator's secret managers;
- the **installation keys** (`TALON_SECRETS_KEY`, `TALON_SIGNING_KEY`): they stay in the owner-only key file `talon init --gateway` writes, or in your service manager.

Do not let the agent print `talon.env` or any key file. `talon secrets list` shows names and metadata only, never values. Who holds which key is in [Three credentials, three owners](add-talon-to-existing-app.md#three-credentials-three-owners).

## 4. Require your approval for consequential commands

The agent proposes these; a person runs them or explicitly approves each one:

- replacing a use-case key (`talon secrets set <name>-talon-key …` and the restart that activates it), and any change of `TALON_SECRETS_KEY` or `TALON_SIGNING_KEY` (there is no rotation for them: see [Limitations](../../LIMITATIONS.md));
- `talon agents disable <name>`, `talon agents enable <name>` and removing a use case;
- any change of the company policy in `talon.config.yaml` or of a use case's `agent.talon.yaml`;
- starting `talon serve` on anything other than `127.0.0.1`, or exposing its port;
- deleting data, evidence or backups.

## 5. Verify outcomes, not messages

A denial message says what Talon decided; it does not by itself show that nothing was sent. Have the agent confirm the actual outcome:

```bash
talon agents show <name>          # status: does a running process serve the current file?
talon audit list --agent <name>   # the records Talon wrote
talon audit verify <evidence-id>  # the record's signature
```

Where you control the upstream (a test provider or service), compare its own request count before and after: a denied request must not reach it. Only traffic that passes through Talon is governed; calls the application makes directly to a provider, and the agent's own shell, file and browser actions, are not ([Limitations](../../LIMITATIONS.md)).

## 6. Never invent configuration

The agent uses only fields documented in the [configuration reference](../reference/configuration.md) of your version and checks every edit with `talon validate` (and `talon doctor` for `talon.config.yaml`) before anything is restarted. A field the reference does not list is not configuration, even if it looks plausible.

## Next step

Day-two tasks the agent can help with, each with its command: [Operate AI use cases](operate-ai-use-cases.md).
