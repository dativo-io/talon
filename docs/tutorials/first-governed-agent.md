# Your first governed agent

In this tutorial we will get from zero to a policy-enforced AI agent in one path: install Talon, initialize a project, configure an LLM key, run a query, and see evidence recorded. By the end you will have run a governed agent and seen the audit trail.

**Prerequisites:** the matching release binary, or Go 1.26.11 (as specified by v1.17.0 `go.mod`) with CGO for a source build, and an LLM API key (OpenAI or Anthropic) or a local Ollama instance for live runs. Dry-run works without an API key.

---

## 1. Install Talon

See the [installation guide](../QUICKSTART.md#install-native-binary) for all methods. For v1.17.0, Linux amd64 is the verified installer profile; macOS amd64 and arm64 archives are present as best-effort assets with per-file checksums. Linux arm64 installs from source. See the [release's platform assets](https://github.com/dativo-io/talon/releases/tag/v1.17.0) for exact availability and support scope.

```bash
# Source installation from the matching release
git clone --depth 1 --branch v1.17.0 https://github.com/dativo-io/talon.git && cd talon
make install   # → $(go env GOPATH)/bin/talon

# Or: go install github.com/dativo-io/talon/cmd/talon@v1.17.0
```

**macOS:** If linking fails with `unsupported tapi file type '!tapi-tbd'`, use `make install` or `CC=/usr/bin/clang CGO_ENABLED=1 go install github.com/dativo-io/talon/cmd/talon@v1.17.0`.

Check that it works:

```bash
talon --help
```

You should see the list of commands.

---

## 2. Initialize a project

Create a new directory and run `talon init`. In a terminal, this starts the **interactive wizard**: you answer a few questions (AI use-case type, framework pack, LLM provider, data residency, compliance features) and Talon generates both config files.

```bash
mkdir my-agents && cd my-agents
talon init
```

You will see two files created:

- **`agent.talon.yaml`** — agent policy (owned by governance/compliance team). Defines what the agent is allowed to do: cost limits, PII detection, model routing, compliance declarations.
- **`talon.config.yaml`** — infrastructure config (owned by DevOps/platform team). Defines how Talon runs: LLM provider connections, gateway settings, storage paths.

**Other ways to init (no wizard):**

- `talon init --scaffold` — quick defaults (good for scripts or CI).
- `talon init --pack openclaw` (or `fintech-eu`, etc.) — starter pack for a specific use case.
- `talon init --name my-agent --owner you@company.com` — use with `--scaffold` or after the wizard to set name and owner.

---

## 3. Configure an LLM provider

Talon needs an API key to call the LLM. For this tutorial we use an environment variable.

```bash
export OPENAI_API_KEY=sk-proj-...
# Or: export ANTHROPIC_API_KEY=ant-...
# Or: nothing needed for Ollama (runs on localhost:11434)
```

**First run without AWS?** The default template may set tier_2 to a Bedrock-only model. If you only have OpenAI or Anthropic, either run the wizard and pick a provider that fits, use `talon init --pack telecom-eu` in a new directory, or edit `agent.talon.yaml`: set `policies.model_routing.tier_2.bedrock_only: false` and set `primary` to the model that `tier_1` names. Otherwise tier-2 requests will fail.

---

## 4. Run your first agent

Run a single query. Talon will load policy, classify input, evaluate policy, call the LLM, and store evidence.

```bash
talon run "Summarize the key trends in European AI regulation"
```

You should see output like:

```
✓ Policy check: ALLOWED

The European Union has been at the forefront of AI regulation...

✓ Evidence stored: req_xxxxxxxx
✓ Cost: $0.001800 | Duration: 1250ms
```

Notice the evidence ID (e.g. `req_xxxxxxxx`). Every run produces a signed audit record.

---

## 5. Try a dry run

See the policy decision without calling the LLM:

```bash
talon run --dry-run "What is the company revenue?"
```

You should see: `✓ Policy check: ALLOWED (dry run, no LLM call)`.

---

## 6. Try a policy block

In your isolated test installation, inspect the settled cost of the prior run. If it recorded positive spend, edit `agent.talon.yaml` and set a positive daily budget below that spend (the amount below is illustrative). Otherwise first establish positive usage; an arbitrary cap alone does not guarantee denial:

```yaml
policies:
  cost_limits:
    daily: 0.001
```

Run again:

```bash
talon run "Summarize EU regulation trends"
```

If the binding budget is exceeded, expect a denial such as:

```
✗ Policy check: DENIED
  Reason: budget_exceeded
```

The denial is still recorded as evidence — the policy engine caught it.

---

## 7. Inspect the audit trail

List recent evidence and open one record:

```bash
talon audit list --limit 10
talon audit show <evidence-id>
```

Use the evidence ID from a previous run. You will see the full record: classification, PII flags, policy decision, and HMAC status.

---

## What you've done

You installed Talon, created a project, ran a governed agent, triggered a policy denial, and viewed the audit trail. Next you can:

- **Configure more:** See [Configuration and environment](../reference/configuration.md) for environment variables and options.
- **Run the server:** See [QUICKSTART.md](../QUICKSTART.md) for `talon serve` and the API.
- **Follow a how-to:** See the [documentation index](../README.md) for guides (Slack bot, OpenClaw, cost governance, compliance export, and more).
