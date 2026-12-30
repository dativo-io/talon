# How to connect an existing AI application to Talon

You have an application that calls a model provider through an OpenAI- or Anthropic-compatible SDK. This guide puts it behind your company policy, shows one allowed and one refused request with their signed evidence, and then connects a second application with one command.

To watch Talon decide first, without a provider key or an application, use the [Quick Start](../QUICKSTART.md#try-talon-in-five-minutes); nothing of its demonstration installation carries over to this one.

## The whole path

| Step | You do | How often |
|---|---|---|
| 1. Prepare Talon | `talon init --gateway`, review the company policy, store the provider key | once per installation |
| 2. Register the application | `talon agents add <name> --owner <team>` | once per application |
| 3. Start Talon | `talon serve --gateway`, then `talon doctor` | once |
| 4. Point the application at Talon | two settings: base URL and API key | once per application |
| 5. Verify | one allowed and one refused request; `talon agents show <name>`; `talon audit verify` | whenever you want to know |
| 6. Connect the next application | `talon agents add <name> --owner <team>` again, and its two settings | once per application |
| When you are done | stop `talon serve`; [remove the installation](#stop-or-remove-the-installation) if it was a trial | once |

Talon governs what reaches it. A request the application sends straight to the provider, or a tool it calls directly, is not seen, not governed and not recorded. Registering an application does not route its traffic.

## Three credentials, three owners

Keep these apart; none substitutes for another.

| Credential | Who holds it | What it authorizes |
|---|---|---|
| **Admin key** (`TALON_ADMIN_KEY`) | the people who run Talon, never an application | Talon's administrative endpoints (secrets metadata, runs, overrides, fleet state, compliance exports) |
| **Use-case key** (`talon_uc_…`, one per application; `talon agents add` prints it once as the *Application key*) | the application, in its secret manager | that use case's requests through the gateway and its own records. Nothing administrative |
| **Provider key** (for example the OpenAI API key) | Talon only, in its encrypted vault | calling the model provider. The application never holds it |

Without `TALON_ADMIN_KEY`, the administrative endpoints of `talon serve` refuse every request (`401`); in v1.18.5 and earlier they accept every request. Every step below sets the admin key before the server starts. Where each key lives, how to replace it and how to serve other machines: [credentials and remote access](credentials-and-remote-access.md); each route's accepted key: [authentication and key scopes](../reference/authentication-and-key-scopes.md).

## Prerequisites

- **Talon v1.18.0 or later** on Linux or macOS (for v1.17.0, follow [the v1.17.0 version of this guide](https://github.com/dativo-io/talon/blob/v1.17.0/docs/guides/add-talon-to-existing-app.md#1-prepare-talon-once)). On linux/amd64, the installer checks the release's published digests before it installs anything:

  ```bash
  curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh
  ```

  Other platforms and the container image: [installation](../QUICKSTART.md#install-native-binary).
- Your provider API key, in the environment variable `OPENAI_API_KEY` for step 1.

Talon keeps its state, the vault and the signed evidence, in `~/.talon`; set `TALON_DATA_DIR` to keep it elsewhere.

## 1. Prepare Talon (once)

Work from one directory for every command below (for example `mkdir talon && cd talon`), and let Talon create the installation's files there:

<!-- onboarding-acceptance: init -->
```bash
talon init --gateway
```

It creates four things and prints the next steps. It never prints a key, and it never overwrites or edits a file that exists: run it again and nothing changes.

| Created | What it holds |
|---|---|
| `talon.env` | the installation's three keys, random 256-bit values, in a file only you can read (mode `0600`). `TALON_SECRETS_KEY` encrypts the vault, `TALON_SIGNING_KEY` signs evidence, `TALON_ADMIN_KEY` is the operator credential |
| `talon.config.yaml` | the name of the key file, the listener (this machine only), the provider and the **company policy** every application runs under |
| `pricing/models.yaml` | the price of every model Talon knows. Costs and spending caps use it, and a model without a price is refused ([the price list](../reference/provider-registry.md#the-price-list)). In v1.18.6 and earlier it is not written, and Talon uses its built-in list |
| `agents/` | one directory per application; `talon agents add` fills it |

Every `talon` command you run in this directory loads the keys from `talon.env`, because `talon.config.yaml` names it: nothing is sourced into your shell, and no key is a command-line argument. Keep `talon.env` out of source control and copy its values into your secret manager: losing `TALON_SECRETS_KEY` loses the vault, and losing `TALON_SIGNING_KEY` means existing evidence can no longer be verified. If the data directory already holds a vault or evidence, init generates no key and says what to do. On a server the service manager supplies the keys instead (for systemd, `EnvironmentFile=/etc/talon/talon.env`): [where the installation keys live](credentials-and-remote-access.md#where-the-installation-keys-live).

Init writes this `talon.config.yaml`. Review the company policy and adapt it to your company's rules before you register an application:

<!-- onboarding-acceptance: config -->
```yaml
# Talon installation configuration, written by 'talon init --gateway'.
# Every AI use case registered with 'talon agents add' runs under the company
# policy below. 'talon serve' reads this file when it starts: restart it after
# a change.

# The installation's keys: every talon command run with this file loads them
# from talon.env (owner-only), so nothing has to be sourced into a shell.
credentials_file: talon.env

agents_dir: ./agents     # one directory per use case; talon agents add creates them

serve:
  host: 127.0.0.1        # talon serve listens on this machine only (--host overrides)

llm:
  pricing_file: pricing/models.yaml     # the price of every model; one without a price is refused

gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"     # the provider key, in Talon's vault
      base_url: "https://api.openai.com"
  organization_policy:
    defaults:            # each use case may replace these where the precedence allows
      pii_action: block
      daily_cost: 50
      monthly_cost: 500
    constraints:         # always bind; no use case can lift them
      forbidden_tools: ["delete_*"]
```

Store the provider key in the vault. The value comes from stdin, so it never appears in the process list or the shell history:

<!-- onboarding-acceptance: provider-key -->
```bash
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key
```

## 2. Register the application

<!-- onboarding-acceptance: register -->
```bash
talon agents add customer-support \
  --owner support-engineering \
  --description "AI customer support assistant"
```

The command asks nothing and prints what you need next:

<!-- onboarding-acceptance: register-output -->
```text
Registered customer-support (tenant default)
  Owner     support-engineering
  Purpose   AI customer support assistant
  File      agents/customer-support/agent.talon.yaml
  Record    al_488283f9-bc4 (signed; check it with: talon audit verify al_488283f9-bc4)

Company policy: inherited (nothing is copied into the use case's file)
  company defaults  daily_cost 50 · monthly_cost 500 · pii_action block
  mandatory         forbidden_tools delete_*
  The use case's own file may replace the default budgets (within the mandatory ceilings) and retry settings;
  it can only make personal-data and tool-policy actions stricter and mandatory constraints narrower.
  Attachment handling is the company's alone. Applied policy and why: talon agents show customer-support --effective

Runtime
  Not active: no Talon process of this installation is running. `talon serve` loads this use case when it starts.

Connect your application
  Base URL  <talon-url>/v1/proxy/openai/v1   (<talon-url>: the address of the Talon gateway that serves this installation; you supply it)
  API key   the application key below (never the provider's key)
  Set these two in the application's OpenAI-compatible SDK. Other ways to connect: docs/guides/choosing-integration-path.md

Verify
  Send one request from the application, then:
    talon agents show customer-support

Application key — SECRET — shown once
  talon_uc_…
  Store it in the application's secret manager, never in source, YAML, a ticket or a shell argument.
  It cannot be shown again; a lost key is replaced (docs/guides/operate-ai-use-cases.md).
```

**Company policy.** The use case's file may raise or lower the default budgets (`daily_cost`, `monthly_cost`, `session_cost`) and `retry`, but a configured company ceiling stays binding: a default budget is not a hard maximum. `pii_action`, `response_pii_action` and `tool_policy_action` only tighten; `attachment_policy` is company-owned; mandatory constraints (`organization_policy.constraints` and the provider's limits) only narrow. See [configuration and precedence](../reference/configuration.md).

Everything above the key block is safe to copy into a ticket; `<talon-url>` is the address you supply in step 4.

It refuses, without registering anything, when the company policy is missing (`--no-company-policy` states that you intend that), the name is taken, or the existing fleet does not validate. `--dry-run` prints the file and writes nothing. `--tenant` sets the tenant (default `default`).

## 3. Start Talon

Start it in this terminal and leave it running:

<!-- onboarding-acceptance: start -->
```bash
talon serve --gateway
```

It listens on `127.0.0.1` (`serve.host` in `talon.config.yaml`), port 8080: this machine only. `--host` overrides `serve.host`; without either, `talon serve` listens on every network interface. The admin key comes from `talon.env`, so this installation's server does not start without it.

In a second terminal in the same directory, check the installation and the running server before you connect anything:

<!-- onboarding-acceptance: check -->
```bash
talon doctor
```

Under **Running Talon**, doctor finds this installation's server, states its address and sends it one administrative request without a credential: it must be refused (`401`). An answer comes from a server of v1.18.5 or earlier that runs without the admin key, and fails, as does an address other than `serve.host`. Doctor sends no credential. Its other checks cover configuration, keys, vault and provider ([when it does not work](#when-it-does-not-work-talon-doctor)).

To check all three boundaries yourself, send these requests from a second shell in this directory. The admin key comes from `talon.env`, the use-case key (`USE_CASE_KEY`) from the application's secret manager; both reach curl on stdin, never as a command-line argument:

```bash
ADMIN_KEY=$(sed -n 's/^TALON_ADMIN_KEY=//p' talon.env)
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/v1/secrets
printf 'Authorization: Bearer %s\n' "$USE_CASE_KEY" | curl -s -o /dev/null -w '%{http_code}\n' -H @- http://127.0.0.1:8080/v1/secrets
printf 'X-Talon-Admin-Key: %s\n' "$ADMIN_KEY" | curl -s -o /dev/null -w '%{http_code}\n' -H @- http://127.0.0.1:8080/v1/secrets
unset ADMIN_KEY USE_CASE_KEY
```

They must print `401` (no credential), `401` (an application's key opens nothing administrative) and `200` (the operator's key). A `200` on the first line comes from a server of v1.18.5 or earlier that runs without an admin key.

A running `talon serve` re-scans `agents_dir` every `agents_reload_interval` (default 2s), so later registrations need no restart. The company policy (`gateway:` block) is read at start: changing it needs a restart.

### When the application runs on another machine

`talon serve` speaks plain HTTP and does not terminate TLS. Keep it on `127.0.0.1` behind a TLS-terminating reverse proxy that forwards only `/v1/proxy/`, and never publish Talon's port: [serve applications on other machines](credentials-and-remote-access.md#when-the-application-runs-on-another-machine).

## 4. Point the application at Talon

Two settings change in the application, and nothing else:

| Client | Base URL | API key |
|---|---|---|
| OpenAI SDKs and OpenAI-compatible clients, including [n8n](connect-n8n.md) | `<talon-url>/v1/proxy/openai/v1` | the application's **use-case key** |
| Anthropic SDK | `<talon-url>/v1/proxy/anthropic` | the application's **use-case key** |

On the same machine, `<talon-url>` is `http://127.0.0.1:8080`; from another machine it is the `https://` URL of the proxy in front of Talon.

`talon agents add` prints the address of each enabled provider by the API it speaks, not by its name: with `/v1` for an OpenAI-compatible entry, without it for an Anthropic entry (`api_family: anthropic`, or the entry named `anthropic`), because the Anthropic SDK adds `/v1/messages` itself. On `main`; v1.18.6 prints `/v1` for every provider, so use the table there.

Node.js (official `openai` package; the acceptance suite runs this client with version 7.59.0, see `tests/onboarding/client.mjs`):

```javascript
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: `${process.env.TALON_URL}/v1/proxy/openai/v1`,
  apiKey: process.env.TALON_USE_CASE_KEY, // the use-case key, from your secret manager
});
const res = await client.chat.completions.create({
  model: "gpt-5.4-mini",
  messages: [{ role: "user", content: "Say hello in one word." }],
});
```

Python (official `openai` package; any version that lets you set the base URL and calls the Chat Completions or Responses API. An independent review ran this with `openai` 3.69.1 against v1.18.3; it is not part of the automated acceptance):

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url=os.environ["TALON_URL"] + "/v1/proxy/openai/v1",
    api_key=os.environ["TALON_USE_CASE_KEY"],  # the use-case key, from your secret manager
)
res = client.chat.completions.create(
    model="gpt-5.4-mini",
    messages=[{"role": "user", "content": "Say hello in one word."}],
)
```

A request Talon denies surfaces in the SDK as an API error: for example HTTP 400 with code `pii_policy_violation` when the company policy blocks personal data. A request with an unknown key is HTTP 401, never forwarded and not recorded.

### n8n

n8n's **OpenAI** credential takes the same two settings: [connect n8n](connect-n8n.md); ready-made workflows: [n8n workflow templates](n8n-templates.md).

<a id="n8n-cloud"></a><a id="connect-your-first-n8n-workflow"></a><a id="self-hosted-n8n"></a><a id="native-nodes-and-stock-http-request"></a><a id="prove-the-value-with-two-workflows"></a><a id="troubleshoot-n8n"></a>n8n Cloud reaches Talon only through a public HTTPS name: [n8n Cloud](connect-n8n.md#n8n-cloud). Self-hosted setup, native nodes, the two-workflow proof and troubleshooting are on the same page.

### Group related calls (optional)

> **Unreleased:** on `main`, not in v1.18.6 or earlier.

Send a job's execution ID (never personal data) as `X-Talon-Session-ID` with each of its calls to read its cost with `talon costs receipt --agent <name> --session <id> --from <day> --to <day>` (v1.18.6 and earlier group the session, without the receipt). The ID is attribution, not authorization ([session and request economics](../reference/financial-semantics.md#session-and-request-economics)).

### Other clients

Coding agents, the governed MCP endpoint (`POST /mcp`), the HTTP Action Gateway and OpenShell connect a use case in other ways, with different guarantees: [choosing an integration path](choosing-integration-path.md).

## 5. Verify

Check one allowed and one refused request yourself. Set `USE_CASE_KEY` from the application's secret manager first (the key reaches curl on stdin, never as an argument); the rest runs as written against this guide's server. The first request is a real, billed call to your provider (a few tokens).

```bash
ask() { printf 'Authorization: Bearer %s\n' "$USE_CASE_KEY" | curl -s -w ' HTTP %{http_code}\n' -H @- \
  -H 'Content-Type: application/json' http://127.0.0.1:8080/v1/proxy/openai/v1/chat/completions \
  -d "{\"model\":\"gpt-5.4-mini\",\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}"; }
ask 'Say hello'                                  # allowed: the provider's answer, HTTP 200
ask 'Write to jane.doe@example.com about it'     # refused by the company policy (pii_action block)
talon audit list --agent customer-support --limit 2
```

Expected: the first answer comes from your provider with HTTP 200; the second is `{"error":{"message":"Request contains PII that is not allowed","type":"pii_policy_violation",…}} HTTP 400`. `talon audit list` shows the refusal as `POLICY_DENIED_PII_INPUT` and the allowed call as `POLICY_ALLOWED`.

Talon refuses the second request before contacting the provider, and its record says so. You cannot count a real provider's requests yourself; that the refusal never reaches the upstream is proven by a counting upstream in Talon's acceptance tests and by the [Quick Start](../QUICKSTART.md#try-talon-in-five-minutes) script, which counts what its synthetic provider received.

Verify each record with `talon audit verify <evidence-id>` (it prints `signature VALID`). Then read the use case's state:

```bash
talon agents show customer-support
```

```text
customer-support — AI customer support assistant
tenant default · owner support-engineering · agents/customer-support/agent.talon.yaml

  Status      Working
  Configured  enabled
  Runtime     loaded by the running Talon process
  Traffic     last request 1s ago · 1 in the last hour (0 denied)
  Policy      daily_cost 50 · monthly_cost 500 · pii_action block · forbidden_tools delete_*
              the newest authenticated request was evaluated under this policy
  Cost        $0.0000 / $500.00 this month · $0.0000 / $50.00 today
  Attention   no budget, denial or failure signal

Last request
  2026-11-24 22:57:43Z · LLM gateway · allowed by Talon, dispatched
  POLICY_ALLOWED: Request allowed by policy.
  evidence gw_23917447-f77 (signature valid) · session sess_gw_0da128ce-3bd

Next
  Nothing to do: a running Talon process serves this use case, and the newest request was authenticated, verifies and was evaluated under the policy the current files compile to.

Full report: talon agents show customer-support --effective
```

The statuses and what to do about each: [operate AI use cases](operate-ai-use-cases.md#how-do-i-know-it-is-working). A **denied** request shows that the application is connected and the policy was evaluated, not that a provider was reached. `--effective` adds the files and their digests, the effective policy with the layer that wins each rule, and every interception boundary.

The [Operations Console](operations-console.md) shows the same facts. Start it from a second terminal in this directory while `talon serve` runs:

```bash
talon ui
```

It reads this installation's evidence read-only, listens on `127.0.0.1:8787`, opens the browser and prints a one-time pairing code to enter in the page ([console access](../reference/console-access.md)). Ctrl-C stops the console; the gateway keeps running. The fleet quickstart's console uses the same address: stop it first.

## 6. Connect the next application

<!-- onboarding-acceptance: next -->
```bash
talon agents add hr-copilot --owner people-ops --description "HR policy assistant"
```

Give the application the same base URL and its own use-case key from its secret manager. The running Talon loads the new use case at its next re-scan of `agents_dir`; until then the gateway refuses the new key as unknown (`401`), so wait until `talon agents show hr-copilot` reads **Waiting for its first request**, then send the same two requests with its key. The second application gets its own identity, key, budget accounting and evidence under the same company policy; nothing is copied into its file.

See all of them at once:

```bash
talon agents
```

```text
USE CASE               STATE     RUNTIME        LAST REQUEST   COST THIS MONTH        ATTENTION
customer-support       enabled   loaded         4m ago         $0.0000 / $500.00      —
hr-copilot             enabled   loaded         9s ago         $0.0000 / $500.00      —
```

Verify each application separately:

```bash
talon agents show customer-support --effective
talon agents show hr-copilot --effective
```

Acceptance: both applications are loaded, with authenticated traffic, distinct evidence and cost attribution under the current company policy. The same PII rule denies the second, the first keeps serving, and the company policy needs no change or restart.

## When it does not work: `talon doctor`

Run `talon doctor` in the installation's directory. It changes no stored data and prints no key. What each failure means and its fix (configuration, use-case keys, vault key, provider key, provider reachability, action sources): [diagnose with talon doctor](credentials-and-remote-access.md#diagnose-with-talon-doctor). `talon doctor --skip-upstream` skips the provider network checks.

## Day two

[Operate AI use cases](operate-ai-use-cases.md) answers what comes next: why an application is blocked, how to stop one safely, how to replace a compromised key, how to recover an interrupted registration. To change one application's policy, edit its `agent.talon.yaml` within the precedence of step 2.

## Stop or remove the installation

To stop Talon, press Ctrl-C in the terminal that runs `talon serve` (and in the one that runs `talon ui`). Nothing is deleted: the next `talon serve --gateway` in this directory serves the same use cases with the same keys. While it is stopped, the applications pointed at it receive connection errors; nothing falls back to the provider by itself. To take an application out, point it back at the provider (its two settings).

The installation is in two places:

| Where | What it holds |
|---|---|
| this directory | `talon.env` (the installation's three keys), `talon.config.yaml`, `pricing/`, `agents/` |
| `~/.talon`, or `TALON_DATA_DIR` when it is set | the vault (`secrets.db`: your **provider key** and the use-case keys, encrypted with `TALON_SECRETS_KEY`), the signed evidence (`evidence.db`) and Talon's other stores and runtime records |

To remove a trial installation, stop `talon serve` and `talon ui`, keep what you still need (evidence stays verifiable only with `evidence.db` and `TALON_SIGNING_KEY`; see [back up](single-node-production.md#back-up)), and delete both places, the data directory only when no other installation uses it:

```bash
rm talon.env talon.config.yaml
rm -r agents pricing
rm -r ~/.talon      # or the directory TALON_DATA_DIR names
```

The provider key exists in that vault only in encrypted form; it is gone with the data directory and `talon.env`. If you created the provider key for the trial, revoke it at the provider as well.

## Limits

- Talon governs only its interception boundaries (the LLM gateway, the governed MCP endpoint, the HTTP Action Gateway, native runs and OpenShell-delegated decisions), with different guarantees: [choosing an integration path](choosing-integration-path.md), [LIMITATIONS](../../LIMITATIONS.md).
- "Loaded" and "traffic observed" describe a moment: a use case can be loaded with no traffic, and old traffic does not show that it is loaded now.
- Registration is local to the installation's host; there is no remote registration API, and the Operations Console is read-only.
- A use-case key is replaced, not rotated with overlap ([replace a key](operate-ai-use-cases.md#how-do-i-replace-a-key)).
- The marked commands of this page are executed as written by the onboarding acceptance on every change and against each release's artifacts. That does not establish your deployed binary or your client's compatibility ([documentation acceptance](../contributor/documentation-acceptance.md)).

## Related

| I want to… | Doc |
|---|---|
| Operate what I connected | [Operate AI use cases](operate-ai-use-cases.md) |
| Keep keys apart, serve other machines, diagnose | [Credentials and remote access](credentials-and-remote-access.md) |
| Connect an n8n workflow | [Connect n8n](connect-n8n.md) |
| Understand every configuration key | [Configuration](../reference/configuration.md) |
| Cap cost or restrict models for one application | [Cost governance by agent](cost-governance-by-agent.md) |
| Authorize a consequential business action | [Action Gateway](../reference/action-gateway.md) |
