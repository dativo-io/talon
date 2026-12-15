# How to connect an existing AI application to Talon

You have an application that calls a model provider. This guide puts it behind your company policy and shows you that it works. A second application is then one command.

There are two ways to start with Talon. Pick the one you mean:

| | Try Talon | Connect your existing application |
|---|---|---|
| Purpose | See real policy decisions and signed evidence in a few minutes | Put an application you run behind your company policy |
| Needs | Docker, or the native binary with `bash`, `curl` and `perl`. No provider key, no application | A provider key, a company policy, one use-case key per application |
| Guide | [Quick Start](../QUICKSTART.md#try-talon-in-five-minutes) | This page |

The quickstart shows Talon enforcing a demonstration company policy and signing its decisions. It registers three example use cases, each with its own key, in an installation of its own (its own directory, or a container that is removed afterwards), and a synthetic provider answers the allowed requests: it does not connect your application or exercise a live provider. Nothing of it carries over to the installation this guide creates.

## The whole path

| Step | You do | How often |
|---|---|---|
| 1. Prepare Talon | `talon init --gateway`: the keys, the provider and the company policy | once per installation |
| 2. Register the application | `talon agents add <name> --owner <team>` | once per application |
| 3. Start Talon | `talon serve …` | once |
| 4. Point the application at Talon | two settings: base URL and API key | once per application |
| 5. Verify | `talon agents show <name>`; in a browser, `talon ui` | whenever you want to know |
| 6. Connect the next application | `talon agents add <name> --owner <team>` again, and its two settings | once per application |
| When you are done | stop `talon serve`; [remove the installation](#stop-or-remove-the-installation) if it was a trial | once |

Talon governs what reaches it. A request the application sends straight to the provider, or a tool it calls directly, is not seen, not governed and not recorded. Registering an application does not route its traffic.

## Three credentials, three owners

Keep these apart. None of them substitutes for another.

| Credential | Who holds it | What it authorizes | Where it lives |
|---|---|---|---|
| **Operator: admin key** (`TALON_ADMIN_KEY`) | the people who run Talon | Talon's administrative endpoints: secrets metadata, runs, overrides, fleet state, compliance exports | the operator's secret manager and the environment of `talon serve` |
| **Application: use-case key** (one per use case, `talon_uc_…`; `talon agents add` prints it as the *Application key*) | the application | sending that use case's requests through the gateway and reading that use case's own records (evidence, costs). Nothing administrative | the application's secret manager; Talon's vault holds it encrypted |
| **Provider key** (for example the OpenAI API key) | Talon only | calling the model provider | Talon's encrypted vault. The application never holds it |

Without `TALON_ADMIN_KEY`, `talon serve` runs in development mode and its administrative endpoints accept every request. That is for experiments on your own machine. Every step below sets the admin key before the server starts.

## Prerequisites

- **Talon v1.18.0 or later** on Linux or macOS (on v1.17.0, follow the v1.17.0 version of this guide; see the note in step 1). On linux/amd64, the installer checks the release's published digests before it installs anything:

  ```bash
  curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh
  ```

  Other platforms and the container image: [installation](../QUICKSTART.md#install-native-binary). The commands below are the `talon` CLI; the same steps work with the published image by running them in the container.
- Your provider API key, in the environment variable `OPENAI_API_KEY` for step 1. It goes into Talon's encrypted vault; the application never holds it.

Talon keeps its state, the vault and the signed evidence, in `~/.talon`; set `TALON_DATA_DIR` to keep it elsewhere.

## 1. Prepare Talon (once)

Work from one directory for every command below (for example `mkdir talon && cd talon`), and let Talon create the installation's files there:

<!-- onboarding-acceptance: init -->
```bash
talon init --gateway
```

It creates three things and prints the next steps. It never prints a key, and it never overwrites or edits a file that exists: run it again and nothing changes.

| Created | What it holds |
|---|---|
| `talon.env` | the installation's three keys, random 256-bit values, in a file only you can read (mode `0600`). `TALON_SECRETS_KEY` encrypts the vault, `TALON_SIGNING_KEY` signs evidence, `TALON_ADMIN_KEY` is the operator credential |
| `talon.config.yaml` | the name of the key file, the listener (this machine only), the provider and the **company policy** every application runs under (below) |
| `agents/` | one directory per application; `talon agents add` fills it |

No key is a command-line argument or in the shell history. Keep `talon.env` out of source control and copy the values into your secret manager: losing `TALON_SECRETS_KEY` loses the vault, and losing `TALON_SIGNING_KEY` means existing evidence can no longer be verified. If the data directory (`~/.talon`) already holds a vault or evidence, of an earlier installation for example, init generates no key, because new keys could not open them, and says what to do.

Every `talon` command you run in this directory loads the keys from `talon.env`, because `talon.config.yaml` names it (`credentials_file`): nothing is sourced into your shell, and no key reaches the programs you start from it. The file is read as data, never run as shell code, and only when it is the three keys and nothing else, a regular file of yours that no other user can read; otherwise the command stops and says why. A key variable that is already set in the environment must have the same value as the file: a different value stops the command instead of choosing one. Talon never falls back to generated keys when `talon.env` is missing. In such an installation no command writes or deletes a secret under a `TALON_SECRETS_KEY` that decrypts none of the existing vault (another installation's data directory, for example). A replaced `TALON_SIGNING_KEY` is a rotation: new evidence is signed with it, and earlier records verify only with the earlier key.

On a server, give the keys to the service manager instead: either it injects them as environment (for systemd: `EnvironmentFile=/etc/talon/talon.env`, mode `0600`, owned by root) and the config names no key file (remove `credentials_file`), or the service user owns `talon.env`. Run talon commands as that user, with the same environment (the [single-node runbook's](single-node-production.md) `talonctl` wrapper does both).

`talon init --gateway`, the keys loaded from `talon.env`, the listener in `talon.config.yaml` and the running-server check of `talon doctor` (step 3) are available since v1.18. On v1.17.0, follow [the v1.17.0 version of this guide](https://github.com/dativo-io/talon/blob/v1.17.0/docs/guides/add-talon-to-existing-app.md#1-prepare-talon-once): create both files by hand and load `talon.env` in every shell.

This is the `talon.config.yaml` that init writes. Review the company policy before you register an application and adapt it to your company's rules; step 2 states which parts a use case's own file may change:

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

That is all the company-wide setup. No application after the first repeats it.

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

**Company policy.** By field of `organization_policy.defaults`: the budgets (`daily_cost`, `monthly_cost`, `session_cost`) and `retry` settings are replaced by the use case's own values, budgets higher or lower, but any configured company ceiling remains binding, so do not treat a default budget as a hard maximum; `pii_action`, `response_pii_action` and `tool_policy_action` can only be tightened; `attachment_policy` is company-owned. The mandatory constraints (`organization_policy.constraints` and the provider's limits) can only be narrowed. See [configuration and precedence](../reference/configuration.md). Talon v1.17.0 prints the five lines under `Company policy:` as three: the labels `defaults` and `always enforced`, then "The use case's own file can only tighten these. Why each rule applies: talon agents show customer-support --effective", a shorthand that is wrong for budgets, corrected in v1.18.

Everything above the key block is safe to copy into a ticket. The command states only what is established. It never names the gateway's address: a Talon server that answers somewhere is not thereby the gateway of this installation, so `<talon-url>` stays a placeholder for the address you supply (section 4). It calls the use case active only when a running process has loaded it.

It refuses, without registering anything, when the company policy is missing (`--no-company-policy` states that you intend that), the name is taken, or the existing fleet does not validate. `--dry-run` prints the file and writes nothing. `--tenant` sets the tenant (default `default`).

## 3. Start Talon

Start it in this terminal and leave it running:

<!-- onboarding-acceptance: start -->
```bash
talon serve --gateway
```

It listens on `127.0.0.1` (`serve.host` in `talon.config.yaml`), port 8080: this machine only. `--host` overrides `serve.host`; without either, `talon serve` listens on every network interface. The admin key comes from `talon.env`, so this installation's server does not start without it and never runs in development mode.

Open a second terminal in the same directory and check the installation and the running server before you connect anything:

<!-- onboarding-acceptance: check -->
```bash
talon doctor
```

Under **Running Talon**, doctor finds the server of this installation (from the record the server keeps in the data directory), states the address it listens on and sends it one administrative request without a credential: it must be refused (`401`). An answer means the server runs in development mode, which fails here, as does an address other than `serve.host`. Doctor sends no credential. The other checks (configuration, keys, vault, provider) are the ones in [When it does not work](#when-it-does-not-work-talon-doctor).

The use-case key and the admin key have their own boundaries; to check all three yourself (for a security review, say), send these requests from a second shell in this directory. The admin key comes from `talon.env`, the use-case key from the application's secret manager (`USE_CASE_KEY`); both reach curl on stdin, never as a command-line argument:

```bash
ADMIN_KEY=$(sed -n 's/^TALON_ADMIN_KEY=//p' talon.env)
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/v1/secrets
printf 'Authorization: Bearer %s\n' "$USE_CASE_KEY" | curl -s -o /dev/null -w '%{http_code}\n' -H @- http://127.0.0.1:8080/v1/secrets
printf 'X-Talon-Admin-Key: %s\n' "$ADMIN_KEY" | curl -s -o /dev/null -w '%{http_code}\n' -H @- http://127.0.0.1:8080/v1/secrets
unset ADMIN_KEY USE_CASE_KEY
```

They must print `401` (no credential), `401` (an application's key opens nothing administrative) and `200` (the operator's key). A `200` on the first line means the server runs without an admin key. The last line removes both keys from the shell again.

A running `talon serve` re-scans `agents_dir` every `agents_reload_interval` (default 2s), so later registrations need no restart. The company policy (`gateway:` block) is read at start: changing it needs a restart.

### When the application runs on another machine

`talon serve` speaks plain HTTP and does not terminate TLS. The supported way to serve applications on other machines is:

- keep `talon serve` on `127.0.0.1` (or on a private interface that only the proxy can reach);
- put a TLS-terminating reverse proxy or load balancer in front of it, and give applications its `https://` URL as `<talon-url>`;
- forward only what applications use: `/v1/proxy/` (and `/v1/action-operations` if you use the Action Gateway). Do **not** publish the administrative endpoints;
- never publish Talon's port to the Internet directly.

For example, with Caddy on the same host, which obtains the TLS certificate for the name:

```text
talon.example.com {
    handle /v1/proxy/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        respond 404
    }
}
```

Through it, `curl -s -o /dev/null -w '%{http_code}\n' https://talon.example.com/v1/secrets` prints `404`: the administrative endpoints are not reachable.

Use-case keys and the admin key are bearer credentials: over plain HTTP on a network, anyone on the path can read them. The Operations Console has its own listener and its own rules ([console access](../reference/console-access.md)).

## 4. Point the application at Talon

Two settings change in the application, and nothing else:

| Client | Base URL | API key |
|---|---|---|
| OpenAI SDKs and OpenAI-compatible clients, including [n8n](#n8n) | `<talon-url>/v1/proxy/openai/v1` | the application's **use-case key** |
| Anthropic SDK | `<talon-url>/v1/proxy/anthropic` | the application's **use-case key** |

On the same machine, `<talon-url>` is `http://127.0.0.1:8080`; from another machine it is the `https://` URL of the proxy in front of Talon. Talon identifies the use case by its key and uses the provider key from its vault when forwarding.

Node.js (official `openai` package; the acceptance suite runs this client with version 7.59.0, see `tests/onboarding/client.mjs`):

```javascript
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: `${process.env.TALON_URL}/v1/proxy/openai/v1`,
  apiKey: process.env.TALON_USE_CASE_KEY, // the use-case key, from your secret manager
});
const res = await client.chat.completions.create({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: "Say hello in one word." }],
});
```

Python (the official `openai` package; what matters is that the client lets you set the base URL and calls the Chat Completions or Responses API, not a package version. An independent review ran this with `openai` 3.69.1 against v1.18.3; it is not part of the automated acceptance):

```python
import os
from openai import OpenAI

client = OpenAI(
    base_url=os.environ["TALON_URL"] + "/v1/proxy/openai/v1",
    api_key=os.environ["TALON_USE_CASE_KEY"],  # the use-case key, from your secret manager
)
res = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Say hello in one word."}],
)
```

A request Talon denies surfaces in the SDK as an API error: for example HTTP 400 with code `pii_policy_violation` when the company policy blocks personal data. A request with an unknown key is HTTP 401 and is never forwarded.

### n8n

Connect an existing AI workflow without replacing its orchestration or installing custom nodes. Talon gives each workflow (or business use case) its own identity and budget, under a shared company policy. It keeps the provider key in its vault, filters available models, enforces policy before dispatch, and records signed decisions and estimated costs.

#### Connect your first n8n workflow

Use Talon v1.18 or later. On a working installation, skip the installation and provider setup in steps 1 and 3 above. Otherwise follow those steps, including the operator key, vault and loopback listener.

1. In the Talon installation directory, register the workflow:

   ```bash
   talon agents add n8n-support --owner support-engineering
   ```

   Save the application key shown once. A running server picks up new use cases on its next catalog scan (default 2 seconds); check `talon agents show n8n-support` if activation is not yet complete.

2. In n8n, create an **OpenAI** credential:

   | Field | Value |
   |---|---|
   | API Key | The Talon application key, not the OpenAI provider key |
   | Base URL | `<talon-url>/v1/proxy/openai/v1` |

   Save and test the credential. Talon returns the models permitted by company and use-case policy. With a spending cap, unpriced models are excluded. Credential testing alone is not model traffic and creates no request evidence.

3. Create a workflow with **Manual Trigger → Basic LLM Chain**, attach an **OpenAI Chat Model** to the chain's model input, and select the new credential. Pick a permitted model (for example `gpt-4o-mini` if listed). Set the chain's prompt source to define below and enter a harmless prompt such as “Summarize: The delivery arrived on Tuesday.” Execute the workflow. For an existing AI Agent or Basic LLM Chain, keep its logic and switch each supported model node to the Talon credential instead.
4. In the Talon installation directory:

   ```bash
   talon agents show n8n-support
   talon costs --agent n8n-support
   talon agents show n8n-support --effective
   ```

   Look for authenticated request activity, its policy decision, estimated cost and the evidence ID. Verify that ID with `talon audit verify <evidence-id>`. The Operations Console shows the same use-case information; see [Operations Console](operations-console.md).

#### n8n Cloud

Run Talon on infrastructure you control; n8n Cloud remains the orchestrator. Use a public DNS name and a valid TLS certificate for the gateway, not Talon's plain HTTP port. On the Talon host, keep `serve.host: 127.0.0.1` and use the [Caddy configuration above](#when-the-application-runs-on-another-machine). Forward only `/v1/proxy/*` for this model integration. Do not expose the admin, reviewer, evidence, Console or native Talon port.

For example, set the credential Base URL to `https://talon.example.com/v1/proxy/openai/v1` (replace the hostname). From outside the host, confirm that `https://talon.example.com/v1/secrets` returns 404 and the native port is not reachable. The OpenAI credential test should succeed; execute a real workflow request and check signed evidence as above.

**Verified profile:** Talon v1.18.0, n8n Cloud 3.5.3, Caddy 2.11.9, synthetic OpenAI-compatible provider. The credential test, policy-filtered model list, Basic LLM Chain with Responses API, HTTP Request with Chat Completions, PII refusal with no upstream dispatch and signed evidence passed. See the [Cloud experiment receipt](https://github.com/dativo-io/talon/issues/575#issuecomment-7459664143). This establishes the model gateway path; Cloud Action Gateway, queue mode and load were not tested in that experiment. Public names attract automated scans; allow-list routes rather than relying on hostname secrecy.

#### Self-hosted n8n

On the same host, outside containers, use `http://127.0.0.1:8080/v1/proxy/openai/v1`. If n8n runs inside a container, localhost refers to that container, not the Talon host. For separate containers on a private Docker network, make Talon reachable only to that network and use its service DNS name, for example `http://talon:8080/v1/proxy/openai/v1`. Keep the admin key configured and do not publish Talon's native port. Use TLS for traffic across untrusted networks. If n8n SSRF protection is enabled (`N8N_SSRF_PROTECTION_ENABLED`), allow the Talon host with `N8N_SSRF_ALLOWED_HOSTNAMES`.

These paths were tested with n8n 2.49.5; which release and which n8n mode each test covered is in the [integration inventory](choosing-integration-path.md#n8n-and-http-workflows).

#### Native nodes and stock HTTP Request

The Basic LLM Chain and AI Agent model calls use the OpenAI Chat Model credential. The self-hosted profile covers tool calls, JSON output, streaming and the **Use Responses API** switch on or off. Keep every model node, including an AI Agent's fallback model, on a Talon credential. A direct provider credential bypasses Talon.

For a workflow without an AI node, add **HTTP Request**:

- Method: POST; URL: `<talon-url>/v1/proxy/openai/v1/chat/completions`.
- Authentication: Generic Credential Type → Header Auth. Name: `Authorization`; value: `Bearer <use-case key>`. Store the value in the credential, not in the workflow JSON.
- Send Body: JSON; for an allowed model, an example body is:

  ```json
  {"model":"gpt-4o-mini","messages":[{"role":"user","content":"Summarize: The delivery arrived on Tuesday."}]}
  ```

Talon can remove a forbidden tool definition from a supported model request before the model sees it; that does not authorize or intercept a tool called directly by n8n. Route consequential actions explicitly through the [Action Gateway refund walkthrough](n8n-refund-approvals.md).

#### Prove the value with two workflows

Register a second independent use case and create its own n8n credential:

```bash
talon agents add n8n-documents --owner back-office
```

Give the use cases distinct budgets. For example, edit the existing `policies.cost_limits` in each generated agent file (do not duplicate YAML keys):

```yaml
policies:
  cost_limits:
    daily: 5
    monthly: 50
```

Use different values for the other workflow. Within the existing `gateway.organization_policy` configuration, set `defaults.pii_action: block` for input PII and use `constraints.max_daily_cost` and `constraints.max_monthly_cost` when you need mandatory ceilings rather than replaceable defaults. Restart Talon after changing company policy. See [configuration and precedence](../reference/configuration.md).

Execute one normal request from each workflow. Then send a synthetic email address such as `alex@example.com` in the input and observe the PII policy refusal. With a block policy the detected input is not dispatched. Check each use case independently with `talon agents show`, `talon costs --agent` and signed evidence verification. Change a company model restriction (for example add a currently allowed test model to `constraints.blocked_models`), restart Talon and run both workflows again without editing their JSON. Restore the original rule after the test. For provider fallback, use the existing [configuration reference](../reference/configuration.md); only configured policy-valid routes may be used, never a direct provider bypass.

Import the released [Document Processing](../../examples/n8n-document-processing/README.md) and [Customer Support refunds](n8n-refund-approvals.md) references, or connect your own existing workflows. The document workflow uses model traffic; the refund reference exercises the separate Action Gateway with a synthetic downstream service. Both ran together under one company policy in v1.18 acceptance.

Five ready-made workflows (a chat agent, an email assistant, lead qualification, a PDF analyzer and resilient support with provider fallback), each with its own use case: [n8n workflow templates](n8n-templates.md).

#### Troubleshoot n8n

| Symptom | Check |
|---|---|
| Credential test returns 401 | Application key, correct installation, and whether the use case has been loaded. Never use the admin or provider key. |
| Model is absent from picker | Company and use-case model policy, provider restrictions and pricing catalogue. Talon v1.17 lacks model discovery; upgrade to v1.18. |
| Bad request / HTTP 400 | Read the node's error details and Talon's newest signed decision: PII and policy refusals are intentional. |
| Budget refused | Inspect `talon costs --agent <name>` and the effective policy; do not retry through a direct provider. |
| Timeout or TLS error | Check DNS, certificate, reverse-proxy route and n8n network access. Run `talon doctor` on the Talon host. |
| No activity in Console | Credential testing is not inference; execute a model request and confirm the correct use-case credential and endpoint. |

### Group related calls (optional)

> **Unreleased:** on `main`, not in v1.18.3 or earlier.

Talon v1.18.3 already reads `X-Talon-Session-ID` and groups the calls into a session (`talon session show <id>`); the per-session cost receipt below is not in it.

With nothing added, Talon records request-level economics under the use case. To see what one piece of work cost, send its execution ID (a workflow run or job ID) as `X-Talon-Session-ID` with each of its calls and retries, and a new ID for independent work. Use an opaque reference, never personal data. Claude Code and Codex send a native session header that Talon reads directly. Read one session's cost with `talon costs receipt --agent <name> --session <id> --from <day> --to <day>`. The ID is attribution: it does not authorize, deduplicate or mark the work as successful ([session and request economics](../reference/financial-semantics.md#session-and-request-economics)).

### Other clients

Coding agents, the governed MCP endpoint (`POST /mcp`), the HTTP Action Gateway (including governed n8n actions) and OpenShell connect the same use case in other ways: [choosing an integration path](choosing-integration-path.md). Their guarantees differ; that page says how.

## 5. Verify

Send one request from the application, then:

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

`Status` is the first line under the name. The eight statuses, what each means and what to do, are listed once in [operate AI use cases](operate-ai-use-cases.md#how-do-i-know-it-is-working). A request with a wrong key is refused with `401 invalid_agent_key` before any evidence is written, so it shows under no use case: the application's log has it.

The view keeps four facts apart and never lets one stand for another: the file (**Configured**), what a running process has loaded (**Runtime**), what was observed (**Traffic**) and the health signals. A request that Talon **denied** still shows that the application is connected and that the policy was evaluated; it does not show that a provider was reached.

`talon agents show <name> --effective` is the full report behind this view: the files and their digests, the policy with the layer that wins each rule, every interception boundary, and what the observations do not establish. `talon audit verify <evidence-id>` checks a record's signature independently.

The [Operations Console](operations-console.md) shows the same facts on the use case's page. Start it from a second terminal in this directory while `talon serve` runs:

```bash
talon ui
```

It reads this installation's evidence read-only, listens on `127.0.0.1:8787`, opens the browser and prints a one-time pairing code to the terminal, which you enter in the page ([console access](../reference/console-access.md)). `talon ui --no-browser` only prints the address and the code. Ctrl-C stops the console; the gateway keeps running. The fleet quickstart's console uses the same address: stop it before starting this one.

Before adding another application, check one allowed and one refused request yourself. This block is a **template**: set `USE_CASE_KEY` from the application's secret manager first (the key reaches curl on stdin, never as an argument); everything else runs as written against the server of this guide. The first request is a real, billed call to your provider (a few tokens).

```bash
ask() { printf 'Authorization: Bearer %s\n' "$USE_CASE_KEY" | curl -s -w ' HTTP %{http_code}\n' -H @- \
  -H 'Content-Type: application/json' http://127.0.0.1:8080/v1/proxy/openai/v1/chat/completions \
  -d "{\"model\":\"gpt-4o-mini\",\"messages\":[{\"role\":\"user\",\"content\":\"$1\"}]}"; }
ask 'Say hello'                                  # allowed: the provider's answer, HTTP 200
ask 'Write to jane.doe@example.com about it'     # refused by the company policy (pii_action block)
talon audit list --agent customer-support --limit 2
```

Expected: the first answer comes from your provider with HTTP 200; the second is `{"error":{"message":"Request contains PII that is not allowed","type":"pii_policy_violation",…}} HTTP 400`. `talon audit list` shows the refusal as `POLICY_DENIED_PII_INPUT` and the allowed call as `POLICY_ALLOWED`; check each with `talon audit verify <evidence-id>` (it prints `signature VALID`), and see which rule applied from which layer with `talon agents show customer-support --effective`. A request with an unknown key gets `401` and no record.

Talon refuses the second request before contacting the provider, and its record says so. With a real provider you cannot count the provider's requests yourself; that the refused request never reaches the upstream is proven with a counting upstream in Talon's acceptance tests (and by the [Quick Start](../QUICKSTART.md#try-talon-in-five-minutes), whose script counts what its synthetic provider received).

## 6. Connect the next application

<!-- onboarding-acceptance: next -->
```bash
talon agents add hr-copilot --owner people-ops --description "HR policy assistant"
```

Give the application the same base URL and its own use-case key from its secret manager. The running Talon loads the new use case at its next re-scan of `agents_dir`, without a restart; the registration output says so. Until then the gateway refuses the new key exactly as it refuses an unknown one (`401`), so wait for its runtime state to be loaded before the first request: `talon agents show hr-copilot` reads **Waiting for its first request** once it is. Then send the same two requests with its key. The second application gets its own identity, key, budget accounting and evidence, and runs under the same company policy: nothing is copied into its file, the company configuration is not touched, and the first application keeps serving meanwhile.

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

Acceptance: both applications are loaded and have authenticated traffic under the current company policy, distinct evidence and cost attribution. The second application is denied by the same PII rule, and the first continues serving. No company policy change or restart is required.

## When it does not work: `talon doctor`

This section describes `talon doctor` since v1.18. In v1.17.0 and earlier, doctor does not have the per-use-case checks below and is not read-only: for example, in a directory without an installation it creates `~/.talon/evidence.db`.

Run `talon doctor` in the installation's directory. It loads the keys from `talon.env` as every command there does (an installation configured by hand needs the same environment as Talon). Doctor changes no stored data: it creates no directory or store, changes no stored record, secret or schema, and prints no key or secret value. Beside an existing evidence store in WAL mode, SQLite itself may leave an `evidence.db-shm` index file and an empty `evidence.db-wal`; they hold no stored data, and the stores' own files are byte-identical afterwards. It names the three failures a new installation meets first, each with its own fix:

| What doctor reports | What it means | Fix |
|---|---|---|
| `config_load` fails: `permission denied` / `While parsing config: … line N` | `talon.config.yaml` exists but cannot be read or parsed. Every `talon` command refuses it with the same cause; nothing falls back to defaults | make it readable by the user that runs Talon (`chmod 600`, its owner) or fix the YAML line |
| `use_case_key:<name>` fails: `not in the vault` | that application has no stored key | For a **new** secret, store the intended use-case key: `printf '%s' "$KEY" \| talon secrets set <secret> --tenant <tenant> --agent <name>` |
| `use_case_key:<name>` fails: `ACL does not allow` | the secret **exists**, but its permissions or the use-case identity do not match | Review the secret ACL and intended tenant/use-case binding with an authorized operator. **Do not run `talon secrets set` to bypass this:** it overwrites the existing secret and its ACL, potentially affecting another application |
| `use_case_key:<name>` fails: `empty` | the stored key is empty | Have an authorized operator replace the empty key and update the consuming application consistently; treat this as a deliberate credential rotation |
| `secrets_key_decrypts_vault` fails, `use_case_key:*` / `gateway_secrets_*` say `cannot be decrypted` | `TALON_SECRETS_KEY` is not the key the vault was created with (a different `talon.env`) | restore the original `TALON_SECRETS_KEY`. Do **not** set the secrets again: that replaces them |
| `gateway_secrets_<provider>` fails: `not in the vault` | the provider key was never stored | `printf '%s' "$PROVIDER_KEY" \| talon secrets set <secret_name>` |
| `gateway_upstream_<provider>` fails: `connection refused` / timeout | the provider `base_url` cannot be reached from this host | fix `base_url`, DNS or the egress path |
| `action_source:<name>/<source>` fails | a declared MCP action source is misconfigured (its URL, plaintext `http` off loopback, credentials in the URL, the auth header or the timeout) or its credential does not resolve; `talon serve` does not start. Doctor does not contact the source: `talon serve` discovers it at startup | correct `actions.sources.<source>` or store its credential |

`talon doctor --skip-upstream` skips the network checks (provider endpoints). The action-source checks make no network call and run either way.

## Day two

[Operate AI use cases](operate-ai-use-cases.md) answers the questions that come next: why an application is blocked, how to stop one safely, how to replace a compromised key, what to do after an interrupted registration, and where the same facts are in the console.

To change the policy for one application, edit its `agent.talon.yaml` (for example `policies.cost_limits.daily`). Positive budget overrides replace the baseline, while company ceilings still bind; PII can only tighten. Company constraints cannot be lifted there.

## Stop or remove the installation

To stop Talon, press Ctrl-C in the terminal that runs `talon serve` (and in the one that runs `talon ui`). Nothing is deleted: the next `talon serve --gateway` in this directory serves the same use cases with the same keys. While it is stopped, the applications pointed at it receive connection errors; nothing falls back to the provider by itself. To take an application out, point it back at the provider (its two settings).

The installation is in two places:

| Where | What it holds |
|---|---|
| this directory | `talon.env` (the installation's three keys), `talon.config.yaml`, `agents/` |
| `~/.talon`, or `TALON_DATA_DIR` when it is set | the vault (`secrets.db`: your **provider key** and the use-case keys, encrypted with `TALON_SECRETS_KEY`), the signed evidence (`evidence.db`) and Talon's other stores and runtime records |

To remove a trial installation, stop `talon serve` and `talon ui`, keep what you still need (evidence stays verifiable only with `evidence.db` and `TALON_SIGNING_KEY`; see [back up](single-node-production.md#back-up)), and delete both places: `talon.env`, `talon.config.yaml` and `agents/` in this directory, and the data directory, when no other installation uses it:

```bash
rm talon.env talon.config.yaml
rm -r agents
rm -r ~/.talon      # or the directory TALON_DATA_DIR names
```

The provider key exists in that vault only in encrypted form; it is gone with the data directory and `talon.env`. If you created the provider key for the trial, revoke it at the provider as well.

## Limits

- Talon governs the supported interception boundaries: the LLM gateway, the governed MCP endpoint (tools of declared MCP action sources), the HTTP Action Gateway, native runs and OpenShell-delegated decisions. Their guarantees differ; see [choosing an integration path](choosing-integration-path.md) and [LIMITATIONS](../../LIMITATIONS.md).
- "Loaded" and "traffic observed" are statements about a moment. A use case can be loaded with no traffic, and old traffic does not show that it is loaded now.
- Registration is local: the `talon` CLI on the installation's host (Linux or macOS). There is no remote registration API and the Operations Console is read-only.
- A use-case key is replaced, not rotated with overlap. Dedicated key lifecycle commands do not exist yet.
- The commands marked in this page's source (`talon init --gateway` and the configuration it writes, provider key, registration, start, `talon doctor`) are executed as written, each in a fresh shell with nothing sourced, by the onboarding acceptance tests on every change, against a source build, and by the release acceptance against the published artifacts. A test pass does not establish your deployed binary or your client's compatibility. Contributors: [documentation acceptance](../contributor/documentation-acceptance.md).

## Related

| I want to… | Doc |
|---|---|
| Operate what I connected | [Operate AI use cases](operate-ai-use-cases.md) |
| Understand every configuration key | [Configuration](../reference/configuration.md) |
| Understand keys and their scopes | [Authentication and key scopes](../reference/authentication-and-key-scopes.md) |
| Cap cost or restrict models for one application | [Cost governance by agent](cost-governance-by-agent.md) |
| Authorize a consequential business action | [Action Gateway](../reference/action-gateway.md) |
| Read the same facts in a browser | [Operations Console](operations-console.md) |
