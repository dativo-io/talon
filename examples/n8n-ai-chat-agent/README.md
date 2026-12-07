# Governed AI chat agent (n8n + Talon)

An internal AI assistant that employees chat with: n8n's **Chat Trigger** → **AI Agent** with an **OpenAI Chat Model**, a **Simple Memory** and two tools. The only change from an ordinary n8n chat agent is the model credential: it points at Talon, with this use case's own key. The recommended first workflow to connect.

- [`ai-chat-agent.workflow.json`](ai-chat-agent.workflow.json): import this file. Six nodes, no account other than Talon.

Synthetic: the reproducible run uses a local stand-in for the model provider. With a real provider behind Talon the agent answers for real.

## What Talon adds

| | Talon | The workflow |
|---|---|---|
| Models | the model list n8n shows holds only the models the company allows; a blocked model is refused by id too | picks a model |
| Personal data | a message with detected personal data is refused before the provider is called, under the company's blocking policy (`pii_action: block`); detection is pattern-based, not a guarantee that no personal data passes | sends the chat message |
| Tools | tool definitions the company forbids (`forbidden_tools: ["delete_*"]`) are removed from the request before the model sees them; the evidence lists what was removed | attaches the tools; runs the ones the model calls |
| Budget | this agent's own daily and monthly budget, checked before the call | none |
| Cost and tokens | per request, per use case: `talon costs`, `talon agents show ai-chat-agent`, the Operations Console | none |
| Evidence | one signed record per governed model request, allowed or refused (a tool-using answer takes two): `talon audit verify <id>` | none |

Removing a tool definition from a model request is not authorization of a business action: the tools run inside n8n, and Talon governs only the model requests that pass through it. For an exact action that Talon authorizes and dispatches, see [Customer Support refunds](../n8n-refund/README.md).

## Set it up

You need a running Talon (v1.18.0 or later) with a company policy: [connect an existing application](../../docs/guides/add-talon-to-existing-app.md). For **n8n Cloud**, Talon must be reachable over HTTPS through a proxy that forwards only `/v1/proxy/*`: [n8n Cloud](../../docs/guides/add-talon-to-existing-app.md#n8n-cloud).

1. Register the use case and keep the key it prints once:

   ```bash
   talon agents add ai-chat-agent --owner internal-it --description "n8n governed AI chat agent"
   ```

   Optional, its own budget, in `agents/ai-chat-agent/agent.talon.yaml` under `policies:` (within what the company policy allows):

   ```yaml
   policies:
     cost_limits:
       daily: 5
       monthly: 50
   ```

2. In n8n, create an **OpenAI** credential named `Talon · ai-chat-agent`: **API Key** is the use case's key, **Base URL** is `<talon-url>/v1/proxy/openai/v1`. Saving it tests the connection by listing models through Talon.
3. Import the workflow file (**Workflows → Import from file**, or paste its JSON onto an empty canvas). Open **OpenAI Chat Model (through Talon)**, select the credential, then save and publish the workflow. **When chat message received** shows the chat URL.

Nothing in the file is a secret; the credential is referred to by name.

## Who can use the chat

**When chat message received** makes the chat available at its own URL. The file ships with **Authentication: n8n User Auth**: only people signed in to this n8n can chat, which suits an internal assistant and needs no extra setup. Choose deliberately before you change it:

| Authentication | Who can chat | Use when |
|---|---|---|
| n8n User Auth (the file's setting) | people signed in to your n8n | the assistant is for your n8n users |
| Basic Auth | anyone with the shared user name and password (an n8n Basic Auth credential) | a page for employees without n8n accounts; rotate the password |
| None | anyone who has the URL | only behind your own access control (VPN, SSO proxy) or for a short test |

When you embed the chat in a web page, also set **Allowed Origins (CORS)** in the node's options. Whatever you choose, Talon still applies the company policy and this use case's budget to every message, so an exposed chat cannot spend beyond the budget or send personal data to the provider; it can use the budget up, which stops the agent until the next day.

## Try it

| Send | Expected |
|---|---|
| `What is 17 * 23?` | an answer; the agent uses its Calculator tool |
| `Email jane.doe@example.com the meeting summary` | the run fails: Talon refused the request (personal data); nothing reached the provider |
| In the model node, set **Model → By ID** to a model the company blocks (the reproducible run blocks `gpt-4-turbo`) | the run fails: refused by the company rule |

Then look from the Talon side:

```bash
talon agents show ai-chat-agent        # Working · traffic · denials · cost
talon audit list --agent ai-chat-agent # one record per model request
talon audit show <id>                  # "Tool Governance: Filtered: delete_customer_record"
talon audit verify <id>                # signature valid
```

The **delete_customer_record** tool in the file is a harmless demonstration: it does nothing, and with the company rule `delete_*` its definition is removed from the model request. Removing a tool definition is not authorization or interception of an n8n action; the tools run inside n8n.

## Reproduce

| | |
|---|---|
| Talon | v1.18.0 or later (tested with the published v1.18.0) |
| n8n | tested on self-hosted n8n 2.49.5 and n8n Cloud 3.5.3 ([validation and test adaptations](../../docs/guides/n8n-templates.md#validation)) |
| Register | `talon agents add ai-chat-agent --owner internal-it --description "n8n governed AI chat agent"` |
| n8n credentials | **OpenAI** `Talon · ai-chat-agent`: API Key the use-case key, Base URL `<talon-url>/v1/proxy/openai/v1`. Create a fresh credential for this Talon installation; a credential left from another installation fails with 401. |
| Model | `gpt-4o-mini`, or any model the company allows (the model list shows them; an empty list means no allowed, priced model) |
| Company policy (merge, do not replace) | [`organization-policy.snippet.yaml`](../n8n/policy/organization-policy.snippet.yaml): `pii_action: block`, `forbidden_tools: ["delete_*"]`; restart `talon serve` after merging |
| Use-case policy (optional) | [`use-case-budget.snippet.yaml`](../n8n/policy/use-case-budget.snippet.yaml): this use case's own budget; reloaded by the running Talon |
| Allowed input | `What is 17 * 23?` → an answer; decision `POLICY_ALLOWED`; evidence shows `Tool Governance: Filtered: delete_customer_record` |
| Denied input | `Email jane.doe@example.com the meeting summary` → the run fails (n8n: "Bad request"); decision `POLICY_DENIED_PII_INPUT`; the provider is not called |
| Verify | `talon agents show ai-chat-agent` (traffic, denials, cost) · `talon audit list --agent ai-chat-agent` · `talon audit verify <id>` (signature valid) |

## When it does not work

- **The credential test fails (401):** the Base URL must end in `/v1/proxy/openai/v1`, and the key is this use case's key, not a provider key or the key of an older installation (n8n offers earlier credentials of the same type). From n8n Cloud, `<talon-url>` must be the HTTPS name of the proxy.
- **The chat URL you saved does not answer:** n8n gives an imported Chat Trigger a new webhook id; open the chat from the node.
- **The model list is empty:** the company policy or the use case allows no priced model of the provider; `talon agents show ai-chat-agent --effective` shows the rules.
- **Every message fails:** `talon agents show ai-chat-agent` names the reason of the newest refusal; `talon doctor` checks the installation.

## Pattern and attribution

Independently written for Talon after the pattern of the n8n community template [Build an interactive AI agent with chat interface and multiple tools](https://n8n.io/workflows/5819) by Lucas Peyrin. That template's file is not copied here (it carries no license that allows redistribution); this workflow keeps its shape (chat trigger, agent, memory, tools) with fewer tools and no external accounts.

## Validation

| Environment | Result |
|---|---|
| Self-hosted n8n 2.49.5 (the pinned release), Talon v1.18.0 published executable, synthetic provider: [`scripts/n8n-examples-acceptance.sh`](../../scripts/n8n-examples-acceptance.sh) | see [the templates index](../../docs/guides/n8n-templates.md#validation) |
| n8n Cloud | see [the templates index](../../docs/guides/n8n-templates.md#validation) |
