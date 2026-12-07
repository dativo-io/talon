# Secure AI email assistant: reply drafts (n8n + Talon)

Customer emails come in; an AI writes a reply **draft** for a person to review and send. n8n's **Basic LLM Chain** with an **OpenAI Chat Model** writes the draft; the model credential points at Talon with the support team's own key.

- [`email-assistant.workflow.json`](email-assistant.workflow.json): import this file. It runs without Gmail: **Try it: sample email** → **Sample email** → … → **Reply draft**. The two Gmail nodes (**New email (Gmail)**, **Create Gmail draft**) are included disabled; enable them with your Gmail credential when you want real mail.
- [`samples/`](samples): a customer email, and the same email with a phone number.

Replies stay drafts: nothing is sent automatically. Synthetic: the reproducible run uses a local stand-in for the model provider.

## What Talon adds

| | Talon | The workflow |
|---|---|---|
| Personal data | an email whose text has detected personal data (a phone number, an email address) is refused before the provider is called, under the company's blocking policy (`pii_action: block`) | sends the subject and the text, not the sender's address (**Model-bound text only**: the workflow's field selection) |
| Budget | the support team's own daily and monthly budget, checked before the call | none |
| Cost and tokens | per draft, per use case: `talon costs`, `talon agents show email-assistant` | none |
| Evidence | one signed record per governed model request, allowed or refused | none |

Talon governs the model request. It does not read, filter or send Gmail; the Gmail nodes talk to Google directly.

## Set it up

You need a running Talon (v1.18.0 or later) with a company policy: [connect an existing application](../../docs/guides/add-talon-to-existing-app.md); for n8n Cloud, the [HTTPS front](../../docs/guides/add-talon-to-existing-app.md#n8n-cloud).

1. ```bash
   talon agents add email-assistant --owner customer-support --description "n8n AI email assistant (reply drafts)"
   ```
   Keep the key it prints once. Optional budget: `cost_limits` in `agents/email-assistant/agent.talon.yaml`, as in [the chat agent](../n8n-ai-chat-agent/README.md#set-it-up).
2. In n8n, create an **OpenAI** credential named `Talon · email-assistant`: **API Key** the use case's key, **Base URL** `<talon-url>/v1/proxy/openai/v1`.
3. Import the workflow file, select the credential in **OpenAI Chat Model (through Talon)**, save.

## Try it

| Do | Expected |
|---|---|
| **Execute workflow** | **Reply draft** holds a draft and the subject `Re: Cracked lid on order 4821` |
| In **Sample email**, replace the text with the one in [`samples/email-personal-data.json`](samples/email-personal-data.json) (it adds a phone number), execute | **Draft a reply** fails with "Bad request - please check your parameters": Talon refused the request; nothing reached the provider |

```bash
talon agents show email-assistant
talon audit list --agent email-assistant   # the draft, and the refusal (POLICY_DENIED_PII_INPUT)
talon costs                                # spend per use case
```

## Reproduce

| | |
|---|---|
| Talon | v1.18.0 or later (tested with the published v1.18.0) |
| n8n | tested on self-hosted n8n 2.49.5 and n8n Cloud 3.5.3 ([validation and test adaptations](../../docs/guides/n8n-templates.md#validation)) |
| Register | `talon agents add email-assistant --owner customer-support --description "n8n AI email assistant (reply drafts)"` |
| n8n credentials | **OpenAI** `Talon · email-assistant`. Gmail (optional, disabled in the file): your Gmail credential. Create a fresh credential for this Talon installation; a credential left from another installation fails with 401. |
| Model | `gpt-4o-mini`, or any model the company allows |
| Company policy (merge, do not replace) | [`organization-policy.snippet.yaml`](../n8n/policy/organization-policy.snippet.yaml): `pii_action: block`; restart `talon serve` after merging |
| Use-case policy (optional) | [`use-case-budget.snippet.yaml`](../n8n/policy/use-case-budget.snippet.yaml): this use case's own budget; reloaded by the running Talon |
| Allowed input | [`samples/email.json`](samples/email.json) → **Reply draft** holds a draft; decision `POLICY_ALLOWED` |
| Denied input | [`samples/email-personal-data.json`](samples/email-personal-data.json) (a phone number) → **Draft a reply** fails; decision `POLICY_DENIED_PII_INPUT`; the provider is not called |
| Verify | `talon agents show email-assistant` (traffic, denials, cost) · `talon audit list --agent email-assistant` · `talon audit verify <id>` (signature valid) |

## With Gmail

Enable both Gmail nodes and select your Gmail credential. **New email (Gmail)** polls the inbox; **Model-bound text only** passes the subject and the text (not the sender) to the chain; **Create Gmail draft** saves the reply as a draft in the thread. Personal data in an incoming email is refused by Talon, so that email gets no draft: handle those by hand, or connect the chain's error output to a notification.

**Review every draft before sending.** With a real model, a draft can state facts the workflow cannot know. In the live fleet run one answered a delay complaint with "I can assure you that your desk lamp is on its way". The prompt forbids refund promises only. Talon governs the request (key, policy, personal data, budget), not whether the answer is true. Tighten the prompt for your business if drafts must not commit to anything.

## When it does not work

- **The credential test fails:** Base URL must end in `/v1/proxy/openai/v1`; the key is the use-case key.
- **Every draft fails:** `talon agents show email-assistant` names the newest refusal; a used-up budget refuses every request until the next day.

## Pattern and attribution

Independently written for Talon after the pattern of the n8n community template [Gmail AI Auto-Responder: Create Draft Replies to incoming emails](https://n8n.io/workflows/2271) by Nicolas Chourrout. That template's file is not copied here (it carries no license that allows redistribution). Differences: a sample-email path that needs no Gmail account; one chain instead of a classifier and a writer; the sender's address is not sent to the model.

## Validation

See [the templates index](../../docs/guides/n8n-templates.md#validation).
