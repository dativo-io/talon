# Resilient AI customer support: provider fallback in Talon (n8n + Talon)

Support AI has to keep answering when its preferred model provider fails. Instead of building provider-specific retry branches into every n8n workflow, the fallback is configured once in Talon and checked by the same company policy. The workflow is an ordinary **Basic LLM Chain** with an **OpenAI Chat Model** whose credential points at Talon.

- [`provider-fallback.workflow.json`](provider-fallback.workflow.json): import this file. Five nodes: **Try it: sample ticket** → **Sample ticket** → **Answer the customer** (model `gpt-4o` through Talon) → **Answer**.
- [`talon.config.fallback.yaml`](talon.config.fallback.yaml): the part of `talon.config.yaml` that configures the fallback.
- [`samples/`](samples): a ticket, and a ticket with personal data.

Synthetic: the reproducible run injects the provider failure with a local stand-in that answers `503` for `gpt-4o`; nothing claims a fallback that was not exercised.

## What Talon adds

| | Talon | The workflow |
|---|---|---|
| Provider failure | when the primary provider fails, calls the configured fallback candidate (here `openai-backup`, `gpt-4o-mini`) | nothing: no retry branch, no second credential |
| Policy on the fallback | the candidate is checked by the company policy: a candidate the policy forbids (a blocked model, an unpriced one) is never used, and the run fails instead | none |
| Refusals | personal data and a used-up budget are refused before any provider, so a fallback cannot bypass them | none |
| Attribution | the evidence records which provider and model answered, the tokens and the cost | none |

## Set it up

1. Configure the fallback in `talon.config.yaml` (see [`talon.config.fallback.yaml`](talon.config.fallback.yaml)): a second provider, its key in the vault (`printf '%s' "$KEY" | talon secrets set openai-backup-api-key`), its prices, and the `fallback:` list on the primary. Restart `talon serve`.
2. `talon agents add support-fallback --owner customer-support --description "n8n resilient AI customer support"`; keep the key.
3. In n8n, an **OpenAI** credential named `Talon · support-fallback` (API Key the use case's key, Base URL `<talon-url>/v1/proxy/openai/v1`). Import the workflow, select the credential, save.

## Try it

| Do | Expected |
|---|---|
| **Execute workflow** | **Answer** holds the answer; the primary provider answered (`gpt-4o`) |
| When the primary provider fails (an outage; the reproducible run uses a stand-in that answers 503), execute | still answered, by the fallback (`gpt-4o-mini` on `openai-backup`) |
| Ask with personal data ([`samples/ticket-personal-data.json`](samples/ticket-personal-data.json)) | refused before any provider, fallback included |

```bash
talon audit list --agent support-fallback   # a ticket answered by the fallback: the primary's failed attempt, then the answer
talon audit show <id>                       # the answer's record: "Selected: openai-backup / gpt-4o-mini";
                                            # the primary's failed attempt is listed before it as [ERROR]
talon audit verify <id>                     # signature valid
talon costs                                 # spend per use case (a provider's error answer costs nothing)
```

## When it does not work

- **No fallback happens:** the candidate must be priced (an unpriced candidate is refused under the spending cap) and allowed by the company policy; `talon agents show support-fallback --effective` lists the rules.
- **The fallback answers every time:** the primary provider is failing; `talon audit show <id>` shows its error.

## Pattern and attribution

Independently written for Talon after the pattern of the n8n community template [Email support agent w/ Gemini & GPT fallback using Gmail + Google Sheets](https://n8n.io/workflows/6287) by David Olusola (not copied: it carries no license that allows redistribution). There the fallback is a second model node inside the workflow; here it is Talon's provider configuration, so every workflow gets it and the policy checks it. Gmail and Google Sheets can be added around the chain.

## Validation

See [the templates index](../../docs/guides/n8n-templates.md#validation).
