# AI lead qualification (n8n + Talon)

Website enquiries arrive through an n8n form; an AI classifies intent and urgency and suggests the next step; the workflow routes the enquiry to one of three queues. n8n's **Form Trigger** → **Basic LLM Chain** with a **Structured Output Parser** and an **OpenAI Chat Model** through Talon → **Switch**. No CRM, Gmail or spreadsheet is needed to run it.

- [`lead-qualification.workflow.json`](lead-qualification.workflow.json): import this file. Nine nodes.
- [`samples/`](samples): an enquiry, and one whose message carries a phone number.

Synthetic: the reproducible run uses a local stand-in for the model provider, which answers with a schema-valid placeholder (so the routing it shows is not a real classification).

## What Talon adds

| | Talon | The workflow |
|---|---|---|
| Data minimization | governs the model-bound request it receives | **Enquiry without contact details** selects the company and the message for the prompt; the name and email fields are not selected, and the opaque enquiry id stays in n8n to correlate the result (the workflow's field selection, not Talon) |
| Personal data | a message with detected personal data (a phone number typed into it) is refused before the provider is called, under the company's blocking policy | none |
| Structured output | passes the model's answer back unchanged, so the parser gets `intent`, `urgency`, `follow_up` | defines the schema; routes on `urgency` |
| Models and budget | central model restrictions; the sales team's own budget; cost and tokens per enquiry | none |
| Evidence | one signed record per governed model request, allowed or refused | none |

## Set it up

1. `talon agents add lead-qualification --owner sales-operations --description "n8n AI lead qualification"`; keep the key.
2. In n8n, an **OpenAI** credential named `Talon · lead-qualification` (API Key the use case's key, Base URL `<talon-url>/v1/proxy/openai/v1`).
3. Import the workflow, select the credential in **OpenAI Chat Model (through Talon)**, publish. **Contact form** shows the form's production URL.

## Try it

| Submit in the form | Expected |
|---|---|
| Message `We need 40 seats from next month and would like a demo.` | routed to one of **Follow up today**, **Follow up this week**, **Nurture**, with the enquiry id and a next step |
| Message `Call me on +44 20 7946 0958 about 40 seats.` | the run fails: Talon refused the request (personal data); nothing reached the provider |

```bash
talon agents show lead-qualification
talon audit list --agent lead-qualification
```

Connect your CRM after the three outputs; the enquiry id joins the classification to the contact details that stayed in n8n (**Contact form** output). Only the fields the workflow selects reach the model; personal data typed into the free-text message is checked by Talon's detection, which is pattern-based.

## Reproduce

| | |
|---|---|
| Talon | v1.18.0 or later (tested with the published v1.18.0) |
| n8n | tested on self-hosted n8n 2.49.5 and n8n Cloud 3.5.3 ([validation and test adaptations](../../docs/guides/n8n-templates.md#validation)) |
| Register | `talon agents add lead-qualification --owner sales-operations --description "n8n AI lead qualification"` |
| n8n credentials | **OpenAI** `Talon · lead-qualification`. Create a fresh credential for this Talon installation; a credential left from another installation fails with 401. |
| Model | `gpt-4o-mini`, or any model the company allows that follows formatting instructions |
| Company policy (merge, do not replace) | [`organization-policy.snippet.yaml`](../n8n/policy/organization-policy.snippet.yaml): `pii_action: block`; restart `talon serve` after merging |
| Use-case policy (optional) | [`use-case-budget.snippet.yaml`](../n8n/policy/use-case-budget.snippet.yaml): this use case's own budget; reloaded by the running Talon |
| Allowed input | [`samples/enquiry.json`](samples/enquiry.json) (as form fields) → one of the three queues with the enquiry id and a next step; decision `POLICY_ALLOWED` |
| Denied input | [`samples/enquiry-personal-data.json`](samples/enquiry-personal-data.json) (a phone number in the message) → the run fails; decision `POLICY_DENIED_PII_INPUT`; the provider is not called |
| Verify | `talon agents show lead-qualification` (traffic, denials, cost) · `talon audit list --agent lead-qualification` · `talon audit verify <id>` (signature valid) |

## When it does not work

- **"Model output doesn't fit required format":** the model did not return the schema; check that the chosen model supports instructions well, or simplify the schema.
- **Every enquiry fails:** `talon agents show lead-qualification` names the newest refusal.

## Pattern and attribution

Independently written for Talon after the pattern of the n8n community template [Qualifying appointment requests with AI & n8n forms](https://n8n.io/workflows/2580) by Jimleuk (not copied: it carries no license that allows redistribution). Differences: no calendar, Gmail or sub-workflow; a structured classification and a switch instead of a multi-step form; contact details kept out of the model request.

## Validation

See [the templates index](../../docs/guides/n8n-templates.md#validation).
