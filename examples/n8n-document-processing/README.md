# n8n Document Processing through Talon: a reference workflow

An n8n workflow that sends documents to a model **through Talon**, as its own AI use case with its own key and budget. It is the second of the two n8n acceptance workflows of Talon v1.18; the first is the Customer Support refund workflow in [`examples/n8n-refund`](../n8n-refund/README.md). Both run under one company policy on one Talon installation.

- [`document-processing.workflow.json`](document-processing.workflow.json): import this file. Four stock nodes: **Webhook** → **Basic LLM Chain** with an **OpenAI Chat Model** → **Respond to Webhook**. No custom node, no code node.

Synthetic: the acceptance run uses a local stand-in for the model provider. Nothing here is a document-management integration.

## Governed AI PDF analyzer (the customer-facing workflow)

[`pdf-analyzer.workflow.json`](pdf-analyzer.workflow.json) is the workflow to start from when you process PDFs: **Webhook** (a PDF upload, Header Auth) → **Extract from File** (n8n's own PDF text extraction) → **Information Extractor** with an **OpenAI Chat Model** through Talon → **Respond to Webhook** with structured fields (`vendor`, `document_number`, `total_amount`, `currency`, `due_date`, `summary`); a failure goes to **Classify the failure** → **Respond: not processed**. Seven nodes; no OCR, embeddings or vector store. The acceptance fixture `document-processing.workflow.json` below stays unchanged; the analyzer is its own use case, `pdf-analyzer`.

| | Talon | The workflow |
|---|---|---|
| Personal data | the extracted text is checked before the provider is called; a document with detected personal data is refused under the blocking policy | extracts the text; answers `422 request_rejected` for any 400/403, without knowing the exact reason |
| Models | only models the company allows | picks the model |
| Budget | the back office's own budget, checked before the call; cost per document | none |
| Structured output | passes the model's answer back unchanged, so n8n's extractor gets its fields | defines the fields |
| Evidence | one signed record per governed model request, allowed or refused (an extraction can take more than one) | none |

Set it up:

1. `talon agents add pdf-analyzer --owner back-office --description "n8n AI PDF analyzer"`; keep the key.
2. In n8n: an **OpenAI** credential `Talon · pdf-analyzer` (API Key the use case's key, Base URL `<talon-url>/v1/proxy/openai/v1`) and a **Header Auth** credential `PDF webhook caller` (a header name and secret of your own).
3. Import the file, select both credentials, publish. Then, with the synthetic samples in [`samples/`](samples):

   ```bash
   curl -sS -H '<header>: <secret>' -F data=@samples/invoice.pdf "<n8n-url>/webhook/talon-pdf-analyzer"
   # {"result":"extracted","fields":{"vendor":"Northwind Office Supplies GmbH", ...}}   (with a real model; the synthetic provider of the reproducible run answers placeholder values)
   curl -sS -H '<header>: <secret>' -F data=@samples/invoice-personal-data.pdf "<n8n-url>/webhook/talon-pdf-analyzer"
   # HTTP 422 {"result":"not_processed","category":"request_rejected","reason":"Bad request - please check your parameters", "exact_reason":"not known to this workflow", ...}
   ```

   When the extraction fails, the workflow answers with what n8n reported, classified; it does not claim more than it knows:

   | `category` | HTTP | What n8n reported | What it means |
   |---|---|---|---|
   | `request_rejected` | 422 | a 400 or 403 ("Bad request …", "Forbidden …") | the request was rejected; the exact reason is unknown here: Talon's policy (detected personal data, a blocked model, a used-up budget) or a provider's rejection passed through. Only Talon's evidence confirms a policy denial and whether anything was dispatched |
   | `provider_or_transport_failure` | 502 | a 5xx or 429, a timeout, a connection error | the provider or the network failed (after any fallback Talon is configured with) |
   | `output_not_parsed` | 502 | "Model output doesn't fit required format" | the model answered, but not in the fields' format |
   | `credential` | 502 | a 401 | the use-case key is wrong or belongs to another installation |
   | `other` | 500 | anything else | see the n8n execution |

   n8n passes only that message to the workflow, not Talon's reason, so a 400 or 403 alone does not establish a policy denial or that no provider was called (the reproducible run includes a provider's own 400 after dispatch). `talon audit list --agent pdf-analyzer` is authoritative: the decision (for example `POLICY_DENIED_PII_INPUT`), its reason and whether anything was dispatched.

### Reproduce

| | |
|---|---|
| Talon | v1.18.0 or later (tested with the published v1.18.0) |
| n8n | tested on self-hosted n8n 2.49.5 and n8n Cloud 3.5.3 ([validation and test adaptations](../../docs/guides/n8n-templates.md#validation)) |
| Register | `talon agents add pdf-analyzer --owner back-office --description "n8n AI PDF analyzer"` |
| n8n credentials | **OpenAI** `Talon · pdf-analyzer` and **Header Auth** `PDF webhook caller` (a header name and a secret of your own; a call without it is refused by n8n with 403). Create a fresh credential for this Talon installation; a credential left from another installation fails with 401. |
| Model | `gpt-4o-mini`, or any model the company allows that follows formatting instructions |
| Company policy (merge, do not replace) | [`organization-policy.snippet.yaml`](../n8n/policy/organization-policy.snippet.yaml): `pii_action: block`; restart `talon serve` after merging |
| Use-case policy (optional) | [`use-case-budget.snippet.yaml`](../n8n/policy/use-case-budget.snippet.yaml): this use case's own budget; reloaded by the running Talon |
| Allowed input | [`samples/invoice.pdf`](samples/invoice.pdf) → `200 {result: extracted, fields: {...}}`; decision `POLICY_ALLOWED` |
| Denied input | [`samples/invoice-personal-data.pdf`](samples/invoice-personal-data.pdf) → `422 {result: not_processed, category: request_rejected}`; Talon's evidence: `POLICY_DENIED_PII_INPUT`, the provider not called |
| Verify | `talon agents show pdf-analyzer` (traffic, denials, cost) · `talon audit list --agent pdf-analyzer` · `talon audit verify <id>` (signature valid) |

Pattern and attribution: independently written for Talon after the pattern of the n8n template [Webhook-enabled AI PDF analyzer](https://n8n.io/workflows/4336) by the n8n team (not copied: it carries no license that allows redistribution); the hash-and-cache branch of that template is left out. Validation: [the templates index](../../docs/guides/n8n-templates.md#validation).

## The acceptance reference workflow

## What Talon does, and what the workflow does

| | Talon | The workflow |
|---|---|---|
| Identity | one registered use case, `document-processing`, with its own key | presents that key as the OpenAI API key |
| Company policy | applies the organization policy of `talon.config.yaml` to every request: models, personal data, tools, budgets | holds no rule and no threshold |
| Budget | the use case's own daily and monthly budget, checked before the provider is called | none |
| Provider | calls the provider with the key in its vault; falls back to the configured candidate when the provider fails, under the same policy | never holds a provider key and never calls a provider |
| Evidence | one signed record per request, with the decision, the model, the tokens and the cost | returns the summary |

## Set it up

1. Register the use case in your Talon installation and keep the key it prints once:

   ```bash
   talon agents add document-processing --owner back-office --description "n8n Document Processing workflow"
   ```

   Its budget is its own. In `agents/document-processing/agent.talon.yaml`, replace `cost_limits: {}` under `policies:` with the amounts you want, within what the company policy allows:

   ```yaml
   policies:
     cost_limits:
       daily: 5
       monthly: 50
   ```

2. In n8n, create two credentials with exactly these names (the workflow file refers to them by name and contains no secret):

   | Name | Type | Value |
   |---|---|---|
   | `Talon document-processing (OpenAI-compatible)` | OpenAI | API Key: the use case's Talon key. Base URL: `<talon-url>/v1/proxy/openai/v1` |
   | `Document webhook caller` | Header Auth | Name `X-Document-Caller`, a secret of your own for whoever calls the webhook |

   The OpenAI credential holds the Talon key, never the provider's key. A direct provider credential in this workflow would bypass Talon; it is outside the supported configuration.

3. Import `document-processing.workflow.json`, publish it, and send a document:

   ```bash
   curl -sS -X POST "<n8n-url>/webhook/talon-document" \
     -H "X-Document-Caller: <your secret>" -H 'Content-Type: application/json' \
     -d '{"text": "Invoice 2026-118 from Northwind Supplies: 14 office chairs, net 1,820.00 EUR."}'
   # {"result":"processed","summary":"..."}
   ```

The model is `gpt-4o` in the node **Model through Talon**. Which models the use case may call is the company's decision, in `talon.config.yaml`; changing it there needs no change to the workflow.

## What a refusal looks like

When Talon refuses a request, the **Summarize** node fails with Talon's reason and the webhook answers HTTP 500. Talon's side says why:

```bash
talon agents show document-processing     # status, the newest request, the reason, the next step
talon costs --agent document-processing   # spend against the use case's budget
```

| Talon's reason | What happened |
|---|---|
| `PII block` | the company's personal-data rule refused the document; no provider was called |
| `model_not_allowed: Model … is blocked by organization policy` | the company does not allow this model; no provider was called |
| `budget_exceeded: request would exceed agent daily cost limit` | the use case's budget is used up; no provider was called |

Talon records no cost for a refusal, and none for a provider's error answer (its accounting rule; it does not check the provider's invoice). When a fallback candidate is configured and the policy allows it, Talon's answer comes from that candidate.

## What was tested

`N8N_BIN=<n8n 2.49.5> scripts/n8n-templates-acceptance.sh` imports this file and the refund workflow, unchanged, into one real n8n **2.49.5** against one `talon serve`, with two registered use cases, two keys and two budgets. Checked against the provider stand-ins' own request logs and the refund service's own counter:

- a document is processed through the use case's key, and the provider receives Talon's vault key;
- a document with personal data, a model the company blocks and a used-up budget are each refused before any provider is called;
- with the provider failing, Talon's fallback candidate answers and Talon records no cost for the provider's error answer;
- one change to the company policy (and a restart of Talon) binds both workflows; neither workflow file changes;
- Talon's cost report per use case, model and provider, its token counts and its daily series equal a ledger computed from the provider logs and the published prices. This workflow's requests are the model traffic from n8n; the refund workflow sends none, so the script sends one model request with Customer Support's key over HTTP to show that each use case's spend is kept apart;
- every evidence record verifies, and n8n's credential store holds the two use-case keys and no provider key.

The CI workflow `n8n compatibility` runs the script on every change to the gateway; dispatched with a release tag it runs against that published release.

## Boundaries

- **What Talon governs:** the requests this workflow sends to Talon. A node added to the workflow that calls a provider directly is not seen by Talon.
- **Amounts** are Talon's accounting estimate from the provider's reported token usage and the price list; they are not the provider's invoice.
- **n8n version:** tested on 2.49.5 only.
- **Distribution:** a community template repository (`dativo-io/talon-n8n-templates`, not created yet) can take this reference as its contract, as described in the [refund reference](../n8n-refund/README.md#handoff-to-a-community-template).
