# n8n workflow templates governed by Talon

Five ready-to-import n8n workflows for recognizable AI tasks. Each keeps its stock n8n nodes and its business logic; the one change is the model credential, which points at Talon with the workflow's own use-case key. Every workflow then gets the company's AI policy, its own budget, cost and token attribution, and signed evidence, without governance logic inside the workflow.

**Five n8n AI workflows. One company AI policy. One operating view.**

| | Workflow | What it does | The Talon control it demonstrates | Setup |
|---|---|---|---|---|
| 1 | [Governed AI chat agent](../../examples/n8n-ai-chat-agent/README.md) **(start here)** | an internal assistant: Chat Trigger → AI Agent with memory and tools | approved model list; detected personal data refused before the provider; forbidden tool definitions removed from the model request | one credential |
| 2 | [Secure AI email assistant](../../examples/n8n-email-assistant/README.md) | reply drafts for customer emails, Gmail optional | an email with detected personal data refused before the provider; the support team's own budget | one credential |
| 3 | [AI lead qualification](../../examples/n8n-lead-qualification/README.md) | an n8n form, a structured classification, three routes | the workflow sends only the company and the message to the model; Talon governs that request; the structured answer passes through unchanged | one credential |
| 4 | [Governed AI PDF analyzer](../../examples/n8n-document-processing/README.md#governed-ai-pdf-analyzer-the-customer-facing-workflow) | a PDF upload → extracted text → structured fields | the extracted text is checked before the provider; cost per model request; a rejected request (422) told apart from a provider failure (502) | two credentials |
| 5 | [Resilient AI customer support](../../examples/n8n-provider-fallback/README.md) | answers tickets; keeps answering when the primary provider fails, if a fallback candidate is available | the fallback is configured once in Talon and used only when reachable, priced and allowed by the same policy; refusals cannot be bypassed through it | one credential and a Talon configuration change |

Advanced, for an exact business action: [Customer Support refunds](n8n-refund-approvals.md). Talon authorizes the exact action, holds it for a separately authenticated reviewer and dispatches it under a controlled claim with replay protection (at-most-once Talon dispatch, not exactly-once external effects).

## What it looks like

Screenshots of the reproducible run (`scripts/n8n-examples-acceptance.sh`: n8n 2.49.5, the published Talon v1.18.0, synthetic providers), 2026-12-07.

The governed AI chat agent in the n8n editor: stock nodes; the model credential points at Talon.

![The governed AI chat agent workflow in the n8n editor](../assets/n8n-templates/n8n-1-ai-chat-agent.png)

The Operations Console after each workflow ran its business task once: five use cases, each with its own key and budget, all **Working**.

![Operations Console: five n8n use cases, all Working](../assets/n8n-templates/console-1-healthy-use-cases.png)

The same view after the refusals, the provider fallback, a central model block and a used-up budget: support is **Blocked** by its own exhausted daily budget while the others keep working; denials and fallbacks are counted per use case.

![Operations Console: support blocked by its own budget, the others working](../assets/n8n-templates/console-2-after-use-cases.png)

The other four workflows: [email assistant](../assets/n8n-templates/n8n-2-email-assistant.png) · [lead qualification](../assets/n8n-templates/n8n-3-lead-qualification.png) · [PDF analyzer](../assets/n8n-templates/n8n-4-pdf-analyzer.png) · [resilient support](../assets/n8n-templates/n8n-5-support-fallback.png).

## Before you import

1. **A running Talon** (v1.18.0 or later): [connect an existing application](add-talon-to-existing-app.md); for the n8n credential itself, [connect n8n](connect-n8n.md).
2. **The company policy, merged into your configuration** (do not replace your `talon.config.yaml`). The rules the templates are tested under are in [`examples/n8n/policy/organization-policy.snippet.yaml`](../../examples/n8n/policy/organization-policy.snippet.yaml):

   ```yaml
   gateway:
     organization_policy:
       defaults:                        # starting values; a use case may replace them where the precedence allows
         pii_action: block              # detected personal data in a model request is refused before the provider
         daily_cost: 50
         monthly_cost: 500
       constraints:                     # bind every use case; no use-case file can lift them
         forbidden_tools: ["delete_*"]
         blocked_models: ["gpt-5.5-pro"]
   ```

   Add the keys you do not have; for lists, add entries to your existing list. `talon.config.yaml` is read when `talon serve` starts: **restart it** after the change (the documented activation boundary). A use case's own file (`agents/<use case>/agent.talon.yaml`, for example its budget from [`use-case-budget.snippet.yaml`](../../examples/n8n/policy/use-case-budget.snippet.yaml)) is reloaded by the running Talon; `talon agents show <use case> --effective` shows `loaded_matches_file` once it is active.
3. **For n8n Cloud:** Talon reachable over HTTPS through a proxy that forwards only `/v1/proxy/*` ([n8n Cloud](connect-n8n.md#n8n-cloud)). For self-hosted n8n on the same host, `http://127.0.0.1:8080` works.
4. **Per workflow:** `talon agents add <use case>` (each README names it), a **fresh** n8n **OpenAI** credential named `Talon · <use case>` with that key and the Base URL `<talon-url>/v1/proxy/openai/v1`, then import the file and select the credential.

The workflow files contain no secret: credentials are referred to by name, and the provider's key stays in Talon's vault.

## Verify each workflow in five steps

1. **Credential test:** saving the credential lists models through Talon ("Connection tested successfully"; only allowed models in the list).
2. **First request:** run the workflow with its allowed sample; it completes.
3. **First intentional denial:** run it with its personal-data sample; it fails, and nothing reaches the provider.
4. **Activity:** `talon agents show <use case>`: status, traffic, denials, cost.
5. **Evidence:** `talon audit list --agent <use case>`, then `talon audit verify <id>`: signature valid.

## Downloads

- **Catalogue:** [`examples/n8n/catalogue.json`](../../examples/n8n/catalogue.json) lists every template with its files, credentials, tested versions and validation profile. Read it from a release tag so every path resolves in that release: `https://raw.githubusercontent.com/dativo-io/talon/<tag>/examples/n8n/catalogue.json`.
- **One workflow file:** download it, or give n8n its raw address (**Import from URL**), for example `https://raw.githubusercontent.com/dativo-io/talon/<tag>/examples/n8n-ai-chat-agent/ai-chat-agent.workflow.json`. No clone needed.
- **A complete example** (workflow, README, policy snippets, samples): from v1.18.1, every release attaches one ZIP per template, each workflow file on its own, and `talon-n8n-templates.SHA256SUMS`. Take them from the release you run, so the template and Talon match.

| Template | Package | Workflow file |
|---|---|---|
| Governed AI Chat Agent | `talon-n8n-ai-chat-agent.zip` | `ai-chat-agent.workflow.json` |
| Secure AI Email Assistant | `talon-n8n-email-assistant.zip` | `email-assistant.workflow.json` |
| AI Lead Qualification | `talon-n8n-lead-qualification.zip` | `lead-qualification.workflow.json` |
| Governed AI PDF Analyzer | `talon-n8n-pdf-analyzer.zip` | `pdf-analyzer.workflow.json` |
| Resilient AI Customer Support | `talon-n8n-support-fallback.zip` | `provider-fallback.workflow.json` |
| Refund Approval (advanced) | `talon-n8n-refund-approval.zip` | `refund-approval.workflow.json` |

Download, verify, unpack (the address carries the tag, so it always names that release's files):

```bash
TAG=v1.18.1   # the Talon release you run
BASE="https://github.com/dativo-io/talon/releases/download/$TAG"
curl -fsSLO "$BASE/talon-n8n-ai-chat-agent.zip"
curl -fsSLO "$BASE/talon-n8n-templates.SHA256SUMS"
sha256sum -c --ignore-missing talon-n8n-templates.SHA256SUMS   # macOS: shasum -a 256 -c --ignore-missing …
unzip talon-n8n-ai-chat-agent.zip
```

Import: in n8n, **Workflows → Import from File** and choose the workflow file in the package (`talon-n8n-ai-chat-agent/examples/n8n-ai-chat-agent/ai-chat-agent.workflow.json`), or **Import from URL** with `$BASE/ai-chat-agent.workflow.json`. Then follow the package's README: the credential, the policy snippets and the samples sit at their repository paths inside the package, so its links work offline. `scripts/verify-release.sh --tag <tag>` checks these files together with the rest of the release, and `python3 scripts/n8n-template-packages.py <out-dir>` builds the same bytes from a checkout of the tag.

## Run the demonstration

**Five n8n AI workflows. One company AI policy. One operating view.** For a DevRel or sales walkthrough (about 15 minutes):

1. **Set the scene** (`scripts/n8n-examples-acceptance.sh` with `KEEP_N8N_EXAMPLES=1`, or your own installation): five use cases registered with `talon agents add`, five keys, five budgets, one `talon.config.yaml`.
2. **Healthy fleet:** run each workflow's allowed sample; the Operations Console's **AI Use Cases** page shows five use cases **Working**.
3. **Detected personal data:** run a personal-data sample; the run fails, the provider was not called, and `talon agents show <use case>` counts the denial.
4. **Tool filtering:** `talon audit show <id>` of a chat-agent request: `Filtered: delete_customer_record`. A harmless demo tool; removing its definition does not authorize or intercept an n8n action.
5. **One central rule:** add a model to `blocked_models`, restart `talon serve`; the workflow that uses it is refused, the others continue; no workflow file changed.
6. **Budgets are separate:** lower one use case's daily budget in its own file; it shows **Blocked**, the others keep working.
7. **Fallback:** make the primary provider fail; support is answered by the fallback (`Selected: openai-backup / gpt-4o-mini`); a fallback the policy forbids is never used.
8. **Proof:** `talon costs` (cost per use case, Talon's estimate), and `talon audit verify <id>` on any record.

Screenshots for steps 2 and 6: [healthy fleet](../assets/n8n-templates/console-1-healthy-use-cases.png), [after the tests](../assets/n8n-templates/console-2-after-use-cases.png).

## See all five on one Talon

```bash
N8N_BIN=<n8n 2.49.5> TALON_BIN=<talon> scripts/n8n-examples-acceptance.sh
```

imports the five files into one real n8n, registers five use cases (five keys, five budgets, one company policy) and runs each workflow's business task and its refusals against a provider stand-in that counts what reaches it. It then shows, without changing any workflow file:

- the company blocks a model in `talon.config.yaml` and restarts Talon (the documented activation boundary): the support workflow, which uses that model, is refused before the provider is called while the email assistant goes on;
- the support workflow's own budget is used up: its next ticket is refused before any provider is called (its fallback included) while the chat agent is still answered;
- with the primary provider failing, support is answered by the configured fallback; a fallback to a model the company blocks is never used;
- Talon's cost per use case and its token counts equal a ledger computed from the providers' own logs;
- every evidence record verifies.

The [Operations Console](operations-console.md) shows the same per-use-case activity from the same projections as `talon agents show`; this run checks the CLI side.

## Operate them as one fleet

Once several workflows run through one Talon, the same few questions apply to all of them. Each is answered in the [operator task reference](operate-ai-use-cases.md):

- **Which workflows are working, blocked or flagged, and why:** `talon agents` and `talon agents show <use case>`.
- **Is a company policy change active yet:** `talon agents show <use case> --effective`. The company policy is read when `talon serve` starts.
- **What each workflow spends:** `talon costs`. Amounts are Talon's estimate, not the provider's invoice.
- **What happened to one request:** `talon audit list --agent <use case>` and `talon audit show <id>`, or the Sessions and Evidence pages of the [Operations Console](operations-console.md).
- **Adding the next workflow:** [connect the next application](add-talon-to-existing-app.md#6-connect-the-next-application), then import its template and select its own credential.

## Validation

| Environment | Talon | Result |
|---|---|---|
| Self-hosted n8n 2.49.5 (the pinned release), synthetic provider, `scripts/n8n-examples-acceptance.sh` | v1.18.0, the published executable | **PASS**, 44 checks, 2026-12-07 (the final suite; it ran 40 checks on 2026-12-06 and grew as the PDF analyzer's error handling gained checks): all five workflows import and run; every refusal reached no provider; the PDF analyzer tells a rejected request (422) from a provider failure (502); fallback, central change, budget, cost ledger and evidence as above |
| n8n Cloud 3.5.3 | v1.18.0 behind a TLS proxy forwarding only `/v1/proxy/*` | **PASS**, 31 checks, 2026-12-07: the same scenarios, driven against the five workflows imported into an n8n Cloud workspace; cost per use case reconciled with the providers' logs. Test adaptations: the chat agent ran without its n8n login, through its public chat URL (and by hand in the editor); the email, lead and support workflows ran as test copies whose Manual or Form trigger is replaced by a webhook delivering the same fields; the PDF analyzer's webhook ran without its Header Auth at a random path. The final run (repeated five times in all) used the current PDF analyzer: a personal-data PDF answered `422 rejected_by_gateway` with no provider request; the provider-failure answer (502) and the chat login are covered by the self-hosted run |
| n8n Cloud 3.5.3, real OpenAI (`gpt-4o-mini`; `gpt-4o` for support) and a local model (Ollama, `llama3.2:1b`), all five on one installation | v1.18.0, the published executable | **PASS with findings**, 2026-12-07, owner-run: 309 of 314 acceptance executions as expected. Budget isolation, a central model block (2 s restart, no workflow edited) and policy-bound fallback (local model down, cloud allowed or forbidden) behaved as designed; budget, personal-data, blocked-model and forbidden-fallback refusals happened before dispatch. Data protection **PARTIAL**: about 1% of benign answers were refused as names (below), and the built-in detector's coverage is stated in [LIMITATIONS.md](../../LIMITATIONS.md) §5. Adaptations: the harness drove copies whose Manual or Form trigger is replaced by a webhook; a manual pass through the shipped triggers is incomplete; no independent user was observed. "Refused before dispatch" rests on Talon's signed records (no upstream counter with a real provider; the synthetic runs above count it). Run record: [#673](https://github.com/dativo-io/talon/pull/673) |

Measured setup effort: each workflow needs one `talon agents add`, one or two n8n credentials and an import (the support workflow also a Talon configuration change). On n8n Cloud, the owner (not a first-time user) went from importing the chat agent to its first governed answer in about 9.5 minutes, of which about 3 minutes from creating the right credential, including a detour through a stale credential (below). Machine time of the reproducible run: about 90 s to set up Talon, five use cases and n8n. No onboarding time has been measured with a first-time user.

## Known friction

- **401 on the credential test:** n8n offers credentials created earlier for the same type; a credential holding the key of another (or a removed) installation fails with 401. Create a fresh credential per use case, named `Talon · <use case>`.
- **Empty model list:** the company policy or the use case allows no priced model of the provider; `talon agents show <use case> --effective` lists the rules.
- **The chat URL changed:** n8n gives an imported Chat Trigger a new webhook id; open the chat from the node (**Open chat** or its Production URL).
- **"Bad request - please check your parameters" or "Forbidden":** n8n's messages for a refusal from the model endpoint (400 for detected personal data, 403 for a budget or a blocked model) and for a provider that is disabled when the credential is tested. They do not say why; Talon's evidence does: `talon audit list --agent <use case>`, then `talon audit show <id>`, or the Console's Evidence page.
- **A benign answer refused as a person's name:** output scanning scores some capitalized phrases next to certain context words as a name (`output_pii_blocked`, entity `person` in `talon audit show`); about 1% of real-model answers in the live run. n8n retries, so the workflow still passes, a few seconds slower; the provider charges every attempt; a client that does not retry shows the error.
- **Retries:** n8n did not retry a budget refusal (10 refused executions, 10 refused requests). It did retry a provider failure (with the local model down and no allowed fallback, 3 attempts per execution, each with its own record) and an answer withheld by output scanning (above).
- **"Needs attention" right after a policy edit:** disabling and re-enabling a use case, or changing its budget, rewrites its policy file. Until the use case's next request, `talon agents` and the Console show *Needs attention* ("evaluated under another policy") even when nothing else is wrong; the next request clears it. That is the behaviour of the release these findings were recorded on. On `main` (not in v1.18.5 or earlier) the same state reads *Policy active · Awaiting traffic* when the running process has loaded the change ([after a policy change](operate-ai-use-cases.md#after-a-policy-change)).
- **A budget refuses before the money is spent:** admission prices a fixed estimate of 500 input and 500 output tokens, about USD 0.000375 per `gpt-4o-mini` request, while a PDF request actually cost about USD 0.0001. Size a cap for the estimate, not the invoice ([LIMITATIONS.md](../../LIMITATIONS.md): budgets are not an invoice ceiling).
- **Which n8n execution made this request:** the templates' OpenAI node sends no execution or workflow id, so every model request is its own Talon session and an execution is matched with Talon's records by use case and time, not exactly; simultaneous executions of one use case can only be compared in aggregate.
- **n8n Cloud cannot reach Talon:** n8n Cloud needs a public HTTPS name with a valid certificate in front of Talon, forwarding only `/v1/proxy/*`; Talon's own port stays private.
- **Two credentials for the PDF analyzer:** the webhook's Header Auth is n8n's own protection for the upload endpoint, separate from the Talon key.
- **No fallback happens:** the fallback candidate must be priced (an unpriced candidate is refused under the spending cap) and allowed by the policy. When the policy excludes it, the evidence reads `failed (no_valid_fallback_candidate)` without naming the excluded candidate; `talon agents show <use case> --effective` lists the allowed models.

## Boundaries

- Talon governs the model requests these workflows send through it. Gmail, forms, webhooks, n8n's own tools and any node that calls a provider directly are outside it.
- Removing a forbidden tool definition from a model request is not authorization of a business action; for that, use the Action Gateway ([refunds](n8n-refund-approvals.md)).
- Amounts are Talon's accounting estimate from the provider's reported tokens and the price list, not the provider's invoice.
- The workflows are independently written after the patterns of popular n8n community templates, credited in each README; none of those files is copied.
