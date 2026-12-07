# Starter kit: your n8n AI workflows behind one Talon

This kit puts several existing n8n AI workflows under one company AI policy, with a budget, an owner and a signed record per model request for each workflow, and one operating view. It is the minimal path we followed in the live fleet experiment (`../RESULTS.md`), without the experiment's measuring harness.

Everything it uses is canonical and maintained elsewhere in the repository; this page only puts it in order.

- Installation, the HTTPS front and the n8n credential: [`docs/guides/add-talon-to-existing-app.md`](../../../docs/guides/add-talon-to-existing-app.md)
- Company policy and per-workflow budgets: [`examples/n8n/policy/`](../../../examples/n8n/policy)
- Five ready-made workflows to start from: [`examples/n8n/catalogue.json`](../../../examples/n8n/catalogue.json) and `examples/n8n-*`

**Plan for:** a host for Talon (we used 2 vCPU and 8 GB; Talon itself stayed under 82 MB), HTTPS reachability if n8n runs in the cloud, and about 30 minutes for the first workflow, plus a few minutes for each further one.

## 1. Install Talon and set the company policy (once)

Follow steps 1 and 3 of the guide: install, `talon init --gateway`, the provider key into the vault, `talon serve` on `127.0.0.1`. Then merge [`organization-policy.snippet.yaml`](../../../examples/n8n/policy/organization-policy.snippet.yaml) into `talon.config.yaml`: personal data blocked, `delete_*` tools removed, your blocked models, and ceilings. Restart `talon serve` after the merge. The company policy is read at start.

If n8n runs in the cloud, put a TLS proxy in front that forwards **only** `/v1/proxy/*` (the guide's Caddy example). Check that `https://<your-name>/v1/secrets` answers 404.

## 2. One use case per workflow

For each workflow, in the Talon installation directory:

```bash
talon agents add <use-case> --owner <team> --description "<what the workflow does>"
```

Save the key it prints once (owner-only file or your password manager; never chat or tickets). Then give the workflow its own budget: in `agents/<use-case>/agent.talon.yaml`, replace `cost_limits: {}` with the block from [`use-case-budget.snippet.yaml`](../../../examples/n8n/policy/use-case-budget.snippet.yaml).

Our fleet, for reference:

| Use case | Owner | Workflow |
|---|---|---|
| `ai-chat-agent` | internal-it | Governed AI Chat Agent |
| `email-assistant` | customer-support | Secure AI Email Assistant |
| `pdf-analyzer` | finance | Governed AI PDF Analyzer |
| `lead-qualification` | sales-operations | AI Lead Qualification |
| `support-fallback` | customer-support | Resilient AI Customer Support |

## 3. Point each workflow at Talon

In n8n, create one **OpenAI** credential per workflow, named `Talon · <use-case>`:
- **API Key:** that use case's Talon key, not the OpenAI key;
- **Base URL:** `<talon-url>/v1/proxy/openai/v1`.

Select it in the workflow's chat-model node, then save and publish. Nothing else in the workflow changes.

## 4. Check that it works (five commands, in the installation directory)

| Check | Command | Expect |
|---|---|---|
| The workflow is served under the current policy | `talon agents show <use-case>` | Status *Working* after its first request |
| The effective policy is the one you wrote | `talon agents show <use-case> --effective` | `loaded_matches_file`; each rule with its source |
| Requests are recorded and signed | `talon audit list --agent <use-case>` then `talon audit verify <id>` | one record per model request; signature valid |
| Spend per workflow | `talon costs` | today and month per use case (Talon's estimate, not the invoice) |
| The operating view | `talon ui serve` (loopback), then `talon ui pair` | AI Use Cases, Costs, Sessions and Evidence pages |

## 5. Operate

- **A shared model restriction:** add the model to `blocked_models` in `talon.config.yaml` and restart. The Console shows "file changed since it was loaded" until then. No workflow needs editing.
- **A runaway workflow:** its own budget refuses further requests before they reach the provider; the other workflows are unaffected. Budgets admit on a pre-request estimate, so they refuse early rather than late. They are not an invoice ceiling.
- **Provider outage:** configure `fallback:` once on the provider in `talon.config.yaml`. A candidate is used only if it is reachable, priced and allowed for the use case.

## Know the limits before you rely on it

- **Personal-data detection is pattern-based, with gaps both ways.** Separator-formatted IBAN and card numbers are missed; Title Case phrases near the word "person" or "name" can be refused as names (`../FINDINGS.md`, F5 and F7).
- **n8n does not show Talon's reason.** It shows "Bad request" or "Forbidden"; look in Talon's Console or `talon audit show`.
- **An n8n execution cannot be linked to Talon's records exactly.** The OpenAI node sends no execution id; match by use case and time.
- **Scope:** only model calls through Talon are governed. A node calling a provider directly is not.

The full run, with every number and screenshot: [`../RESULTS.md`](../RESULTS.md).
