# Operating five n8n AI workflows: n8n alone vs n8n with Talon

How much work do routine operations take, with the five workflows of this experiment run directly in n8n versus run with their model calls behind Talon?

- **The Talon column** uses steps and times observed in this run (see `RESULTS.md`).
- **The n8n column** uses n8n's documentation as of 2026-12-07 (release notes through 3.4.1), with plan gating as documented. Sources are listed at the end. These n8n capabilities were **read in the docs, not exercised** in this run.
- **No productivity percentages are given.** The operator times for incident diagnosis are still being measured (blind drills, `RESULTS.md`).

## What each approach requires

| | n8n alone | n8n + Talon |
|---|---|---|
| Infrastructure | n8n (Cloud or self-hosted) | n8n, plus a Talon host (here a 2-vCPU VM; Talon used ≤ 2.6% CPU, ≤ 82 MB), HTTPS reachability for n8n Cloud (reverse proxy, certificate, firewall rule), Talon upgrades and backups, Console access (here an SSH tunnel) |
| Provider keys | in n8n credentials (or an external vault: Enterprise) | in Talon's vault only; n8n holds one Talon key per workflow |
| Change activation | node edits take effect when the workflow is saved or published | agent files are re-read within 2 s; company-policy (`talon.config.yaml`) changes need a restart (2.07 s measured) |
| Scope of control | everything in the workflow | **only model calls routed through Talon.** An HTTP Request or Code node calling a provider directly bypasses it |

## Five operations

| Operation | n8n alone (documented) | n8n + Talon (observed in this run) |
|---|---|---|
| **Introduce a new AI use case** | Import or build the workflow and select an OpenAI credential, which can be shared across workflows. PII checks, fallback and limits are added per workflow: a Guardrails node, the agent's fallback-model option. Ordinary workflows have no per-workflow budget. | `talon agents add <name> --owner … --description …` issues the key. Two budget lines go in its file. One n8n credential (`Talon · <name>`, Base URL and key). Import, select, publish. The company policy (PII, blocked models, forbidden tools, ceilings) applies with no workflow change. One owner measurement from the template work: about 9.5 min from import to the first governed answer, including a stale-credential detour; about 3 min with the right credential (n = 1). |
| **Apply a shared model restriction** | No model-ID allowlist was found. Enterprise node and credential-type policies (Preview, set through the API) block a **provider or node type**, not a model. Changing or forbidding a model means editing each workflow's model node: **5 edits + republish** here, unless the model name lives in a variable (Cloud Pro/Ent, self-hosted Business/Ent). | **One line** in `talon.config.yaml` (`blocked_models`) and a restart (2.07 s). **0 workflow edits** (checksums unchanged). The Console shows "file changed since it was loaded" until activation. After the restart the affected workflow was refused before dispatch; the other four kept answering. |
| **Maintain credentials** | One shared OpenAI credential makes provider-key rotation a one-place change (credentials are resolved at run time). Sharing works on all Cloud plans and on self-hosted Business/Ent. Per-workflow attribution at the provider would need one key or project per workflow, and so N rotations. | Provider key: one place (`talon secrets set`), never in n8n. Plus **5 Talon keys** in n8n, one per workflow; rotating one means updating Talon's vault and that n8n credential. That is one of the drill scenarios: a stale key gives 401, and n8n shows only "Forbidden" or "Bad request" (F2). |
| **Diagnose an incident** | Per-workflow execution list (filter by status and time), error workflows (set per workflow), Insights (executions and failures, no tokens or cost; Cloud Pro/Ent, self-hosted Business/Ent), log streaming with AI events (Enterprise), `/metrics` (self-hosted). A model-call failure appears per execution. | **Fleet view:** status per use case (*Working*, *Blocked*, *Needs attention*) with a reason and a next step. Attention flags ("42% denials in 1h", "4 fallbacks in 1h", "daily budget exhausted"). Signed per-request records with decision, dispatch and provider outcome. **Gap:** no n8n execution id reaches Talon from the OpenAI node, so linking an execution to its records is a time-window match. Operator times: being measured (drills). |
| **Identify spending and policy decisions** | Tokens per execution in the logs view (since 1.94). Per-workflow cost and spend only with n8n's Gateway credits (Cloud Starter/Pro), which keep one instance-wide balance. Agent Builder agents have budgets; ordinary workflows have none. Guardrails decisions sit in each execution's data. | Spend per use case today and this month against its caps. Cap refusals counted apart as "refused before dispatch", with the cap, the spend seen and the admission estimate. Signed per-request records for every allow and deny with a reason. Amounts are Talon's estimate from provider-reported tokens, not the invoice (reconciliation: `COST_RECONCILIATION.md`). |

## Where each is the better fit

- **n8n alone suffices** when one team runs a few workflows on one provider, the shared credential is the only control needed, and Gateway credits (Cloud Starter/Pro) give enough spend visibility. On Enterprise, provider-level policies and log streaming add central control without another service.
- **Talon adds what n8n does not document:**
  - per-workflow budgets enforced before dispatch, for ordinary workflows;
  - a model-level company policy applied to every workflow without edits;
  - personal-data checks on every routed model call rather than opt-in per workflow, with the measured detection gaps (F5, F7);
  - one signed record per model decision;
  - one operating view across workflows.
- **The cost of Talon:** another service to run and expose, five more credentials in n8n, a restart for company-policy changes, and weaker diagnosability *from inside n8n* (F2).
- **The integration gap with the clearest fix:** per n8n's documentation, the Custom Endpoint chat-model node (2.50+) sends `x-n8n-workflow-id`, `x-n8n-workflow-name` and `x-n8n-execution-id` by default, "so your gateway can attribute usage and cost". The templates use the OpenAI node, which sends none of these, and Talon v1.18.0 does not record them. Recording them as attribution would make execution-to-evidence correlation exact (backlog item 5). Not verified in this run.

## Sources (n8n documentation, read 2026-12-07)

- Credential sharing: https://docs.n8n.io/administer/manage-credentials/share-credentials-securely
- Executions, retries load credentials at run time: https://docs.n8n.io/build/understand-workflows/understand-executions/view-all-executions
- External secrets (Enterprise): https://docs.n8n.io/administer/manage-credentials/use-external-secret-stores
- Node type policies (Enterprise, Preview): https://docs.n8n.io/administer/manage-users-and-access/control-node-availability
- Credential type policies (Enterprise, Preview): https://docs.n8n.io/connect/n8n-api/instance-settings/credential-type-policy
- Custom variables: https://docs.n8n.io/build/code-in-n8n/define-custom-variables
- Custom Endpoint chat model (execution headers): https://docs.n8n.io/integrations/builtin/cluster-nodes/sub-nodes/n8n-nodes-langchain.lmchatcustomendpoint
- Insights: https://docs.n8n.io/administer/observe-and-log/track-usage-with-insights
- Gateway credits (Cloud Starter/Pro): https://docs.n8n.io/deploy/use-n8n-cloud/gateway-credits
- Error handling: https://docs.n8n.io/build/flow-logic/handle-errors-gracefully
- Log streaming (Enterprise): https://docs.n8n.io/administer/observe-and-log/stream-logs-to-external-systems
- Monitoring endpoints: https://docs.n8n.io/deploy/host-n8n/keep-n8n-running/monitor-n8n
- Guardrails node: https://docs.n8n.io/integrations/builtin/core-nodes/n8n-nodes-langchain.guardrails
- Fallback model (n8n 1.101.0): https://github.com/n8n-io/n8n/releases/tag/n8n@1.101.0
- Projects and RBAC: https://docs.n8n.io/administer/manage-users-and-access/organize-work-in-projects

Documentation conflicts noted by the research:
- The editions page lists external secrets and log streaming under Business+Enterprise, while their feature pages say Enterprise only.
- The policy page says "no settings page yet", while the 3.4 release notes add one.
