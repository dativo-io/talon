# Five AI Workflows. One Company Policy. One Operating View.

*How we operated five real n8n AI workflows with Dativo Talon.*

Most companies that build AI workflows in n8n soon have several of them: an internal assistant, a support email helper, an invoice reader, a lead router, a customer-support bot. Different teams own them, each with its own credential and model, and nothing ties them together. Nobody can say what they cost together. Nobody can stop one misbehaving workflow without touching the others, or change a company rule without editing every workflow. When a provider fails, nobody can show what each workflow did instead.

We wanted to know whether those five workflows become easier and safer to operate as one portfolio. So we ran them on n8n Cloud through one installation of Dativo Talon v1.18.0, with real OpenAI models and a real local model (Ollama), and operated them for an afternoon. Four outcomes stood out:

- **One problematic workflow can be isolated without disrupting the others.**
- **A company-wide restriction changes without editing any workflow.**
- **Provider recovery respects company policy.**
- **Operators can inspect each governance decision and its signed evidence.**

## Five independently owned workflows

We used the five published n8n workflow templates from the Talon repository:
- a governed chat agent with tools (internal IT);
- an email assistant that drafts replies (customer support);
- a PDF invoice analyzer (finance);
- lead qualification (sales operations);
- a support bot with provider fallback (customer support).

The shipped workflows need one change: their model credential points at Talon, with a key of its own. So that a script could drive them, the automated runs used adapted copies (for example, a webhook in place of a Manual or Form trigger); a manual pass through the shipped triggers is not complete. In Talon, each became an **AI use case** with its own owner, daily and monthly budget, and record of every model request.

<img src="screenshots/checkpoints/cp-01-use-cases-working.png" width="760" alt="Five AI use cases working, each with its own spend and cap">

The workflows did their jobs with real models. Across 314 automated executions, 309 had the outcome the test expected. We count two kinds separately, because a refusal is not a model success:
- **282 were model answers that passed their checks.**
- **27 were refusals or failures the test deliberately caused,** such as an exhausted budget or a blocked model.

The PDF analyzer extracted 136 of 138 invoice fields exactly.

## One shared company policy

One policy file applied to all five workflows:
- detected personal data is refused before it reaches a provider;
- tool definitions named `delete_*` are removed from model requests;
- four premium models are blocked;
- every workflow has a spending ceiling.

To test a central change, we blocked `gpt-4o`, the model the support workflow uses. Until Talon was restarted, the Operations Console said so plainly: the policy file had changed, but the running gateway still enforced the version it had loaded.

<img src="screenshots/checkpoints/cp-06-config-file-changed.png" width="760" alt="The Console shows that the policy file changed since it was loaded">

After a restart (2.07 seconds in our measurement), support requests were refused before reaching the provider, and the other four workflows carried on. No workflow was edited: the five workflows the test drove were byte-for-byte the same before and after.

## Isolated budgets

A runaway workflow should stop on its own budget, not take the others down with it.
- **Exhausted budget:** we drove the PDF analyzer against a budget it had nearly used up. Every further request was refused before reaching OpenAI, while the other four workflows kept answering.
- **Fresh budget, simultaneous requests:** we set a fresh budget with room for about two and a half requests and released six requests at the same moment. Talon admitted three and refused three before dispatch. Spend stayed under the cap, and the other workflows were unaffected.

The signed records show how:
- Talon admits each request on a conservative pre-request estimate and holds that amount while the request is in flight.
- When the provider answers, Talon settles the actual cost.
- The refusals had seen two settled requests and one still in flight.
- The six "simultaneous" requests reached Talon spread over about 1.5 seconds. That is why three, rather than two, fitted.

<img src="screenshots/checkpoints/cp-04c-admission-after.png" width="760" alt="After the concurrent test: the PDF analyzer flagged near its cap with three refused requests; the other workflows working">

## Policy-constrained provider fallback

The support workflow ran on the local model first, with OpenAI configured as a fallback that Talon may use only when policy allows it.

| Situation | What happened |
|---|---|
| Local model healthy | it answered, slowly on the small CPU host (7–18 s) |
| Local model stopped | the OpenAI fallback answered in about 2 seconds |
| Cloud fallback forbidden for this workflow | the run failed, and no request reached OpenAI |
| Personal data during the outage | refused before either provider |

All 11 fallback executions behaved as expected. The Console flagged the repeated fallbacks.

<img src="screenshots/checkpoints/cp-09-support-fallbacks.png" width="760" alt="The support use case working, flagged for four fallbacks in one hour">

## Operational visibility and investigation

The Operations Console shows every use case's status with a reason and a next step: *Working*, *Blocked*, or *Needs attention*. It flags budget pressure, denial rates and repeated fallbacks.

For any single request, it shows:
- what Talon decided;
- whether the request was dispatched;
- what the provider did;
- the model and the recorded cost;
- a signature it checks when you open the record.

The record separates what Talon proves from what the calling application merely asserted. We traced eight representative requests, allowed, refused and failed, through the Session and Evidence pages, and they agreed with the command-line view.

<img src="screenshots/checkpoints/cp-evidence-record.png" width="760" alt="An evidence record: the outcome, what Talon can prove, and a valid signature">

## What the experiment established

- **Isolation.** A workflow's own budget refused its requests before dispatch, and the other workflows kept working, under sequential and simultaneous load.
- **Central control.** A model restriction in one file reached every workflow after a restart, and the Console distinguished the file on disk from the policy in force.
- **Policy-respecting recovery.** Fallback happened only to an allowed provider, and personal data stayed refused during the outage.
- **Inspectable decisions.** Every model request left a signed, tamper-evident record that the Console and the CLI present consistently.
- **Footprint.** Across 132 workload executions, no workflow failed. Talon used at most 2.6% CPU and 82 MB of memory on a 2-vCPU host.
- **Cost.** The whole acceptance run cost under five US cents of model usage by Talon's estimate.

## Limitations and what remains unverified

- **Personal-data detection is pattern-based and not comprehensive.** In our run, two personal-data test cases were not detected, and about 1% of benign answers were refused as if they contained a name. We are addressing the detection details through our security process. Do not rely on detection alone.
- **Budgets are not an invoice ceiling.** They admit requests on an estimate and settle on provider-reported tokens. Talon's total matched the provider's usage dashboard at its displayed precision (USD 0.05); we have not compared request and token counts.
- **Exact n8n execution correlation is not available.** The n8n model node we used sends no execution id, so linking an n8n execution to Talon's records relies on time windows.
- **Diagnosis from inside n8n is limited.** n8n shows a policy refusal as a generic error; the explanation is in Talon.
- **Adapted test copies, not the published triggers.** Our automated runs used copies of the workflows with webhook triggers. The published entry points (chat behind the n8n login, form and manual triggers, the authenticated PDF upload) have not yet been validated by hand.
- **No usability claim.** We have not measured how quickly an independent operator diagnoses incidents.
- **Small samples.** This was one run on one small host. We make no capacity claim and no general latency claim: in 15 paired requests, Talon's overhead was within the provider's own variance.
- **Scope.** Talon governs the model calls routed through it. A workflow step that calls a provider directly is outside its control.

**How n8n compares.** n8n has controls of its own:
- shared credentials;
- error workflows and execution history;
- a Guardrails node;
- a fallback model on its AI Agent;
- on some plans, its own AI gateway with spend per workflow;
- on Enterprise, policies that block a provider or node type.

We read these in n8n's documentation; we did not exercise them in this run. What we did exercise is what Talon adds across the portfolio: per-workflow budgets enforced before the call, a model policy applied without editing workflows, and one signed record per model decision. The cost is another service to run and expose, one more credential per workflow, and a short restart for company-policy changes.

## Try it with your own workflows

1. Install Talon and set one company policy: [connect an existing application](../../docs/guides/add-talon-to-existing-app.md).
2. Register an AI use case for each workflow and point its n8n credential at Talon: the guide's [n8n section](../../docs/guides/add-talon-to-existing-app.md#n8n).
3. Send a request, then inspect policy, cost and evidence: `talon agents show`, `talon costs`, `talon audit show`, and the [Operations Console](../../docs/guides/operations-console.md).
4. Add the next workflow, or start from the five templates: [n8n workflow templates](../../docs/guides/n8n-templates.md), and the [operator task reference](../../docs/guides/operate-ai-use-cases.md) for operating them as one fleet.

The complete methodology, results, findings and limitations of this run are in [`RESULTS.md`](RESULTS.md), [`FINDINGS.md`](FINDINGS.md) and [`PLAYBOOK.md`](PLAYBOOK.md).

*Talon is open source (Apache-2.0). Evidence is signed and tamper-evident, not immutable. Client-supplied identity is attribution, not authentication. Talon provides supporting controls and evidence; it does not make a deployment compliant.*
