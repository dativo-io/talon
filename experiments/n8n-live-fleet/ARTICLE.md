# From Five AI Workflows to One AI Operating Layer: Governing n8n with Talon

*Draft for publication. Every number below comes from one recorded run on 2026-12-07 (`RESULTS.md`). Items marked **[pending]** are being measured and must be filled in or removed before publication.*

Most teams that use n8n for AI do not have one AI workflow. They have several: a chat assistant for employees, an email helper for support, an invoice reader for finance, a lead router for sales, a support bot. Each was built by someone different, uses its own credential and its own model, and nobody can say what the five of them cost today, which one sent what to which provider, or what happens when a provider goes down.

We took five such workflows, the published n8n templates from the Talon repository, and ran them on n8n Cloud through one Talon installation, with **real OpenAI and a real local model (Ollama)**. Then we operated them as a fleet: a runaway workflow, a company-wide model change, a provider outage, personal data, and an operator trying to work out what had happened.

## The setup

- **Five existing business workflows,** unchanged except for one thing: their model credential points at Talon, with a key of their own. Each workflow became a Talon "AI use case" with an owner and a budget.
  - Governed AI Chat Agent (an internal assistant with tools)
  - Secure AI Email Assistant (reply drafts)
  - Governed AI PDF Analyzer (invoice fields)
  - AI Lead Qualification
  - Resilient AI Customer Support (with provider fallback)
- **One company policy,** in one file:
  - personal data is refused before it reaches a provider;
  - tools named `delete_*` are removed from model requests;
  - four premium models are blocked;
  - every use case has a daily and monthly ceiling.
- **Real inference:** OpenAI (`gpt-4o-mini`, `gpt-4o` for support) from a dedicated project, and `llama3.2:1b` on Ollama, on the CPU of a small 2-vCPU host.
- **One operating view:** the Talon Operations Console, read-only, on loopback.

<img src="screenshots/checkpoints/cp-01-use-cases-working.png" width="760" alt="Five AI use cases, one view">

## What happened

**The workflows did their jobs.** Of 322 scored executions, 317 had the expected outcome:
- **290** were model answers that passed their check;
- **27** were refusals or failures that the test deliberately caused, such as a budget refusal or a blocked model.

We count those two groups separately, because a refusal is not a model success. The PDF analyzer extracted 136 of 138 invoice fields exactly. The two misses kept an "Invoice #" prefix.

**A runaway workflow was stopped by its own budget, and only that workflow.** We gave the PDF analyzer a cap with room for two and a half requests and fired six requests at it **at the same moment**. Talon admitted three, refused three **before they reached OpenAI**, and spend stayed under the cap. The other four workflows kept answering throughout.

The signed records show how. Every request is admitted on a conservative estimate, held while it is in flight, and settled at its real cost when the answer arrives. The refusals "saw" two settled requests plus one still in flight.

<img src="screenshots/04c-admission-after-use-cases.png" width="760" alt="One workflow flagged near its cap with three refusals; four others working">

**One policy change, zero workflow edits.** We blocked `gpt-4o`, the support workflow's model, in the company policy file. Before Talon restarted, the Console said so plainly: "file changed since it was loaded". After a **2.07-second** restart, support requests were refused before dispatch and the other four workflows were unaffected. The five workflow files were byte-for-byte unchanged.

<img src="screenshots/checkpoints/cp-06-config-file-changed.png" width="760" alt="The Console shows that the policy file changed but is not active yet">

**Provider reliability without new workflow logic.**
- **Local model healthy:** support was answered locally (7–18 s on that small CPU).
- **Local model stopped:** the policy-allowed fallback, OpenAI, answered in about 2 seconds.
- **Cloud fallback forbidden:** we removed OpenAI from the use case's allowed providers. The run then failed, and **no request reached OpenAI**.
- **Personal data during the outage:** refused before either provider.

**Visibility for the operator.** The Console showed:
- every use case's status (*Working*, *Blocked*, *Needs attention*) with a reason and a next step;
- budget pressure ("daily budget 91% of cap");
- repeated fallbacks;
- for every single request, a signed record of what Talon decided, whether the request was dispatched, and what the provider did.

Each record separates what Talon proves from what the application merely asserted, and its signature is checked when you open it.

<img src="screenshots/checkpoints/cp-04-pdf-analyzer-blocked.png" width="760" alt="A use case page explaining why it is blocked and what to do">

**What it cost.** The entire live run cost **about 4.6 US cents** of model usage by Talon's estimate (USD 0.0456): hundreds of requests, a workload test, a budget test, a policy change, an outage. **[pending: the OpenAI project's own usage figure, see `COST_RECONCILIATION.md`.]**

**Overhead.** In 15 alternating pairs of identical requests, sent directly to OpenAI and through Talon, the difference was within the provider's own variance (paired median +76 ms, standard deviation 455 ms). We do not claim a finer number than that.

## What did not work, and what we found

Transparency is the point of an exercise like this, so here is what failed or fell short.

- **Personal-data detection has gaps in both directions.**
  - *Missed:* Talon's built-in pattern engine misses IBANs and card numbers **written with spaces or dashes**: `DE89 3704 0044 0532 0130 00` went through, while the same number without spaces was refused. On a labelled test set it found 1 of 7 IBAN forms and 1 of 6 card forms.
  - *Over-blocked:* about 1% of perfectly benign answers were refused as containing a person's name, because a Title Case phrase like "Clear Agenda" next to the word "person" looks like a name to the pattern. n8n silently retried until an answer passed, so workflows succeeded but slower, and the provider was paid for every refused answer.

  Both are filed with regression datasets that measure precision and recall, not just one of them.
- **You cannot yet link an n8n execution to Talon's records exactly.** n8n's OpenAI node sends no execution id, so matching an execution to its records is done by use case and time. n8n's own Custom Endpoint model node does send an execution id for exactly this purpose; recording it is on the backlog.
- **n8n shows little of Talon's reasons.** A policy refusal reaches the workflow as "Bad request" or "Forbidden". The explanation is in Talon, not in n8n.
- **Small things in the Console:**
  - tiny amounts are rounded to `$0.00`;
  - a use case reads *Needs attention* after a harmless file rewrite until its next request;
  - the record of a forbidden fallback does not name the candidate it refused.
- **Our own harness had defects:** a miscount, retries misread, a fallback test that never stopped the local model. We fixed them, re-ran, and kept the invalid attempts in the record.

**[pending: incident drills.]** We are measuring how long an operator takes to identify the affected workflow, the cause and the evidence in blind drills: injected budget exhaustion, a disabled use case, an unreachable provider, a stale credential, a stopped gateway and more. The first three rounds did not count, because the answers were revealed too early. The harness now enforces the procedure. Report only the number of valid exercises here.

**[pending: the original entry points.]** The tests drove adapted copies of the workflows through webhooks. The original triggers (the chat page behind the n8n login, manual and form triggers, the authenticated PDF webhook) are being validated by hand.

## n8n alone, or n8n with Talon?

n8n has real controls of its own:
- shared credentials, so one key rotation covers many workflows;
- per-workflow error workflows and execution lists;
- a Guardrails node you can add to a workflow;
- a fallback model on the AI Agent;
- on some Cloud plans, its own AI gateway with spend per workflow;
- on Enterprise, policies that block a provider or node type.

What we did not find in n8n:
- a per-workflow budget enforced before the call, for ordinary workflows;
- a model-level policy that applies to every workflow without editing each one;
- personal-data checks on every model call by default;
- one signed record per model decision across the portfolio.

That is the gap Talon fills. The price is real: another service to run and expose over HTTPS, one more credential per workflow, and a short restart for company-policy changes. The detailed comparison is in `COMPARISON.md`.

## Limitations

- **Personal-data protection is pattern-based and incomplete:** detection gaps and false positives above. Do not rely on it as comprehensive protection.
- **Budgets are not an invoice ceiling.** They admit requests on a pre-request estimate and settle on provider-reported tokens. Amounts are Talon's estimate, not the provider's bill.
- **Small samples:** one run, one operator, a 2-vCPU host, a modest workload. No capacity or production-scale claim, and no latency claim beyond "within noise".
- **Correlation with n8n executions** is by use case and time window, not exact identity.
- **The Console** is read-only, needs a tunnel or a trusted network, and has the rough edges listed above.
- **Scope:** Talon governs only the model calls routed through it. A workflow node that calls a provider directly is not governed.

## Try it

The five workflow templates are in the Talon repository (`examples/n8n-*`), with a catalogue and setup guides.
- **`starter-kit/`:** the minimal set of files to put your own n8n workflows behind Talon.
- **`PLAYBOOK.md`:** this whole experiment, step by step, with a screenshot at every checkpoint.

*Talon is open source (Apache-2.0). Evidence is signed and tamper-evident, not immutable. Client-supplied identity is attribution, not authentication. Talon provides supporting controls and evidence; it does not make a deployment compliant.*
