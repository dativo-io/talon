# Playbook: run the live n8n AI fleet experiment yourself

This guide takes you from an empty Linux host to a governed fleet of five n8n AI workflows. Real OpenAI traffic and a real local model run through one Talon installation, and you watch and operate the fleet in the Talon Operations Console. Every step names the command, what you should see, and a screenshot of the Console at that point (taken during our run, `RESULTS.md`).

You run everything yourself, in your own terminal. Nothing here needs a second tool or service beyond those listed in *Before you start*.

| | |
|---|---|
| **Time** | about 3½ hours of active work over one or two sessions (plus 45 minutes for the incident drills) |
| **Cost** | our acceptance run: about **USD 0.046** of OpenAI usage by Talon's estimate. The harness stops at USD 3, or your authorization if lower (best-effort thresholds, not an invoice ceiling) |
| **Result** | `results/*.jsonl` (one line per execution), `results/SUMMARY.md` (generated tables) and Console screenshots in `screenshots/` |

## Contents

1. [Before you start](#before-you-start)
2. [Every session](#every-session)
3. [Step 1: an OpenAI project for the experiment](#step-1-an-openai-project-for-the-experiment)
4. [Step 2: install Talon and prepare the fleet](#step-2-install-talon-and-prepare-the-fleet)
5. [Step 3: start Talon behind HTTPS](#step-3-start-talon-behind-https)
6. [Step 4: open the Operations Console](#step-4-open-the-operations-console)
7. [Step 5: set up n8n Cloud](#step-5-set-up-n8n-cloud)
8. [Step 6: functional run with a real model](#step-6-functional-run-with-a-real-model)
9. [Step 7: workload and overhead](#step-7-workload-and-overhead)
10. [Step 8: a runaway workflow against its budget](#step-8-a-runaway-workflow-against-its-budget)
11. [Step 9: change company policy centrally](#step-9-change-company-policy-centrally)
12. [Step 10: personal data](#step-10-personal-data)
13. [Step 11: local model with cloud fallback](#step-11-local-model-with-cloud-fallback)
14. [Step 12: blind incident drills](#step-12-blind-incident-drills)
15. [Step 13: results and cleanup](#step-13-results-and-cleanup)
16. [Troubleshooting](#troubleshooting)

## Before you start

**Host.** Linux x86_64 with a public IPv4 address (we used Ubuntu 24.04, 2 vCPU, 8 GB RAM; about 6 GB free disk for the local model). n8n Cloud must reach the host on port 443.

**Tools on the host:** `bash`, `git`, `curl`, `tar`, `jq`, `sha256sum`, `python3` (3.10+), `openssl`, `zstd`; Node.js 18+ for the screenshots. Install Playwright once:

```
(cd tests/browser && npm ci && npx playwright install chromium)
```

**Accounts:** an n8n Cloud workspace (we used n8n 3.5.3) and an OpenAI account where you can create a project.

**This repository** cloned with its tags (`git fetch --tags`), because the harness reads the released price catalogue from tag `v1.18.0`.

**`sudo`, twice:** to let the HTTPS front (Caddy) bind port 443 and to open that port in the firewall. Nothing else needs root.

### Safety rules

- **Only the model route is public.** Talon and the Console listen on `127.0.0.1`. The HTTPS front forwards only `/v1/proxy/*`, plus the import files under an unguessable path while you set up n8n. Everything else answers 404.
- **Keys never leave your terminal.** The OpenAI key is read at a hidden prompt straight into Talon's vault. The five use-case keys are in `~/talon-n8n-live/keys.txt` (mode 600) and belong only in n8n credentials. Never paste a key into a chat, ticket or note.
- **Spending is gated, best effort.** Paid commands refuse to run unless `LIVE_PROVIDER=1` and `SPEND_AUTHORIZED_USD` (at most 5) are set. Before **every** paid execution, the driver checks Talon's own month-to-date accounting (spend, provider-reported tokens, request records) plus a ledger of the direct baseline requests that bypass Talon. It holds a reserve for executions already in flight, and stops at USD 3 (or your authorization, if lower), 800 requests or 1.5M tokens. If the accounting is unavailable or incomplete, it stops. These are **experiment stop thresholds, not an invoice ceiling**: requests in flight finish, and amounts are Talon's estimate. Set a USD 5 budget alert on the OpenAI project as the backstop.
- **Synthetic data only.** Every input is in `datasets/`. No email is sent and no record is created anywhere.
- **Emergency stop:** `bash $H stop` stops Talon, the Console, the front, the background traffic and Ollama, so this installation dispatches no further model request. Then: revoke the key in the OpenAI console, unpublish the workflows in n8n (their public webhooks still start executions, which now fail) and delete the `Talon · *` credentials.

## Every session

Use `tmux` (or `screen`): a dropped SSH connection otherwise kills a running stage and your environment variables.

```
cd <your clone of this repository>
export LIVE_PROVIDER=1 SPEND_AUTHORIZED_USD=5
H=experiments/n8n-live-fleet/harness/live.sh
```

Everything lives in `~/talon-n8n-live`, created owner-only with a marker file. Commands that start, stop or delete anything work only in a directory carrying that marker, so `cleanup` cannot remove anything else. To use another place, `export LIVE_DIR=/path/to/something-n8n-live`. A directory created by an earlier version of this harness is accepted after `bash $H adopt`.

## Step 1: an OpenAI project for the experiment

*Browser, 5 minutes.*

1. platform.openai.com → **Projects** → create a project, for example `talon-live-fleet`.
2. In the project, **Limits**: set a budget or alert at USD 5.
3. **API keys** → create a key in this project. Keep the page open for the next step.

## Step 2: install Talon and prepare the fleet

*No paid request.*

```
bash $H install-talon     # downloads the published v1.18.0, verifies checksums, version and commit
bash $H prepare           # five use cases with owners and budgets, the company policy, the n8n import files
bash $H set-openai-key    # paste the key at the hidden prompt
```

**Checkpoint:**

```
verified Talon v1.18.0 in /home/<you>/talon-n8n-live/bin/talon (sha256 afb046b4…)
prepared /home/<you>/talon-n8n-live: five use cases (keys in …/keys.txt, mode 600); next: live.sh set-openai-key
stored in Talon's vault as openai-api-key (never printed, never written elsewhere)
```

What `prepare` set up:

| AI use case | Owner | n8n workflow | Model | Budget |
|---|---|---|---|---|
| `ai-chat-agent` | internal-it | Governed AI Chat Agent | gpt-4o-mini | USD 1/day, 5/month |
| `email-assistant` | customer-support | Secure AI Email Assistant | gpt-4o-mini | USD 1/day, 5/month |
| `pdf-analyzer` | finance | Governed AI PDF Analyzer | gpt-4o-mini | USD 1/day, 5/month (lowered in step 8) |
| `lead-qualification` | sales-operations | AI Lead Qualification | gpt-4o-mini | USD 1/day, 5/month |
| `support-fallback` | customer-support | Resilient AI Customer Support | gpt-4o (local model in step 11) | USD 1/day, 5/month |

The company policy (`config/talon.config.template.yaml`) blocks personal data in prompts, forbids tools named `delete_*`, blocks four premium models and caps every use case at USD 2/day and 10/month.

## Step 3: start Talon behind HTTPS

```
bash $H front-prepare                                          # downloads and verifies Caddy 2.11.9
sudo setcap cap_net_bind_service=+ep ~/talon-n8n-live/bin/caddy
sudo ufw allow 443/tcp                                         # or your firewall's equivalent
LIVE_FRONT=1 bash $H up
```

The public name is your IP address with dashes, under sslip.io (for example `203-0-113-7.sslip.io`). Caddy gets a Let's Encrypt certificate for it. Set `LIVE_NAME` to use your own DNS name instead.

**Checkpoint:** the model route answers and nothing else does:

```
front: https://<name>.sslip.io/v1/proxy/openai/v1/models -> 200; /v1/secrets -> 404; / -> 404
Import from URL (n8n Cloud), one per line:
  https://<name>.sslip.io/import-<token>/ai-chat-agent.cloud.json
  … eleven addresses in all
Talon on 127.0.0.1:18490; Console on 127.0.0.1:8797. From your laptop: ssh -L 8797:127.0.0.1:8797 <user>@<this host> …
```

`bash $H imports` prints the import addresses again.

## Step 4: open the Operations Console

From your laptop:

```
ssh -N -L 8797:127.0.0.1:8797 <user>@<host>
```

Open `http://127.0.0.1:8797/`. On the host, `bash $H pair` prints a pairing code; codes are single use and valid for 10 minutes. Then record the baseline:

```
bash $H shots 00-before /overview=overview /use-cases=use-cases /configuration=configuration /system=system /use-cases/ai-chat-agent=use-case-summary
```

**Checkpoint:** five use cases, all *Waiting for its first request* (AI Use Cases), and every runtime OK (System):

<img src="screenshots/checkpoints/cp-00-use-cases-waiting.png" width="760" alt="AI Use Cases: five use cases waiting for their first request">

<img src="screenshots/checkpoints/cp-00-system-readiness.png" width="760" alt="System: operational readiness, every dimension OK">

## Step 5: set up n8n Cloud

*Browser, about 25 minutes.*

1. **Credentials → Create → OpenAI**, one per use case. Base URL: `https://<name>.sslip.io/v1/proxy/openai/v1`. API key: that use case's key from `cat ~/talon-n8n-live/keys.txt`, read in your terminal. Name them `Talon · ai-chat-agent`, `Talon · email-assistant`, `Talon · pdf-analyzer`, `Talon · lead-qualification` and `Talon · support-fallback`.
2. One more: `Talon · support-fallback (local model)`, using the support key and Base URL `https://<name>.sslip.io/v1/proxy/local-llama/v1`. Its test answers "Bad request" until step 11, which is expected; save it anyway.
3. **Credentials → Header Auth** `PDF webhook caller`: Name `X-PDF-Caller`, Value from `bash $H pdf-secret`, which writes an owner-only secret; read it with `cat ~/talon-n8n-live/pdf-secret`.
4. **Workflows → Import from URL**: each of the eleven addresses. These are five test copies (`*.cloud.json`), the local-model variant of support (`support-fallback-local.cloud.json`) and the five shipped originals (`original-*.json`). In each, select its credential in the model node (the PDF workflows also need the Header Auth), then save.
5. **Publish** the nine workflows with a production trigger. The email and support originals start from a Manual Trigger: they cannot be published and do not need to be. You run them from the editor.
6. Open **Governed AI chat agent [test copy]** → **When chat message received** → copy the Production chat URL, then:
   ```
   bash $H set-endpoints https://<your-workspace>.app.n8n.cloud '<that chat URL>'
   ```
   This also ends the setup exposure: the import files are removed, and the temporary import route answers 404.

**Checkpoint:** each Talon credential test reports success (except the local-model one), and the imported workflows look like the shipped ones:

| | |
|---|---|
| <img src="../../docs/assets/n8n-templates/n8n-1-ai-chat-agent.png" width="380" alt="AI chat agent workflow"> | <img src="../../docs/assets/n8n-templates/n8n-2-email-assistant.png" width="380" alt="Email assistant workflow"> |
| <img src="../../docs/assets/n8n-templates/n8n-4-pdf-analyzer.png" width="380" alt="PDF analyzer workflow"> | <img src="../../docs/assets/n8n-templates/n8n-3-lead-qualification.png" width="380" alt="Lead qualification workflow"> |
| <img src="../../docs/assets/n8n-templates/n8n-5-support-fallback.png" width="380" alt="Support with fallback workflow"> | |

## Step 6: functional run with a real model

```
bash $H smoke     # 3 executions per workflow plus one personal-data case each; about USD 0.002
```

Each execution prints one line: use case, test case, the workflow's HTTP status, duration, the number of model requests Talon recorded, and the verdict.

```
ai-chat-agent      chat-01          http=200 2.1s req=2 PASS
pdf-analyzer       inv-pii          http=422 0.4s req=1 PASS     ← personal data refused before the model, as expected
```

**PASS** means the expected outcome happened: a correct answer checked against `datasets/`, or the expected refusal. **PARTIAL** (some PDF fields wrong), **MISMATCH** (lead urgency wrong) and **REVIEW** (a draft the automatic checks cannot judge) need a human look. When smoke is all PASS:

```
bash $H expand    # 20 executions per workflow; about USD 0.016
```

Then try the **original entry points** by hand. The adapted copies the harness drives do not prove the shipped triggers: the n8n login on the chat page, the Manual Triggers, the Form Trigger, and the PDF header auth. For each check in `OPERATOR_NOTES.md` section B:
- read the execution id and time from n8n (Workflow → **Executions**);
- run `bash $H evidence-near <use case> <HH:MM:SS>` to list Talon's records around that time.

That is a time-window match, so the records are candidates, not proof of identity: n8n's OpenAI node sends Talon no execution id.


- **Chat original:** open its Production chat URL while logged in to n8n. Send `What is 17 * 23?`, then `Email jane.doe@example.com the meeting summary` (expect a refusal). Then open the URL in a private window (expect the n8n login).
- **Email original:** **Execute workflow**. Then put a phone number into **Sample email** and execute again (expect a refusal).
- **Lead original:** open the **Contact form** Production URL and submit `We need 40 seats from next month and would like a demo.` Then submit a message containing `+44 20 7946 0958`.
- **PDF original:** with the Production URL of **Receive PDF** in place of `<url>`:
  ```
  D=experiments/n8n-live-fleet/datasets/invoices; S=$(cat ~/talon-n8n-live/pdf-secret)
  curl -sS -w ' [%{http_code}]\n' -F data=@$D/inv-02.pdf '<url>'                       # no header: refused by n8n
  curl -sS -w ' [%{http_code}]\n' -H "X-PDF-Caller: $S" -F data=@$D/inv-02.pdf '<url>'  # extracted fields
  curl -sS -w ' [%{http_code}]\n' -H "X-PDF-Caller: $S" -F data=@$D/inv-pii.pdf '<url>' # personal data: refused
  ```
- **Support original:** **Execute workflow**.

```
bash $H shots 01-healthy /overview=overview /use-cases=use-cases /costs=costs
```

**Checkpoint:** all five *Working*, nothing flagged, spend per use case visible:

<img src="screenshots/checkpoints/cp-01-use-cases-working.png" width="760" alt="AI Use Cases: all five working">

<img src="screenshots/checkpoints/cp-01-overview-healthy.png" width="760" alt="Overview: operational, no finding, requests and spend today">

## Step 7: workload and overhead

*About 20 minutes, unattended.*

```
bash $H workload 10    # sequential, 5 and 10 concurrent, then 10 minutes sustained; about USD 0.02
bash $H latency        # hidden prompt: the same project key, used only for 15 direct requests and not stored
```

`latency` alternates identical requests sent directly to OpenAI and through Talon, so you can see Talon's overhead next to the provider's own variance. `results/workload-resources.json` records Talon's CPU and memory during the workload.

## Step 8: a runaway workflow against its budget

```
bash $H budget
```

The stage lowers `pdf-analyzer`'s daily budget to what it has already spent plus about 2½ requests' worth of **settled** cost. Talon admits a request only if the spend so far plus its **admission estimate** fits under the cap. The estimate is a fixed 500-in/500-out token guess: USD 0.000375 for gpt-4o-mini, about 3½ times a real PDF request. So this cap admits nothing. The stage then:
1. sends 6 executions in a row, then 4 at once;
2. sends one execution of each other workflow while pdf-analyzer is still blocked;
3. raises the budget again and checks that the next request is admitted.

It photographs the Console while the budget is exhausted and after recovery (`screenshots/04-budget-exhausted-*`, `05-budget-recovered-*`, produced by your run).

**What to expect:** every pdf-analyzer request is **refused before it reaches OpenAI** (`POLICY_DENIED_COST`; the PDF workflow answers its caller with HTTP 422), and the other four keep answering. In our run all 10 were refused. Two signed *budget-threshold* alert records appear too; they are not requests.

**Checkpoint:** pdf-analyzer *Blocked*, "daily budget exhausted", with the others *Working*. The use case's page says why and what to do. Costs counts the refused requests (10 in our run: one per execution, because n8n does not retry them):

<img src="screenshots/checkpoints/cp-04-use-cases-budget-blocked.png" width="760" alt="AI Use Cases: pdf-analyzer blocked, daily budget exhausted; the other four working">

<img src="screenshots/checkpoints/cp-04-pdf-analyzer-blocked.png" width="760" alt="pdf-analyzer: status Blocked, next step, most urgent finding Critical">

<img src="screenshots/checkpoints/cp-04-costs-cap-denials.png" width="760" alt="Costs: 10 gateway requests denied by a spending cap; spend by use case">

(These three views were captured after the stage, with the cap lowered to USD 0.000001 to hold the blocked state; that is why the cap reads `$0.0000`. The stage now takes its own screenshots at the right moment.)

### Step 8b: concurrent requests against a fresh cap

```
bash $H budget-admission
```

This is the sharper test: a **fresh** cap with room for 2½ admission estimates, nothing exhausted beforehand, and **6 pdf-analyzer requests released at the same moment**, while each other workflow runs once.

- **Records:** for every request, Talon's admission estimate, the settled cost, and, for each refusal, the spend the decision saw (`results/budget-admission.json`).
- **Screenshots:** the Console during, after, a refusal's spending-cap decision, and after recovery (`04c-admission-*`).

**What to expect:** some requests admitted and the rest refused before dispatch, the workflow answers matching Talon's records, spend staying under the cap, and the other four answering.

**Our run:** 3 admitted and 3 refused. Spend went from USD 0.006232 to 0.006554 against the 0.007169 cap. Each refusal saw USD 0.0068227: two requests already settled at their real cost, plus one in-flight request held at the full estimate. That is the in-flight reservation at work.

## Step 9: change company policy centrally

```
bash $H policy
```

The stage records each use case's effective policy and sends one execution per workflow in four states:
1. **Before.**
2. **File changed, not active:** `talon.config.yaml` now blocks `gpt-4o`, the model support uses, but Talon has not restarted.
3. **Activated:** Talon restarted; the restart time is measured.
4. **Restored.**

It also takes the checksums of the workflow files before and after, to show that no workflow had to change.

**What to expect:** in state 2 everything still answers under the policy Talon loaded, and the Console says the file changed. In state 3 support is **refused before dispatch** (`POLICY_DENIED_ROUTING`) while the other four answer. In state 4 everything answers again.

**Checkpoint:** the Console distinguishes the file on disk from the policy that is active:

<img src="screenshots/checkpoints/cp-06-config-file-changed.png" width="760" alt="Configuration: gateway config file changed since it was loaded">

<img src="screenshots/checkpoints/cp-07-config-active.png" width="760" alt="Configuration: current file is loaded after the restart">

<img src="screenshots/checkpoints/cp-07-support-newest-request-old-policy.png" width="760" alt="support-fallback: needs attention, its newest request was evaluated under another policy">

The last image shows the right reading right after an activation: support's newest request predates the new policy. It returns to *Working* with its next request. (The installation directory in the Configuration screenshots is masked.)

## Step 10: personal data

```
bash $H data
```

Personal-data cases in chat, email, lead and support inputs, a PDF containing personal data, and one benign control.

**What to expect:** detected personal data is refused before it reaches OpenAI. Detection is pattern-based: our run's results, including two additional coverage cases handled privately, are in `RESULTS.md` and `FINDINGS.md` (F5, F7).

## Step 11: local model with cloud fallback

*About 20 minutes; downloads about 1.6 GB (Ollama) plus 1.3 GB (the model).*

```
bash $H ollama-install && bash $H ollama-start    # verified Ollama v0.40.21 on 127.0.0.1:11434, model llama3.2:1b, local provider enabled
bash $H fallback
```

Now support's credential `Talon · support-fallback (local model)` tests successfully. The stage runs the local-model variant of support through five situations:

| Situation | What to expect |
|---|---|
| Local model healthy | answered by `local-llama/llama3.2:1b` (slow on CPU: 7–18 s) |
| Local model stopped (port verified closed) | answered by the policy-allowed fallback `openai/gpt-4o-mini` in about 2 s. Personal data refused before either provider |
| Cloud fallback forbidden for this use case | the execution fails, and **no request reaches OpenAI** |
| Cloud fallback allowed again | answered by OpenAI |
| Local model back | answered locally again |

**Checkpoint:** support *Working* and flagged for repeated fallbacks, with the fallbacks counted:

<img src="screenshots/checkpoints/cp-09-support-fallbacks.png" width="760" alt="support-fallback: working; attention flagged, 4 fallbacks in 1h">

## Step 12: blind incident drills

*About 45 minutes. Best with two people: one runs `inject` and `recover`, the other investigates from the Console.*

Seven incidents are injected one at a time, in random order, while background traffic keeps the fleet busy. The operator finds out what happened from the Console (and the CLI, if needed) without knowing the answer. **Do not read `harness/incidents.sh` or `~/talon-n8n-live/private/` beforehand.**

The harness enforces the order:
- `inject` refuses unless all five use cases are *Working*.
- `reveal` refuses until a diagnosis is recorded in the operator's own words (placeholders are rejected), and opens only 5 minutes after injection. The traffic reaches each use case about every five minutes.
- `recover` refuses until the answer has been revealed.

Run each command on its own. For each round:

**1. Start from a healthy fleet.**
```
bash $H probe && bash $H status
```
`probe` sends one request per use case. All five should read *Working*.

**2. Inject.**
```
bash $H incident inject
```
It prints only the injection time.

**3. Investigate.** Start at the Console Overview. Each time you learn something, record it. The harness notes the time since injection, so you don't need a clock. Write your own words in place of the angle brackets:
```
bash $H incident mark noticed
bash $H incident mark use-case "<which use case>"
bash $H incident mark cause "<what you think happened>"
bash $H incident mark evidence "<the page, record or command that shows it>"
bash $H incident mark wrong "<a diagnosis you later found wrong>"      # as often as it happens
bash $H incident mark action "<the corrective action you would take>"
bash $H incident mark pages <number of Console pages you visited>
bash $H incident mark commands "<CLI commands you used>"
```

**4. Reveal**, at least 5 minutes after injecting:
```
bash $H incident reveal          # or, if you cannot find it: bash $H incident reveal --give-up
```
Fill your row in `OPERATOR_NOTES.md`, section H: pages visited, commands used, wrong turns, anything confusing.

**5. Recover and verify.**
```
bash $H incident recover
bash $H probe && bash $H incident verify      # all five Working: recorded as verified recovery
```

**Repeat a spent scenario** (optional) if a round was invalidated. It is shuffled into the remaining queue, so you cannot tell which round repeats, and it is reported as a repeat:
```
bash $H incident requeue I4
```

**When the queue is empty:**
```
bash $H incident report
```
This publishes `results/INCIDENTS.md` and `results/incident-drills.json`: per round the answer, whether it counts, the times to identify the use case, cause and evidence, pages, commands, wrong diagnoses, corrective action and verified recovery. Until then, the answer key and your marks stay in `~/talon-n8n-live/private/`.

## Step 13: results and cleanup

```
bash $H report
```

`report` makes no request. It re-applies the scoring rules to everything recorded, classifies every Talon record by type and outcome from Talon's own index, and writes `results/summary.json` and `results/SUMMARY.md`. Per stage that covers executions, verdicts, requests (dispatched, refused before dispatch, refused after inference, failed), other records, tokens and latency, plus the overhead and spend per use case. Compare it with our run in `RESULTS.md`.

**Trace requests in the Console.** Open a few records and check that the Console and the CLI agree:
- Evidence ids: `talon audit list --agent <use case>`, run in `~/talon-n8n-live/install`.
- Pages: `/evidence/<id>` (decision, dispatch, provider outcome, model, cost, signature check, breadcrumbs) and `/sessions/<session id>` (tokens, tools filtered, timeline).
- CLI: `talon audit show <id>`, `talon audit verify <id>`.

Our matrix of eight representative records is in `CONSOLE_MATRIX.md`.

**Spend against the invoice:** fill in the OpenAI side of `COST_RECONCILIATION.md` from the project's usage page.

Compare Talon's estimate with the OpenAI project's usage page; the estimate is Talon's, not the invoice.

When you have what you need:

```
bash $H cleanup                  # stops everything (Talon, Console, front, traffic, Ollama) and deletes ~/talon-n8n-live
sudo ufw delete allow 443/tcp
```

In n8n Cloud, delete the imported workflows and the `Talon · *` credentials. In OpenAI, revoke the experiment key.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `refused: set LIVE_PROVIDER=1 …` or `… SPEND_AUTHORIZED_USD must be set` | A new shell lost the variables. Repeat [Every session](#every-session). |
| `bash: shots: Permission denied` | `$H` is empty in this shell. Repeat [Every session](#every-session). |
| Console unreachable from the laptop | The tunnel must forward port **8797**: `ssh -N -L 8797:127.0.0.1:8797 <user>@<host>`. If 8797 is taken on the host, `export UI_LISTEN=127.0.0.1:<port>` and run `bash $H console-start`. |
| `pairing_code_not_issued` in the browser | Codes are single use and expire after 10 minutes. Run `bash $H pair` for a fresh one. |
| n8n: the local-model credential says "Bad request" | Expected until step 11: the local provider is disabled until Ollama runs (finding F2: n8n shows no reason; Talon's log has it). |
| n8n: "doesn't have trigger node and therefore can't be published" | The email and support originals start from a Manual Trigger. Run them with **Execute workflow** instead. |
| A stage stops with `HARD STOP` | A stop threshold (USD 3 or your authorization, 800 requests, 1.5M tokens, including in-flight reserves) is reached, or Talon's accounting could not be read. Read `bash $H status`. |
| `refused: … not an experiment directory created by this harness` | The directory has no marker. If it is a directory from an earlier version of this harness: `bash $H adopt`. Otherwise choose another `LIVE_DIR`. |
| `Ollama archive does not match its published sha256` | The download was corrupted and has been deleted. Run `ollama-install` again. |
| `incident inject` refuses: not Working | A use case still shows an earlier event. Run `bash $H probe`, then inject again. |
| A use case reads *Needs attention* right after you changed its file or enabled it | Its newest request predates the change. The next request clears it (finding F12). |
| The SSH session dropped during a stage | Re-attach to tmux. If the stage died, run it again: results are appended, not replaced. |

Every command: `bash $H` with no argument prints the list.

**Harness self-tests** (no network, no provider): `python3 -m unittest experiments/n8n-live-fleet/harness/tests/test_driver_gate.py` and `bash experiments/n8n-live-fleet/harness/tests/test_live_safety.sh`.
