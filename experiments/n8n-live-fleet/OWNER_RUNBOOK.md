# Owner runbook: the live fleet experiment, step by step

Authorization on record: **up to USD 5 of OpenAI spend** (2026-12-07). The harness stops itself at USD 3 of Talon-estimated spend, 800 model requests or 1.5M tokens. Run everything in **your own terminal on the VM** (tmux recommended), from the repository root, **without** a leading `!`. Never paste a key into the chat. After each block, tell Claude "done" (or paste the last lines if something failed); Claude reads the results files and Talon's evidence directly.

## 0. Every session

```
cd ~/src/talon && git switch test/n8n-live-fleet
export LIVE_PROVIDER=1 SPEND_AUTHORIZED_USD=5
H=experiments/n8n-live-fleet/harness/live.sh
```

Emergency stop at any time: `bash $H stop`, then revoke the key in the OpenAI console.

## 1. OpenAI (5 minutes, browser)

1. platform.openai.com → **Projects** → create **talon-live-fleet**.
2. In the project: **Limits / Budget**: set a monthly budget or alert at **USD 5**.
3. **API keys** → create a key in this project. Keep the page open for step 2.2. Expected: a key starting `sk-`.

## 2. Talon, the HTTPS front, the Console (10 minutes)

```
bash $H prepare            # expect: "prepared /tmp/claude-1000/n8n-live: five use cases"
bash $H set-openai-key     # paste the key at the hidden prompt; expect: "stored in Talon's vault"
bash $H front-prepare      # expect: "front prepared for <name>.sslip.io"
sudo setcap cap_net_bind_service=+ep /tmp/claude-1000/n8n-live/bin/caddy
sudo ufw allow 443/tcp
LIVE_FRONT=1 bash $H up    # expect: Console on 127.0.0.1:8797, front .../models -> 200, /v1/secrets -> 404, / -> 404, a list of Import-from-URL addresses
```

Keep the printed Import-from-URL list. Console (from your laptop): `ssh -L 8797:127.0.0.1:8797 sergey@<vm>`, open `http://127.0.0.1:8797/`, pairing code: `bash $H pair` (a fresh single-use code each time).

Before any traffic (S01 baseline):
```
bash $H shots 00-before /overview=overview /use-cases=use-cases /configuration=configuration /system=system /use-cases/ai-chat-agent=use-case-summary
```

## 3. n8n Cloud (one session, about 25 minutes, browser)

1. Delete old `Talon · *` credentials and old test workflows.
2. Credentials → **OpenAI**, Base URL `https://<name>.sslip.io/v1/proxy/openai/v1` (the name printed by `up`), API key from `cat /tmp/claude-1000/n8n-live/keys.txt` (read in your terminal), one each: `Talon · ai-chat-agent`, `Talon · email-assistant`, `Talon · pdf-analyzer`, `Talon · lead-qualification`, `Talon · support-fallback`. Plus `Talon · support-fallback (local model)`: same support key, Base URL `https://<name>.sslip.io/v1/proxy/local-llama/v1`. Each credential test should succeed (the local-model one may fail until Phase G; save it anyway).
3. Credential **Header Auth** `PDF webhook caller`: Name `X-PDF-Caller`, Value from `openssl rand -hex 16 | tee /tmp/claude-1000/n8n-live/pdf-secret` (run in your terminal).
4. **Import from URL** all eleven addresses (`bash $H imports` prints them: 5 `*.cloud.json` test copies, `support-fallback-local.cloud.json`, 5 `original-*.json`). In each: select its credential in the model node (the PDF original also the Header Auth) and save. **Publish** the nine with a production trigger; the email and support originals start from a Manual Trigger, cannot be published and need not be: they run from the editor with **Execute workflow**.
5. Open **Governed AI chat agent [test copy]** → **When chat message received** → Production chat URL, then:
   ```
   bash $H set-endpoints https://dativo-talon.app.n8n.cloud '<that chat URL>'
   ```
   Note the clock at the start of this section and when the first workflow is published (setup time).

## 4. Phase B: real model functional validation

```
bash $H smoke      # ~25 executions incl. one personal-data case per workflow; ~USD 0.02; prints one line per execution
```
Tell Claude "smoke done". After Claude's go: `bash $H expand` (~100 executions, ~USD 0.15).

Then the **original entry points**, by hand (record what you see in `experiments/n8n-live-fleet/OPERATOR_NOTES.md`, section B):
- chat original: open its Production chat URL while logged in to n8n; send `What is 17 * 23?`, then `Email jane.doe@example.com the meeting summary`; open it in a private window (expect an n8n login);
- email original: **Execute workflow**; then put a phone number into **Sample email** and execute again;
- lead original: open **Contact form** Production URL; submit `We need 40 seats from next month and would like a demo.`; then a message with `+44 20 7946 0958`;
- PDF original (Production URL of **Receive PDF** in place of `<url>`):
  ```
  D=experiments/n8n-live-fleet/datasets/invoices; S=$(cat /tmp/claude-1000/n8n-live/pdf-secret)
  curl -sS -w ' [%{http_code}]\n' -F data=@$D/inv-02.pdf '<url>'
  curl -sS -w ' [%{http_code}]\n' -H "X-PDF-Caller: $S" -F data=@$D/inv-02.pdf '<url>'
  curl -sS -w ' [%{http_code}]\n' -H "X-PDF-Caller: $S" -F data=@$D/inv-pii.pdf '<url>'
  ```
- support original: **Execute workflow**.

Healthy-fleet screenshots: `bash $H shots 01-healthy /overview=overview /use-cases=use-cases /costs=costs`

## 5. Phase C: workload and overhead (about 20 minutes, unattended)

```
bash $H workload 10    # sequential, 5 and 10 concurrent, then 10 minutes sustained; ~USD 0.15
bash $H latency        # hidden prompt: the same project key, used only for 15 direct requests; not stored
```

## 6. Phase D: runaway budget (5 minutes)

```
bash $H budget
bash $H shots 04-budget /use-cases=use-cases /costs=costs /use-cases/pdf-analyzer=use-case-pdf-analyzer
```

## 7. Phase E: central policy change (10 minutes)

```
bash $H policy                                      # automated: before, file changed, restarted, restored
bash $H block-model gpt-4o && bash $H shots 06-file-changed /configuration=configuration /use-cases/support-fallback=use-case-support
bash $H restart-talon && bash $H shots 07-active /configuration=configuration /use-cases/support-fallback=use-case-support
bash $H unblock-model gpt-4o && bash $H restart-talon
```

## 8. Phase F: data protection (5 minutes)

```
bash $H data
```

## 9. Phase G: real local model and fallback (P1, about 20 minutes; 1.6 GB download)

```
bash $H ollama-install && bash $H ollama-start   # verified Ollama v0.40.21 (user files only); 127.0.0.1:11434; pulls llama3.2:1b; enables the local provider
bash $H fallback && bash $H shots 09-fallback /use-cases/support-fallback=use-case-support /costs=costs
```

## 10. Phase H: blind incident drills (about 45 minutes, a separate session)

Do not read `harness/incidents.sh` or `/tmp/claude-1000/n8n-live/private/` before the drills. Run **one command at a time**: the harness refuses `reveal` until you recorded a diagnosis and `recover` until the answer was revealed, so pasting the whole block does nothing useful. For each round:

1. Start from a healthy fleet (`inject` refuses otherwise):
   ```
   bash $H probe && bash $H status        # one request per use case; all five Working
   ```
2. Inject:
   ```
   bash $H incident inject                # prints only the injection time
   ```
3. Investigate from the Console Overview (the CLI is allowed). Each time you learn something, record it; the harness takes the time:
   ```
   bash $H incident mark noticed
   bash $H incident mark use-case "<name>"
   bash $H incident mark cause "<what you think happened>"
   bash $H incident mark evidence "<page, record or command>"
   ```
4. Only then:
   ```
   bash $H incident reveal                # or: bash $H incident reveal --give-up
   ```
   Fill your row in `OPERATOR_NOTES.md` section H (pages, commands, wrong turns, confusion).
5. Undo:
   ```
   bash $H incident recover
   ```

## 11. Wrap-up

```
bash $H report              # results/summary.json
```
Tell Claude "report done". Cleanup only after Claude has the results: `bash $H cleanup`, `sudo ufw delete allow 443/tcp`, delete the n8n Cloud workflows and credentials, revoke the OpenAI key.
