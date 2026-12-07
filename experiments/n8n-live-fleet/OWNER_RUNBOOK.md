# Owner runbook (Wave 1)

Each step: action → where → expected result → how to report. Never paste a key or secret into the chat. Commands run in your own terminal on the VM.

## 0. Decisions (reply in chat)

1. **Spending authorization:** "I authorize up to USD <amount> of OpenAI spend for the live fleet experiment" (suggested and requested: USD 5; expected use ≈ USD 0.75, see `EXPERIMENT_PLAN.md`).
2. **Ollama for Phase G (P1):** may Claude's runbook run Ollama as a user process on 127.0.0.1 (a downloaded binary started by you, no system service, no OS package), with `llama3.2:1b` (~1.3 GB)? Yes / no / later.
3. **Owner time:** about 30 minutes for the n8n Cloud imports and manual entry points, and about 45 minutes for the blind incident drills (Phase H), on separate occasions.

## 1. OpenAI (after authorizing)

- In the OpenAI console: create a **dedicated project** (e.g. "talon-live-fleet"), set a project budget/alert at your authorized amount, create a **project key** used only here.
- Expected: a key starting with `sk-`. Do not paste it anywhere except step 2.

## 2. Talon installation

```
bash experiments/n8n-live-fleet/harness/live.sh prepare        # expect: "prepared ... five use cases"
bash experiments/n8n-live-fleet/harness/live.sh set-openai-key # paste the key at the hidden prompt; expect: "stored in Talon's vault"
bash experiments/n8n-live-fleet/harness/live.sh up             # expect: Talon on 127.0.0.1:18490, Console on 127.0.0.1:8787
```

Report: the last line of each, or the error.

## 3. HTTPS front for n8n Cloud

Claude will extend the harness's `up` with the validated Caddy front (same as the earlier lab: `sudo setcap ...` on its Caddy binary, `sudo ufw allow 443/tcp`), forwarding only `/v1/proxy/*`. Instructions follow with the next harness stage.

## 4. Console through an SSH tunnel

From your laptop: `ssh -L 8787:127.0.0.1:8787 <user>@<vm>`; open `http://127.0.0.1:8787/`; the pairing code is in `/tmp/claude-1000/n8n-live/console.log` (`grep 'pairing code'`). Expected: the Overview page, then five use cases under **AI Use Cases** as "Waiting for its first request" before any traffic.

## 5. n8n Cloud (one session, after step 3)

Five fresh OpenAI credentials `Talon · <use case>` (keys from `/tmp/claude-1000/n8n-live/keys.txt`, read in your terminal), the shipped workflows imported from `examples/n8n/catalogue.json` paths (Import from URL at the branch or release ref), published. Then the manual entry points, as in `ORIGINAL_EXPORT_CLOUD_CHECKLIST.md` (chat with its n8n login, the email Manual Trigger, the lead Form Trigger, the PDF webhook with its Header Auth, the support Manual Trigger). Claude records the results from Talon's evidence and the front's log.

## Emergency stop (any time)

```
bash experiments/n8n-live-fleet/harness/live.sh stop
```
then revoke the project key in the OpenAI console. Cleanup at the end: `live.sh cleanup`, `sudo ufw delete allow 443/tcp`, delete the n8n Cloud credentials and workflows.
