# How to run a first-line support agent with Talon

**Credential handling:** Load `SUPPORT_INCOMING_WEBHOOK` for the notification example. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

Run a first-line support agent that summarizes tickets and suggests replies, with PII and cost controls. You can implement it as a **native Talon agent** (webhook or cron trigger) or by pointing an **existing support bot** at the LLM API gateway.

---

## Option A: Native Talon agent

Use a Talon agent with a webhook trigger (e.g. from Zendesk, Freshdesk) or a cron job. Policy enforces cost limits and PII handling; every run is recorded as evidence.

### 1. Policy snippet

In `agent.talon.yaml`:

```yaml
agent:
  name: "support-agent"
  description: "First-line support: summarize tickets and suggest replies"

policies:
  cost_limits:
    daily: 20.00
    monthly: 400.00

# PII: block or redact before LLM sees it via the policies.data_classification
# booleans (block_on_pii → block; input_scan + redact_input → redact); the
# org-wide baseline is gateway.organization_policy.defaults.pii_action
```

Optional: enable plan review for high-risk suggestions (`compliance.human_oversight: "on-demand"`). See [Policy cookbook](policy-cookbook.md) and [Agent planning](../AGENT_PLANNING.md).

### 2. Trigger

**Webhook:** declare the webhook with the vault secret its sender must present (#479). In `.talon.yaml`:

```yaml
triggers:
  webhooks:
    - name: support-incoming
      source: zendesk
      secret_name: support-incoming-webhook
      prompt_template: "Summarize this ticket and suggest a reply: {{.payload.description}}"
```

Mint the secret, then configure the ticketing system to POST to `/v1/triggers/support-incoming` with that value as a bearer token — in Zendesk, a webhook with "Bearer token" authentication; in Freshdesk, a trigger-webhook action with a custom `Authorization: Bearer <value>` header:

```bash
SUPPORT_INCOMING_WEBHOOK="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$SUPPORT_INCOMING_WEBHOOK" | talon secrets set support-incoming-webhook
```

Requests without the secret (including ones carrying an agent key or the admin key) are answered `401 unauthorized` and start no run. Webhooks are native-only execution: run this agent with `talon serve` (no `--gateway`); a gateway serve refuses to start while an agent declares triggers, because trigger runs bypass `gateway.organization_policy`.

**Cron:** Run on a schedule, e.g. poll a queue and run `talon run "Process next support ticket..."` from a script.

### 3. Serve and run

```bash
talon serve --host 127.0.0.1 --port 8080   # this machine only; set TALON_ADMIN_KEY first (add-talon-to-existing-app.md, "3. Start Talon")
# the ticketing system reaches /v1/triggers/ through a TLS-terminating proxy, as in that guide's "When the application runs on another machine"
```

Evidence is stored per run. Use `talon audit list` or `GET /v1/evidence` filtered by `agent_id` or time to answer "what did the support agent see on date X?"

---

## Option B: Existing support bot → gateway

If you already have a Python/Node/etc. bot that calls the OpenAI (or other) API:

1. **Create an agent file** for the support bot (e.g. `support-bot.talon.yaml`) with `policies.cost_limits.daily` and `data_classification.block_on_pii` (or `input_scan` + `redact_input`), bound to a vault key via `agent.key.secret_name`.
2. **Point the bot** at the Talon gateway base URL and use the agent key instead of the real provider key. Same pattern as [How to add compliance to your Slack bot](slack-bot-integration.md).
3. Ticket content (often containing PII) is scanned by Talon; policy can block or redact before the request reaches the LLM.

Evidence is recorded per request; costs appear in `GET /v1/costs` for the tenant. Filter evidence by agent name to see support-bot usage.

---

## Evidence and “what did the agent see?”

- **Native:** `talon audit list`, `talon audit show <evidence-id>`, or API `GET /v1/evidence` with optional filters. Evidence includes correlation_id, tenant_id, agent_id, timestamp, policy decision, cost.
- **Gateway:** Same evidence store; gateway requests are recorded with the agent identity. Use tenant and date (and agent if exposed in evidence) to scope exports for auditors. See [How to export evidence for auditors](compliance-export-runbook.md).

---

## You're done

You now have a first-line support agent (native or via gateway) with PII and cost controls. Talon is recording every run and applying your policy.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Route another bot through the gateway | [Add Talon to your existing app](add-talon-to-existing-app.md), [Slack bot](slack-bot-integration.md) |
| Export evidence for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Add plan review for high-risk suggestions | [Agent planning](../AGENT_PLANNING.md), [Policy cookbook](policy-cookbook.md) |
| Cap cost for this agent | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
