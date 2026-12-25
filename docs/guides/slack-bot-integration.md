# Govern your Slack bot with Talon

**Credential handling:** Load `OPENAI_API_KEY` on the Talon host. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

Route your Slack bot's LLM calls through Talon to refuse requests once an estimate-based spending cap is reached, block PII before it leaves your infrastructure, and get a signed record of every request Talon evaluates — all with a single config change. The same evidence records can serve as supporting evidence in compliance reviews. Allow about 10 minutes.

**Status:** Documented, not tested. No CI job or recorded run drives a Slack bot through Talon; a bot that uses the OpenAI or Anthropic SDK takes the same route as any [existing application](add-talon-to-existing-app.md) (the OpenAI Node SDK path is tested there). Inventory row: [integration inventory](choosing-integration-path.md#integration-inventory).

**Boundary and bypass:** Talon governs only the model requests the bot sends to Talon's URL with its use-case key. Messages the bot reads from or posts to Slack, and any tool or API it calls itself, do not pass through Talon; a bot that keeps a provider key can call the provider directly. Talon does not authenticate Slack users: who asked the bot is not known to Talon unless the bot sends it, and then it is attribution ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).

## Prerequisites

- Talon installed and running with the gateway enabled
- A Slack bot that uses the OpenAI API (or another supported provider)
- Your real provider API key stored in Talon's vault

## Steps

### 1. Install and start Talon with the gateway

```bash
talon serve --host 127.0.0.1 --gateway --gateway-config=talon.config.yaml   # this machine only; set TALON_ADMIN_KEY first (add-talon-to-existing-app.md, "3. Start Talon")
```

Ensure your config includes a `gateway` block and that the bot's agent file carries a key binding (#266).

### 2. Store the real API key in Talon

```bash
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key
```

### 3. Point the Slack bot at the gateway

Most Slack bots use an environment variable or config for the API base URL. Set it to Talon's gateway:

**OpenAI:**

```bash
export OPENAI_BASE_URL=https://talon.example.com/v1/proxy/openai/v1   # the TLS proxy in front of Talon: add-talon-to-existing-app.md, "When the application runs on another machine"
```

If the bot runs on the same host as Talon:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/v1/proxy/openai/v1
```

**Anthropic:**

```bash
export ANTHROPIC_BASE_URL=https://talon.example.com/v1/proxy/anthropic
```

No code changes are required — the bot still uses the same SDK; only the base URL changes.

### 4. Mint the bot's agent key

The Slack bot is one AI use case — one `agent.talon.yaml` with a vault-bound
traffic key (#266). Mint it and configure the bot to send the VALUE as
`Authorization: Bearer <value>` (or `x-api-key` for Anthropic):

```bash
SUPPORT_SLACK_BOT_TALON_KEY="$(openssl rand -hex 24)"
# Save this value securely for the intended caller before leaving the shell.
printf '%s' "$SUPPORT_SLACK_BOT_TALON_KEY" | talon secrets set support-slack-bot-talon-key
```

Talon resolves that key to the agent (and its derived tenant), then uses the
vault-stored provider key when calling the real provider.

### 5. Verify

Trigger the bot in Slack, then:

```bash
talon audit list
```

You should see gateway evidence for the bot's requests.

### 6. Add per-bot limits (optional)

In the bot's agent file, add overrides:

```yaml
# support-slack-bot/agent.talon.yaml
agent:
  name: support-slack-bot
  version: 1.0.0
  key:
    secret_name: "support-slack-bot-talon-key"
policies:
  cost_limits:
    daily: 10.00
  models:
    allowed: ["gpt-5.4-mini"]
  allowed_providers: ["openai"]
  data_classification:
    input_scan: true
    block_on_pii: true
```

Restart Talon after editing the config.

## Summary

| Item        | Value                                                |
|------------|------------------------------------------------------|
| Gateway URL| `http://<talon>:8080/v1/proxy/openai/v1` (trailing `/v1` for correct paths; or anthropic/v1) |
| Auth       | The bot's agent key (agent.talon.yaml + vault binding, #266)  |
| Audit      | `talon audit list`                                   |

---

## You're done

You now have your Slack bot sending its LLM calls through Talon. Talon records each request it evaluates, scans it for PII, and applies the per-bot limits you configured. Slack messages and the bot's other actions are not governed.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Cap cost or restrict models for this bot | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Add Talon to another app (e.g. script or API) | [Add Talon to your existing app](add-talon-to-existing-app.md) |
| Export evidence for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Understand the request lifecycle | [What Talon does to your request](../explanation/what-talon-does-to-your-request.md) |
