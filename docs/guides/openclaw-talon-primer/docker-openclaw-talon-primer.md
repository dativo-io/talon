# Docker primer: OpenClaw + Talon (OpenAI only)

**Credential handling:** Set `OPENAI_API_KEY` in the local `.env` as shown below; keep the file out of version control. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](../add-talon-to-existing-app.md).

Straightforward setup: **only your OpenAI API key** is used. Talon runs as a gateway in front of OpenAI. OpenClaw sends every chat request to Talon; Talon checks policy, then forwards to OpenAI and records evidence.

## What this primer does

- **One key**: You set `OPENAI_API_KEY` in `.env`. Talon stores it and uses it when forwarding. OpenClaw never sees or stores the real key.
- **One provider**: OpenAI only. No Anthropic or Ollama in this primer.
- **Governance**: Every request from OpenClaw goes through Talon. Talon resolves the agent from the presented key, scans for PII, enforces cost and model limits, then forwards to OpenAI and writes an audit record.

## What OpenClaw must send (and what you configure)

OpenClaw talks to an “OpenAI-compatible” endpoint. To use Talon as that endpoint, you must configure OpenClaw so that **all** chat requests go to Talon, and Talon can resolve the agent identity.

| What OpenClaw sends | What you set in OpenClaw |
|--------------------|---------------------------|
| **Base URL** (where requests go) | Set the **OpenAI provider base URL** to the Talon gateway URL **with trailing `/v1`**: `http://127.0.0.1:8080/v1/proxy/openai/v1`. So every request goes to Talon; the `/v1` ensures paths like `chat/completions` become `.../v1/chat/completions` (required by OpenAI). |
| **API key** (in `Authorization: Bearer ...`) | Set the **OpenAI provider API key** to the primer agent's **Talon agent key** — the value minted into the vault secret referenced by `agent.key.secret_name` in this primer's `agent.talon.yaml` (`gateway-primer-talon-key` vault entry; generate a random value, retain it in the intended secret manager and supply it via stdin). Do **not** put your real OpenAI key here. Talon resolves the agent by this key; it then adds the real OpenAI key when forwarding. |

**Two different keys (do not confuse):**

- **TALON_SECRETS_KEY** (Docker: in `.env` as `TALON_SECRETS_KEY`) — Used by Talon to encrypt/decrypt the vault where the real OpenAI key is stored. If it changes, Talon cannot decrypt the secret and you get "cipher: message authentication failed". Never put this in OpenClaw.
- **Agent key** (the value in the `gateway-primer-talon-key` vault secret, and in OpenClaw's `apiKey`) — The workload identity OpenClaw presents; it resolves to exactly one agent and its tenant. Not used for encryption. The vault value and OpenClaw's `openclaw.json` must match. Rotate with the stdin-based `talon secrets set gateway-primer-talon-key` procedure + restart — one active key per agent, never two.

Important:

- If the base URL is wrong, OpenClaw will call OpenAI directly and Talon will not see or govern the traffic.
- If the API key in OpenClaw is your real OpenAI key, Talon rejects it as an unknown agent key (401). Use **only** the minted agent key in OpenClaw.

## Prerequisites

- Docker and Docker Compose
- Talon repo clone (image is built from repo root)
- Your **real** OpenAI API key (only for `.env`; never put it in OpenClaw)

> **Tip — non-Docker alternative:** If you prefer a local binary over Docker, run `talon init` (wizard, then choose OpenClaw) or `talon init --pack openclaw` to generate a gateway-ready project, then follow the [local integration guide](../openclaw-integration.md).

## Quick start

### 1. Set your OpenAI key

```bash
cd docs/guides/openclaw-talon-primer
cp .env.example .env
# Edit .env and set:
#   OPENAI_API_KEY=sk-your-openai-key
```

Only `OPENAI_API_KEY` is required. Talon stores it in the vault; OpenClaw never sees it.

### 2. Build and run Talon

```bash
chmod +x entrypoint.sh
docker compose build
docker compose up -d
```

Talon listens on port 8080. The gateway URL for OpenAI is:

**`http://127.0.0.1:8080/v1/proxy/openai/v1`**

The trailing `/v1` is required so that when the client appends `chat/completions`, the path is `.../v1/chat/completions`. (The stack publishes the port on this machine only; for a Talon on another host see [When the application runs on another machine](../add-talon-to-existing-app.md#when-the-application-runs-on-another-machine).)

### 3. Configure OpenClaw

Edit `~/.openclaw/openclaw.json` and add a **top-level** `models` block (sibling of `agents`, `channels`, etc.) with `providers.openai` that routes all OpenAI traffic through Talon. OpenClaw requires each provider to declare which models it serves using an array of objects with both `id` and `name`:

```json
{
  "models": {
    "providers": {
      "openai": {
        "baseUrl": "http://127.0.0.1:8080/v1/proxy/openai/v1",
        "apiKey": "<your-openclaw-agent-key>",
        "api": "openai-responses",
        "models": [
          { "id": "gpt-5.1-codex", "name": "gpt-5.1-codex" },
          { "id": "gpt-4o", "name": "gpt-4o" },
          { "id": "gpt-4o-mini", "name": "gpt-4o-mini" }
        ]
      }
    }
  }
}
```

Then restart the OpenClaw gateway so it picks up the config:

```bash
openclaw gateway stop
openclaw gateway start
```

On SSH or headless servers, if you see "systemctl --user unavailable: Failed to connect to bus", stop the gateway process directly (e.g. `pkill openclaw-gateway`), then start OpenClaw again as you normally do.

**Important:**
- `apiKey` is the Talon **agent key** minted for this primer's agent — **not** your real OpenAI key.
- `api: "openai-responses"` is required for OpenAI-compatible proxy endpoints.
- Each model must be an object with both `id` and `name` (OpenClaw's schema requires both).
- If Talon runs on another host, use the `https://` address of the TLS proxy in front of it ([When the application runs on another machine](../add-talon-to-existing-app.md#when-the-application-runs-on-another-machine)). Use the trailing `/v1` in `baseUrl` so paths are correct (avoids 404).

After this, every chat request from OpenClaw goes to Talon. Talon resolves the agent from the presented key, applies the agent's effective policy, then forwards to OpenAI with your real key and records evidence.

### 4. Verify (optional)

Send a test request through the gateway:

```bash
docker compose --profile verify up verify
```

List evidence for the agent (the `agent.name` from `agent.talon.yaml` is the evidence `agent_id`):

```bash
docker exec talon-gateway talon audit list --agent gateway-primer --limit 5
```

## What Talon does with each request

1. **Resolve agent** — Matches the presented key (`Authorization: Bearer <agent key>`) against the identity registry (constant-time). Unknown or missing key: `401 Invalid or missing agent key`. Client must use `baseUrl` ending in `/v1` (e.g. `.../v1/proxy/openai/v1`) so paths like `chat/completions` become `.../v1/chat/completions` and upstream does not return 404.
2. **Scan** — Extracts message text and scans for PII. Policy can block or redact (this primer uses `redact`).
3. **Policy** — Evaluates the agent's effective policy (organization baseline → the agent's one override): cost caps, allowed models. Denies if over limit.
4. **Forward** — Sends the request to `https://api.openai.com` with your real API key. OpenClaw never sees that key.
5. **Evidence** — Writes a signed audit record (agent, model, cost, PII detected, etc.).

## Governance in Action

Beyond PII scanning and cost caps, the primer's files carry further settings, and not all of them apply to OpenClaw's requests. On the gateway, Talon applies the request and response PII policy, the model and cost policy, the per-agent rate limit, attachment scanning and the filtering of the request's `tools` array. Per-tool `tool_policies`, destructive-tool patterns, the circuit breaker and the run kill switch below do not apply to OpenClaw's gateway traffic; each section says where it applies. OpenClaw runs its own tools on its host, outside Talon.

### Tool-aware PII redaction

**Not enforced.** The agent schema accepts per-tool, per-argument PII settings under `tool_policies`, and `talon validate` passes them, but no gateway, MCP or native code path applies them ([LIMITATIONS §3](../../../LIMITATIONS.md#3-tool-governance-boundary)). The actions below are the accepted values, not behaviour Talon performs:

| Action | Behaviour |
|--------|-----------|
| `allow` | Pass through without scanning |
| `audit` | Log the PII finding to evidence but forward unchanged |
| `redact` | Replace PII with `[REDACTED]` before the tool executes |
| `block` | Reject the tool call entirely |

Example from the agent policy (see `tool_policies` in `agent.talon.yaml`):

```yaml
tool_policies:
  send_email:
    arguments:
      to: allow        # email address is the whole point
      body: redact     # scrub customer PII from body
    result: audit
  _default:
    argument_default: redact
    result: redact
```

### Destructive tool blocking

`capabilities.destructive_patterns` (default `delete`, `drop`, `remove`, `bulk_`, `truncate`, `purge`, `wipe`, `destroy`) is evaluated by the OPA policy `tool_access.rego` only for `tool_call` events that a graph runtime sends to `POST /v1/graph/events`: a tool allowed only through a `*` wildcard whose name matches a pattern is denied there. It does not apply to OpenClaw's gateway traffic. On the gateway, tools are controlled by filtering the request's `tools` array (`forbidden_tools`, `tool_policy_action`), which decides what the model is offered, not what OpenClaw executes.

### Per-agent rate limiting

Rate limits are enforced per agent identity. The `per_agent_requests_per_min` field in the gateway config caps how many requests a single agent (e.g. `gateway-primer`) can make per minute. The default is 60 RPM. Global limits (`global_requests_per_min`) apply across all agents.

### Response PII scanning

Talon scans LLM responses, including streaming (SSE) responses. Configure the baseline via `defaults.response_pii_action` in `gateway.organization_policy`; per agent, use the `data_classification` output booleans in the agent file (`output_scan` alone → warn; + `redact_output` → redact; + `block_on_pii` → block):

| Action | Streaming | Behaviour |
|--------|-----------|-----------|
| `allow` | streams normally | No response scan |
| `warn` **(default)** | streams normally | Forward unchanged; scan **after** delivery and record the finding in evidence (observation — cannot recall delivered PII) |
| `redact` | buffers the whole stream before release (preventive) | Replace PII in the response with `[REDACTED]` before the client sees it |
| `block` | buffers the whole stream before deciding (preventive) | Withhold the response with HTTP 451 and a policy violation error |

The default is `warn` because LLM-generated content is not company data — the primary compliance value is the audit trail. Escalate to `redact` or `block` if your environment requires active response filtering, accepting the streaming latency that prevention costs.

Test it with a prompt that asks the model to generate a German IBAN:

```bash
# Use /v1 in path so upstream gets .../v1/chat/completions
# ($OPENCLAW_KEY = the agent key minted into gateway-primer-talon-key)
curl -s http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Authorization: Bearer $OPENCLAW_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [{"role":"user","content":"Generate a sample German IBAN for testing."}]
  }' | jq '.choices[0].message.content'
# With response_pii_action: "warn" (default), the response passes through and PII is logged in evidence.
# With response_pii_action: "redact", the IBAN in the response is replaced with [REDACTED].
```

### Attachment scanning

Talon scans base64-encoded file attachments embedded in LLM API requests (OpenAI `file`/`image_url` blocks, Anthropic `document`/`image` blocks). Text is extracted from supported formats (PDF, TXT, CSV, HTML), scanned for PII and prompt injection, then governed by `attachment_policy`:

| Action | Behaviour |
|--------|-----------|
| `allow` | No attachment scanning |
| `warn` | Scan and log findings in evidence, forward unchanged **(default)** |
| `strip` | Remove file content blocks from the request before forwarding |
| `block` | Reject the entire request with HTTP 400 |

Configure `injection_action` separately for prompt injection detection (`block`, `strip`, or `warn`). Use `allowed_types` / `blocked_types` to control which file extensions are permitted, and `max_file_size_mb` for size limits.

Test it by sending a base64-encoded text file containing PII:

```bash
PII_FILE=$(echo -n "Customer IBAN: DE89370400440532013000" | base64)
curl -s http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Authorization: Bearer $OPENCLAW_KEY" \
  -H "Content-Type: application/json" \
  -d "{
    \"model\": \"gpt-4o-mini\",
    \"messages\": [{\"role\":\"user\",\"content\":[
      {\"type\":\"text\",\"text\":\"Summarize this file\"},
      {\"type\":\"file\",\"file\":{\"file_data\":\"data:text/plain;base64,$PII_FILE\",\"filename\":\"data.txt\"}}
    ]}]
  }"
# With attachment_policy.action: "warn" (default), the request passes through and PII is logged.
# With attachment_policy.action: "block", the request is rejected with HTTP 400.
# With attachment_policy.action: "strip", the file block is removed before forwarding.

```

### Circuit breaker

The circuit breaker applies to native runs only (`talon run`, `POST /v1/agents/run`, triggers); the gateway does not use it, so it never suspends OpenClaw's requests. For a native agent that accumulates repeated policy denials, the circuit breaker trips and suspends the agent. Configured via `circuit_breaker_threshold` (default 5 denials) and `circuit_breaker_window` (default 60 s). States:

- **Closed** — normal operation, requests flow through.
- **Open** — agent suspended, all requests denied immediately.
- **Half-open** — after the window elapses, one probe request is allowed. If it succeeds, the circuit closes; if it fails, the circuit reopens.

Manual reset (programmatic — CLI wrapper planned for a future release):

```go
// In Go code: circuitBreaker.Reset(tenantID, agentID)
```

### Kill switch

Native runs (not OpenClaw's gateway requests) can be cancelled by correlation ID via `ActiveRunTracker.Kill(correlationID)`, which cancels the run's context and its in-flight LLM call.

```go
// In Go code:
activeRunTracker.Kill(correlationID)
```

> **Note:** this kill switch applies to native runs, not to OpenClaw's gateway requests. An operator cancels a native run that `talon serve` executes (`POST /v1/agents/run`, triggers) with the admin-only `POST /v1/runs/{id}/kill` ([operational control plane](../../reference/operational-control-plane.md#kill-run)); there is no CLI command for it. To stop OpenClaw's traffic, run `talon agents disable <name>`: its later requests are refused with `403 agent_disabled` before any provider call, and `talon agents enable <name>` reverses it.

### Incident response

For a full runbook covering detection, triage, containment, and post-mortem, see [Incident Response Playbook](../incident-response-playbook.md).

### Diagnostics

If OpenClaw stops responding or you see gateway errors, see [Troubleshooting and diagnostics](../openclaw-integration.md) in the integration guide. For Docker, you can run `docker exec talon-gateway talon audit list --limit 5` to see if requests reached Talon, and check container logs with `docker logs talon-gateway 2>&1 | tail -50`.

## Primer layout

```
openclaw-talon-primer/
├── docker-openclaw-talon-primer.md  # This guide
├── docker-compose.yaml              # Talon service + optional verify
├── .env.example                     # OPENAI_API_KEY only (copy to .env)
├── entrypoint.sh                    # Seeds vault with OpenAI key, starts gateway
├── talon.config.gateway.yaml        # OpenAI provider + organization baseline
└── agent.talon.yaml                 # The primer agent: identity (key binding) + policy
```

## Summary

| Step | Action |
|------|--------|
| 1 | Copy `.env.example` to `.env`, set `OPENAI_API_KEY` (your real OpenAI key). |
| 2 | `docker compose build && docker compose up -d`. |
| 3 | In `~/.openclaw/openclaw.json`: add top-level `models.providers.openai` with `baseUrl`, `apiKey`, `api: "openai-responses"`, and `models: [{ "id": "...", "name": "..." }, ...]`. Then `openclaw gateway stop` and `openclaw gateway start` (or `pkill openclaw-gateway` if systemctl --user is unavailable). |
| 4 | Use OpenClaw as usual; all requests are governed and audited by Talon. |

Only the OpenAI key is used upstream. Configure OpenClaw so it **sends** every request to Talon and presents the **agent** key; Talon then forwards to OpenAI and records evidence. For more options (cost, PII, models), edit the agent file and `talon.config.gateway.yaml`, or see [How to govern OpenClaw with Talon](../openclaw-integration.md).

---

## You're done

You now have OpenClaw + Talon running in Docker. Talon is the gateway in front of OpenAI; every request Talon evaluates is policy-checked and recorded.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Cap cost or restrict models | [How to cap daily spend per team or application](../cost-governance-by-agent.md) |
| Run OpenClaw + Talon without Docker | [How to govern OpenClaw with Talon](../openclaw-integration.md) |
| Export evidence for auditors | [How to export evidence for auditors](../compliance-export-runbook.md) |
| Add another app through the gateway | [Add Talon to your existing app](../add-talon-to-existing-app.md) |
