# How to govern OpenClaw with Talon

Route OpenClaw's model requests through Talon so each request is policy-checked before it reaches the provider and recorded as signed evidence. Allow about 15 minutes. For a Docker-based cloud setup, see the [OpenClaw + Talon primer](openclaw-talon-primer/docker-openclaw-talon-primer.md).

<a id="summary"></a>

## Why use it

OpenClaw holds a provider key and sends every conversation, attachment and tool list straight to the provider. With Talon in between, OpenClaw holds only a Talon use-case key; Talon keeps the real provider key in its encrypted vault, applies the company's PII, model, tool and cost policy, can stop the use case with a kill switch, and writes a verifiable record of each request.

## Supported versions and execution paths

| Path | Talon endpoint | Evidence class |
|---|---|---|
| OpenClaw model traffic, OpenAI Responses API (`api: "openai-responses"`) or Chat Completions | `/v1/proxy/openai/v1/responses`, `/v1/proxy/openai/v1/chat/completions` | Documented, not tested: no OpenClaw process runs in any CI job or recorded run |

This mirrors the OpenClaw row of the [integration inventory](choosing-integration-path.md#integration-inventory). The Talon side of the path (Responses and Chat Completions on `/v1/proxy/openai`) is covered by the gateway's own tests; that is not evidence for an OpenClaw version. Qualify your OpenClaw version with the checks in [How to verify](#how-to-verify) before relying on it.

<a id="failure-mode--defense-mapping"></a><a id="tool-aware-governance"></a>

## What Talon enforces

On the model requests OpenClaw sends to Talon's URL with its use-case key:

| Failure mode | Talon control | Configuration |
|---|---|---|
| PII in prompts | Request PII scan before the provider call | `organization_policy.defaults.pii_action`; agent `data_classification` (`redact_input`, `block_on_pii`) |
| PII in model responses | Response scan, streaming and non-streaming: `warn` observes after delivery, `redact`/`block` prevent and buffer streams | `defaults.response_pii_action` (default `warn`) |
| PII or prompt injection in file attachments | Attachment scanning (OpenAI `file`/`image_url`, Responses `input_file`, Anthropic `document`/`image` blocks) | `defaults.attachment_policy` (`action`, `injection_action`: `warn` by default; `strip` or `block`) |
| Forbidden tools offered to the model | Tool filtering of the request's `tools` array | `forbidden_tools`, `capabilities.allowed_tools`, `tool_policy_action` (`filter` or `block`) |
| Unapproved models | Model allowlist, `403 model_not_allowed` | agent `policies.models.allowed`; provider `allowed_models` |
| Runaway cost | Per-use-case caps, decided on an estimate before dispatch (not an invoice ceiling) | `policies.cost_limits.daily` / `.monthly` |
| Request bursts | Per-use-case rate limit, `429 rate_limited` | `gateway.rate_limits.per_agent_requests_per_min` |
| Use case misbehaving | Kill switch, `403 agent_disabled` from the next re-scan | `talon agents disable openclaw-gateway` |

Tool filtering controls what the model is offered, not what OpenClaw executes. The pack's agent file also carries settings that have **no effect** on gateway traffic:

| Control in the pack | Where it actually applies |
|---|---|
| Circuit breaker (`rate_limits.circuit_breaker_*`), plan review (`compliance.plan_review`), governed memory (`memory.*`) | Native runner (`talon run`) only |
| `tool_access.rego` rules | `tool_call` events on `POST /v1/graph/events` only |
| `tool_policies` per-tool PII actions (`_default: argument_default: redact, result: redact`), written by the pack in v1.18.3 and earlier | Nowhere: accepted, not enforced ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)); do not rely on it. Since v1.18.4 the pack no longer writes it, and `talon validate`, `talon doctor`, `talon serve`, `talon run` and `talon plan execute` warn when it is set |

<a id="tool-governance"></a>

### Tool governance levels

| Level | Config key | Applies to |
|-------|-----------|-----------|
| Organization constraint | `gateway.organization_policy.constraints.forbidden_tools` (optional hard allowlist `constraints.allowed_tools`, #282) | every agent |
| Provider | `providers.<name>.forbidden_tools` | one provider |
| Agent | `capabilities.forbidden_tools` / `allowed_tools` in the agent file | one agent |

`forbidden_tools` is the union of all levels and overrides `allowed_tools`; a non-empty `allowed_tools` is a strict allowlist, and an organization allowlist is checked in addition. Patterns are case-insensitive globs (`delete_*`, `admin_*`). `tool_policy_action` is `filter` (default: remove forbidden tools, forward the rest) or `block` (reject the request with 403); an agent can tighten `filter` to `block`, never loosen it (#287).

```yaml
# talon.config.yaml — company baseline
gateway:
  organization_policy:
    defaults:
      tool_policy_action: "filter"
    constraints:
      forbidden_tools: ["delete_*", "admin_*", "export_all_*", "bulk_*", "rm_*", "drop_*"]
```

```yaml
# agent.talon.yaml — the use case's override
capabilities:
  allowed_tools: ["search_web", "read_file", "list_files"]
  tool_policy_action: "block"
```

<a id="attachment-scanning"></a>

### Attachment policy

Talon extracts text from base64 file attachments (PDF, TXT, CSV, HTML) and scans it for PII and prompt injection; images are recorded but not scanned. The policy is company-owned (`gateway.organization_policy.defaults.attachment_policy`; no per-agent override):

| Setting | Values | Default |
|---------|--------|---------|
| `action` (PII found) | `allow` (no scan), `warn` (record, forward unchanged), `strip` (remove file blocks), `block` (reject with 400) | `warn` |
| `injection_action` | `warn`, `strip`, `block` | `warn` |
| `max_file_size_mb` | decoded size limit | `10` |
| `allowed_types` / `blocked_types` | file extensions, e.g. `["exe", "bat", "sh"]` | all / none |

```yaml
gateway:
  organization_policy:
    defaults:
      attachment_policy:
        action: "warn"
        injection_action: "block"
        max_file_size_mb: 10
        blocked_types: ["exe", "bat", "sh"]
```

<a id="response-pii-scanning"></a>

### Response PII

The default `response_pii_action` is `warn`: the response streams normally and is scanned after delivery, so a finding is recorded but cannot be recalled. `redact` replaces PII with `[REDACTED]` and `block` withholds the response with HTTP 451; both buffer a whole stream before release. Evidence records which happened in `classification.response_scan`, so an observation is never rendered as a redaction. Escalate `warn` → `redact` → `block` in the baseline, or per agent with the `data_classification` output booleans.

Field semantics and merge rules: [gateway policy overrides](../reference/configuration.md#gateway-policy-overrides-one-agent-one-override), [response PII actions and streaming](../reference/configuration.md#response-pii-actions-and-streaming), [attachment handling](policy-cookbook.md#limit-attachment-handling-injection-prevention).

## What stays outside the enforcement boundary

- OpenClaw's tools, skills, shell commands and channel integrations run on its own host and never pass through Talon.
- A provider key configured anywhere in OpenClaw lets it call the provider directly, around Talon. Remove it.
- Requests OpenClaw sends to any other endpoint are not seen.
- For actions that need exact authorization (refunds, record changes), route them through the [Action Gateway](../reference/action-gateway.md) instead of letting OpenClaw execute them locally.

See [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

<a id="prerequisites"></a><a id="steps"></a><a id="1-install-talon-and-generate-openclaw-config"></a><a id="2-set-the-vault-key-and-store-the-real-openai-key"></a><a id="3-confirm-the-gateway-is-running"></a><a id="6-add-policy-optional"></a>

## Credentials and configuration

| Credential | Purpose | Where it lives |
|---|---|---|
| `TALON_SECRETS_KEY` | Encrypts the vault. Must be the **same** for `talon secrets set` and `talon serve` | Talon's environment |
| Use-case key (`$OPENCLAW_KEY`) | Identifies the `openclaw-gateway` use case; OpenClaw sends it as `Authorization: Bearer …` | Vault secret `openclaw-gateway-talon-key` (named by `agent.key.secret_name`) and OpenClaw's `apiKey`. Rotate: `talon secrets set` on stdin, then restart Talon |
| Provider key (`sk-...`) | Talon's upstream credential | Vault secret `openai-api-key` only; OpenClaw never sees it |

**Prerequisites:** Talon installed ([install](../QUICKSTART.md#install-native-binary)), OpenClaw installed and configured, and a provider API key. Load real credentials from your secret manager. For remote deployments, follow the secure installation in the [existing application guide](add-talon-to-existing-app.md).

### 1. Generate the configuration

```bash
mkdir talon-openclaw && cd talon-openclaw
talon init --pack openclaw --name openclaw-gateway
# In a terminal you can also run bare `talon init` and choose OpenClaw from the wizard.
```

This writes `agent.talon.yaml` (the `openclaw-gateway` use case: key binding, PII scanning, cost limits, model allowlist, credential recognizers) and `talon.config.yaml` (the OpenAI provider and the company baseline under `gateway.organization_policy`). The [Docker primer](openclaw-talon-primer/docker-openclaw-talon-primer.md) shows a hand-written equivalent.

### 2. Store the keys and start Talon

```bash
# 1. Set the vault encryption key once; keep it for the next steps (save it somewhere safe)
export TALON_SECRETS_KEY=$(openssl rand -hex 32)

# 2. Store your real OpenAI key in the vault (secret name must match gateway config's secret_name)
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key

# 3. Mint the openclaw agent's traffic key (bound via agent.key.secret_name in agent.talon.yaml);
#    keep $OPENCLAW_KEY — it goes into openclaw.json as the apiKey
OPENCLAW_KEY="$(openssl rand -hex 24)"
printf '%s' "$OPENCLAW_KEY" | talon secrets set openclaw-gateway-talon-key

# 4. Start Talon with the gateway — same shell so TALON_SECRETS_KEY is still set
export TALON_ADMIN_KEY=$(openssl rand -hex 32)   # operator key (commands such as `talon agents --url` need it); without one the administrative endpoints accept every request
talon serve --host 127.0.0.1 --gateway           # this machine only, as in add-talon-to-existing-app.md, "3. Start Talon"
```

If another shell or a service manager starts Talon, set the same `TALON_SECRETS_KEY` there; otherwise vault decryption fails.

**Responses `store` for multi-turn conversations.** OpenClaw references earlier responses by id (`previous_response_id`), which works only when the provider stored them. Talon's default (`responses_store_mode: preserve`) forwards the client's `store` field unchanged. For OpenClaw, add `store: true` when the request carries none, then restart `talon serve`:

```yaml
gateway:
  providers:
    openai:
      # ...
      responses_store_mode: force_if_absent
```

See [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) for the `store` semantics.

<a id="4-point-openclaw-at-the-gateway"></a>

## How to connect

Edit `~/.openclaw/openclaw.json` and add a **top-level** `models` block (a sibling of `agents` and `channels`):

```json
{
  "models": {
    "providers": {
      "openai": {
        "baseUrl": "http://127.0.0.1:8080/v1/proxy/openai/v1",
        "apiKey": "<your-openclaw-agent-key>",
        "api": "openai-responses",
        "models": [
          { "id": "gpt-6.2-sol", "name": "gpt-6.2-sol" },
          { "id": "gpt-6-luna", "name": "gpt-6-luna" }
        ]
      }
    }
  }
}
```

- `apiKey` is the Talon use-case key (`$OPENCLAW_KEY`), **not** the OpenAI key.
- The trailing **`/v1`** in `baseUrl` is required: OpenClaw appends `responses`, so requests reach `.../v1/proxy/openai/v1/responses`. Without it you get 404.
- Each model must be an object with both `id` and `name`. List only models the use case may use: the pack allows `gpt-6.2-sol` and `gpt-6-luna` in the agent's `policies.models.allowed` and the provider's `allowed_models` (**Unreleased:** on `main`, not in v1.18.5 or earlier, where they are `gpt-4o` and `gpt-4o-mini`, which [OpenAI shuts down on 2027-01-14](operate-ai-use-cases.md#how-do-i-replace-a-model-that-its-provider-shuts-down)); any other model, including one named in `agents.defaults.model.primary`, is refused until you add it to both lists and to the pricing table.
- If Talon runs on another host, use the `https://` address of the TLS proxy in front of it ([when the application runs on another machine](add-talon-to-existing-app.md#when-the-application-runs-on-another-machine)).

Restart the OpenClaw gateway so it reads the new config:

```bash
openclaw gateway stop
openclaw gateway start
```

On SSH or headless servers, `openclaw gateway stop` may report "systemctl --user unavailable"; stop the process directly (`pkill openclaw-gateway`) and start it again as you normally do.

<a id="5-verify"></a><a id="youre-done"></a>

## How to verify

Allowed request, with the use-case key:

```bash
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OPENCLAW_KEY" \
  -d '{"model":"gpt-6-luna","messages":[{"role":"user","content":"Say hi"}]}'
```

Expect a JSON completion. Then check each refusal:

- the same request with `"model":"gpt-5.4-mini"` (priced, but not in the allowlist) is refused `403 model_not_allowed`;
- the same request with an unknown key in `Authorization` gets `401` and no record;
- a request whose `tools` array includes `delete_emails` reaches the provider without it under the default `filter` action, or is refused with 403 under `block`; the record lists `tools_requested`, `tools_filtered` and `tools_forwarded`.

Send a message through OpenClaw, then read and verify the records:

```bash
talon audit list --agent openclaw-gateway --limit 5
talon audit show <evidence_id>
talon audit verify <evidence_id>      # each record is signed on its own; there is no chain
talon agents show openclaw-gateway
```

A refusal record shows that Talon decided before contacting the provider. With a real provider you cannot count upstream requests yourself; see [how zero dispatch is proven](add-talon-to-existing-app.md#5-verify).

<a id="7-monitor-and-respond"></a>

## Operate

**Kill switch.** `talon agents disable openclaw-gateway` sets `enabled: false` in the agent file; from the server's next re-scan (default every 2 s) OpenClaw's requests are refused `403 agent_disabled` before any provider call, and requests in flight finish. `talon agents enable openclaw-gateway` resumes. See the [configuration reference](../reference/configuration.md#gateway-block) and the [incident response playbook](incident-response-playbook.md).

**Policy changes.** Company baseline in `talon.config.yaml` under `gateway.organization_policy`; the use case's one override in `agent.talon.yaml`. The merge is monotonic: an agent can only tighten the baseline. Restart `talon serve` after a change to `talon.config.yaml`. Recipes: [policy cookbook](policy-cookbook.md).

**Troubleshooting.**

- **"Invalid or missing agent key"** — `apiKey` is not the value stored in `openclaw-gateway-talon-key`.
- **"Service configuration error", `gateway_secret_get_failed` or "cipher: message authentication failed"** — `talon serve` runs with a different `TALON_SECRETS_KEY` than `talon secrets set` used. Restart with the same value; if it is lost, set a new one and store the provider key again.
- **`talon serve --gateway` fails with "agent is required" / "policies is required"** — run it from the directory that contains `agent.talon.yaml`, or generate one with `talon init --pack openclaw`.
- **OpenClaw: "Invalid config … models.providers.openai.models"** — each entry needs both `id` and `name`.
- **OpenClaw: "404 status code (no body)"** — `baseUrl` lacks the trailing `/v1`.
- **OpenClaw: "404 Item with id 'rs_...' not found"** — set `responses_store_mode: force_if_absent`, restart Talon, clear stale sessions (`rm -rf ~/.openclaw/agents/main/sessions/*`) and restart OpenClaw.

**Collect diagnostics** (prints no secret values):

```bash
echo "=== Talon ===" && talon version 2>/dev/null || echo "talon not in PATH"
echo "TALON_SECRETS_KEY set: $([ -n \"$TALON_SECRETS_KEY\" ] && echo yes || echo no)"
echo "TALON_SIGNING_KEY set: $([ -n \"$TALON_SIGNING_KEY\" ] && echo yes || echo no)"
echo "CWD: $(pwd)" && ls -la agent.talon.yaml talon.config.yaml 2>/dev/null || echo "agent.talon.yaml or talon.config.yaml missing in CWD"
echo "Health:" && curl -s -o /dev/null -w "%{http_code}" http://localhost:8080/health 2>/dev/null && echo " (Talon on :8080)" || echo " (no response on :8080)"
echo "Audit (last 5):" && talon audit list --limit 5 2>/dev/null || echo "audit list failed"
echo "=== OpenClaw ===" && (jq -r '.models.providers.openai | "baseUrl: \(.baseUrl), apiKey set: \(.apiKey != null), models: \(.models | length)"' ~/.openclaw/openclaw.json 2>/dev/null || echo "OpenClaw config not found or jq missing")
echo "=== Processes ===" && ps aux | grep -E 'talon|openclaw' | grep -v grep
```

## Key limitations

- Only model traffic through Talon is governed; OpenClaw's local execution is not ([LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary)).
- Response PII `warn`, the default, observes after delivery and cannot recall what was delivered.
- Cost caps are decided on a pre-request estimate, not an invoice ceiling.
- Tool content in requests is recorded, not enforced; `tool_policies` has no effect ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)).
- Each evidence record is verified on its own; a deleted record is not detected ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)).

**Next step:** [cap cost or restrict models per use case](cost-governance-by-agent.md).
