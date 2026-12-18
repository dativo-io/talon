# How to govern OpenClaw with Talon

**Credential handling:** Load `OPENAI_API_KEY` on the Talon host for the OpenAI example. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

This guide shows how to route OpenClaw's LLM traffic through Talon so every request Talon evaluates is recorded and policy-checked. Allow about 15 minutes.

**Status:** Documented, not tested. No CI job or recorded run drives OpenClaw through Talon; this page describes the configuration, and the Talon side of it (Responses and Chat Completions on `/v1/proxy/openai`) is covered by the gateway's own tests. See the [compatibility table](choosing-integration-path.md#compatibility-for-v1170).

**Boundary and bypass:** Talon governs only the model requests OpenClaw sends to Talon's URL with its use-case key. OpenClaw runs its tools, skills, shell commands and channel integrations itself, on its own host: those never pass through Talon and are not governed. A provider key configured anywhere in OpenClaw lets it call the provider directly, around Talon. Native-runner controls (`talon run`) do not apply to this traffic; see [what applies to gateway traffic](#failure-mode--defense-mapping) and [LIMITATIONS](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary).

For a Docker-based cloud setup, see the [OpenClaw + Talon primer](openclaw-talon-primer/docker-openclaw-talon-primer.md).

## Prerequisites

- Talon installed ([install](../QUICKSTART.md#install-native-binary): `curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.3/install.sh | TALON_VERSION=v1.18.3 sh` installs v1.18.3 with the installer published with it; or a source build of the release, `go install github.com/dativo-io/talon/cmd/talon@v1.18.3`). On macOS, if `go install` fails with a linker error (e.g. `unsupported tapi file type`), use `CC=/usr/bin/clang go install ...@latest` or `make install` from a clone. If you get a **404 from sum.golang.org** when installing a newly released tag, see the troubleshooting section below.
- OpenClaw installed and configured
- Your real OpenAI (or other provider) API key

## Steps

### 1. Install Talon and generate OpenClaw config

```bash
curl -fsSL https://github.com/dativo-io/talon/releases/download/v1.18.3/install.sh | TALON_VERSION=v1.18.3 sh   # the v1.18.3 release, checksum-verified
# or a source build of the release:
# go install github.com/dativo-io/talon/cmd/talon@v1.18.3
# macOS: if linker error (e.g. unsupported tapi file type), use: CC=/usr/bin/clang go install ...@v1.18.3

# Generate a gateway-ready project pre-configured for OpenClaw:
mkdir talon-openclaw && cd talon-openclaw
talon init --pack openclaw --name openclaw-gateway
# In a terminal you can also run bare `talon init` and choose OpenClaw from the wizard.
```

This creates `agent.talon.yaml` — the **`openclaw-gateway` agent**: OpenClaw's Talon traffic identity (`agent.key.secret_name: openclaw-gateway-talon-key`) plus its policy (PII scanning, cost limits, model allowlist, credential recognizers; the file also carries native-runner settings such as the circuit breaker that have no effect on gateway traffic) — and `talon.config.yaml` (gateway config with the OpenAI provider and the organization baseline under `organization_policy`). You can also create these files manually — see the [Docker-based primer](openclaw-talon-primer/docker-openclaw-talon-primer.md) for a full example config.

### 2. Set the vault key and store the real OpenAI key

Talon encrypts secrets (including your OpenAI key) with `TALON_SECRETS_KEY`. You must use the **same** value when storing the secret and when starting the server, or the gateway will return "Service configuration error" or "cipher: message authentication failed".

**Recommended sequence (run in the same shell, or ensure the same env is active):**

```bash
# 1. Set the vault encryption key once; keep it for the next steps (save it somewhere safe)
export TALON_SECRETS_KEY=$(openssl rand -hex 32)

# 2. Store your real OpenAI key in the vault (secret name must match gateway config's secret_name)
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key
# Or: printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key

# 3. Mint the openclaw agent's traffic key (bound via agent.key.secret_name in agent.talon.yaml);
#    keep $OPENCLAW_KEY — it goes into openclaw.json as the apiKey
OPENCLAW_KEY="$(openssl rand -hex 24)"
printf '%s' "$OPENCLAW_KEY" | talon secrets set openclaw-gateway-talon-key

# 4. Start Talon with the gateway — same shell so TALON_SECRETS_KEY is still set
export TALON_ADMIN_KEY=$(openssl rand -hex 32)   # operator key (commands such as `talon agents --url` need it); without one the administrative endpoints accept every request
talon serve --host 127.0.0.1 --gateway           # this machine only, as in add-talon-to-existing-app.md, "3. Start Talon"
```

If you use a different shell or process to start Talon, set `TALON_SECRETS_KEY` there too (e.g. in `~/.bashrc` or the systemd unit). If the key at serve time differs from the key used when you ran `talon secrets set`, decryption fails and the gateway cannot forward requests.

**Three different keys (do not confuse):**

| Key | Purpose | Where it lives |
|-----|---------|----------------|
| **TALON_SECRETS_KEY** | Encrypts/decrypts the vault. Must be the **same** when running `talon secrets set` and `talon serve`. | Environment. Set before the steps above. |
| **Agent key** (`$OPENCLAW_KEY`) | Workload identity OpenClaw sends in `Authorization: Bearer ...`; resolves to the `openclaw-gateway` agent and its derived tenant. Not used for encryption. | Vault secret `openclaw-gateway-talon-key` (referenced by `agent.key.secret_name` in `agent.talon.yaml`), and the same value in OpenClaw's `openclaw.json` as `models.providers.openai.apiKey`. Rotate with the stdin-based `talon secrets set openclaw-gateway-talon-key` procedure + restart — one active key, never two. |
| **Provider key** (`sk-...`) | Talon's upstream credential. | Vault secret `openai-api-key` only. |

### 3. Confirm the gateway is running

Leave the terminal where `talon serve --gateway` is running open (or run it in the background). The generated `talon.config.yaml` already includes the gateway block. Optional: test with curl (use the agent key you minted):

```bash
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OPENCLAW_KEY" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Say hi"}],"max_tokens":5}'
```

You should get a JSON completion, not "Invalid or missing agent key" (unknown key), "Service configuration error" (vault key mismatch), or 404 (use `baseUrl` with trailing `/v1` as above).

### 4. Point OpenClaw at the gateway

Edit `~/.openclaw/openclaw.json` and add a **top-level** `models` block (sibling of `agents`, `channels`, etc.) with `providers.openai` that overrides the default OpenAI endpoint. OpenClaw requires each provider to declare which models it serves using an array of objects with both `id` and `name`:

```json
{
  "models": {
    "providers": {
      "openai": {
        "baseUrl": "http://127.0.0.1:8080/v1/proxy/openai/v1",
        "apiKey": "<your-openclaw-agent-key>",
        "api": "openai-responses",
        "models": [
          { "id": "gpt-4o", "name": "gpt-4o" },
          { "id": "gpt-4o-mini", "name": "gpt-4o-mini" }
        ]
      }
    }
  }
}
```

If Talon runs on another host, replace `http://127.0.0.1:8080` with the `https://` address of the TLS proxy in front of it ([When the application runs on another machine](add-talon-to-existing-app.md#when-the-application-runs-on-another-machine)). The trailing **`/v1`** in `baseUrl` is required: with `api: "openai-responses"` OpenClaw uses OpenAI's **Responses API** and appends `responses`, so requests go to `.../v1/proxy/openai/v1/responses` (the gateway serves `/v1/responses` and `/v1/chat/completions` under that prefix). Without `/v1` you get 404 from the upstream. List only models that the use case may use: the pack allows `gpt-4o` and `gpt-4o-mini` (agent `policies.models.allowed`, and the provider's `allowed_models` in `talon.config.yaml`); any other model, including one you reference in `agents.defaults.model.primary`, is refused `403 model_not_allowed` until you add it to both lists and to the pricing table.

**Responses `store` for multi-turn conversations.** OpenClaw references earlier responses by id (`previous_response_id`), which works only when the provider stored them. Talon's default (`responses_store_mode: preserve`) forwards the client's `store` field unchanged and never adds one. For OpenClaw, set the provider in `talon.config.yaml` to add `store: true` when the request carries no `store` field:

```yaml
gateway:
  providers:
    openai:
      # ...
      responses_store_mode: force_if_absent
```

Restart `talon serve` after the change. See [LIMITATIONS §7](../../LIMITATIONS.md#7-coding-agent-and-orchestration-boundary) for the `store` semantics.

After editing, restart the OpenClaw gateway so it picks up the new config:

```bash
openclaw gateway stop
openclaw gateway start
```

On SSH or headless servers, `openclaw gateway stop` may report "systemctl --user unavailable: Failed to connect to bus". In that case, stop the gateway process directly (e.g. `pkill openclaw-gateway`), then start it again however you normally run OpenClaw.

**Important:**
- The `apiKey` here is the Talon **agent key** (the `$OPENCLAW_KEY` value you minted into the vault secret named by `agent.key.secret_name`), **not** your real OpenAI key. Talon resolves the agent by this key and injects the real OpenAI key when forwarding.
- `api: "openai-responses"` makes OpenClaw use the Responses API (`.../v1/responses`); keep `responses_store_mode: force_if_absent` on the Talon provider (above).
- Each model must be an object with both `id` and `name` (OpenClaw's schema requires both).
- Your real OpenAI key stays only in Talon's encrypted vault — OpenClaw never sees it.

OpenClaw sends its model requests for this provider to Talon; Talon resolves the agent from the presented key, applies the policy, forwards to OpenAI with the real key, and writes a signed evidence record. Requests OpenClaw sends to any other endpoint are not seen by Talon.

### 5. Verify

Send any message through OpenClaw, then check the audit trail:

```bash
talon audit list
```

You should see new evidence rows; the agent name (e.g. `openclaw-gateway`) appears as `agent_id`. To list only this agent's traffic: `talon audit list --agent openclaw-gateway`.

**Troubleshooting**

- **`go install ...@v0.9.0` fails with "reading `https://sum.golang.org/lookup/...` 404 Not Found" or "invalid version: unknown revision"** — The Go checksum database hasn't indexed the new tag yet (common in the first minutes after a release). Install directly from the module and skip checksum verification: `GONOSUMDB=github.com/dativo-io/talon GOPROXY=direct go install github.com/dativo-io/talon/cmd/talon@v0.9.0`. After a few minutes, the normal `go install ...@v0.9.0` usually works without these env vars.
- **macOS: `go install ...@latest` fails with "unsupported tapi file type '!tapi-tbd'"** — Go is using Homebrew's LLVM; Apple's SDK uses a format that LLVM's linker doesn't support. Use system Clang: `CC=/usr/bin/clang go install github.com/dativo-io/talon/cmd/talon@latest`. Or clone the repo and run `make install`.
- **`talon serve --gateway` fails with "agent is required" / "policies is required"** — Talon loads `agent.talon.yaml` from the current working directory. Run `talon serve --gateway` from the directory that contains a valid `agent.talon.yaml` (with top-level `agent:` and `policies:` keys). Easiest: run `talon init` (wizard) or `talon init --pack openclaw` in a new directory so both `agent.talon.yaml` and gateway-enabled `talon.config.yaml` are generated.
- **OpenClaw reports "Invalid config … models.providers.openai.models"** — The `models` array must contain objects with both `id` and `name` (e.g. `{ "id": "gpt-4o-mini", "name": "gpt-4o-mini" }`). Plain strings or objects with only `id` or only `name` will fail validation.
- **"systemctl --user unavailable" when running `openclaw gateway stop`** — Your shell (e.g. SSH or `su`) may not have access to the user D-Bus session. Stop the gateway process directly: `pkill openclaw-gateway`, then start OpenClaw again as you normally do.
- **`gateway_secret_get_failed` / "cipher: message authentication failed"** — Talon can't decrypt the stored OpenAI key. Use the **same** `TALON_SECRETS_KEY` when running `talon secrets set` and `talon serve`. If you lost the key, set a new one and run the stdin-based `talon secrets set openai-api-key` procedure again.
- **Gateway returns "Service configuration error"** — Same cause: vault decryption failed (wrong or missing `TALON_SECRETS_KEY` when `talon serve` started). Restart Talon in a shell where `TALON_SECRETS_KEY` is set to the same value you used for `talon secrets set`.
- **OpenClaw shows "404 status code (no body)"** — The client is calling the gateway with a path that becomes `.../responses` (or `.../chat/completions`) instead of `.../v1/responses`. Set `baseUrl` to **`http://127.0.0.1:8080/v1/proxy/openai/v1`** (trailing `/v1`) so that appended paths are correct. Restart OpenClaw after changing.
- **OpenClaw shows "404" plus binary/garbage text** — The upstream returned an error (e.g. 404) with a body that was compressed or non-JSON; from v0.8.5 the gateway decompresses gzip responses automatically. Ensure you're on Talon >= v0.8.5.
- **OpenClaw shows "404 Item with id 'rs_...' not found. Items are not persisted when store is set to false"** — OpenClaw uses the Responses API and references previous response IDs for multi-turn conversations, which the provider keeps only for stored responses. Talon does not add `store: true` by default (`responses_store_mode: preserve`): set `responses_store_mode: force_if_absent` on the `openai` provider in `talon.config.yaml` ([step 4](#4-point-openclaw-at-the-gateway)), restart Talon, clear stale sessions (`rm -rf ~/.openclaw/agents/main/sessions/*`) and restart OpenClaw.
- **`talon version` shows "Talon dev" after `go install ...@v0.8.4`** — From v0.8.5 onward, the version command uses Go build info when ldflags were not used, so it will show e.g. `Talon v0.8.4`. On older builds, "dev" only means the version string wasn't injected; the binary can still be built from the requested tag (e.g. 0.8.4). To see a tagged version string without reinstall, use a [GitHub release](https://github.com/dativo-io/talon/releases) binary or build from a clone with `make build`.

**Collect diagnostics (paste output when asking for help)**

Run this and share the output (it does not print secret values):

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

### 6. Add policy (optional)

The agent's one policy override lives in `agent.talon.yaml`; the organization baseline lives in `talon.config.yaml` under `gateway.organization_policy`:

- `policies.cost_limits.daily` / `.monthly` (agent file) — cost caps for this agent; each replaces the baseline (`organization_policy.defaults.daily_cost` / `monthly_cost`) when > 0 (org ceilings in `organization_policy.constraints.max_daily_cost` / `max_monthly_cost` are enforced in addition and can never be raised, #287)
- `organization_policy.defaults.pii_action` (baseline) — `block`, `redact`, `warn`, or `allow` when PII is detected in **requests**; per agent, tighten via `policies.data_classification` booleans (`block_on_pii` → block; `input_scan` + `redact_input` → redact; `input_scan` alone scans without changing the action). The merge is monotonic: the baseline is a floor an agent can only tighten
- `organization_policy.defaults.response_pii_action` (baseline) — same actions for PII in **LLM responses** (default: `warn`); per agent via `output_scan` (+ `redact_output` / `block_on_pii`)
- `policies.models.allowed` / `.blocked` (agent file) — restrict which models this agent can use
- `forbidden_tools` — strip dangerous tools before the LLM sees them (glob patterns); baseline and agent lists are unioned
- `capabilities.allowed_tools` (agent file) — strict allowlist of tools
- `tool_policy_action` — `"filter"` (default, removes forbidden tools) or `"block"` (rejects the request)

Restart `talon serve --gateway` after config changes.

#### Tool governance

Talon inspects the `tools` array in LLM API requests and removes any tools that match `forbidden_tools` patterns **before the model ever sees them**, so the model cannot be offered them through Talon. This controls what the model is told, not what OpenClaw executes: OpenClaw runs its tools locally, and a tool it calls without asking the model, or through a request that does not pass through Talon, is not filtered. Tool-related content in requests is recorded, not enforced ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)).

Tool governance is configured at three levels (most specific wins):

| Level | Config key | Behaviour |
|-------|-----------|-----------|
| Organization constraint | `gateway.organization_policy.constraints.forbidden_tools` (and optional hard allowlist `constraints.allowed_tools`, #282) | Applies to every agent |
| Per-provider | `providers.<name>.forbidden_tools` | Destination constraint for one provider |
| Per-agent | `capabilities.forbidden_tools` / `allowed_tools` in the agent file | Applies to one agent |

`forbidden_tools` is **additive** across all levels (union). `allowed_tools` is a strict allowlist — if set, only those tools pass (most-specific non-empty list wins; when the org sets `constraints.allowed_tools`, that is a hard allowlist checked **in addition** — a tool must pass both, #282). `forbidden_tools` overrides `allowed_tools`. `tool_policy_action` merges most-specific across the operator layers (provider > org default); the agent layer is monotonic — an agent can tighten `filter` → `block` but never loosen `block` → `filter` (#287).

Patterns use glob syntax (e.g. `delete_*`, `admin_*`, `bulk_*`). Case-insensitive matching.

| Action | Behaviour |
|--------|-----------|
| `filter` | Remove forbidden tools from the request, forward the rest **(default)** |
| `block` | Reject the entire request with HTTP 403 if any tool violates policy |

Example — baseline in `talon.config.yaml`:

```yaml
gateway:
  organization_policy:
    defaults:
      tool_policy_action: "filter"
    constraints:
      forbidden_tools:
        - "delete_*"
        - "admin_*"
        - "export_all_*"
        - "bulk_*"
        - "rm_*"
        - "drop_*"
```

and the agent's override in `agent.talon.yaml`:

```yaml
capabilities:
  allowed_tools: ["search_web", "read_file", "list_files"]
  tool_policy_action: "block"
```

Test it with a request that includes a dangerous tool:

```bash
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $OPENCLAW_KEY" \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [{"role":"user","content":"Delete all my emails"}],
    "tools": [
      {"type":"function","function":{"name":"search_web","parameters":{}}},
      {"type":"function","function":{"name":"delete_emails","parameters":{}}}
    ]
  }'
# With tool_policy_action: "filter" (default), delete_emails is stripped.
# The model only sees search_web and cannot attempt to delete emails.
```

Check the audit trail to see which tools were filtered:

```bash
talon audit list --agent openclaw-gateway --limit 5
# Evidence includes: tools_requested, tools_filtered, tools_forwarded
```

#### Response PII scanning

Talon scans LLM responses for both streaming (SSE) and non-streaming responses. What the scan can do depends on the action: `warn` observes, `redact`/`block` prevent — and only prevention has to hold a stream back (#476).

The default `response_pii_action` is **`warn`** because LLM-generated content is not company data. The real DLP boundary is the request path (where company data enters the LLM). Response scanning provides an audit trail (supporting evidence for EU AI Act Art. 14 human oversight) without breaking UX.

| Action | Streaming | Behaviour |
|--------|-----------|-----------|
| `allow` | streams normally | No response scan |
| `warn` **(default)** | streams normally | Response delivered unchanged; the stream is scanned **after** delivery (post-delivery observation, bounded capture) and the finding is recorded in signed evidence. Cannot recall PII already delivered. |
| `redact` | preventive — buffers the whole stream before release | Replace PII with `[REDACTED]` before the client sees the response |
| `block` | preventive — buffers the whole stream before deciding | Withhold the response with HTTP 451 |

Evidence records which of these happened (`classification.response_scan`: `enforcement: post_delivery_observation | observation | preventive`, `status: complete | incomplete` plus a reason), so an observed finding is never rendered as a redaction.

Escalation ladder when needed: `warn` → `redact` → `block`. Configure the baseline in `gateway.organization_policy.defaults.response_pii_action`; per agent, set the `data_classification` output booleans in the agent file (`output_scan` alone scans without changing the action; + `redact_output` → redact; + `block_on_pii` → block). The merge is monotonic — an agent may only tighten the baseline. The baseline level falls back to `defaults.pii_action` when unset, and an agent's input PII action never cascades to its response action.

#### Attachment scanning

Talon scans base64-encoded file attachments (PDF, TXT, CSV, HTML, images) embedded in LLM API requests. This covers OpenAI's `file` and `image_url` content blocks, the Responses API `input_file` blocks, and Anthropic's `document` / `image` blocks with `source.type: "base64"`.

The gateway extracts text from supported file formats, scans for PII (using the same classifier as request text), and scans for prompt injection patterns (using the attachment injection scanner). Images are logged for evidence but skip text-based scanning since no text can be extracted.

Configure via `gateway.organization_policy.defaults.attachment_policy` — the attachment policy is baseline-only in #266 (per-agent attachment overrides are deliberately not expressible yet):

| Setting | Values | Default | Description |
|---------|--------|---------|-------------|
| `action` | `block`, `strip`, `warn`, `allow` | `warn` | What to do when PII is found in an attachment |
| `injection_action` | `block`, `strip`, `warn` | `warn` | What to do when prompt injection is detected |
| `max_file_size_mb` | integer | `10` | Maximum decoded file size in MB |
| `allowed_types` | list of extensions | (all) | Only allow these file types (e.g. `["pdf", "txt", "csv"]`) |
| `blocked_types` | list of extensions | (none) | Block these file types (e.g. `["exe", "bat", "sh"]`) |

Action behaviour:

| Action | Behaviour |
|--------|-----------|
| `allow` | No attachment scanning (pass through) |
| `warn` | Scan attachments, log findings in evidence, forward unchanged **(default)** |
| `strip` | Remove file content blocks from the request before forwarding |
| `block` | Reject the entire request with HTTP 400 |

Example config:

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


### 7. Monitor and respond

Once traffic is flowing, use these operational controls:

**Kill switch** — stop a misbehaving use case without restarting Talon:

```bash
talon agents disable openclaw-gateway   # edits enabled: false in its agent file
talon agents enable openclaw-gateway    # to resume
```

The running server activates the change at its next re-scan (default every 2 s). From then on OpenClaw's requests are refused with `403 agent_disabled` before any provider call; requests already in flight finish. See [configuration reference](../reference/configuration.md#gateway-block).

**Audit queries** — inspect recent activity:

```bash
# Show recent evidence for the agent
talon audit list --agent openclaw-gateway --limit 20

# Show full evidence detail for a specific event
talon audit show <evidence_id>

# Verify one record's HMAC signature (each record is signed on its own; there is no chain)
talon audit verify <evidence_id>

# Cost summary
talon costs --tenant default
```

**PII verification** — confirm redaction is working:

```bash
# List recent evidence and check for PII annotations in the output
talon audit list --agent openclaw-gateway --limit 10
```

For a complete incident response workflow, see the [Incident Response Playbook](incident-response-playbook.md).

---

## Failure mode → defense mapping

What applies to OpenClaw's traffic through the gateway:

| Failure mode | Talon defense on the gateway | Config / control |
|---|---|---|
| PII in file attachments (PDF, CSV, etc.) | Attachment scanning with PII detection | `attachment_policy.action: warn` (default), escalate to `strip` or `block` |
| Prompt injection via file attachment | Attachment injection scanning | `attachment_policy.injection_action: warn` (default), escalate to `strip` or `block` |
| PII in prompts | Request PII scan before the provider call | `defaults.pii_action`, agent `data_classification` (`redact_input`, `block_on_pii`) |
| LLM returns PII in response | Response-path PII scanning (streaming + non-streaming): `warn` observes after delivery, `redact`/`block` prevent (and buffer streams) | `response_pii_action: warn` (default), escalate to `redact` or `block` |
| Forbidden tools offered to the model | Gateway tool governance (filter/block) on the request's `tools` array | `forbidden_tools: ["delete_*", "admin_*"]`, `tool_policy_action` |
| Runaway cost accumulation | Per-use-case cost caps, decided on an estimate before dispatch (not an invoice ceiling) | `policies.cost_limits.daily` / `.monthly` in the agent file |
| Request bursts | Per-use-case rate limit (`429 rate_limited`) | `gateway.rate_limits.per_agent_requests_per_min` |
| Use case misbehaving | `talon agents disable` (`403 agent_disabled` from the next re-scan) | [Kill switch](#7-monitor-and-respond) |
| Evidence tampering | Each record is HMAC-signed and verified on its own; there is no chain, so a deleted record is not detected ([LIMITATIONS §2](../../LIMITATIONS.md#2-evidence-boundary)) | `talon audit verify <id>` |

Not available for OpenClaw's gateway traffic (they apply only to native runs with `talon run` or to other paths, whatever the pack's agent file sets):

| Control | Where it actually applies |
|---|---|
| Circuit breaker (`rate_limits.circuit_breaker_*`) | Native runner only |
| Plan review (`compliance.plan_review`) | Native runner only |
| Governed memory (`memory.*`) | Native runner only |
| `tool_access.rego` (destructive-name patterns, row-count, dry-run and forbidden-value rules) | `tool_call` events on `POST /v1/graph/events` only |
| `tool_policies` per-tool PII actions | Nowhere: accepted, not enforced ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)); loading a file that sets it warns |

OpenClaw's own tool execution, skills and channel actions happen on its host and are outside every Talon boundary.

---

## Tool-aware governance

A pack agent file written by v1.18.3 or earlier contains a `tool_policies` block (`_default: argument_default: redact, result: redact`); the pack no longer writes it, and loading a file that has it warns. **It has no effect on OpenClaw's traffic**: remove it. The schema accepts per-tool `tool_policies`, but no gateway, MCP or native code path applies the per-tool PII actions ([LIMITATIONS §3](../../LIMITATIONS.md#3-tool-governance-boundary)); do not rely on it as a control. What applies on the gateway is the request and response PII policy above and the tool filtering of the request's `tools` array. For actions that need exact authorization (refunds, record changes), route them through the [Action Gateway](../reference/action-gateway.md) instead of letting OpenClaw execute them locally.

## Summary

| Before                         | After                          |
|--------------------------------|--------------------------------|
| OpenClaw → OpenAI directly     | OpenClaw → Talon → OpenAI      |
| No central audit               | Every request in `talon audit` |
| No PII or cost controls        | Per-use-case policy and limits on model traffic |

---

## You're done

You now have OpenClaw sending its model traffic for this provider through Talon. Talon records each request it evaluates, scans it for PII, and applies the use case's policy and cost limits. OpenClaw's local tool execution is not governed.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Cap cost or restrict models for OpenClaw | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Run OpenClaw + Talon in Docker (cloud-ready) | [Docker primer: OpenClaw + Talon](openclaw-talon-primer/docker-openclaw-talon-primer.md) |
| Export evidence for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Add another app (e.g. Slack bot) through the gateway | [Add Talon to your existing app](add-talon-to-existing-app.md) |
