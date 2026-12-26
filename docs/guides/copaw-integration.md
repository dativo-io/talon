# How to govern CoPaw with Talon

**Credential handling:** Load `OPENAI_API_KEY` or `DASHSCOPE_API_KEY`, depending on your provider. Load real credentials from your secret manager; pass values to `talon secrets set` on stdin. Keep generated Talon use-case keys in the intended application's secret store. For authenticated remote deployments, follow the secure installation procedure in the [existing application guide](add-talon-to-existing-app.md).

This guide shows how to route CoPaw's LLM traffic through Talon so every request Talon evaluates is recorded and policy-checked. CoPaw is an open-source personal AI assistant (AgentScope/Alibaba DAMO) with multi-channel support (DingTalk, Feishu, Discord, etc.). Allow about 15 minutes.

For a Docker-based setup, see the [CoPaw + Talon primer](copaw-talon-primer/docker-copaw-talon-primer.md).

**Status:** Documented, not tested. No CI job or recorded run drives CoPaw through Talon; the configuration on this page and in [`examples/copaw`](../../examples/copaw/) is described, and the Talon side (Chat Completions on `/v1/proxy/openai`, the `/v1/copaw/*` read endpoints) is covered by the gateway's and server's own tests. Inventory row: [integration inventory](choosing-integration-path.md#integration-inventory).

**Boundary and bypass:** Talon governs only the model requests CoPaw sends to Talon's URL with its use-case key. CoPaw's skills, tools and channel actions (DingTalk, Feishu, Discord …) run in CoPaw and are not governed, and a provider key configured in CoPaw reaches the provider directly. See [LIMITATIONS](../../LIMITATIONS.md#3-tool-governance-boundary).

## Prerequisites

- Talon installed ([install](../QUICKSTART.md#install-native-binary): `curl -fsSL https://github.com/dativo-io/talon/releases/latest/download/install.sh | sh` installs the latest published release with its own installer, `releases/download/vX.Y.Z/install.sh` with `TALON_VERSION=vX.Y.Z` pins one, or a source build, `go install github.com/dativo-io/talon/cmd/talon@vX.Y.Z`)
- CoPaw installed (`pip install copaw` or from source)
- Your real LLM provider API key (OpenAI, DashScope, or other OpenAI-compatible provider)

## Steps

### 1. Install Talon and generate CoPaw config

```bash
# Generate a gateway-ready project pre-configured for CoPaw:
mkdir talon-copaw && cd talon-copaw
talon init --pack copaw --name copaw-gateway
# Or run `talon init` and choose CoPaw from the wizard.
```

This creates `agent.talon.yaml` — the **`copaw-gateway` agent**: CoPaw's Talon traffic identity (`agent.key.secret_name: copaw-gateway-talon-key`) plus its policy override (cost limits, gateway model allowlist, `metadata.tags: [copaw]` for the CoPaw stats endpoints) — and `talon.config.yaml` (gateway config with providers and the organization baseline under `organization_policy`).

### 2. Set the vault key, store the real provider key, mint the agent key

```bash
export TALON_SECRETS_KEY=$(openssl rand -hex 32)
printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key
# Or for DashScope: printf '%s' "$DASHSCOPE_API_KEY" | talon secrets set dashscope-api-key

# Mint the agent key CoPaw will present (bound via agent.key.secret_name)
COPAW_KEY="$(openssl rand -hex 24)"
printf '%s' "$COPAW_KEY" | talon secrets set copaw-gateway-talon-key

export TALON_ADMIN_KEY=$(openssl rand -hex 32)   # operator key (commands such as `talon agents --url` need it); without one the administrative endpoints accept every request
talon serve --host 127.0.0.1 --gateway           # this machine only, as in add-talon-to-existing-app.md, "3. Start Talon"
```

Use the **same** `TALON_SECRETS_KEY` when running `talon secrets set` and `talon serve`. The **agent key** (`$COPAW_KEY`) is the token CoPaw sends to Talon; it resolves to the `copaw-gateway` agent (and its derived tenant) and goes into CoPaw's provider `api_key` field.

### 3. Confirm the gateway is running

```bash
curl -s -X POST http://localhost:8080/v1/proxy/openai/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $COPAW_KEY" \
  -d '{"model":"gpt-5.4-mini","messages":[{"role":"user","content":"Say hi"}]}'
```

You should get a JSON completion. The pack allows `gpt-6.2-sol`, `gpt-6-luna` and `gpt-5.4-mini` (**Unreleased:** on `main`, not in v1.18.5 or earlier, where they are `gpt-4o` and `gpt-4o-mini`, which [OpenAI shuts down on 2027-01-14](operate-ai-use-cases.md#how-do-i-replace-a-model-that-its-provider-shuts-down)). If Talon runs on another host, use the `https://` address of the TLS proxy in front of it ([When the application runs on another machine](add-talon-to-existing-app.md#when-the-application-runs-on-another-machine)).

### 4. Point CoPaw at the gateway

CoPaw stores provider settings in `~/.copaw.secret/providers.json` and can be configured via the **CoPaw Console** (port 8088) or the CoPaw CLI.

**Option A — CoPaw Console (Settings → Models):**

1. Open the CoPaw web UI (e.g. `http://localhost:8088`).
2. Go to **Settings → Models**.
3. Select the provider you use (e.g. OpenAI or a custom one).
4. Set **Base URL** to `http://127.0.0.1:8080/v1/proxy/openai/v1` (for a Talon on another host, its TLS proxy's `https://` address with the same path).
5. Set **API Key** to the agent key you minted in step 2 (`$COPAW_KEY`).
6. Select a model the pack allows. For CoPaw's tools choose `gpt-5.4-mini`: over Chat Completions, OpenAI takes tools for `gpt-6-luna` only with `reasoning_effort: none`.
7. Save. CoPaw will use this endpoint for all LLM calls.

**Option B — Environment variables (when starting CoPaw):**

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8080/v1/proxy/openai/v1
export OPENAI_API_KEY=$COPAW_KEY
copaw run
```

**Option C — CoPaw CLI / REST API:**

Use `copaw providers` or the REST API to set the provider's `base_url` and `api_key` to the Talon gateway URL and the agent key.

**Important:**

- The **API Key** in CoPaw is the Talon **agent key** (`$COPAW_KEY`), not your real OpenAI/DashScope key. Talon resolves the `copaw-gateway` agent by this key and injects the real key when forwarding.
- Base URL must end with `/v1` so that paths like `chat/completions` become `.../v1/chat/completions`.
- Rotation: the stdin-based `talon secrets set copaw-gateway-talon-key` procedure + restart Talon, then update CoPaw — one active key per agent, never two.

### 5. Verify

Send a message through CoPaw (Console or any connected channel), then check the audit trail:

```bash
talon audit list
talon audit list --agent copaw-gateway
```

Evidence rows will show `agent_id: copaw-gateway`. `GET /v1/copaw/stats` and `GET /v1/copaw/alerts` (admin key) return CoPaw-specific request counts, cost and alerts (driven by the `copaw` entry in the agent's `metadata.tags`).

### 6. Policy and monitoring

- **Always enforced:** there is no shadow posture (#442) — the action each rule declares is what happens. Check the files before pointing CoPaw at Talon (`talon doctor` for `talon.config.yaml`, `talon validate` for the agent file), start with permissive actions (`pii_action: warn`), and tighten after reviewing `talon audit list --agent copaw-gateway`.
- **Cost limits:** Adjust `policies.cost_limits.daily` and `.monthly` in the agent file — each replaces the organization baseline cap when > 0.
- **PII:** Set the floor in `gateway.organization_policy.defaults.pii_action`; tighten per agent via the `policies.data_classification` booleans (`input_scan` + `redact_input` → redact; `block_on_pii` → block; `input_scan` alone scans without changing the action). The merge is monotonic — an agent can only tighten the org floor, never weaken it.

## Troubleshooting

| Symptom | Cause | Fix |
|--------|--------|-----|
| "Invalid or missing agent key" | CoPaw is not sending the agent key, or key mismatch | Set CoPaw's API Key to exactly the value minted into `copaw-gateway-talon-key`. |
| "Service configuration error" | Vault key mismatch | Use the same `TALON_SECRETS_KEY` for `talon secrets set` and `talon serve`. |
| 404 on chat/completions | Base URL missing `/v1` | Use `http://127.0.0.1:8080/v1/proxy/openai/v1` (trailing `/v1`). |
| CoPaw uses DashScope | Provider base URL | Add a `dashscope` provider in Talon gateway config with `base_url: https://dashscope.aliyuncs.com/compatible-mode` (no trailing `/v1`; gateway appends the path) and point CoPaw at `http://127.0.0.1:8080/v1/proxy/dashscope/v1`. |

## See also

- [Choosing an integration path](choosing-integration-path.md)
- [OpenClaw integration](openclaw-integration.md) (same gateway pattern)
- [CoPaw + Talon Docker primer](copaw-talon-primer/docker-copaw-talon-primer.md)

---

## You're done

You now have CoPaw sending its model traffic through Talon. Talon records each request it evaluates, scans it for PII, and applies the use case's policy and cost limits. CoPaw's own skills and channel actions are not governed.

**Next steps:**

| I want to… | Doc |
|------------|-----|
| Cap cost or restrict models for CoPaw | [How to cap daily spend per team or application](cost-governance-by-agent.md) |
| Run CoPaw + Talon in Docker | [CoPaw + Talon Docker primer](copaw-talon-primer/docker-copaw-talon-primer.md) |
| Export evidence for auditors | [How to export evidence for auditors](compliance-export-runbook.md) |
| Add another app through the gateway | [Add Talon to your existing app](add-talon-to-existing-app.md) |
