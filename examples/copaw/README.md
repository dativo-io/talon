# CoPaw + Talon example

This folder contains example configs for governing [CoPaw](https://github.com/agentscope-ai/CoPaw) with Talon as the LLM gateway.

- **agent.talon.yaml** — Agent policy (cost limits, PII, audit).
- **talon.config.yaml** — Gateway config with the OpenAI provider and the organization baseline; the `copaw-gateway` use case and its key binding (`copaw-gateway-talon-key`) live in agent.talon.yaml.

Quick start:

1. `talon init --pack copaw --name copaw-gateway` (or copy these files).
2. `printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key`
3. Mint the use-case key: `COPAW_KEY="$(openssl rand -hex 24)"; printf '%s' "$COPAW_KEY" | talon secrets set copaw-gateway-talon-key`
4. `talon serve --host 127.0.0.1 --gateway`, with `TALON_ADMIN_KEY` set (step 2 of the guide below)
5. In CoPaw: Base URL = `http://127.0.0.1:8080/v1/proxy/openai/v1`, API Key = the value of `$COPAW_KEY`

Status: documented, not tested (no CI job runs CoPaw against these files). CoPaw's own skills and channel actions are not governed by Talon.

See [CoPaw integration guide](../../docs/guides/copaw-integration.md) for full steps.
