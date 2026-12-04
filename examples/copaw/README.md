# CoPaw + Talon example

This folder contains example configs for governing [CoPaw](https://github.com/agentscope-ai/CoPaw) with Talon as the LLM gateway.

- **agent.talon.yaml** — Agent policy (cost limits, PII, audit).
- **talon.config.yaml** — Gateway config with the OpenAI provider; the `copaw-main` agent identity lives in agent.talon.yaml (#266).

Quick start:

1. `talon init --pack copaw --name copaw-gateway` (or copy these files).
2. `printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key`
3. `talon serve --host 127.0.0.1 --gateway`, with `TALON_ADMIN_KEY` set (step 2 of the guide below)
4. In CoPaw: Base URL = `http://127.0.0.1:8080/v1/proxy/openai/v1`, API Key = `talon-gw-copaw-001`

See [CoPaw integration guide](../../docs/guides/copaw-integration.md) for full steps.
