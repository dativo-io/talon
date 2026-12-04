#!/bin/sh
# Seed OpenAI key so the gateway can forward OpenClaw traffic. Only OPENAI_API_KEY is used.
if [ -n "$OPENAI_API_KEY" ]; then
  printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key 2>/dev/null || true
fi
# Agent traffic key (#266): the key OpenClaw presents as Bearer.
if ! talon secrets list 2>/dev/null | grep -q openclaw-main-talon-key; then
  # A public demo key unless TALON_AGENT_KEY is passed to the container.
  printf '%s' "${TALON_AGENT_KEY:-talon-gw-openclaw-001}" | talon secrets set openclaw-main-talon-key 2>/dev/null || true
fi
GATEWAY_CONFIG="${GATEWAY_CONFIG_PATH:-/etc/talon/gateway/talon.config.gateway.yaml}"
exec talon serve --gateway --gateway-config="$GATEWAY_CONFIG" --port "${PORT:-8080}"
