#!/usr/bin/env bash
# Run the minimal gateway example.
# Requires: talon binary built (make build), OpenAI API key stored in vault.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TALON="$REPO_ROOT/bin/talon"

if [ ! -f "$TALON" ]; then
  echo "Error: talon binary not found at $TALON"
  echo "Run 'make build' from the repo root first."
  exit 1
fi

echo "Starting Talon gateway (minimal config)..."
echo "  Config: $SCRIPT_DIR/talon.config.yaml"
echo "  Policy: enforced; no blocking rule declared (PII action: warn)"
echo ""
echo "Point your app at:"
echo "  OPENAI_BASE_URL=http://127.0.0.1:8080/v1/proxy/openai/v1"
echo "  OPENAI_API_KEY=talon-gw-myapp-001"
echo ""
echo "Live metrics (admin key via X-Talon-Admin-Key): talon metrics --url http://127.0.0.1:8080"
echo ""

# This machine only. Without TALON_ADMIN_KEY the administrative endpoints accept
# every request: export it first for anything but a local trial.
"$TALON" serve --host 127.0.0.1 --port 8080 --gateway --gateway-config "$SCRIPT_DIR/talon.config.yaml"
