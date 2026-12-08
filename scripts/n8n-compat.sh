#!/usr/bin/env bash
# n8n x Talon conformance (#575; the pinned n8n profile shared with #576).
#
# Stock n8n nodes call the model through Talon's OpenAI-compatible gateway
# with the onboarding guide's settings (an OpenAI credential: Base URL
# <talon>/v1/proxy/openai/v1, API key = the use case's Talon key). A
# deterministic mock provider stands behind Talon and records what Talon
# forwarded; nothing calls a real provider. Checked (tests/n8n/check.py):
# Basic LLM Chain and AI Agent with the Chat Model's Responses API on and off,
# a tool round trip, JSON output, streaming through a streaming webhook, the
# HTTP Request node, a company PII denial with zero provider calls, and a
# forbidden tool removed before the model sees it; fallback that stays governed
# (an n8n fallback model on the Talon credential, and Talon's own provider
# fallback chain). Before the first workflow runs, model discovery through
# n8n's own REST endpoints: the OpenAI credential's connection test and the
# Chat Model's model picker list the provider's models the company policy
# permits (the mock lists one it blocks), and the use case still reads
# "Waiting for its first request". For a release that predates discovery
# (TALON_E2E_BINARY before v1.18.0, by `talon version`) those checks are
# NOT RUN, and the receipt says so.
#
# n8n: the pinned image through Docker (TALON_N8N_IMAGE), or a local n8n
# executable (TALON_N8N_BIN, node >= 24) where Docker is unavailable.
# Talon: TALON_E2E_BINARY (a release executable) or a source build.
# TALON_EXPECT_VERSION names a PUBLISHED release under test (the workflow's
# dispatch with a tag sets it): the run then tests that release's executable
# (TALON_E2E_BINARY) or image (TALON_IMAGE), which must report exactly that
# version, and never builds Talon. A TALON_E2E_BINARY that is set and names
# no executable is an error in every mode, never a reason to build one.
# Prerequisites: python3, curl, openssl; go for a source build.
#
# Network profile, TALON_N8N_NETWORK:
#   host     (default) n8n shares the host's network and Talon listens on the
#            host's loopback: n8n's Base URL is http://127.0.0.1:<port>/...
#   private  n8n and Talon are containers on one user-defined Docker network.
#            Talon runs the repository's image (./Dockerfile, which
#            docker-compose.yml builds; TALON_IMAGE names another, such as a
#            published release), listens on its container's interface and
#            publishes no port: n8n's Base URL is
#            http://talon:8080/v1/proxy/openai/v1, by service name (127.0.0.1
#            in n8n's container is n8n itself). Only n8n's port is published,
#            on the host's loopback. Also checked, from n8n's side of the
#            network: Talon's admin API answers the admin key and refuses no
#            credential and n8n's use-case key; n8n's credential store holds
#            the use-case key and no provider key; after Talon's container is
#            replaced, a new n8n container still streams through it with the
#            stored credential.
set -euo pipefail

N8N_IMAGE="${TALON_N8N_IMAGE:-n8nio/n8n:2.49.5@sha256:c349b24d6e242b4ea14d75e6f1a90c50e348cf4b1c4512b4a0a50219ead6533d}"
TALON_PORT=18080 MOCK_PORT=18999 BACKUP_PORT=18998 DROP_PORT=18997 N8N_PORT=15678
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NETWORK="${TALON_N8N_NETWORK:-host}"
case "$NETWORK" in
  host | private) ;;
  *) echo "n8n-compat: TALON_N8N_NETWORK must be host or private, got '$NETWORK'" >&2; exit 2 ;;
esac
if [ "$NETWORK" = private ] && [ -n "${TALON_N8N_BIN:-}${TALON_E2E_BINARY:-}" ]; then echo "n8n-compat: the private profile runs n8n and Talon from their images (TALON_N8N_IMAGE, TALON_IMAGE); unset TALON_N8N_BIN and TALON_E2E_BINARY" >&2; exit 2; fi
# Which Talon is tested is settled here, before anything is built or started
# (#579: a failed download left TALON_E2E_BINARY empty, and a run meant for a
# published release built this checkout instead).
EXPECT_VERSION="${TALON_EXPECT_VERSION:-}"; EXPECT_VERSION="${EXPECT_VERSION#v}"
if [ -n "${TALON_E2E_BINARY+set}" ] && { [ ! -f "$TALON_E2E_BINARY" ] || [ ! -x "$TALON_E2E_BINARY" ]; }; then
  echo "n8n-compat: TALON_E2E_BINARY is set to '$TALON_E2E_BINARY', which is not an executable; unset it to test a source build" >&2; exit 2
fi
if [ -n "$EXPECT_VERSION" ] && [ "$NETWORK" = host ] && [ -z "${TALON_E2E_BINARY:-}" ]; then
  echo "n8n-compat: TALON_EXPECT_VERSION=$EXPECT_VERSION tests a published release: set TALON_E2E_BINARY to its executable (a source build is not that release)" >&2; exit 2
fi
if [ -n "$EXPECT_VERSION" ] && [ "$NETWORK" = private ] && [ -z "${TALON_IMAGE:-}" ]; then
  echo "n8n-compat: TALON_EXPECT_VERSION=$EXPECT_VERSION tests a published release: set TALON_IMAGE to its image (an image built from this checkout is not that release)" >&2; exit 2
fi
missing=()
for tool in python3 curl openssl; do command -v "$tool" >/dev/null 2>&1 || missing+=("$tool"); done
if [ -z "${TALON_N8N_BIN:-}" ]; then command -v docker >/dev/null 2>&1 || missing+=("docker (or TALON_N8N_BIN)"); fi
if [ "${#missing[@]}" -gt 0 ]; then echo "n8n-compat: missing prerequisite(s): ${missing[*]}" >&2; exit 2; fi

# The reader of `n8n execute` output has its own regression tests (#575).
python3 "$REPO_ROOT/tests/n8n/test_n8n_output.py" -q

W="$(mktemp -d "${TMPDIR:-/tmp}/n8n-compat.XXXXXX")"
echo "$NETWORK" > "$W/network.txt"
pids=()
n8n_container="" talon_container="" NET="" built_image=""
cleanup() {
  for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
  for c in "$n8n_container" "$talon_container"; do if [ -n "$c" ]; then docker rm -f "$c" >/dev/null 2>&1 || true; fi; done
  if [ -n "$NET" ]; then docker network rm "$NET" >/dev/null 2>&1 || true; fi
  if [ -n "$built_image" ]; then docker rmi "$built_image" >/dev/null 2>&1 || true; fi
  if [ -z "${KEEP_N8N_COMPAT:-}" ]; then rm -rf "$W"; else echo "n8n-compat: run directory kept: $W"; fi
}
trap cleanup EXIT

# --- Talon, set up as the onboarding guide does --------------------------
MOCK_HOST=127.0.0.1 TALON_URL="http://127.0.0.1:$TALON_PORT" N8N_LISTEN=127.0.0.1 n8n_net=(--network host) n8n_publish=()
if [ "$NETWORK" = private ]; then
  # The mock providers stand for the provider's API outside the network:
  # they listen on its gateway address, which Talon's container reaches and
  # nothing off this host does.
  NET="talon-n8n-private-$$"
  docker network create --driver bridge "$NET" > /dev/null
  MOCK_HOST="$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$NET")"
  TALON_URL="http://talon:8080" N8N_LISTEN=0.0.0.0 n8n_net=(--network "$NET") n8n_publish=(-p "127.0.0.1:$N8N_PORT:$N8N_PORT")
  if [ -z "${TALON_IMAGE:-}" ]; then
    built_image="talon-n8n-compat:$$" TALON_IMAGE="talon-n8n-compat:$$"
    docker build -q -t "$built_image" "$REPO_ROOT" > /dev/null
  fi
elif [ -n "${TALON_E2E_BINARY:-}" ]; then
  TALON="$TALON_E2E_BINARY"
else
  (cd "$REPO_ROOT" && go build -o "$W/talon" ./cmd/talon)
  TALON="$W/talon"
fi
# The CLI of the Talon under test. In the private profile: the image's own
# binary, in a one-off container without network on the installation's files
# (as `docker compose run --rm talon ...` beside the server).
talon_cli() {
  if [ "$NETWORK" = host ]; then "$TALON" "$@"; return; fi
  docker run --rm -i --network none --user "$(id -u):$(id -g)" -v "$W:$W" -w "$W/install" \
    -e HOME -e TALON_SECRETS_KEY -e TALON_SIGNING_KEY -e TALON_ADMIN_KEY --entrypoint talon "$TALON_IMAGE" "$@"
}
mkdir -p "$W/talon-home" "$W/install"
cd "$W/install"
export HOME="$W/talon-home"
unset TALON_DATA_DIR TALON_SECRETS_KEY TALON_SIGNING_KEY TALON_ADMIN_KEY TALON_AGENTS_DIR TALON_GATEWAY_CONFIG
talon_cli version > "$W/talon-version.txt" 2>&1 || true
if [ -n "$EXPECT_VERSION" ] && [ "$(head -n1 "$W/talon-version.txt")" != "Talon $EXPECT_VERSION" ]; then
  echo "FAIL n8n-compat: the Talon under test reports '$(head -n1 "$W/talon-version.txt")', not 'Talon $EXPECT_VERSION'" >&2; exit 1
fi
# The primary mock answers gpt-4o with a transient 503 (Talon's provider
# fallback then uses the backup); the backup mock answers everything.
MOCK_BIND="$MOCK_HOST" python3 "$REPO_ROOT/tests/n8n/mock_openai.py" "$MOCK_PORT" "$W/requests.jsonl" gpt-4o & pids+=($!)
MOCK_BIND="$MOCK_HOST" python3 "$REPO_ROOT/tests/n8n/mock_openai.py" "$BACKUP_PORT" "$W/requests-backup.jsonl" & pids+=($!)
# A provider that sends success headers and then breaks off the answer.
MOCK_BIND="$MOCK_HOST" python3 "$REPO_ROOT/tests/n8n/mock_openai.py" "$DROP_PORT" "$W/requests-drop.jsonl" "*" & pids+=($!)
(umask 077; printf 'TALON_SECRETS_KEY=%s\nTALON_SIGNING_KEY=%s\nTALON_ADMIN_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > talon.env)
set -a
# talon.env is generated just above, so there is nothing to follow.
# shellcheck source=/dev/null
. ./talon.env
set +a
# Talon falls back only to a candidate it can price under a cost cap (it
# refuses an unpriced one: "pricing_unavailable"), so the backup provider gets
# a pricing entry through the existing pricing_file setting.
# The added provider changes the prices, so they get their own revision
# (#583): Talon refuses the shipped revision naming other prices.
{ sed 's/^revision: .*/revision: "n8n-compat"/' "$REPO_ROOT/internal/pricing/default_models.yaml"
  printf '  openai-backup:\n    models:\n      gpt-4o-mini:\n        input_per_1m: 0.15\n        output_per_1m: 0.60\n'
  printf '  openai-drop:\n    models:\n      gpt-4o-mini:\n        input_per_1m: 0.15\n        output_per_1m: 0.60\n'
} > pricing.yaml
cat > talon.config.yaml <<YAML
agents_dir: ./agents
llm:
  pricing_file: $W/install/pricing.yaml
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://$MOCK_HOST:$MOCK_PORT"
      fallback:
        - provider: openai-backup
          model: gpt-4o-mini
    openai-backup:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://$MOCK_HOST:$BACKUP_PORT"
    openai-drop:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://$MOCK_HOST:$DROP_PORT"
  organization_policy:
    defaults:
      pii_action: block
      daily_cost: 50
      monthly_cost: 500
    constraints:
      forbidden_tools: ["delete_*"]
      # The mock lists this model too: model discovery must not offer it.
      blocked_models: ["gpt-4-turbo"]
YAML
printf '%s' mock-provider-key | talon_cli secrets set openai-api-key >/dev/null
talon_cli agents add n8n-support --owner support-ops --description "n8n Customer Support workflow" > "$W/register.txt"
KEY="$(awk '/Application key/{getline; gsub(/^ +| +$/,""); print; exit}' "$W/register.txt")"
[ -n "$KEY" ] || { echo "FAIL n8n-compat: talon agents add printed no key" >&2; exit 1; }
start_talon() {
  if [ "$NETWORK" = private ]; then
    # Reachable as "talon" on the network only: listening on the container's
    # interface, no port published.
    talon_container="talon-n8n-compat-talon-$$"
    docker run -d --name "$talon_container" --network "$NET" --network-alias talon --user "$(id -u):$(id -g)" -v "$W:$W" -w "$W/install" \
      -e HOME -e TALON_SECRETS_KEY -e TALON_SIGNING_KEY -e TALON_ADMIN_KEY "$TALON_IMAGE" \
      serve --host 0.0.0.0 --port 8080 --gateway --gateway-config talon.config.yaml > /dev/null
    for _ in $(seq 1 300); do docker exec "$talon_container" wget -q -O /dev/null http://127.0.0.1:8080/health 2>/dev/null && return 0; sleep 0.2; done
    echo "FAIL n8n-compat: talon serve did not start" >&2; docker logs "$talon_container" 2>&1 | tail -20 >&2; exit 1
  fi
  "$TALON" serve --host 127.0.0.1 --port "$TALON_PORT" --gateway --gateway-config talon.config.yaml > "$W/serve.log" 2>&1 & pids+=($!)
  for _ in $(seq 1 300); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$TALON_PORT/v1/secrets")" = 401 ] && break; sleep 0.1; done
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$TALON_PORT/v1/secrets")" = 401 ] || { echo "FAIL n8n-compat: talon serve did not start" >&2; tail -20 "$W/serve.log" >&2; exit 1; }
}
start_talon

# --- n8n: the same commands through Docker or a local executable ---------
n8n_vars=(
  "N8N_USER_FOLDER=$W/n8n" "HOME=$W/n8n-home" "N8N_ENCRYPTION_KEY=$(openssl rand -hex 24)"
  "N8N_DIAGNOSTICS_ENABLED=false" "N8N_VERSION_NOTIFICATIONS_ENABLED=false" "N8N_TEMPLATES_ENABLED=false"
  "N8N_PERSONALIZATION_ENABLED=false" "N8N_LOG_LEVEL=info" "N8N_PORT=$N8N_PORT" "N8N_LISTEN_ADDRESS=$N8N_LISTEN"
)
mkdir -p "$W/n8n" "$W/n8n-home"
n8n_cli() {
  if [ -n "${TALON_N8N_BIN:-}" ]; then
    env "${n8n_vars[@]}" "$TALON_N8N_BIN" "$@"
  else
    local e=(); for v in "${n8n_vars[@]}"; do e+=(-e "$v"); done
    docker run --rm "${n8n_net[@]}" --user "$(id -u):$(id -g)" -v "$W:$W" "${e[@]}" --entrypoint n8n "$N8N_IMAGE" "$@"
  fi
}
python3 "$REPO_ROOT/tests/n8n/workflows.py" "$W/wf" "$TALON_URL" "$KEY" >/dev/null
mkdir -p "$W/wf/workflows" && mv "$W"/wf/w*.json "$W/wf/workflows/"
n8n_cli import:credentials --input="$W/wf/credentials.json" > "$W/import-credentials.log" 2>&1
n8n_cli import:workflow --separate --input="$W/wf/workflows" > "$W/import-workflows.log" 2>&1
lines() { if [ -f "$W/${1:-requests}.jsonl" ]; then wc -l < "$W/${1:-requests}.jsonl" | tr -d ' '; else echo 0; fi; }
n8n_server() { # n8n_server <name> [extra env...]: n8n as a server; its log is $W/<name>.log, or the container's
  local name="$1"; shift
  if [ -n "${TALON_N8N_BIN:-}" ]; then
    env "${n8n_vars[@]}" "$@" "$TALON_N8N_BIN" start > "$W/$name.log" 2>&1 & server_pid=$!; pids+=("$server_pid")
  else
    n8n_container="talon-$name-$$"
    local e=(); for v in "${n8n_vars[@]}" "$@"; do e+=(-e "$v"); done
    docker run -d --name "$n8n_container" "${n8n_net[@]}" "${n8n_publish[@]}" --user "$(id -u):$(id -g)" -v "$W:$W" "${e[@]}" --entrypoint n8n "$N8N_IMAGE" start > /dev/null
  fi
}

# Model discovery before any workflow runs: n8n's credential test and model
# picker through n8n's REST API, which needs n8n as a server. The session
# cookie is read by the client, so it need not be marked Secure on plain HTTP.
n8n_server n8n-discovery N8N_SECURE_COOKIE=false
# /healthz answers before the REST API is up ("n8n is starting up").
settings=""
for _ in $(seq 1 360); do
  settings="$(curl -s "http://127.0.0.1:$N8N_PORT/rest/settings" || true)"
  case "$settings" in *'"data"'*) break ;; esac
  sleep 0.5
done
case "$settings" in *'"data"'*) ;; *)
  echo "FAIL n8n-compat: n8n's REST API did not come up" >&2
  { if [ -n "${TALON_N8N_BIN:-}" ]; then tail -20 "$W/n8n-discovery.log"; else docker logs --tail 20 "$n8n_container"; fi; } >&2 || true
  exit 1 ;;
esac
python3 "$REPO_ROOT/tests/n8n/discovery.py" "http://127.0.0.1:$N8N_PORT" "$W/wf/credentials.json" "$W/discovery.json"
if [ -n "${TALON_N8N_BIN:-}" ]; then
  kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true
else
  docker rm -f "$n8n_container" > /dev/null 2>&1 || true; n8n_container=""
fi
talon_cli agents show n8n-support > "$W/agents-show-discovery.txt" 2>&1 || true
lines > "$W/requests-after-discovery.txt"
echo "n8n-compat: model discovery through n8n's credential test and model picker"

for f in "$W"/wf/workflows/w*.json; do
  id="$(basename "$f" .json)"
  case "$id" in *stream*) continue ;; esac
  before="$(lines)"; before_backup="$(lines requests-backup)"
  set +e; n8n_cli execute --id="$id" > "$W/out-$id.txt" 2>&1; code=$?; set -e
  echo "$code" > "$W/exit-$id.txt"; echo "$before $(lines)" > "$W/slice-$id.txt"
  echo "$before_backup $(lines requests-backup)" > "$W/slice-backup-$id.txt"
  echo "n8n-compat: executed $id (exit $code)"
done

# The private profile's boundary, observed from n8n's side of the network,
# and n8n's credential store; then Talon's container is replaced by a new one
# on the same data (a deployment's restart or upgrade): the streaming below
# runs through a NEW n8n container against the NEW Talon container with the
# credential stored at import.
if [ "$NETWORK" = private ]; then
  # Both keys reach the probe through its environment; it prints statuses only.
  KEY="$KEY" docker run --rm "${n8n_net[@]}" -e KEY -e TALON_ADMIN_KEY --entrypoint node "$N8N_IMAGE" -e '
const get = (path, headers) => fetch("http://talon:8080" + path, {headers}).then((r) => r.status, (e) => "error " + (e.cause && e.cause.code));
Promise.all([get("/health", {}), get("/v1/secrets", {}), get("/v1/secrets", {Authorization: "Bearer " + process.env.KEY}), get("/v1/secrets", {"X-Talon-Admin-Key": process.env.TALON_ADMIN_KEY})])
  .then(([health, noauth, usecase, admin]) => console.log(JSON.stringify({health, noauth, usecase, admin})));' > "$W/private-probe.json" 2>&1 || true
  n8n_cli export:credentials --all --decrypted --output="$W/n8n-credentials.json" > "$W/export-credentials.log" 2>&1 || true
  docker logs "$talon_container" > "$W/serve.log" 2>&1
  docker rm -f "$talon_container" > /dev/null; talon_container=""
  start_talon
fi
# Streaming needs n8n as a server: a streaming webhook in front of the agent.
for id in w9streamresp0001 wAstreamcompl001; do n8n_cli publish:workflow --id="$id" > "$W/publish-$id.log" 2>&1; done
n8n_server n8n-server
registered=0
for _ in $(seq 1 360); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$N8N_PORT/healthz")" = 200 ]; then
    registered="$(python3 -c "import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute('select count(*) from webhook_entity').fetchone()[0])" "$W/n8n/.n8n/database.sqlite" 2>/dev/null || echo 0)"
    [ "$registered" -ge 2 ] && break
  fi
  sleep 0.5
done
[ "$registered" -ge 2 ] || { echo "FAIL n8n-compat: n8n registered $registered of 2 streaming webhooks" >&2; exit 1; }
for path in talon-stream-responses talon-stream-completions; do
  before="$(lines)"
  curl -sN --max-time 60 -X POST -H 'Content-Type: application/json' -d '{}' "http://127.0.0.1:$N8N_PORT/webhook/$path" > "$W/body-$path.txt" || true
  echo "$before $(lines)" > "$W/slice-$path.txt"
  echo "n8n-compat: streamed through webhook $path"
done

talon_cli agents show n8n-support > "$W/agents-show.txt" 2>&1 || true
if [ "$NETWORK" = private ]; then docker logs "$talon_container" >> "$W/serve.log" 2>&1; fi
# Signed evidence: every record this run produced, through Talon's own verifier.
talon_cli audit export --format signed-json --output "$W/evidence.json" > /dev/null 2>&1 || true
talon_cli audit verify --file "$W/evidence.json" > "$W/audit-verify.txt" 2>&1 || true

# The receipt: exactly what was tested.
if [ -n "${TALON_N8N_BIN:-}" ]; then
  n8n_what="local n8n $("$TALON_N8N_BIN" --version 2>/dev/null | tail -1), node $(node --version)"
else
  n8n_what="$N8N_IMAGE (node $(docker run --rm --entrypoint node "$N8N_IMAGE" --version))"
fi
# Where the Talon under test came from: stated, never inferred from a path.
if [ -n "$EXPECT_VERSION" ]; then talon_origin="published release v$EXPECT_VERSION"
elif [ -n "$built_image" ]; then talon_origin="image built from this checkout"
elif [ "$NETWORK" = private ]; then talon_origin="given image"
elif [ -n "${TALON_E2E_BINARY:-}" ]; then talon_origin="given executable"
else talon_origin="source build of this checkout ($(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null || echo "no git"))"; fi
talon_what="$(head -n1 "$W/talon-version.txt"), commit $(sed -n 's/^Commit: *//p' "$W/talon-version.txt" | head -n1), $talon_origin"
if [ "$NETWORK" = private ]; then
  talon_what="$talon_what (image $TALON_IMAGE, $(docker image inspect -f '{{.Id}}{{range .RepoDigests}} {{.}}{{end}}' "$TALON_IMAGE")); private network $NET, Talon at $TALON_URL, providers at $MOCK_HOST"
else
  talon_what="$talon_what (executable sha256 $(sha256sum "$TALON" | cut -c1-64)); host network"
fi
receipt="n8n-compat receipt: $talon_what; $n8n_what; python $(python3 -c 'import platform; print(platform.python_version())')"
echo "$receipt"
passed=1
python3 "$REPO_ROOT/tests/n8n/check.py" "$W" | tee "$W/check.txt" || passed=0
# On a runner, the run's page states what was tested and the verdict.
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  { echo "### n8n compatibility ($NETWORK network)"; echo '```'; echo "$receipt"; grep -E '^(FAIL|NOTE) |^PASS n8n-compat' "$W/check.txt" || true; echo '```'; } >> "$GITHUB_STEP_SUMMARY"
fi
[ "$passed" = 1 ]
