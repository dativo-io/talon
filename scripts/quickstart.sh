#!/usr/bin/env bash
# Talon published-image quickstart (#463, #575): one command, no Git clone, no
# Go, no provider key, no paid inference. It runs the PUBLISHED Talon image (or,
# for testing, a local binary) and shows three things: one useful request
# Talon allows and forwards, answered by a SYNTHETIC provider (a few lines of
# Perl started next to Talon, inside its container; its answer says it is
# synthetic: no model is called); a request Talon blocks before any provider
# (personal data), plus a model-policy denial and an unknown key, with the
# synthetic provider's own request count as the proof that it received the
# allowed request only; and the signed evidence of the three decisions,
# verified with `talon audit verify`.
# It prints the image digest it ran and the elapsed time of each phase:
# artifact download, startup, demonstration, evidence verification.
#
#   curl -fsSL https://raw.githubusercontent.com/dativo-io/talon/vX.Y.Z/scripts/quickstart.sh | TALON_VERSION=X.Y.Z bash
#
# Fetch the script from the release tag it runs (vX.Y.Z), not from main: the
# tag is what release verification executed against that image.
#
# Environment:
#   TALON_VERSION          release to run (X.Y.Z); image ghcr.io/dativo-io/talon:<version>
#   TALON_IMAGE            full image reference instead (for example a digest pin)
#   TALON_QUICKSTART_PORT  host port on 127.0.0.1 (default 18080)
#   TALON_QUICKSTART_NO_PULL 1 = use the image already on this host (a locally built tag)
#   TALON_QUICKSTART_KEEP  1 = leave the container and its data volume running
#                          (then: docker exec <name> talon audit list)
#   TALON_QUICKSTART_BIN   run this local talon binary instead of Docker (tests;
#                          needs perl on this host for the synthetic provider)
# Needs: bash, curl, and Docker (unless TALON_QUICKSTART_BIN); the image must
# contain perl, which the release image declares (perl-base). Changes
# nothing outside a temporary directory, one container and one volume.
set -euo pipefail

# Seconds with tenths where date(1) has %N (GNU), whole seconds elsewhere.
now() { if [ "$(date +%N)" != "%N" ] && [ "$(date +%N)" != "N" ]; then date +%s.%N; else date +%s; fi; }
took() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1fs", b - a }'; }
started=$(now)
PORT="${TALON_QUICKSTART_PORT:-18080}"
NAME="talon-quickstart-$$"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/talon-quickstart.XXXXXX")"
BIN="${TALON_QUICKSTART_BIN:-}"
serve_pid="" synth_pid=""
# The synthetic provider: an OpenAI-compatible endpoint that answers every
# request with one fixed, labeled chat completion and writes one line per
# request it receives. It reads no key and calls nothing. Docker: inside
# Talon's container (the release image ships perl); local binary: on this
# host, next to Talon's port.
if [ -n "$BIN" ]; then SYNTH_PORT="$((PORT + 1))" SYNTH_REQUESTS="$WORK/synthetic.requests"; else SYNTH_PORT=18999 SYNTH_REQUESTS=/tmp/talon-quickstart-synthetic.requests; fi
SYNTH='use IO::Socket::INET;
my $s = IO::Socket::INET->new(LocalAddr => "127.0.0.1", LocalPort => $ENV{QS_SYNTH_PORT}, Listen => 8, ReuseAddr => 1) or die "synthetic provider: $!";
open(my $n, ">>", $ENV{QS_SYNTH_REQUESTS}) or die "synthetic provider: $!";
my $b = q({"id":"chatcmpl-synthetic","object":"chat.completion","created":0,"model":"gpt-4o-mini","choices":[{"index":0,"message":{"role":"assistant","content":"SYNTHETIC ANSWER, no model was called: the customer asks for the shipping fee back because the order arrived two days late."},"finish_reason":"stop"}],"usage":{"prompt_tokens":24,"completion_tokens":24,"total_tokens":48}});
while (my $c = $s->accept) {
  my ($len, $l) = (0);
  while (defined($l = <$c>) && $l ne "\r\n") { $len = $1 if $l =~ /^Content-Length:\s*(\d+)/i }
  read($c, my $req, $len) if $len;
  syswrite($n, "request\n");
  print $c "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " . length($b) . "\r\nConnection: close\r\n\r\n$b";
  close $c;
}'

if [ -z "$BIN" ]; then
  IMAGE="${TALON_IMAGE:-}"
  if [ -z "$IMAGE" ]; then
    [ -n "${TALON_VERSION:-}" ] || { echo "Set TALON_VERSION=X.Y.Z (a published release) or TALON_IMAGE; this quickstart never assumes 'latest'." >&2; exit 2; }
    IMAGE="ghcr.io/dativo-io/talon:${TALON_VERSION#v}"
  fi
  command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
fi
command -v curl >/dev/null || { echo "curl is required" >&2; exit 2; }
if [ -n "$BIN" ]; then command -v perl >/dev/null || { echo "perl is required with TALON_QUICKSTART_BIN (it runs the synthetic provider)" >&2; exit 2; }; fi

cleanup() {
  code=$?
  for p in "$serve_pid" "$synth_pid"; do if [ -n "$p" ]; then kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; fi; done
  if [ -n "$BIN" ] && [ "$code" -ne 0 ]; then tail -n 20 "$WORK/synthetic.log" "$WORK/serve.log" 2>/dev/null | sed 's/^/  /' >&2 || true; fi
  if [ -z "$BIN" ] && [ "${TALON_QUICKSTART_KEEP:-0}" != "1" ]; then
    if [ "$code" -ne 0 ]; then docker logs --tail 40 "$NAME" 2>&1 | sed 's/^/  talon: /' >&2 || true; fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker volume rm "$NAME-data" >/dev/null 2>&1 || true
  fi
  [ "${TALON_QUICKSTART_KEEP:-0}" = "1" ] || rm -rf "$WORK"
  exit "$code"
}
trap cleanup EXIT

# A random key for this run only; it never leaves this machine.
rand() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
AGENT_KEY="qs_$(rand 24)"
SECRETS_KEY="$(rand 16)"

cat >"$WORK/talon.config.yaml" <<YAML
# Company policy for the quickstart: PII in a request is blocked, only one
# model is allowed. The provider is the synthetic one: nothing leaves this
# machine, and no model is called.
gateway:
  enabled: true
  listen_prefix: "/v1/proxy"
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://127.0.0.1:${SYNTH_PORT}"
      allowed_models: ["gpt-4o-mini"]
  organization_policy:
    defaults:
      pii_action: "block"
      daily_cost: 10.00
YAML
cat >"$WORK/agent.talon.yaml" <<'YAML'
agent:
  name: "quickstart"
  description: "Talon quickstart use case"
  version: "1.0.0"
  key:
    secret_name: "quickstart-talon-key"
policies:
  cost_limits:
    daily: 10.00
    monthly: 100.00
YAML
chmod a+rx "$WORK"; chmod a+r "$WORK"/*.yaml

if [ -n "$BIN" ]; then
  export TALON_DATA_DIR="$WORK/data" TALON_SECRETS_KEY="$SECRETS_KEY" HOME="$WORK/home"
  unset TALON_ADMIN_KEY TALON_SIGNING_KEY
  mkdir -p "$TALON_DATA_DIR" "$HOME"
  talon() { (cd "$WORK" && "$BIN" "$@"); }
  provider_requests() { wc -l <"$SYNTH_REQUESTS" 2>/dev/null | tr -d ' ' || true; }
  pulled=$(now)   # nothing to download: startup begins here, as the container's does
  talon secrets set quickstart-talon-key "$AGENT_KEY" >/dev/null 2>&1
  talon secrets set openai-api-key "unused-synthetic-provider" >/dev/null 2>&1
  QS_SYNTH_PORT="$SYNTH_PORT" QS_SYNTH_REQUESTS="$SYNTH_REQUESTS" perl -e "$SYNTH" >"$WORK/synthetic.log" 2>&1 &
  synth_pid=$!
  (cd "$WORK" && exec "$BIN" serve --port "$PORT" --gateway --gateway-config "$WORK/talon.config.yaml") >"$WORK/serve.log" 2>&1 &
  serve_pid=$!
  echo "Talon: $("$BIN" version | sed -n 1p) (local binary $BIN)"
else
  [ "${TALON_QUICKSTART_NO_PULL:-0}" = "1" ] || docker pull -q "$IMAGE" >/dev/null
  pulled=$(now)
  digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}(no registry digest: local image){{end}}' "$IMAGE")"
  docker run --rm --entrypoint /bin/sh "$IMAGE" -c 'command -v perl' >/dev/null 2>&1 ||
    { echo "This image has no perl, which the quickstart's synthetic provider needs (the Talon release image declares perl-base): $IMAGE" >&2; exit 2; }
  docker run -d --name "$NAME" -p "127.0.0.1:${PORT}:8080" \
    -e TALON_SECRETS_KEY="$SECRETS_KEY" -e QS_AGENT_KEY="$AGENT_KEY" -e QS_SYNTH="$SYNTH" -e QS_SYNTH_PORT="$SYNTH_PORT" -e QS_SYNTH_REQUESTS="$SYNTH_REQUESTS" \
    -v "$WORK/talon.config.yaml:/etc/talon/talon.config.yaml:ro" \
    -v "$WORK/agent.talon.yaml:/home/talon/agent.talon.yaml:ro" \
    -v "$NAME-data:/home/talon/.talon" \
    --entrypoint /bin/sh "$IMAGE" -c '
      talon secrets set quickstart-talon-key "$QS_AGENT_KEY" >/dev/null 2>&1 &&
      talon secrets set openai-api-key "unused-synthetic-provider" >/dev/null 2>&1 &&
      { perl -e "$QS_SYNTH" >/dev/null & } &&
      exec talon serve --port 8080 --gateway --gateway-config /etc/talon/talon.config.yaml' >/dev/null
  talon() { docker exec "$NAME" talon "$@"; }
  provider_requests() { docker exec "$NAME" sh -c 'wc -l <"$QS_SYNTH_REQUESTS"' 2>/dev/null | tr -d ' ' || true; }
  echo "Talon: $(talon version | sed -n 1p)"
  echo "Image: $IMAGE"
  echo "Digest: $digest"
fi

deadline=$(( $(date +%s) + 60 ))
until curl -fsS -o /dev/null "http://127.0.0.1:${PORT}/health" 2>/dev/null; do
  [ "$(date +%s)" -lt "$deadline" ] || { echo "Talon did not become healthy on 127.0.0.1:${PORT}" >&2; exit 1; }
  sleep 0.5
done
ready=$(now)

fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (got $2, want $3)"; fail=1; fi; }
request() { # request <model> <content>  → prints "<http status> <error code>"
  curl -sS -o "$WORK/body" -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/v1/proxy/openai/v1/chat/completions" \
    -H "Authorization: Bearer $1" -H 'Content-Type: application/json' \
    -d "{\"model\":\"$2\",\"messages\":[{\"role\":\"user\",\"content\":\"$3\"}]}"
  printf ' %s' "$(grep -oE '"code":"[a-z_]+"' "$WORK/body" | head -n1 | cut -d'"' -f4)"
}

echo
echo "1. A useful request within the company policy (allowed model, no personal data):"
check "Talon allowed it and forwarded it to the synthetic provider" "$(request "$AGENT_KEY" gpt-4o-mini 'Summarize in one sentence: my order arrived two days late, please refund the shipping fee.' | cut -d' ' -f1)" "200"
answer="$(grep -oE '"content": ?"[^"]*"' "$WORK/body" | head -n1 | sed -E 's/^"content": ?"//; s/"$//' || true)"
echo "  Synthetic provider's answer (no model was called): $answer"
check "the answer is the synthetic provider's, labeled as such" "$(printf '%s' "$answer" | cut -c1-16)" "SYNTHETIC ANSWER"
echo "2. A request carrying an IBAN and an email address (company policy: block PII):"
check "Talon blocked it before any provider call" "$(request "$AGENT_KEY" gpt-4o-mini 'Refund to IBAN DE89370400440532013000, contact jan.kowalski@example.com')" "400 pii_policy_violation"
echo "3. A request for a model the company policy does not allow:"
check "Talon denied it before any provider call" "$(request "$AGENT_KEY" gpt-4o 'hello')" "403 model_not_allowed"
echo "   A request with an unknown key:"
check "Talon refused the caller" "$(request "not-a-talon-key" gpt-4o-mini 'hello' | cut -d' ' -f1)" "401"
check "the synthetic provider received one request in all: the allowed one" "$(provider_requests)" "1"
demonstrated=$(now)

echo
echo "4. Signed evidence of the three decisions, verified:"
talon audit list --limit 5 >"$WORK/audit.txt" 2>/dev/null || true
ids="$(grep -oE 'gw_[0-9a-f-]+' "$WORK/audit.txt" | awk '!seen[$0]++' | head -n 3)"
count="$(printf '%s\n' "$ids" | grep -c . || true)"
check "three evidence records were written" "$count" "3"
for id in $ids; do
  if talon audit verify "$id" >"$WORK/verify.txt" 2>&1 && grep -qiE 'valid|verified' "$WORK/verify.txt" && ! grep -qiE 'invalid|tamper' "$WORK/verify.txt"; then
    echo "PASS signature verified: $id"
  else
    echo "FAIL signature not verified: $id"; sed 's/^/  /' "$WORK/verify.txt"; fail=1
  fi
done
grep -E 'gw_' "$WORK/audit.txt" | head -n 3 | sed 's/^/  /'
verified=$(now)

elapsed="$(took "$started" "$verified")"
echo
echo "Timing: artifact download $(took "$started" "$pulled")$([ -n "$BIN" ] && echo ' (local binary)'), startup $(took "$pulled" "$ready"), demonstration $(took "$ready" "$demonstrated"), evidence verification $(took "$demonstrated" "$verified")"
if [ "$fail" -eq 0 ]; then
  echo "PASS talon quickstart in ${elapsed}$([ -z "$BIN" ] && echo ' (includes the image pull)'): one allowed request answered by a synthetic provider, refusals before any provider, evidence verified."
  # Next steps for the SAME version: link the docs of the release that ran,
  # not whatever main describes today.
  ver="${TALON_VERSION:-$(talon version 2>/dev/null | sed -n '1s/^Talon //p')}"
  ver="${ver#v}"
  ref=main
  if printf '%s' "$ver" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'; then ref="v$ver"; fi
  docs="https://github.com/dativo-io/talon/blob/$ref"
  echo "Next, with this version:"
  echo "  See the decisions in the Operations Console (published image): $docs/examples/docker-compose/README.md"
  echo "  Put your own application behind Talon:                         $docs/docs/guides/add-talon-to-existing-app.md"
else
  echo "FAIL talon quickstart after ${elapsed}"; exit 1
fi
