#!/usr/bin/env bash
# Talon published-image quickstart (#463, #575): one command, no Git clone, no
# Go, no provider key, no paid inference. It runs, in a container of the
# PUBLISHED Talon image (or, for testing, with a local binary), the quickstart
# that Talon itself ships: `talon init --pack fleet-quickstart` and the
# quickstart.sh it writes (docs/QUICKSTART.md). That script registers three
# AI use cases under one company policy with `talon agents add`, starts the
# gateway, and sends seven requests: three Talon allows and forwards, answered
# by a SYNTHETIC provider (a few lines of Perl started next to Talon; its
# answer says it is synthetic: no model is called), and four it refuses before
# any provider (personal data, a model outside the company list, a model
# outside one use case's own list, an unknown key), with the synthetic
# provider's own request count as the proof. It then verifies the signed
# evidence of the six decisions with `talon audit verify`.
# This script adds what belongs to the image: the pull, the image digest it
# ran, and the time of the download. Nothing is published on a host port.
#
#   curl -fsSL https://raw.githubusercontent.com/dativo-io/talon/vX.Y.Z/scripts/quickstart.sh | TALON_VERSION=X.Y.Z bash
#
# Fetch the script from the release tag it runs (vX.Y.Z), not from main: the
# tag is what release verification executed against that image.
#
# Environment:
#   TALON_VERSION          release to run (X.Y.Z); image ghcr.io/dativo-io/talon:<version>
#   TALON_IMAGE            full image reference instead (for example a digest pin)
#   TALON_QUICKSTART_NO_PULL 1 = use the image already on this host (a locally built tag)
#   TALON_QUICKSTART_KEEP  1 = leave the container (the installation is in it;
#                          then: docker exec -w /home/talon/talon-fleet <name> talon audit list)
#   TALON_QUICKSTART_BIN   run this local talon binary instead of Docker (tests;
#                          needs perl on this host for the synthetic provider)
#   TALON_QUICKSTART_PORT  with TALON_QUICKSTART_BIN: the gateway's port on
#                          127.0.0.1 (default 18080; the synthetic provider
#                          takes the next one). In a container the ports are
#                          the container's own.
# Needs: bash and Docker (unless TALON_QUICKSTART_BIN); the image must contain
# bash, curl and perl, which the release image declares. Changes nothing
# outside one container (or, with a local binary, one temporary directory).
set -euo pipefail

# Seconds with tenths where date(1) has %N (GNU), whole seconds elsewhere.
now() { if [ "$(date +%N)" != "%N" ] && [ "$(date +%N)" != "N" ]; then date +%s.%N; else date +%s; fi; }
took() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.1fs", b - a }'; }
started=$(now)
NAME="talon-quickstart-$$"
PROJECT=/home/talon/talon-fleet
BIN="${TALON_QUICKSTART_BIN:-}"
KEEP="${TALON_QUICKSTART_KEEP:-0}"
WORK="" container=""

# What runs next to Talon, in the container or in the temporary directory:
# the init of the pack and the script it writes, without the console. 3 = this
# talon has no such pack.
INNER='set -e
mkdir -p "$QS_DIR"
cd "$QS_DIR"
talon init --list-packs 2>/dev/null | grep fleet-quickstart >/dev/null || exit 3
out="$(talon init --pack fleet-quickstart 2>&1)" || { printf "%s\n" "$out" >&2; exit 1; }
if [ -n "${QS_SYNTH_PORT:-}" ]; then
  sed "s|^\( *base_url: \"http://127\.0\.0\.1:\)[0-9]*\"|\1${QS_SYNTH_PORT}\"|" talon.config.yaml >talon.config.yaml.new
  cat talon.config.yaml.new >talon.config.yaml
  rm -f talon.config.yaml.new
fi
TALON_QUICKSTART_CONSOLE=0 exec bash ./quickstart.sh'

if [ -z "$BIN" ]; then
  IMAGE="${TALON_IMAGE:-}"
  if [ -z "$IMAGE" ]; then
    [ -n "${TALON_VERSION:-}" ] || { echo "Set TALON_VERSION=X.Y.Z (a published release) or TALON_IMAGE; this quickstart never assumes 'latest'." >&2; exit 2; }
    IMAGE="ghcr.io/dativo-io/talon:${TALON_VERSION#v}"
  fi
  command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }
else
  for tool in curl perl; do command -v "$tool" >/dev/null || { echo "$tool is required with TALON_QUICKSTART_BIN (the quickstart runs on this host)" >&2; exit 2; }; done
fi

cleanup() {
  code=$?
  if [ -n "$container" ] && [ "$KEEP" != "1" ]; then docker rm -f "$NAME" >/dev/null 2>&1 || true; fi
  if [ -n "$WORK" ] && [ "$KEEP" != "1" ]; then rm -rf "$WORK"; fi
  exit "$code"
}
trap cleanup EXIT

# The quickstart's own closing lines are about a directory that stays and a
# console to start in it; here the container (or the temporary directory) is
# removed, so this script says what happened to it instead.
without_closing() { sed -e '/^The console was not started/,$d' -e '/^Stopped the processes this script started/,$d'; }

rc=0
if [ -n "$BIN" ]; then
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/talon-quickstart.XXXXXX")"
  mkdir -p "$WORK/bin" "$WORK/home"
  ln -s "$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")" "$WORK/bin/talon"
  PORT="${TALON_QUICKSTART_PORT:-18080}"
  pulled=$(now)   # nothing to download
  echo "Talon binary: $BIN (local)"
  PATH="$WORK/bin:$PATH" HOME="$WORK/home" QS_DIR="$WORK/talon-fleet" QS_SYNTH_PORT="$((PORT + 1))" TALON_QUICKSTART_PORT="$PORT" \
    /bin/sh -c "$INNER" 2>&1 | without_closing || rc=$?
  talon_version() { "$BIN" version 2>/dev/null | sed -n '1s/^Talon //p'; }
else
  [ "${TALON_QUICKSTART_NO_PULL:-0}" = "1" ] || docker pull -q "$IMAGE" >/dev/null
  pulled=$(now)
  digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}(no registry digest: local image){{end}}' "$IMAGE")"
  docker run --rm --entrypoint /bin/sh "$IMAGE" -c 'command -v bash && command -v curl && command -v perl' >/dev/null 2>&1 ||
    { echo "This image lacks bash, curl or perl, which the quickstart runs inside it (the Talon release image declares them): $IMAGE" >&2; exit 2; }
  # The container only waits; the quickstart is run inside it. Without
  # TALON_QUICKSTART_KEEP it removes itself, also when this script is killed.
  if [ "$KEEP" = "1" ]; then lifetime="--entrypoint sleep $IMAGE infinity"; else lifetime="--rm --entrypoint sleep $IMAGE 1800"; fi
  # shellcheck disable=SC2086 # lifetime is a list of arguments
  docker run -d --name "$NAME" --no-healthcheck $lifetime >/dev/null
  container=1
  echo "Image: $IMAGE"
  echo "Digest: $digest"
  docker exec -e QS_DIR="$PROJECT" "$NAME" /bin/sh -c "$INNER" 2>&1 | without_closing || rc=$?
  talon_version() { docker exec "$NAME" talon version 2>/dev/null | sed -n '1s/^Talon //p'; }
fi
finished=$(now)

if [ "$rc" -eq 3 ]; then
  echo "This Talon has no fleet-quickstart pack: it predates this script. Fetch the quickstart script from the tag of the release you run:" >&2
  echo "  https://raw.githubusercontent.com/dativo-io/talon/v<that version>/scripts/quickstart.sh" >&2
  exit 2
fi
echo
echo "Timing: artifact download $(took "$started" "$pulled")$([ -n "$BIN" ] && echo ' (local binary)'), quickstart $(took "$pulled" "$finished") (its phases are on the Timing line above)"
if [ "$rc" -ne 0 ]; then
  echo "FAIL talon quickstart after $(took "$started" "$finished")"
  exit 1
fi
if [ -n "$BIN" ]; then
  echo "The temporary directory of this run was removed$([ "$KEEP" = "1" ] && echo ' (kept: '"$WORK"')')."
elif [ "$KEEP" = "1" ]; then
  echo "The container $NAME is kept, with the installation in it: docker exec -w $PROJECT $NAME talon audit list   (remove it: docker rm -f $NAME)"
else
  echo "The container of this run, with everything in it, was removed (TALON_QUICKSTART_KEEP=1 keeps it)."
fi
# Next steps for the SAME version: link the docs of the release that ran, not
# whatever main describes today.
ver="${TALON_VERSION:-$(talon_version)}"
ver="${ver#v}"
ref=main
if printf '%s' "$ver" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'; then ref="v$ver"; fi
docs="https://github.com/dativo-io/talon/blob/$ref"
echo "Next, with this version:"
echo "  The same quickstart on your machine, with the Operations Console: $docs/docs/QUICKSTART.md"
echo "  Put your own application behind Talon:                           $docs/docs/guides/add-talon-to-existing-app.md"
