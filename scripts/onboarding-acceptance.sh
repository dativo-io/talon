#!/usr/bin/env bash
# Onboarding acceptance over real processes (#472): an engineer registers an
# existing application with `talon agents add`, connects it with the official
# OpenAI Node SDK to a real `talon serve --gateway`, verifies activation,
# authenticated traffic and the policy it was evaluated under with
# `talon agents show --effective` and `talon audit verify`, reads the same
# facts in the console, then connects a second, unrelated application under
# the same, unchanged company policy. The provider is a deterministic
# upstream that counts what reaches it: a permitted request arrives once, a
# request the company policy blocks and a request with an unknown key arrive
# zero times. Also: actual key replacement (old rejected, new accepted),
# emergency disable, revocation, and concurrent registrations. The secure
# startup is the guide's own: the blocks of docs/guides/
# add-talon-to-existing-app.md marked "onboarding-acceptance" are executed as
# written, each in a fresh shell with nothing sourced (`talon init --gateway`:
# keys into a 0600 file and the configuration the guide shows, unchanged by a
# second run; every command loads the keys from talon.env; `talon serve
# --gateway` on 127.0.0.1 from the configuration, never in development mode;
# `talon doctor` states the listener and its unauthenticated request is refused), and
# administrative routes must refuse a request with no credential and one
# with the application's key.
#
# Offline: no provider key. Prerequisites: go, node >= 22 with npm, and the
# tools the guide's commands use (bash, curl); a missing one fails
# with exit 2, it is never skipped. TALON_ONBOARDING_SDK_DIR may
# name a directory with client.mjs and the pinned SDK already installed.
# TALON_E2E_BINARY (a release executable) is honoured by the e2e TestMain.
# It ends with a summary (#575): the binary under test and the environment,
# how long each customer-visible step of a passing journey took and, in a
# separate block, where each failed journey stopped, after how long and why
# (the failure's first line, key-like strings redacted). Timings are
# reported, never asserted; the summary is appended to $GITHUB_STEP_SUMMARY
# when set.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
missing=()
command -v go >/dev/null 2>&1 || missing+=("go")
command -v node >/dev/null 2>&1 || missing+=("node (>= 22)")
command -v curl >/dev/null 2>&1 || missing+=("curl")
if [ "${#missing[@]}" -gt 0 ]; then
  echo "onboarding-acceptance: missing prerequisite(s): ${missing[*]}" >&2
  exit 2
fi
# The pinned OpenAI SDK declares node >= 22 (tests/onboarding/package-lock.json).
if [ "$(node -p 'process.versions.node.split(".")[0]')" -lt 22 ]; then
  echo "onboarding-acceptance: node $(node --version) is too old: the pinned OpenAI SDK needs node >= 22" >&2
  exit 2
fi
# The e2e TestMain reports the binary by absolute path; compare like with like.
if [ -n "${TALON_E2E_BINARY:-}" ]; then
  TALON_E2E_BINARY="$(cd "$(dirname "$TALON_E2E_BINARY")" && pwd)/$(basename "$TALON_E2E_BINARY")"
  export TALON_E2E_BINARY
fi
SDK_DIR="${TALON_ONBOARDING_SDK_DIR:-$REPO_ROOT/tests/onboarding}"
if [ ! -d "$SDK_DIR/node_modules/openai" ]; then
  command -v npm >/dev/null 2>&1 || { echo "onboarding-acceptance: missing prerequisite: npm (to install the pinned OpenAI SDK)" >&2; exit 2; }
  (cd "$SDK_DIR" && npm ci --no-audit --no-fund)
fi
SDK_VERSION="$(node -e 'console.log(require(process.argv[1]).version)' "$SDK_DIR/node_modules/openai/package.json")"
echo "onboarding-acceptance: OpenAI Node SDK $SDK_VERSION ($SDK_DIR), node $(node --version)"

cd "$REPO_ROOT"
# The run must have EXECUTED every mandatory test: `go test -run` exits 0
# when a pattern matches nothing or a test skips, so each PASS line is
# required and any SKIP fails the acceptance. A failing run still reaches the
# summary below, which says where each failed journey stopped.
log="$(mktemp "${TMPDIR:-/tmp}/onboarding-acceptance.XXXXXX")"
trap 'rm -f "$log"' EXIT
status=0
TALON_ONBOARDING_SDK_DIR="$SDK_DIR" go test -count=1 -tags=e2e -timeout 8m -v -run '^TestE2E_Onboarding_' ./tests/e2e/ 2>&1 | tee "$log" || status=$?
failures=()
[ "$status" -eq 0 ] || failures+=("go test exited $status")
for t in TestE2E_Onboarding_DocumentedSecureStartup TestE2E_Onboarding_FirstAndSecondApplication TestE2E_Onboarding_CredentialLifecycle TestE2E_Onboarding_ConcurrentProcessesOneWinner; do
  if ! grep -q "^--- PASS: $t " "$log"; then
    failures+=("$t did not execute and pass")
  fi
done
if grep -q '^--- SKIP' "$log"; then
  failures+=("a mandatory test was skipped")
fi
if [ -n "${TALON_E2E_BINARY:-}" ] && ! grep -qF "e2e: binary under test is $TALON_E2E_BINARY " "$log"; then
  failures+=("the run did not use TALON_E2E_BINARY=$TALON_E2E_BINARY")
fi

# sanitize_reason: a failure line made safe to print and to publish in
# $GITHUB_STEP_SUMMARY: key-like strings (Talon application keys, provider
# keys, hex keys of 32+ characters) redacted, then cut to 200 characters.
sanitize_reason() {
  sed -E \
    -e 's/talon_uc_[A-Za-z0-9_-]+/talon_uc_[redacted]/g' \
    -e 's/sk-[A-Za-z0-9_-]+/sk-[redacted]/g' \
    -e 's/[0-9A-Fa-f]{32,}/[redacted hex]/g' \
    -e 's/^(.{200}).+$/\1 [...]/'
}

# The summary: the binary and environment, what each customer-visible step
# of a passing journey took (the tests' "onboarding-phase:" lines), and, in a
# block of their own, where each failed journey stopped (its one
# "onboarding-phase-failed:" line) with the first line of its failure, the
# first log line of that test: the journeys log nothing else before failing.
# Automated time on this host, not a human onboarding time.
if [ -n "${TALON_E2E_BINARY:-}" ]; then
  # sed reads every line: `head -1` can exit first, and the SIGPIPE it sends
  # the binary ends this script under pipefail before any report.
  version="$("$TALON_E2E_BINARY" version 2>/dev/null | sed -n 1p)"
  # A given binary is not thereby the published artifact: say what it reports,
  # and let its sha256 be compared with the release's checksums.txt. A release
  # version is exactly X.Y.Z, optionally with a pre-release suffix (-rc.1);
  # anything else, such as the `git describe` of `make build`
  # (v1.17.0-6-g737c4480), is a development build.
  if [[ "$version" =~ ^Talon\ v?[0-9]+\.[0-9]+\.[0-9]+(-[a-z]+\.[0-9]+)?$ ]]; then
    kind="reports a release version; compare its sha256 with that release's checksums.txt to establish it is the published artifact"
  else
    kind="a development build, not a published release"
  fi
  binary="$version, sha256 $(sha256sum "$TALON_E2E_BINARY" | cut -c1-64); prebuilt binary (TALON_E2E_BINARY=$TALON_E2E_BINARY), $kind"
else
  commit="$(git rev-parse --short=12 HEAD 2>/dev/null || echo "unknown")"
  if [ -n "$(git status --porcelain --untracked-files=no 2>/dev/null)" ]; then
    commit="$commit with uncommitted changes"
  fi
  binary="Talon dev, commit $commit; source build of this checkout by the e2e TestMain (TALON_E2E_BINARY not set)"
fi
phases="$(awk -v p="onboarding-phase: " '
  index($0, p) {
    n = split(substr($0, index($0, p) + length(p)), f, / \| /)
    if (f[1] != journey) { journey = f[1]; printf "  %s\n", journey }
    printf "    %-36s %8s", f[2], f[3]
    if (n >= 4) printf "   %s", f[4]
    printf "\n"
  }' "$log")"
failed="$(awk -v p="onboarding-phase-failed: " '
  /^=== (RUN|CONT|NAME) / { test = $3 }
  /^    [^ ]+\.go:[0-9]+: / && index($0, "onboarding-phase") == 0 && !(test in first) { first[test] = substr($0, 5) }
  index($0, p) {
    printf "%s\t%s\n", substr($0, index($0, p) + length(p)), ((test in first) ? first[test] : "(no failure line in the log)")
  }' "$log" | while IFS="$(printf '\t')" read -r where reason; do
    printf '  %s | reason: %s\n' "$where" "$(printf '%s\n' "$reason" | sanitize_reason)"
  done)"
summary="$(
  echo "ONBOARDING ACCEPTANCE"
  echo "Binary under test: $binary"
  echo "Environment: $(go env GOOS)/$(go env GOARCH), node $(node --version), $(go env GOVERSION), OpenAI Node SDK $SDK_VERSION"
  echo "Profile: deterministic: counting upstream, no provider key"
  echo "Installation: not measured (the binary is given or built)"
  echo "Phases of the passing journeys (automated time on this host, not a human onboarding time):"
  if [ -n "$phases" ]; then echo "$phases"; else echo "  (none)"; fi
  if [ -n "$failed" ]; then
    echo "Failed journeys (time from the start of the journey to its failure; not a phase timing):"
    echo "$failed"
  fi
  if [ "${#failures[@]}" -eq 0 ]; then
    echo "Result: PASS (4 mandatory tests). Timings are reported, never asserted."
  else
    echo "Result: FAIL. Timings are reported, never asserted."
  fi
)"
echo "$summary"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  printf '```text\n%s\n```\n' "$summary" >> "$GITHUB_STEP_SUMMARY"
fi
if [ "${#failures[@]}" -gt 0 ]; then
  printf 'FAIL onboarding-acceptance: %s\n' "${failures[@]}" >&2
  exit 1
fi
echo "PASS onboarding-acceptance: the guide's secure startup executed as written with nothing sourced (talon init --gateway: 0600 key file loaded by every command and the documented configuration, unchanged by a second run; loopback listener from the configuration; talon doctor's running-server check; admin routes refuse no credential and the application's key, and accept the admin key), first and second application through the OpenAI Node SDK $SDK_VERSION, verified activation and policy, upstream call counts, credential replacement and revocation, concurrent registration"
