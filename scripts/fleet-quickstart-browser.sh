#!/usr/bin/env bash
# The fleet quickstart's console in a real browser (#575):
# TestE2E_FleetQuickstart_ConsoleParityAndInterrupt runs `talon init --pack
# fleet-quickstart` and the generated quickstart.sh with the binary under
# test, and, while that script and its console are still running, the
# Playwright spec tests/browser/live/fleet-quickstart.spec.js: pairing typed
# into the page in Chromium, the three use cases rendered with the values of
# `talon agents --json`, the stricter rule of one use case, an allowed and a
# denied record shown as verified. Nothing is seeded: the pages show what the
# quickstart itself produced.
#
#   scripts/fleet-quickstart-browser.sh [screenshot-dir]
#
# With a directory, the screenshots of that run are written into it
# (fleet-quickstart-use-cases.png, -overview.png, -use-case.png,
# -evidence.png): genuine pictures of the quickstart's console.
#
# Offline: no provider key, no model. Prerequisites: go, node >= 18 with npm
# (a missing one fails with exit 2, it is never skipped), and the
# quickstart's own bash, curl and perl. TALON_E2E_BINARY (a release
# executable) is honoured by the e2e TestMain.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
missing=()
command -v go >/dev/null 2>&1 || missing+=("go")
command -v node >/dev/null 2>&1 || missing+=("node (>= 18)")
command -v npm >/dev/null 2>&1 || missing+=("npm")
if [ "${#missing[@]}" -gt 0 ]; then
  echo "fleet-quickstart-browser: missing prerequisite(s): ${missing[*]}" >&2
  exit 2
fi
shots=""
if [ -n "${1:-}" ]; then mkdir -p "$1"; shots="$(cd "$1" && pwd)"; fi

cd "$REPO_ROOT/tests/browser"
if [ ! -d node_modules/@playwright/test ]; then
  npm ci --no-audit --no-fund
fi
npx playwright install chromium

cd "$REPO_ROOT"
# The run must have EXECUTED the test: `go test -run` exits 0 when the
# pattern matches nothing or the test skips, so the PASS line is required.
log="$(mktemp "${TMPDIR:-/tmp}/fleet-quickstart-browser.XXXXXX")"
trap 'rm -f "$log"' EXIT
TALON_FLEET_BROWSER=1 TALON_FLEET_SCREENSHOTS="$shots" go test -count=1 -tags=e2e -timeout 6m -v -run '^TestE2E_FleetQuickstart_ConsoleParityAndInterrupt$' ./tests/e2e/ 2>&1 | tee "$log"
if ! grep -q '^--- PASS: TestE2E_FleetQuickstart_ConsoleParityAndInterrupt ' "$log" || grep -q '^--- SKIP' "$log"; then
  echo "FAIL fleet-quickstart-browser: TestE2E_FleetQuickstart_ConsoleParityAndInterrupt did not execute and pass" >&2
  exit 1
fi
if ! grep -q 'live browser run (live/fleet-quickstart.spec.js)' "$log"; then
  echo "FAIL fleet-quickstart-browser: the browser spec did not run" >&2
  exit 1
fi
if [ -n "$shots" ]; then
  for f in fleet-quickstart-use-cases.png fleet-quickstart-overview.png fleet-quickstart-use-case.png fleet-quickstart-evidence.png; do
    [ -s "$shots/$f" ] || { echo "FAIL fleet-quickstart-browser: screenshot $f was not written" >&2; exit 1; }
  done
  echo "screenshots of this run: $shots"
fi
echo "PASS fleet-quickstart-browser"
