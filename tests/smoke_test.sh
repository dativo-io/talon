#!/usr/bin/env bash
# shellcheck disable=SC2329  # helpers are invoked from section files sourced in a loop, invisible to shellcheck
#
# Dativo Talon — Smoke Test Suite
# Brief version 1.0 — March 2026 — Dativo Talon CPO/CTO
#
# Black-box E2E smoke test: exercises every user-visible capability as documented
# in docs/. Runs on Linux with talon binary on PATH against the REAL OpenAI and
# Anthropic APIs. Produces a pass/fail report suitable for a compliance officer.
#
# Usage: ./smoke_test.sh   or: make test-smoke (from repo root)
# Prerequisites:
#   - Go available (go in PATH)
#   - Talon callable (talon in PATH, or run from repo root after make build so ./bin/talon is used)
#   - TALON_SECRETS_KEY set (32-byte for AES-256-GCM vault)
#   - openai-api-key in vault: either set OPENAI_API_KEY (script sets it), or use existing vault by
#     exporting TALON_DATA_DIR to a directory where you already ran: talon secrets set openai-api-key <key>
#   - anthropic-api-key in vault: either set ANTHROPIC_API_KEY (script sets it), or the same existing
#     vault after: talon secrets set anthropic-api-key <key>   (section 42 sends real Anthropic requests)
#   A full run requires BOTH provider keys; a missing one is reported as a prerequisite, never skipped.
#   Export them from your secret store (e.g. `set -a; . ~/.config/talon/dev.env; set +a`); never paste
#   them into command lines — the harness redacts `secrets set` lines, sk-/sk-ant- tokens, bearer and
#   x-api-key values before anything reaches a log.
#   SMOKE_ONLY selections need only the keys their sections use: offline sections (37–41) need none,
#   42_anthropic needs ANTHROPIC_API_KEY only, 43_console_contract, 44_console_browser and 46_provider_retention are offline, everything
#   else needs OPENAI_API_KEY. 45_native_providers calls each provider whose settings it finds and names the others
#   as not run (its settings: tests/smoke_sections/45_native_providers.sh). 35_failover selected on its own runs its
#   stand-in case (requests that stay on the entry that was asked, #778) without a key and names its two real OpenAI
#   scenarios as not run. 44_console_browser (the operations console in a real Chromium) needs node >= 18 and,
#   on its first run, network to install the pinned Playwright package and Chromium.
# Optional: TALON_SIGNING_KEY, TALON_ADMIN_KEY, TALON_AGENT_KEY (defaults applied for smoke run). curl, jq; port 8080 free.
#
# Output: All sections run regardless of failures. Failures print exit code and
# last 5 lines of stderr to the terminal; full stdout/stderr per failure is
# appended to a timestamped log file (path printed at start and in summary).
# Summary lists all failed test names and the log path for analysis.
# Pass/fail counts are persisted to files so the final summary is correct even when
# each section runs in a subshell (failures are always visible; exit 1 if any fail).
#
# Consolidated log: all output and [SMOKE] lines are written to smoke_test_logs.out.txt
# (or SMOKE_CONSOLIDATED_LOG). Parseable lines: [SMOKE] CMD|... EXIT|... STDOUT_TAIL<< >> STDERR_TAIL<< >>
# [SMOKE] CONSISTENCY|name|PASS|... or FAIL|... [SMOKE] SUMMARY|PASS_COUNT|n FAIL_COUNT|n FAILED_TEST|...
# Share smoke_test_logs.out.txt to verify flows and consistency.
#
# Structure:
# - Request layer: tests/smoke_lib.sh is sourced early. All Talon gateway/API HTTP
#   requests and canonical payloads (PII, cache, tool block/filter, normal) live there.
#   Use smoke_gw_post_chat, smoke_gw_get_metrics, smoke_health, SMOKE_BODY_*, etc. so we
#   don't duplicate URLs or request bodies across sections.
# - Sections: each test_section_XX function lives in tests/smoke_sections/XX_name.sh.
#   This file sources them all, then run_section in main() invokes each; failures are
#   recorded, suite continues.
# - Section index: 01 binary | 02 init | 03 validate | 04 secrets | 05 dry-run | 06 live-run |
#   07 PII | 08 attachments | 09 cost | 10 audit | 11 memory | 12 HTTP API | 13 gateway |
#   14 deny | 15 multi-tenant | 16 shadow | 17 config-provider | 18 compliance-export |
#   19 CI/CD | 20 edge-cases | 21 doctor/report/enforce | 22 cache | 23 gateway-metrics | 24 plan-dispatch | 25 sessions |
#   26 pii-enrichment | 27 runtime-governance | 28 control-plane | 29 consistency |
#   30 graph-events | 31 quickstart | 32 egress | 33 auditor-documents |
#   34 compliance-api | 35 failover (#138 real OpenAI fallback and eu_strict
#   fail-closed; #778 requests that stay on the entry that was asked, against
#   counting stand-ins, no provider key) | 36 external-scanner (llama/llm engine;
#   hermetic llama stand-in by default, TALON_SMOKE_OLLAMA_URL opts into real Ollama) |
#   37 mcp-governance (#372 governance-contract smoke: the same assertions as
#   `make test-mcp-governance-smoke`, no provider key; mandatory, counted) |
#   38 openshell (#457/#482 composition smoke: the same scenarios as
#   `make test-openshell-smoke` — fixture supervisor, action hop, response
#   governance, SDK agent; no provider key, no Docker; mandatory, counted) |
#   39 budget | 40 webhook-triggers (#479, offline) |
#   41 action-gateway (#458/#425 exact governed action + one company action
#   policy: the same assertions as `make test-action-smoke`; no provider key;
#   mandatory, counted) |
#   42 anthropic (REAL Anthropic Messages API through the gateway: connectivity,
#   streaming SSE, count_tokens, provider error relay, model_not_allowed and
#   pricing_unavailable denials, signed evidence with provider-reported usage
#   and pricing-table cost; needs ANTHROPIC_API_KEY; mandatory, counted) |
#   43 console-contract (#535 operations-console read contract: the same
#   assertions as `make test-console-smoke` — console read model opened
#   read-only on a live store == CLI JSON, restart, stopped data plane,
#   `talon metrics` fail-loud; no provider key; mandatory, counted) |
#   44 console-browser (#539-#544, the operations console in Chromium; offline) |
#   45 native-providers (#762: `talon run` at every provider `talon init`
#   offers; against counting stand-ins always, and with REAL calls at each
#   provider whose settings are in the environment; SMOKE_PROVIDERS names the
#   ones that must run) |
#   46 provider-retention (#766: a use case held to provider entries declared
#   to keep data no longer than its limit, against counting stand-ins of one
#   provider's workspaces, and examples/provider-retention; offline).
#
# QA notes (from brief):
# - Section 10/18 (Tamper test): Evidence DB is TALON_DATA_DIR/evidence.db; corrupt
#   evidence_json (e.g. REPLACE tenant_id) then run talon audit verify.
# - Section 22 (Cache): Governed semantic cache; enables cache in talon.config.yaml, runs
#   two identical prompts (miss then hit), exercises talon cache config/stats/list/erase.
# - Cost: Set a small hard billing cap on the OpenAI key to avoid runaway spend.
#

set -o pipefail
# Do NOT use set -e: individual assertion failures must not abort the suite.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
# Repo root: one level up from tests/ when script lives in tests/
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
readonly REPO_ROOT

# --- Counters and state ---
PASS_COUNT=0
FAIL_COUNT=0
FAILED_TESTS=()
TALON_DATA_DIR=""
TALON_SERVE_PID=""
TALON_GATEWAY_PID=""
# Log file for failure details (set in main after prereqs; survives teardown)
SMOKE_LOG_FILE=""
# Count files so pass/fail persist when sections run in subshells (set in main)
SMOKE_COUNTS_FILE=""
SMOKE_FAILED_TESTS_FILE=""
# Consolidated log: results + command execution logs + consistency checks (set in main; tee'd)
SMOKE_CONSOLIDATED_LOG=""
# Current section name for log context (set at start of each test_section_XX)
CURRENT_SECTION=""
# 1 if we created TALON_DATA_DIR (mktemp); 0 if user set it (don't delete in teardown)
SMOKE_CREATED_DATA_DIR=0
# 1 if openai-api-key is already in vault (no OPENAI_API_KEY needed)
VAULT_HAS_OPENAI_KEY=0
# 1 if anthropic-api-key is already in vault (no ANTHROPIC_API_KEY needed)
VAULT_HAS_ANTHROPIC_KEY=0

# --- Persist pass/fail so counts survive subshells (run_section runs each section in a subshell) ---
record_pass() {
  if [[ -n "${SMOKE_COUNTS_FILE:-}" ]]; then echo "P" >> "$SMOKE_COUNTS_FILE"; else ((PASS_COUNT++)) || true; fi
}
record_fail() {
  local d="$1"
  if [[ -n "${SMOKE_COUNTS_FILE:-}" ]]; then
    echo "F" >> "$SMOKE_COUNTS_FILE"
    echo "$d" >> "$SMOKE_FAILED_TESTS_FILE"
  else
    ((FAIL_COUNT++)) || true
    FAILED_TESTS+=("$d")
  fi
}

# --- Redact credentials before any command line or output reaches a log ---
# The harness logs fully expanded command lines and output tails, so without
# this a `secrets set <name> <value>` assertion writes the real credential to
# disk, and API keys can surface in dumped headers or bodies. Deliberately
# short test tokens (test-key-123, talon-gw-*) stay readable for debugging.
redact_secrets() {
  sed -E \
    -e 's/(secrets[[:space:]]+set[[:space:]]+[^[:space:]]+[[:space:]]+).*/\1***REDACTED***/' \
    -e 's/sk-[A-Za-z0-9_-]{20,}/sk-***REDACTED***/g' \
    -e 's/(Bearer[[:space:]]+)[A-Za-z0-9._~+\/=-]{32,}/\1***REDACTED***/g' \
    -e 's/([Xx]-[Aa][Pp][Ii]-[Kk][Ee][Yy]:[[:space:]]*)[A-Za-z0-9._~+\/=-]{32,}/\1***REDACTED***/g'
}
redact_str() { printf '%s' "$1" | redact_secrets; }

# --- Write command execution to consolidated log (parseable: [SMOKE] CMD|... / EXIT|... / STDOUT_TAIL / STDERR_TAIL) ---
write_cmd_log() {
  local description="$1" cmd="$2" code="$3" tmp_out="$4" tmp_err="$5"
  [[ -z "${SMOKE_CONSOLIDATED_LOG:-}" ]] && return 0
  {
    echo "[SMOKE] SECTION|$CURRENT_SECTION"
    echo "[SMOKE] ASSERT_DESC|$description"
    echo "[SMOKE] CMD|$(redact_str "$cmd")"
    echo "[SMOKE] EXIT|$code"
    echo "[SMOKE] STDOUT_TAIL<<"
    [[ -f "$tmp_out" ]] && tail -30 "$tmp_out" | redact_secrets
    echo "[SMOKE] STDOUT_TAIL>>"
    echo "[SMOKE] STDERR_TAIL<<"
    [[ -f "$tmp_err" ]] && tail -30 "$tmp_err" | redact_secrets
    echo "[SMOKE] STDERR_TAIL>>"
    echo ""
  } >> "$SMOKE_CONSOLIDATED_LOG"
}

# --- Assertion helper: run command, on failure log full output and continue ---
assert_pass() {
  local description="$1"; shift
  local tmp_out tmp_err
  tmp_out="$(mktemp)" tmp_err="$(mktemp)"
  if "$@" >"$tmp_out" 2>"$tmp_err"; then
    echo "  ✓  $description"
    write_cmd_log "$description" "$*" 0 "$tmp_out" "$tmp_err"
    record_pass
    rm -f "$tmp_out" "$tmp_err"
    return 0
  fi
  local code
  code=$?
  local cmd_detail
  cmd_detail="$(redact_str "$*")"
  echo "  ✗  $description (exit $code) [$cmd_detail]"
  write_cmd_log "$description" "$cmd_detail" "$code" "$tmp_out" "$tmp_err"
  record_fail "$description"
  # Log full context for analysis
  if [[ -n "$SMOKE_LOG_FILE" ]]; then
    {
      echo "--- FAIL: $description ---"
      echo "Section: $CURRENT_SECTION"
      echo "Command: $cmd_detail"
      echo "Exit code: $code"
      echo "Stdout (last 100 lines):"
      tail -100 "$tmp_out" | redact_secrets
      echo "Stderr (last 100 lines):"
      tail -100 "$tmp_err" | redact_secrets
      echo ""
    } >> "$SMOKE_LOG_FILE"
  fi
  # Show last few stderr lines so bugs are visible without opening the log
  if [[ -s "$tmp_err" ]]; then
    echo "    Last stderr:"
    tail -5 "$tmp_err" | redact_secrets | sed 's/^/    | /'
  fi
  rm -f "$tmp_out" "$tmp_err"
  return 1
}

# --- Assert command exits non-zero (pass if it fails, fail if it succeeds) ---
assert_fail() {
  local description="$1"; shift
  local tmp_out tmp_err
  tmp_out="$(mktemp)" tmp_err="$(mktemp)"
  if "$@" >"$tmp_out" 2>"$tmp_err"; then
    local code=0
    echo "  ✗  $description (expected non-zero exit)"
    write_cmd_log "$description" "$*" "$code" "$tmp_out" "$tmp_err"
    record_fail "$description"
    if [[ -n "$SMOKE_LOG_FILE" ]]; then
      { echo "--- FAIL: $description ---"; echo "Section: $CURRENT_SECTION"; echo "Command succeeded but should have failed: $(redact_str "$*")"; echo ""; } >> "$SMOKE_LOG_FILE"
    fi
    rm -f "$tmp_out" "$tmp_err"
    return 1
  fi
  local code
  code=$?
  echo "  ✓  $description"
  write_cmd_log "$description" "$*" "$code" "$tmp_out" "$tmp_err"
  record_pass
  rm -f "$tmp_out" "$tmp_err"
  return 0
}

# --- Log a failure from manual checks (same as assert_pass but for custom if/else blocks) ---
# Usage: log_failure "description" ["detail_string"]
# For richer diagnostics, call dump_diag_* helpers after log_failure.
log_failure() {
  local description="$1"
  local detail="${2:-}"
  [[ -n "$detail" ]] && detail="$(redact_str "$detail")"
  echo "  ✗  $description"
  record_fail "$description"
  if [[ -n "$SMOKE_LOG_FILE" ]]; then
    {
      echo "--- FAIL: $description ---"
      echo "Section: $CURRENT_SECTION"
      [[ -n "$detail" ]] && echo "Detail: $detail"
      echo ""
    } >> "$SMOKE_LOG_FILE"
  fi
}

# --- Diagnostic helpers: append structured context to both log files on failure ---
# Append key=value pairs to the failure log for post-mortem analysis.
dump_diag_kv() {
  local label="$1"; shift
  if [[ -n "$SMOKE_LOG_FILE" ]]; then
    { echo "  [DIAG] $label"; for kv in "$@"; do echo "    $(redact_str "$kv")"; done; echo ""; } >> "$SMOKE_LOG_FILE"
  fi
  if [[ -n "${SMOKE_CONSOLIDATED_LOG:-}" ]]; then
    { echo "[SMOKE] DIAG|$label"; for kv in "$@"; do echo "[SMOKE] DIAG_KV|$(redact_str "$kv")"; done; } >> "$SMOKE_CONSOLIDATED_LOG"
  fi
}

# Dump a file's content (truncated) to the failure log.
dump_diag_file() {
  local label="$1" filepath="$2" max_lines="${3:-80}"
  if [[ -n "$SMOKE_LOG_FILE" ]] && [[ -f "$filepath" ]]; then
    { echo "  [DIAG] $label ($filepath):"; tail -"$max_lines" "$filepath" | redact_secrets | sed 's/^/    | /'; echo ""; } >> "$SMOKE_LOG_FILE"
  fi
  if [[ -n "${SMOKE_CONSOLIDATED_LOG:-}" ]] && [[ -f "$filepath" ]]; then
    { echo "[SMOKE] DIAG_FILE|$label|$filepath"; tail -"$max_lines" "$filepath" | redact_secrets | sed 's/^/[SMOKE] DIAG_LINE|/'; echo "[SMOKE] DIAG_FILE_END|$label"; } >> "$SMOKE_CONSOLIDATED_LOG"
  fi
}

# Dump JSON body (pretty-printed via jq if available) to the failure log.
dump_diag_json() {
  local label="$1" json_str="$2" max_lines="${3:-60}"
  [[ -n "$json_str" ]] && json_str="$(redact_str "$json_str")"
  if [[ -n "$SMOKE_LOG_FILE" ]] && [[ -n "$json_str" ]]; then
    {
      echo "  [DIAG] $label:"
      if command -v jq &>/dev/null; then
        echo "$json_str" | jq '.' 2>/dev/null | head -"$max_lines" | sed 's/^/    | /' || echo "    | (invalid JSON) ${json_str:0:500}"
      else
        echo "    | ${json_str:0:2000}"
      fi
      echo ""
    } >> "$SMOKE_LOG_FILE"
  fi
  if [[ -n "${SMOKE_CONSOLIDATED_LOG:-}" ]] && [[ -n "$json_str" ]]; then
    {
      echo "[SMOKE] DIAG_JSON|$label"
      if command -v jq &>/dev/null; then
        echo "$json_str" | jq '.' 2>/dev/null | head -"$max_lines" | sed 's/^/[SMOKE] DIAG_LINE|/' || echo "[SMOKE] DIAG_LINE|(invalid JSON) ${json_str:0:500}"
      else
        echo "[SMOKE] DIAG_LINE|${json_str:0:2000}"
      fi
      echo "[SMOKE] DIAG_JSON_END|$label"
    } >> "$SMOKE_CONSOLIDATED_LOG"
  fi
}

# Dump environment snapshot relevant to smoke debugging.
dump_diag_env() {
  dump_diag_kv "smoke_env" \
    "TALON_DATA_DIR=$TALON_DATA_DIR" \
    "TALON_ADMIN_KEY=${TALON_ADMIN_KEY:+(set, ${#TALON_ADMIN_KEY} chars)}" \
    "TALON_AGENT_KEY=${TALON_AGENT_KEY:+(set, ${#TALON_AGENT_KEY} chars, value=${TALON_AGENT_KEY})}" \
    "TALON_SIGNING_KEY=${TALON_SIGNING_KEY:+(set)}" \
    "OPENAI_API_KEY=${OPENAI_API_KEY:+(set, ${#OPENAI_API_KEY} chars)}" \
    "ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:+(set, ${#ANTHROPIC_API_KEY} chars)}" \
    "PWD=$(pwd)" \
    "section=$CURRENT_SECTION"
}

# --- Environment checks (Section 2) ---
# Provider keys are prerequisites of the sections that use them, never
# silently skipped: the full suite needs OPENAI_API_KEY and ANTHROPIC_API_KEY
# (or the corresponding vault secret in an existing TALON_DATA_DIR). A focused
# SMOKE_ONLY run needs only the keys of its sections: offline sections need
# none, the Anthropic section needs the Anthropic key, every other section
# needs the OpenAI key. TALON_SECRETS_KEY, talon and the tools are always
# required.
readonly SMOKE_OFFLINE_SECTIONS=" 37_mcp_governance 38_openshell 39_budget 40_webhook_triggers 41_action_gateway 43_console_contract 44_console_browser 46_provider_retention "
# smoke_run_includes SECTION: is SECTION part of this run (full, or SMOKE_ONLY)?
smoke_run_includes() {
  [[ -z "${SMOKE_ONLY:-}" ]] && return 0
  case " ${SMOKE_ONLY} " in *" $1 "*) return 0 ;; esac
  return 1
}
readonly SMOKE_ANTHROPIC_SECTIONS=" 42_anthropic "
# Sections that call every provider they find settings for, and demand none:
# their stand-in cases run always, the real calls are named as not run.
readonly SMOKE_ANY_PROVIDER_SECTIONS=" 35_failover 45_native_providers "
# smoke_run_needs_provider openai|anthropic: does this run (full, or the
# SMOKE_ONLY selection) exercise the provider?
smoke_run_needs_provider() {
  local provider="$1" s
  [[ -n "${SMOKE_ONLY:-}" ]] || return 0
  for s in ${SMOKE_ONLY}; do
    case "$SMOKE_OFFLINE_SECTIONS$SMOKE_ANY_PROVIDER_SECTIONS" in *" ${s} "*) continue ;; esac
    case "$SMOKE_ANTHROPIC_SECTIONS" in
      *" ${s} "*) [[ "$provider" == "anthropic" ]] && return 0 ;;
      *) [[ "$provider" == "openai" ]] && return 0 ;;
    esac
  done
  return 1
}

check_prereqs() {
  echo "Checking prerequisites..."
  local missing=()
  command -v go &>/dev/null || missing+=("go in PATH")
  command -v talon &>/dev/null || missing+=("talon callable (run from repo root after 'make build' or add bin/ to PATH)")
  [[ -n "${TALON_SECRETS_KEY:-}" ]] || missing+=("TALON_SECRETS_KEY set (32-byte for AES-256-GCM vault)")
  command -v curl &>/dev/null || missing+=("curl")
  command -v jq &>/dev/null || missing+=("jq")
  # The browser section is part of the full suite: a missing Node is a
  # prerequisite, never a silent skip (SMOKE_ONLY without 44 does not need it).
  if smoke_run_includes 44_console_browser; then
    command -v node &>/dev/null || missing+=("node >= 18 and npm (section 44_console_browser drives the console in Chromium; test-time only)")
    command -v npm &>/dev/null || missing+=("npm (section 44_console_browser)")
  fi
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Missing: ${missing[*]}"
    exit 2
  fi
  # TALON_DATA_DIR: use existing if set and writable; else create temp (and delete in teardown)
  if [[ -n "${TALON_DATA_DIR:-}" ]] && [[ -d "$TALON_DATA_DIR" ]] && [[ -w "$TALON_DATA_DIR" ]]; then
    SMOKE_CREATED_DATA_DIR=0
    export TALON_DATA_DIR
    # Keys already in the vault satisfy the prerequisite without the env var.
    local vault_list
    vault_list="$(TALON_DATA_DIR="$TALON_DATA_DIR" talon secrets list 2>/dev/null)"
    grep -q openai-api-key <<< "$vault_list" && VAULT_HAS_OPENAI_KEY=1
    grep -q anthropic-api-key <<< "$vault_list" && VAULT_HAS_ANTHROPIC_KEY=1
    if [[ $VAULT_HAS_OPENAI_KEY -eq 0 ]] && [[ -z "${OPENAI_API_KEY:-}" ]] && smoke_run_needs_provider openai; then
      missing+=("OPENAI_API_KEY set (real OpenAI requests; vault has no openai-api-key — set it with: talon secrets set openai-api-key \$OPENAI_API_KEY)")
    fi
    if [[ $VAULT_HAS_ANTHROPIC_KEY -eq 0 ]] && [[ -z "${ANTHROPIC_API_KEY:-}" ]] && smoke_run_needs_provider anthropic; then
      missing+=("ANTHROPIC_API_KEY set (real Anthropic requests in section 42_anthropic; vault has no anthropic-api-key — set it with: talon secrets set anthropic-api-key \$ANTHROPIC_API_KEY)")
    fi
  else
    TALON_DATA_DIR="$(mktemp -d)"
    export TALON_DATA_DIR
    SMOKE_CREATED_DATA_DIR=1
    [[ -n "${OPENAI_API_KEY:-}" ]] || ! smoke_run_needs_provider openai || missing+=("OPENAI_API_KEY set (real OpenAI requests; stored as openai-api-key in this run's vault)")
    [[ -n "${ANTHROPIC_API_KEY:-}" ]] || ! smoke_run_needs_provider anthropic || missing+=("ANTHROPIC_API_KEY set (real Anthropic requests in section 42_anthropic; stored as anthropic-api-key in this run's vault)")
  fi
  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "Missing provider prerequisite(s) — a real-provider smoke run is not skipped silently:"
    printf '  - %s\n' "${missing[@]}"
    echo "Export the keys from your secret store (never paste them into a command line), or select"
    echo "offline sections only, e.g. SMOKE_ONLY=\"37_mcp_governance 38_openshell 39_budget 40_webhook_triggers 41_action_gateway 43_console_contract 44_console_browser\"."
    exit 2
  fi
  # Optional: default signing key, admin key, and tenant API keys for smoke run
  export TALON_SIGNING_KEY="${TALON_SIGNING_KEY:-$(openssl rand -hex 32 2>/dev/null || echo "smoke-signing-key-32-bytes-long")}"
  export TALON_ADMIN_KEY="${TALON_ADMIN_KEY:-smoke-admin-key}"
  export TALON_AGENT_KEY="${TALON_AGENT_KEY:-smoke-test-key}"
  # Keep standard port and ask user to free it if occupied (re-check every 10s).
  if ! wait_port_free 8080 180 10; then
    echo "Port 8080 is still in use; cannot run smoke tests on the standard port."
    exit 2
  fi
  SMOKE_BG_PIDS_FILE="$TALON_DATA_DIR/.smoke_bg_pids"
  : > "$SMOKE_BG_PIDS_FILE"
  echo "Prerequisites OK. TALON_DATA_DIR=$TALON_DATA_DIR"
  [[ $VAULT_HAS_OPENAI_KEY -eq 1 ]] && echo "Using existing vault (openai-api-key already set)."
  [[ $VAULT_HAS_ANTHROPIC_KEY -eq 1 ]] && echo "Using existing vault (anthropic-api-key already set)."
  smoke_run_needs_provider openai && echo "Real OpenAI requests: yes"
  smoke_run_needs_provider anthropic && echo "Real Anthropic requests: yes (section 42_anthropic, model ${SMOKE_ANTHROPIC_MODEL}, upstream ${SMOKE_ANTHROPIC_BASE_URL})"
  return 0
}

# --- Teardown (Section 3.4) ---
teardown() {
  reap_bg_pids
  if [[ -n "$TALON_SERVE_PID" ]] && kill -0 "$TALON_SERVE_PID" 2>/dev/null; then
    kill "$TALON_SERVE_PID" 2>/dev/null || true
    wait "$TALON_SERVE_PID" 2>/dev/null || true
  fi
  if [[ -n "$TALON_GATEWAY_PID" ]] && kill -0 "$TALON_GATEWAY_PID" 2>/dev/null; then
    kill "$TALON_GATEWAY_PID" 2>/dev/null || true
    wait "$TALON_GATEWAY_PID" 2>/dev/null || true
  fi
  if [[ "${SMOKE_CREATED_DATA_DIR:-0}" -eq 1 ]] && [[ -n "$TALON_DATA_DIR" ]] && [[ -d "$TALON_DATA_DIR" ]]; then
    rm -rf "$TALON_DATA_DIR"
  fi
  # Log file is left in place (SCRIPT_DIR or cwd) for analysis
}
trap teardown EXIT

# --- Run one section; never abort the suite (subshell catches exit so all sections run) ---
run_section() {
  local name="$1"; shift
  # SMOKE_ONLY="17_config_provider 35_failover" runs only the named sections
  # (focused reruns); unset = the full suite.
  if [[ -n "${SMOKE_ONLY:-}" ]]; then
    case " ${SMOKE_ONLY} " in
      *" ${name} "*) ;;
      *) return 0 ;;
    esac
  fi
  CURRENT_SECTION="$name"
  local code=0
  ( "$@" ) || code=$?
  # A section runs in a subshell: kill any talon process it started and did
  # not stop (crash, failed assertion, early return) so the next section
  # never inherits a busy port.
  reap_bg_pids
  if [[ $code -ne 0 ]]; then
    echo "  !! Section $name crashed with exit code $code"
    if [[ -n "$SMOKE_LOG_FILE" ]]; then
      {
        echo "=== SECTION CRASH: $name ==="
        echo "Exit code: $code"
        echo "TALON_DATA_DIR=$TALON_DATA_DIR"
        echo "PWD=$(pwd)"
        echo "TALON_AGENT_KEY=${TALON_AGENT_KEY:-}"
        echo "TALON_ADMIN_KEY=${TALON_ADMIN_KEY:+(set)}"
        echo ""
      } >> "$SMOKE_LOG_FILE"
    fi
    if [[ -n "${SMOKE_CONSOLIDATED_LOG:-}" ]]; then
      echo "[SMOKE] SECTION_CRASH|$name|exit_code=$code" >> "$SMOKE_CONSOLIDATED_LOG"
    fi
  fi
  return 0
}

# --- Setup: temp dirs, configs, vault (called before sections that need them) ---
setup_section_dir() {
  local name="$1"
  mkdir -p "$TALON_DATA_DIR/sections/$name"
  echo "$TALON_DATA_DIR/sections/$name"
}

run_talon() {
  env TALON_DATA_DIR="$TALON_DATA_DIR" talon "$@"
}

# --- Background talon processes: exact PID ownership ---------------------
# `run_talon serve … &` would background a shell FUNCTION, so $! is a
# subshell PID; killing it orphans the real talon listener, which keeps the
# port and starves the next section. run_talon_bg backgrounds the talon
# process itself (env exec's it, so $! IS the talon PID), records the PID in
# a per-run registry, and callers keep reading $! as before. Redirections on
# the call apply to the process.
SMOKE_BG_PIDS_FILE=""
run_talon_bg() {
  env TALON_DATA_DIR="$TALON_DATA_DIR" talon "$@" &
  if [[ -n "$SMOKE_BG_PIDS_FILE" ]]; then
    echo "$!" >> "$SMOKE_BG_PIDS_FILE"
  fi
}

# stop_talon_pid <pid> [port] [max_wait_sec]: terminate exactly the owned
# process with a BOUNDED lifecycle — never a blocking wait on a process that
# ignores SIGTERM:
#   verify ownership → TERM exact PID → bounded poll for exit (and port
#   release) → KILL the same PID when the deadline passes → reap → verify
#   the port is released.
stop_talon_pid() {
  local pid="$1" port="${2:-}" max_wait="${3:-15}" waited=0
  [[ -n "$pid" ]] || return 0
  if ! smoke_owns_pid "$pid"; then
    echo "  !  refusing to stop pid $pid: not started by this smoke run"
    return 1
  fi
  kill -TERM "$pid" 2>/dev/null || true
  # Bounded poll (250 ms steps): process exit is the primary signal, the
  # port release the secondary one.
  local ticks=$((max_wait * 4))
  while kill -0 "$pid" 2>/dev/null && [[ $waited -lt $ticks ]]; do
    sleep 0.25
    ((waited += 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    echo "  -  pid $pid ignored SIGTERM for ${max_wait}s; sending SIGKILL to the same pid"
    kill -KILL "$pid" 2>/dev/null || true
    waited=0
    while kill -0 "$pid" 2>/dev/null && [[ $waited -lt 20 ]]; do
      sleep 0.25
      ((waited += 1))
    done
  fi
  # Reap only after the process is gone (or KILLed): this cannot block.
  wait "$pid" 2>/dev/null || true
  [[ -n "$port" ]] || return 0
  waited=0
  while is_port_in_use "$port" && [[ $waited -lt 20 ]]; do
    sleep 0.25
    ((waited += 1))
  done
  if is_port_in_use "$port"; then
    echo "  !  port $port still held after stopping pid $pid: $(smoke_port_owner "$port")"
    return 1
  fi
  return 0
}

# smoke_free_port: a currently free loopback TCP port for sections whose
# feature does not require a specific port (metrics, gateway, quickstart).
smoke_free_port() {
  if command -v python3 &>/dev/null; then
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null && return 0
  fi
  local p
  for p in $(seq 18100 18200); do
    is_port_in_use "$p" || { echo "$p"; return 0; }
  done
  return 1
}

# smoke_port_owner <port>: describe the current listener on a port and say
# whether THIS run started it (pid in the registry) — the harness never
# kills a listener it cannot prove it owns.
smoke_port_owner() {
  local port="$1" line pid
  if ! command -v lsof &>/dev/null; then
    echo "listener unknown (lsof unavailable)"
    return 0
  fi
  line="$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR==2{print $1" pid="$2" user="$3}')"
  [[ -n "$line" ]] || { echo "no listener found on port $port"; return 0; }
  pid="$(sed -n 's/.*pid=\([0-9]*\).*/\1/p' <<< "$line")"
  if [[ -n "$SMOKE_BG_PIDS_FILE" && -f "$SMOKE_BG_PIDS_FILE" ]] && grep -qx "$pid" "$SMOKE_BG_PIDS_FILE" 2>/dev/null; then
    echo "listener: $line — OWNED by this smoke run (leaked by an earlier section)"
  else
    echo "listener: $line — NOT owned by this smoke run (pre-existing or another process; left untouched)"
  fi
}

# start_owned_talon_server <label> <log> <port> <talon args…>
# Starts `talon <args>` (the args must include --port <port>), captures the
# exact PID in SMOKE_SERVER_PID, and waits until /health answers OR the
# process exits. On failure it classifies the cause — port unavailable,
# process exited (with configuration hint), health never ready — logs the
# owned process's stderr tail, stops/reaps whatever it started, and returns 1.
SMOKE_SERVER_PID=""
start_owned_talon_server() {
  local label="$1" log="$2" port="$3"; shift 3
  SMOKE_SERVER_PID=""
  if is_port_in_use "$port"; then
    log_failure "$label: server not started — port ${port} unavailable" "$(smoke_port_owner "$port")"
    return 1
  fi
  run_talon_bg "$@" >>"$log" 2>&1
  SMOKE_SERVER_PID=$!
  local base="http://127.0.0.1:${port}" i=0 max="${SMOKE_SERVER_READY_SEC:-30}" rc reason
  while ! smoke_health "$base"; do
    if ! kill -0 "$SMOKE_SERVER_PID" 2>/dev/null; then
      wait "$SMOKE_SERVER_PID" 2>/dev/null; rc=$?
      reason="process exited (exit=$rc) before becoming ready"
      if grep -qiE "address already in use|bind: " "$log" 2>/dev/null; then
        reason="process exited (exit=$rc): port ${port} was taken during startup — $(smoke_port_owner "$port")"
      elif grep -qiE "config|yaml|invalid|validation|unknown flag|required" "$log" 2>/dev/null; then
        reason="process exited (exit=$rc): configuration/startup error"
      fi
      log_failure "$label: server did not start — $reason" "port=${port} pid=${SMOKE_SERVER_PID} log=${log}"
      dump_diag_file "$label server output (last 40 lines)" "$log" 40
      SMOKE_SERVER_PID=""
      return 1
    fi
    if [[ $i -ge $max ]]; then
      log_failure "$label: server did not start — health endpoint not ready within ${max}s (process still running)" "url=${base}/health pid=${SMOKE_SERVER_PID} log=${log}"
      dump_diag_file "$label server output (last 40 lines)" "$log" 40
      stop_owned_talon_server "$SMOKE_SERVER_PID" "$port"
      SMOKE_SERVER_PID=""
      return 1
    fi
    sleep 1
    ((i += 1))
  done
  return 0
}

# stop_owned_talon_server <pid> <port>: bounded stop of the exact owned PID
# (TERM → poll → KILL same pid → reap) and confirmation the port is released.
stop_owned_talon_server() {
  stop_talon_pid "$1" "$2" 20
}

# smoke_lifecycle_selftest <n>: start/stop an owned server n times on
# dynamic ports and prove the PID is gone and the port rebinds each time.
# Run with: SMOKE_LIFECYCLE_SELFTEST=20 make test-smoke
smoke_lifecycle_selftest() {
  local n="$1" i port fails=0 dir
  dir="$(mktemp -d)"
  TALON_DATA_DIR="$dir"; export TALON_DATA_DIR
  SMOKE_BG_PIDS_FILE="$dir/.smoke_bg_pids"; : > "$SMOKE_BG_PIDS_FILE"
  SMOKE_LOG_FILE="$dir/selftest.log"; touch "$SMOKE_LOG_FILE"
  cd "$dir" || exit 1
  export TALON_SIGNING_KEY="${TALON_SIGNING_KEY:-selftest-signing-key-32-bytes-long!!}"
  run_talon init --scaffold --name lifecycle &>/dev/null; true
  echo "=== lifecycle self-test: ${n} owned start/stop cycles ==="
  for ((i = 1; i <= n; i++)); do
    port="$(smoke_free_port)"
    if ! start_owned_talon_server "selftest#$i" "$dir/serve_$i.log" "$port" serve --port "$port"; then
      fails=$((fails + 1)); continue
    fi
    local pid="$SMOKE_SERVER_PID"
    stop_owned_talon_server "$pid" "$port" || fails=$((fails + 1))
    if kill -0 "$pid" 2>/dev/null; then echo "  ✗  cycle $i: pid $pid still alive"; fails=$((fails + 1)); fi
    if is_port_in_use "$port"; then echo "  ✗  cycle $i: port $port still bound"; fails=$((fails + 1)); fi
    # rebind proof: a second owned server on the SAME port must come up.
    if start_owned_talon_server "selftest#$i-rebind" "$dir/serve_${i}_rebind.log" "$port" serve --port "$port"; then
      stop_owned_talon_server "$SMOKE_SERVER_PID" "$port" || fails=$((fails + 1))
    else
      fails=$((fails + 1))
    fi
    echo "  ✓  cycle $i: port $port started, stopped, reaped, rebound"
  done
  reap_bg_pids
  echo "lifecycle self-test: cycles=$n failures=$fails"
  rm -rf "$dir"
  [[ $fails -eq 0 ]]
}

# smoke_owns_pid <pid>: true when this run started the pid (registry) or
# when no registry exists yet (bootstrap before prerequisites).
smoke_owns_pid() {
  local pid="$1"
  [[ -n "$SMOKE_BG_PIDS_FILE" && -f "$SMOKE_BG_PIDS_FILE" ]] || return 0
  grep -qx "$pid" "$SMOKE_BG_PIDS_FILE" 2>/dev/null
}

# reap_bg_pids: terminate any registered background talon process that is
# still alive (a section crashed, failed an assertion or returned early
# before its own stop). Only PIDs this run started are ever touched.
reap_bg_pids() {
  [[ -n "$SMOKE_BG_PIDS_FILE" && -f "$SMOKE_BG_PIDS_FILE" ]] || return 0
  local pid
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    if kill -0 "$pid" 2>/dev/null; then
      echo "  -  reaping leftover talon process pid=$pid"
      kill "$pid" 2>/dev/null || true
      sleep 1
      kill -0 "$pid" 2>/dev/null && kill -KILL "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done < "$SMOKE_BG_PIDS_FILE"
  : > "$SMOKE_BG_PIDS_FILE"
}

# Apply tight budget and resource limits to agent.talon.yaml for smoke testing.
# Call after 'run_talon init' in every section to prevent runaway costs.
smoke_tighten_limits() {
  local dir="${1:-.}"
  local agent_yaml="$dir/agent.talon.yaml"
  [[ -f "$agent_yaml" ]] || return 0
  if command -v yq &>/dev/null; then
    yq -i '
      .policies.cost_limits.per_request = 0.50 |
      .policies.cost_limits.daily = 5.0 |
      .policies.cost_limits.monthly = 50.0 |
      .policies.resource_limits.timeout.operation = "30s" |
      .policies.resource_limits.timeout.tool_execution = "2m" |
      .policies.resource_limits.timeout.agent_total = "5m" |
      .policies.rate_limits.requests_per_minute = 30 |
      .policies.rate_limits.concurrent_executions = 1
    ' "$agent_yaml" 2>/dev/null || true
  else
    sed -i.bak \
      -e 's/per_request: *[0-9.]\+/per_request: 0.50/' \
      -e 's/daily: *200\.0/daily: 5.0/' \
      -e 's/monthly: *3000\.0/monthly: 50.0/' \
      -e 's/agent_total: *"30m"/agent_total: "5m"/' \
      -e 's/operation: *"60s"/operation: "30s"/' \
      -e 's/tool_execution: *"5m"/tool_execution: "2m"/' \
      "$agent_yaml" 2>/dev/null || true
  fi
  # Note: budgets/rate limits live in agent.talon.yaml (edited above);
  # talon.config.yaml has no runtime-consumed tenants block.
}

# Bind the scaffolded agent's traffic key (#266): the scaffold emits
# agent.key.secret_name = "<name>-talon-key"; this stores the key VALUE the
# smoke clients will present as Bearer. Call after 'run_talon init' in every
# gateway section.
smoke_bind_agent_key() {
  local dir="${1:-.}" key_value="${2:-$TALON_AGENT_KEY}"
  local agent_yaml="$dir/agent.talon.yaml"
  [[ -f "$agent_yaml" ]] || return 0
  local secret_name
  secret_name="$(grep -oE 'secret_name:[[:space:]]*"[^"]+-talon-key"' "$agent_yaml" | head -1 | sed -E 's/secret_name:[[:space:]]*"([^"]+)"/\1/')"
  [[ -n "$secret_name" ]] || return 0
  run_talon secrets set "$secret_name" "$key_value" &>/dev/null || true
}

# Central request layer: canonical payloads and HTTP helpers (no duplicate URLs/bodies)
# shellcheck source=./smoke_lib.sh
source "$SCRIPT_DIR/smoke_lib.sh"

# Return 0 when a TCP port is currently in LISTEN state, else 1.
is_port_in_use() {
  local port="${1:-8080}"
  if command -v lsof &>/dev/null; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN &>/dev/null && return 0
  fi
  # Fallback: health probe (uses canonical path from smoke_lib)
  smoke_health "http://127.0.0.1:$port" && return 0
  return 1
}

# Wait until a port is free. If occupied, prompt the user to stop the process and
# re-check every N seconds for up to max_wait_sec.
wait_port_free() {
  local port="${1:-8080}" max_wait_sec="${2:-180}" check_every_sec="${3:-10}" waited=0

  if ! is_port_in_use "$port"; then
    return 0
  fi

  echo "  -  Port $port is in use. Please stop the process using it."
  if command -v lsof &>/dev/null; then
    echo "     Current listener(s):"
    lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | sed 's/^/     /'
  fi

  while is_port_in_use "$port"; do
    if [[ $waited -ge $max_wait_sec ]]; then
      echo "  -  Port $port is still in use after ${max_wait_sec}s: $(smoke_port_owner "$port")"
      return 1
    fi
    echo "  -  Waiting ${check_every_sec}s, then checking port $port again..."
    sleep "$check_every_sec"
    ((waited += check_every_sec))
  done

  echo "  ✓  Port $port is now free."
  # Extra pause for TCP TIME_WAIT
  sleep 1
  return 0
}

# =============================================================================
# Section files: each test_section_XX function lives in its own file under
# tests/smoke_sections/.  Source them all so run_section can invoke them.
# =============================================================================
readonly SMOKE_SECTIONS_DIR="${SCRIPT_DIR}/smoke_sections"

for _section_file in \
  01_binary.sh 02_init.sh 03_validate.sh 04_secrets.sh 05_dry_run.sh \
  06_live_run.sh 07_pii.sh 08_attachments.sh 09_cost.sh 10_audit.sh \
  11_memory.sh 12_http_api.sh 13_gateway.sh 14_deny.sh 15_multi_tenant.sh \
  17_config_provider.sh 18_compliance_export.sh 19_cicd.sh \
  20_edge_cases.sh 21_doctor_report_enforce.sh 22_cache.sh \
  23_gateway_metrics.sh 24_plan_dispatch.sh 25_sessions.sh \
  26_pii_enrichment.sh 27_runtime_governance.sh 28_control_plane.sh \
  29_consistency.sh 30_graph_events.sh 31_quickstart.sh 32_egress.sh \
  33_auditor_documents.sh 34_compliance_api.sh 35_failover.sh \
  36_external_scanner.sh 37_mcp_governance.sh 38_openshell.sh 39_budget.sh \
  40_webhook_triggers.sh 41_action_gateway.sh 42_anthropic.sh 43_console_contract.sh \
  44_console_browser.sh 45_native_providers.sh 46_provider_retention.sh; do
  # shellcheck source=/dev/null
  source "${SMOKE_SECTIONS_DIR}/${_section_file}"
done
unset _section_file


# -----------------------------------------------------------------------------
# Main
# -----------------------------------------------------------------------------
main() {
  if [[ -n "${SMOKE_LIFECYCLE_SELFTEST:-}" ]]; then
    trap - EXIT
    smoke_lifecycle_selftest "${SMOKE_LIFECYCLE_SELFTEST}"
    exit $?
  fi
  echo "Dativo Talon Smoke Test — real OpenAI + Anthropic, black-box E2E"
  check_prereqs

  # Consolidated log: all output + [SMOKE] CMD/RESULT/CONSISTENCY for sourcing back
  SMOKE_CONSOLIDATED_LOG="${SMOKE_CONSOLIDATED_LOG:-$REPO_ROOT/smoke_test_logs.out.txt}"
  export SMOKE_CONSOLIDATED_LOG
  {
    echo "=== Dativo Talon Smoke Test — Consolidated Log ==="
    echo "[SMOKE] LOG_START|$(date -Iseconds 2>/dev/null || date)"
    echo "[SMOKE] TALON_DATA_DIR|$TALON_DATA_DIR"
    echo "[SMOKE] REPO_ROOT|$REPO_ROOT"
    echo ""
  } > "$SMOKE_CONSOLIDATED_LOG"
  exec 3>&1 4>&2
  exec 1> >(tee -a "$SMOKE_CONSOLIDATED_LOG" >&3) 2> >(tee -a "$SMOKE_CONSOLIDATED_LOG" >&4)
  echo "Consolidated log (results + CMD/RESULT + consistency): $SMOKE_CONSOLIDATED_LOG"
  echo ""

  # Log file: full failure output for analysis; path survives teardown
  SMOKE_LOG_FILE="${SCRIPT_DIR}/smoke_test_$(date +%Y%m%d_%H%M%S).log"
  if ! touch "$SMOKE_LOG_FILE" 2>/dev/null; then
    SMOKE_LOG_FILE="$(pwd)/smoke_test_$(date +%Y%m%d_%H%M%S).log"
    touch "$SMOKE_LOG_FILE" 2>/dev/null || SMOKE_LOG_FILE="/tmp/talon_smoke_$$.log"
  fi
  export SMOKE_LOG_FILE
  {
    echo "Dativo Talon Smoke Test — failure log"
    echo "Started: $(date -Iseconds 2>/dev/null || date)"
    echo "TALON_DATA_DIR=$TALON_DATA_DIR"
    echo "Each failure below includes: Section, Command, Exit code, Stdout (last 100 lines), Stderr (last 100 lines)."
    echo ""
  } >> "$SMOKE_LOG_FILE"
  echo "Failure log (full stdout/stderr per failure): $SMOKE_LOG_FILE"
  echo ""

  # Count files so pass/fail survive subshells (each section runs in ( subshell ))
  SMOKE_COUNTS_FILE="${TALON_DATA_DIR}/smoke_counts.$$"
  SMOKE_FAILED_TESTS_FILE="${TALON_DATA_DIR}/smoke_failed.$$"
  printf '' > "$SMOKE_COUNTS_FILE"
  printf '' > "$SMOKE_FAILED_TESTS_FILE"
  export SMOKE_COUNTS_FILE SMOKE_FAILED_TESTS_FILE

  # Run every section; no early exit so the full picture is available
  run_section "01_binary" test_section_01_binary
  run_section "02_init" test_section_02_init
  run_section "03_validate" test_section_03_validate
  run_section "04_secrets" test_section_04_secrets
  run_section "05_dry_run" test_section_05_dry_run
  run_section "06_live_run" test_section_06_live_run
  run_section "07_pii" test_section_07_pii
  run_section "08_attachments" test_section_08_attachments
  run_section "09_cost" test_section_09_cost
  run_section "10_audit" test_section_10_audit
  run_section "11_memory" test_section_11_memory
  run_section "12_http_api" test_section_12_http_api
  run_section "13_gateway" test_section_13_gateway
  run_section "14_deny" test_section_14_deny
  run_section "15_multi_tenant" test_section_15_multi_tenant
  run_section "17_config_provider" test_section_17_config_provider
  run_section "18_compliance_export" test_section_18_compliance_export
  run_section "19_cicd" test_section_19_cicd
  run_section "20_edge_cases" test_section_20_edge_cases
  run_section "21_doctor_report_enforce" test_section_21_doctor_report_enforce
  run_section "22_cache" test_section_22_cache
  run_section "23_gateway_metrics" test_section_23_gateway_metrics
  run_section "24_plan_dispatch" test_section_24_plan_dispatch
  run_section "25_sessions" test_section_25_sessions
  run_section "26_pii_enrichment" test_section_26_pii_enrichment
  run_section "27_runtime_governance" test_section_27_runtime_governance
  run_section "28_control_plane" test_section_28_control_plane
  run_section "30_graph_events" test_section_30_graph_events
  run_section "31_quickstart" test_section_31_quickstart
  run_section "32_egress" test_section_32_egress
  run_section "33_auditor_documents" test_section_33_auditor_documents
  run_section "34_compliance_api" test_section_34_compliance_api
  run_section "35_failover" test_section_35_failover
  run_section "36_external_scanner" test_section_36_external_scanner
  run_section "37_mcp_governance" test_section_37_mcp_governance
  run_section "38_openshell" test_section_38_openshell
  run_section "39_budget" test_section_39_budget
  run_section "40_webhook_triggers" test_section_40_webhook_triggers
  run_section "41_action_gateway" test_section_41_action_gateway
  run_section "42_anthropic" test_section_42_anthropic
  run_section "43_console_contract" test_section_43_console_contract
  run_section "44_console_browser" test_section_44_console_browser
  run_section "45_native_providers" test_section_45_native_providers
  run_section "46_provider_retention" test_section_46_provider_retention

  # Section 29: Consistency checks — cross-command flow verification
  run_section "29_consistency" test_section_29_consistency

  # Aggregate counts from file (sections run in subshells so in-memory counts are lost)
  if [[ -n "${SMOKE_COUNTS_FILE:-}" ]] && [[ -f "$SMOKE_COUNTS_FILE" ]]; then
    PASS_COUNT=$(grep -c "^P$" "$SMOKE_COUNTS_FILE" 2>/dev/null || true)
    FAIL_COUNT=$(grep -c "^F$" "$SMOKE_COUNTS_FILE" 2>/dev/null || true)
    PASS_COUNT="${PASS_COUNT:-0}"
    FAIL_COUNT="${FAIL_COUNT:-0}"
    FAILED_TESTS=()
    while IFS= read -r line; do [[ -n "$line" ]] && FAILED_TESTS+=("$line"); done < "$SMOKE_FAILED_TESTS_FILE" 2>/dev/null || true
  fi

  echo ""
  echo "========== Summary =========="
  echo "Pass: $PASS_COUNT  Fail: $FAIL_COUNT"
  # Append parseable summary to consolidated log for sourcing back
  if [[ -n "${SMOKE_CONSOLIDATED_LOG:-}" ]] && [[ -f "$SMOKE_CONSOLIDATED_LOG" ]]; then
    {
      echo "[SMOKE] SUMMARY|PASS_COUNT|$PASS_COUNT"
      echo "[SMOKE] SUMMARY|FAIL_COUNT|$FAIL_COUNT"
      for t in "${FAILED_TESTS[@]}"; do echo "[SMOKE] FAILED_TEST|$t"; done
      echo "[SMOKE] LOG_END|$(date -Iseconds 2>/dev/null || date)"
    } >> "$SMOKE_CONSOLIDATED_LOG"
  fi
  if [[ ${#FAILED_TESTS[@]} -gt 0 ]]; then
    echo "Failed tests:"
    printf '  - %s\n' "${FAILED_TESTS[@]}"
    echo ""
    echo "--- Diagnostic Environment ---"
    echo "  TALON_DATA_DIR=$TALON_DATA_DIR"
    echo "  TALON_AGENT_KEY=${TALON_AGENT_KEY:-}"
    echo "  TALON_ADMIN_KEY=${TALON_ADMIN_KEY:+(set, ${#TALON_ADMIN_KEY} chars)}"
    echo "  TALON_SIGNING_KEY=${TALON_SIGNING_KEY:+(set)}"
    echo "  OPENAI_API_KEY=${OPENAI_API_KEY:+(set, ${#OPENAI_API_KEY} chars)}"
    echo "  ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY:+(set, ${#ANTHROPIC_API_KEY} chars)}"
    echo "  evidence.db size: $(du -h "$TALON_DATA_DIR/evidence.db" 2>/dev/null | cut -f1 || echo 'N/A')"
    echo "  evidence count: $(sqlite3 "$TALON_DATA_DIR/evidence.db" 'SELECT COUNT(*) FROM evidence' 2>/dev/null || echo 'N/A')"
    echo "  talon version: $(talon version 2>/dev/null || echo 'N/A')"
    echo "  go version: $(go version 2>/dev/null || echo 'N/A')"
    echo ""
    echo "For full stdout/stderr of each failure, see: $SMOKE_LOG_FILE"
    echo "Consolidated log (for verification): $SMOKE_CONSOLIDATED_LOG"
    # Also write the diagnostic block into the consolidated log
    if [[ -n "${SMOKE_CONSOLIDATED_LOG:-}" ]]; then
      {
        echo "[SMOKE] DIAG|FINAL_ENV"
        echo "[SMOKE] DIAG_KV|TALON_DATA_DIR=$TALON_DATA_DIR"
        echo "[SMOKE] DIAG_KV|TALON_AGENT_KEY=${TALON_AGENT_KEY:-}"
        echo "[SMOKE] DIAG_KV|TALON_ADMIN_KEY=${TALON_ADMIN_KEY:+(set)}"
        echo "[SMOKE] DIAG_KV|evidence_count=$(sqlite3 "$TALON_DATA_DIR/evidence.db" 'SELECT COUNT(*) FROM evidence' 2>/dev/null || echo 'N/A')"
        echo "[SMOKE] DIAG_KV|talon_version=$(talon version 2>/dev/null || echo 'N/A')"
      } >> "$SMOKE_CONSOLIDATED_LOG"
    fi
    exit 1
  fi
  echo "All tests passed."
  echo "Consolidated log (for verification): $SMOKE_CONSOLIDATED_LOG"
  exit 0
}

main "$@"
