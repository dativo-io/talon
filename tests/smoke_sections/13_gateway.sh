#!/usr/bin/env bash
# Smoke test section: 13_gateway
# Sourced by tests/smoke_test.sh — do not run directly.

# -----------------------------------------------------------------------------
# SECTION 13 — LLM API Gateway OpenAI Proxy (docs/guides/openclaw-integration.md, docker-openclaw-talon-primer)
# -----------------------------------------------------------------------------
test_section_13_gateway() {
  local section="13_gateway"
  local gateway_port="8080"
  local gateway_base_url="http://127.0.0.1:${gateway_port}"
  local dir; dir="$(setup_section_dir "$section")"
  cd "$dir" || exit 1
  if ! wait_port_free "$gateway_port" 180 10; then
    log_failure "gateway section could not acquire port ${gateway_port}" "port remained busy"
    dump_diag_kv "port ${gateway_port} in use" \
      "lsof=$(lsof -nP -iTCP:${gateway_port} -sTCP:LISTEN 2>/dev/null | head -5 || echo '(lsof unavailable)')" \
      "TALON_SERVE_PID=${TALON_SERVE_PID:-}" \
      "TALON_GATEWAY_PID=${TALON_GATEWAY_PID:-}"
    cd "$REPO_ROOT" || true
    return 0
  fi
  run_talon init --scaffold --name smoke-agent &>/dev/null; true
  [[ -n "${OPENAI_API_KEY:-}" ]] && run_talon secrets set openai-api-key "$OPENAI_API_KEY" &>/dev/null; true
  smoke_tighten_limits "$dir"
  smoke_bind_agent_key "$dir" "talon-gw-smoke-001"
  # Gateway config: inject minimal gateway block if scaffold did not provide one
  if [[ ! -f "$dir/talon.config.yaml" ]]; then
    echo "  -  (skip gateway: no config)"
    cd "$REPO_ROOT" || true
    return 0
  fi
  if ! grep -q "gateway:" "$dir/talon.config.yaml" 2>/dev/null; then
    cat >> "$dir/talon.config.yaml" <<'GWEOF'

gateway:
  enabled: true
  listen_prefix: "/v1/proxy"
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"
  organization_policy:
    defaults:
      pii_action: "warn"
      daily_cost: 100.00
GWEOF
  fi
  TALON_GATEWAY_PID=""
  local gw_log_13="$dir/gateway_serve.log"
  run_talon_bg serve --port "$gateway_port" --gateway --gateway-config "$dir/talon.config.yaml" >"$gw_log_13" 2>&1
  TALON_GATEWAY_PID=$!
  if ! smoke_wait_health "$gateway_base_url" 10 1; then
    local gw_pid_state_13="running"
    if ! kill -0 "$TALON_GATEWAY_PID" 2>/dev/null; then
      wait "$TALON_GATEWAY_PID" 2>/dev/null; gw_pid_state_13="exited($?)"
    fi
    log_failure "gateway server did not start on port ${gateway_port}" \
      "url=${gateway_base_url}/health pid=$TALON_GATEWAY_PID state=$gw_pid_state_13"
    dump_diag_file "section 13 serve log" "$gw_log_13"
    dump_diag_file "talon.config.yaml" "$dir/talon.config.yaml"
    dump_diag_env
    kill "$TALON_GATEWAY_PID" 2>/dev/null || true
    TALON_GATEWAY_PID=""
    cd "$REPO_ROOT" || true
    return 0
  fi
  local gw_key="talon-gw-smoke-001"
  local gw_headers="/tmp/talon_gw_headers.txt"
  local gw_body="/tmp/talon_gw_resp.json"
  local code; code="$(smoke_gw_post_chat_capture "$gateway_base_url" "Bearer $gw_key" "$SMOKE_BODY_SIMPLE" "$gw_headers" "$gw_body")"
  if ! assert_pass "POST gateway chat/completions 200" test "$code" = "200"; then
    dump_diag_kv "section 13 proxy POST" \
      "http_code=$code" \
      "gw_key=$gw_key" \
      "base_url=$gateway_base_url" \
      "endpoint=${gateway_base_url}${SMOKE_PATH_GW_PROXY}"
    dump_diag_json "proxy response body" "$(cat "$gw_body" 2>/dev/null || echo '(missing)')"
    dump_diag_file "proxy response headers" "$gw_headers"
    dump_diag_file "section 13 serve log" "$gw_log_13" 50
  fi
  assert_fail "response must not contain sk- (no API key leak)" grep -q "sk-" "$gw_body" 2>/dev/null
  local gw_sid
  gw_sid="$(awk 'BEGIN{IGNORECASE=1} /^X-Talon-Session-ID:/ {gsub("\r","",$2); print $2; exit}' "$gw_headers" 2>/dev/null || true)"
  if [[ -n "$gw_sid" ]]; then
    echo "  ✓  gateway response includes X-Talon-Session-ID"
    record_pass
  else
    log_failure "gateway should return X-Talon-Session-ID header" "headers=$(cat "$gw_headers" 2>/dev/null)"
  fi
  local code_join
  code_join="$(curl -s -o /tmp/talon_gw_resp_join.json -w '%{http_code}' -X POST "${gateway_base_url}${SMOKE_PATH_GW_PROXY}" \
    -H "Authorization: Bearer $gw_key" -H "Content-Type: application/json" -H "X-Talon-Session-ID: ${gw_sid}" -d "$SMOKE_BODY_SIMPLE" 2>/dev/null)"
  assert_pass "POST gateway chat/completions with provided session id returns 200" test "$code_join" = "200"
  local gw_ev_index gw_sid_match=0
  gw_ev_index="$(curl -s -H "X-Talon-Admin-Key: ${TALON_ADMIN_KEY}" "http://127.0.0.1:${gateway_port}/v1/evidence?limit=20")"
  if [[ -n "$gw_sid" ]]; then
    local evid
    while read -r evid; do
      [[ -z "$evid" ]] && continue
      if curl -s -H "X-Talon-Admin-Key: ${TALON_ADMIN_KEY}" "http://127.0.0.1:${gateway_port}/v1/evidence/${evid}" | jq -e --arg sid "$gw_sid" '.session_id == $sid' >/dev/null 2>&1; then
        gw_sid_match=1
        break
      fi
    done < <(echo "$gw_ev_index" | jq -r '.entries[]? | .id')
    if [[ "$gw_sid_match" -eq 1 ]]; then
      echo "  ✓  gateway evidence carries provided session id"
      record_pass
    else
      log_failure "gateway evidence should carry provided session id" "session_id=$gw_sid"
    fi
  fi
  assert_pass "Wrong gateway key → 401" test "$(smoke_gw_post_chat "$gateway_base_url" "Bearer wrong-key" "$SMOKE_BODY_EMPTY")" = "401"
  # A model the pricing table does not know cannot be priced; the agent's
  # daily cap (smoke_tighten_limits: 5.0) binds, so the request is denied
  # before the provider is reached — live, against the real gateway config.
  local gw_unpriced_body="/tmp/talon_gw_unpriced.json"
  local code_unpriced
  code_unpriced="$(smoke_gw_post_chat_to_file "$gateway_base_url" "Bearer $gw_key" \
    '{"model":"gpt-unpriced-smoke-model","messages":[{"role":"user","content":"hello"}]}' "$gw_unpriced_body")"
  assert_pass "Unpriced model under a spending cap → 403" test "$code_unpriced" = "403"
  assert_pass "Unpriced-model denial carries pricing_unavailable" \
    jq -e '.error.type == "pricing_unavailable"' "$gw_unpriced_body"
  rm -f "$gw_unpriced_body" 2>/dev/null || true
  rm -f "$gw_headers" "$gw_body" /tmp/talon_gw_resp_join.json 2>/dev/null || true
  kill "$TALON_GATEWAY_PID" 2>/dev/null || true
  wait "$TALON_GATEWAY_PID" 2>/dev/null || true
  TALON_GATEWAY_PID=""
  cd "$REPO_ROOT" || true
  smoke_13_onboarding_two_use_cases
}

# smoke_13_secs prints b - a, two `date +%s.%N` stamps, in seconds.
smoke_13_secs() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%.2f", b - a }'; }

# smoke_13_ms prints a curl %{time_total} (seconds) in milliseconds.
smoke_13_ms() { awk -v t="$1" 'BEGIN { printf "%.0f", t * 1000 }'; }

# smoke_13_minus prints a - b in milliseconds, or n/a when b was not measured.
smoke_13_minus() { awk -v a="$1" -v b="$2" 'BEGIN { if (b !~ /^[0-9.]+$/) print "n/a"; else printf "%.0f", a - b }'; }

# smoke_13_attempts <ledger>: the provider dispatch attempts the counting
# pass-through recorded. Each one is written before the upstream is contacted,
# so an attempt that timed out or failed to connect is counted too.
smoke_13_attempts() { jq -s 'map(select(.event == "attempt")) | length' "$1" 2>/dev/null; }

# smoke_13_upstream_ms <ledger> <attempt id>: that attempt's provider latency.
smoke_13_upstream_ms() {
  jq -rs --argjson id "$2" 'map(select(.event == "completion" and .id == $id))[0].upstream_ms // "n/a"' "$1" 2>/dev/null
}

# smoke_13_completion <answer file>: the answer is a chat completion carrying
# the model's text and the provider's usage report, not just any 200 body.
smoke_13_completion() {
  jq -e '(.choices[0].message.content | type == "string" and length > 0) and .usage.prompt_tokens > 0 and .usage.completion_tokens > 0' "$1" >/dev/null 2>&1
}

# smoke_13_usage_reported <data dir> <evidence id>: the signed record (talon
# audit show --json) carries the provider's input and output token counts.
smoke_13_usage_reported() {
  env TALON_DATA_DIR="$1" talon audit show "$2" --json 2>/dev/null |
    jq -e '.record.execution.tokens.input > 0 and .record.execution.tokens.output > 0' >/dev/null
}

# smoke_13_pii_denied <http status> <answer file>: the company PII rule's denial.
smoke_13_pii_denied() { [[ "$1" = 400 ]] && jq -e '.error.code == "pii_policy_violation"' "$2" >/dev/null; }

# smoke_13_record <data dir> <use case> <session id>: the one evidence record
# `talon audit list --agent <use case> --json` lists for the session id Talon
# returned with a request (X-Talon-Session-ID); nothing when there is none.
smoke_13_record() {
  [[ -n "$3" ]] || return 0
  env TALON_DATA_DIR="$1" talon audit list --agent "$2" --limit 100 --json 2>/dev/null |
    jq -c --arg uc "$2" --arg sid "$3" 'map(select(.session_id == $sid and .agent_id == $uc)) | if length == 1 then .[0] else empty end'
}

# smoke_13_verified <data dir> <evidence id>: `talon audit verify` checks that
# record's signature and reports it valid for exactly that id.
smoke_13_verified() {
  local out
  out="$(env TALON_DATA_DIR="$1" talon audit verify "$2" 2>&1)" && grep -qF "Evidence $2: signature VALID" <<<"$out"
}

# smoke_13_spend_is <data dir> <use case> <currency> <amount>: the use case's
# recorded spend in `talon costs --agent <use case> --json` is exactly amount,
# which is > 0, in currency and in no other. The report covers the last seven
# days (today and the six UTC days before it), so a UTC midnight between the
# request and the read does not lose the request.
smoke_13_spend_is() {
  env TALON_DATA_DIR="$1" talon costs --agent "$2" --json 2>/dev/null |
    jq -e --arg uc "$2" --arg cur "$3" --argjson want "$4" '
      .scope.agent_id == $uc and .currency == $cur and .period.preset == "7d"
      and (any(.current.cost_per_request.unavailable[]?; . == "unpriced_usage") | not)
      and .current.receipt.unknown_currency == null
      and (.current.receipt.amounts | keys) == [$cur]
      and $want > 0 and .current.receipt.amounts[$cur] == $want' >/dev/null
}

# The documented onboarding against the real provider (#575): two AI use
# cases registered with `talon agents add` under one company policy, the
# second while the server runs, each sending one real request. A counting
# pass-through between Talon and the provider keeps a dispatch ledger: it
# proves that the denied requests never reached the provider and separates
# the provider's latency from the rest. Two small paid requests per run
# (gpt-4o-mini); PII requests are denied for free.
smoke_13_onboarding_two_use_cases() {
  local dir; dir="$(setup_section_dir "13_onboarding")"
  local data="$dir/data" port pt_port pt_pid serve_pid
  local pt_log="$dir/passthrough.jsonl" serve_log="$dir/serve.log"
  local upstream="${TALON_SMOKE_PASSTHROUGH_UPSTREAM:-https://api.openai.com}"
  local pii='{"model":"gpt-4o-mini","messages":[{"role":"user","content":"My email is jan@example.com and my IBAN is DE89370400440532013000."}]}'
  # No pricing table is configured here, so the binary's embedded default
  # prices every request: its currency is the unit of the amounts checked.
  local currency; currency="$(awk '/^currency:/ { print $2; exit }' "$REPO_ROOT/internal/pricing/default_models.yaml")"
  [[ -n "$currency" ]] || log_failure "onboarding: the embedded pricing table names no currency (the currency checks below would compare empty with empty)"
  port="$(smoke_free_port)"; pt_port="$(smoke_free_port)"
  cd "$dir" || return 0
  : > "$pt_log"
  python3 "$REPO_ROOT/tests/smoke_counting_passthrough.py" "$pt_port" "$pt_log" "$upstream" 2>"$dir/passthrough.stderr" &
  pt_pid=$!
  [[ -n "$SMOKE_BG_PIDS_FILE" ]] && echo "$pt_pid" >> "$SMOKE_BG_PIDS_FILE"
  cat > talon.config.yaml <<OBEOF
agents_dir: ./agents
gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://127.0.0.1:${pt_port}"
  organization_policy:
    defaults:
      pii_action: block
      daily_cost: 1
      monthly_cost: 5
OBEOF
  ob() { env TALON_DATA_DIR="$data" talon "$@"; }
  ob_key() { awk '/Application key/{getline; gsub(/^ +| +$/,""); print; exit}' "$1"; }
  # post <key> <body> <name>: one request through Talon; prints "<status>
  # <seconds>"; the answer and its headers land in <name>.json, <name>.headers.
  # The key reaches curl on stdin (-H @-), never in its command line.
  post() {
    printf 'Authorization: Bearer %s\n' "$1" |
      curl -s -D "$dir/$3.headers" -o "$dir/$3.json" -w '%{http_code} %{time_total}' -X POST "$base" \
        -H @- -H "Content-Type: application/json" -d "$2"
  }
  attempts() { smoke_13_attempts "$pt_log"; }
  printf '%s' "$OPENAI_API_KEY" | ob secrets set openai-api-key >/dev/null
  local t0 reg1_done reg2_done t_reg1 t_reg2 t_start t_act t_ok1 t_ok2 t_ver key1 key2
  t0="$(date +%s.%N)"; ob agents add smoke-support --owner smoke-ops >"$dir/register-1.txt" 2>&1; reg1_done="$(date +%s.%N)"
  t_reg1="$(smoke_13_secs "$t0" "$reg1_done")"; key1="$(ob_key "$dir/register-1.txt")"
  t0="$(date +%s.%N)"
  env TALON_DATA_DIR="$data" talon serve --host 127.0.0.1 --port "$port" --gateway --gateway-config talon.config.yaml >"$serve_log" 2>&1 &
  serve_pid=$!
  [[ -n "$SMOKE_BG_PIDS_FILE" ]] && echo "$serve_pid" >> "$SMOKE_BG_PIDS_FILE"
  if [[ -z "$key1" ]] || ! smoke_wait_health "http://127.0.0.1:${port}" 15 1; then
    log_failure "onboarding: the first use case's registration or the server's start failed" "key_printed=$([[ -n "$key1" ]] && echo yes || echo no)"
    dump_diag_file "13_onboarding serve log" "$serve_log" 40
    kill "$pt_pid" 2>/dev/null || true; stop_talon_pid "$serve_pid" "$port" || true
    cd "$REPO_ROOT" || true
    return 0
  fi
  t_start="$(smoke_13_secs "$t0" "$(date +%s.%N)")"
  local base="http://127.0.0.1:${port}${SMOKE_PATH_GW_PROXY}" a1 a2 d1 d2
  a1="$(post "$key1" "$SMOKE_BODY_SIMPLE" allowed-1)"; t_ok1="$(smoke_13_secs "$reg1_done" "$(date +%s.%N)")"
  assert_pass "onboarding: the first use case's request is answered by the provider through Talon" test "${a1%% *}" = "200"
  assert_pass "onboarding: that answer is a chat completion with the provider's usage report" smoke_13_completion "$dir/allowed-1.json"
  assert_pass "onboarding: that request is one provider dispatch attempt (pass-through ledger)" test "$(attempts)" = "1"
  # The next use case, registered while the server runs: the server loads it
  # at its next re-scan (product default interval). The probe is its PII
  # request: refused (401) until the key is loaded, then denied by the company
  # rule before the provider, so the clock stops at the first non-401 answer
  # and no inference is in it. Neither answer reaches the provider.
  t0="$(date +%s.%N)"; ob agents add smoke-hr --owner smoke-people >"$dir/register-2.txt" 2>&1; reg2_done="$(date +%s.%N)"
  t_reg2="$(smoke_13_secs "$t0" "$reg2_done")"; key2="$(ob_key "$dir/register-2.txt")"
  d2="401"
  while [[ -n "$key2" && "${d2%% *}" = "401" ]] && [[ "$(smoke_13_secs "$reg2_done" "$(date +%s.%N)" | cut -d. -f1)" -lt 75 ]]; do
    d2="$(post "$key2" "$pii" denied-2)"
    [[ "${d2%% *}" = "401" ]] && sleep 0.25
  done
  t_act="$(smoke_13_secs "$reg2_done" "$(date +%s.%N)")"
  assert_pass "onboarding: the second use case, registered while serving, is loaded: its first non-401 answer is the company PII denial (400 pii_policy_violation)" \
    smoke_13_pii_denied "${d2%% *}" "$dir/denied-2.json"
  assert_pass "onboarding: that denial and the refused attempts reached no provider (still 1 dispatch attempt)" test "$(attempts)" = "1"
  a2="$(post "$key2" "$SMOKE_BODY_SIMPLE" allowed-2)"; t_ok2="$(smoke_13_secs "$reg2_done" "$(date +%s.%N)")"
  assert_pass "onboarding: the second use case's request is answered by the provider through Talon" test "${a2%% *}" = "200"
  assert_pass "onboarding: that answer is a chat completion with the provider's usage report" smoke_13_completion "$dir/allowed-2.json"
  assert_pass "onboarding: two provider dispatch attempts in total, one per allowed request" test "$(attempts)" = "2"
  d1="$(post "$key1" "$pii" denied-1)"
  assert_pass "onboarding: the shared company PII rule denies the first use case too (400 pii_policy_violation)" \
    smoke_13_pii_denied "${d1%% *}" "$dir/denied-1.json"
  local ledger_ok=1
  assert_pass "onboarding: the denied requests never reached the provider (still 2 dispatch attempts)" test "$(attempts)" = "2" || ledger_ok=0
  assert_pass "onboarding: both dispatch attempts have their completion recorded, answered 200" \
    jq -se '(map(select(.event == "attempt") | .id) | sort) == [1, 2] and (map(select(.event == "completion") | [.id, .status]) | sort) == [[1, 200], [2, 200]]' "$pt_log" || ledger_ok=0
  if [[ $ledger_ok -eq 0 ]]; then
    dump_diag_file "13_onboarding dispatch ledger (method, path, status or exception class, latency only)" "$pt_log"
    dump_diag_file "13_onboarding pass-through stderr" "$dir/passthrough.stderr" 20
    dump_diag_file "13_onboarding serve log" "$serve_log" 40
  fi
  t0="$(date +%s.%N)"
  local show1 show2
  show1="$(ob agents show smoke-support 2>&1)"; show2="$(ob agents show smoke-hr 2>&1)"
  assert_pass "onboarding: both use cases read Working, newest records signature-valid" \
    bash -c "grep -q 'Status      Working' <<<\"\$1\" && grep -q 'Status      Working' <<<\"\$2\" && grep -q '(signature valid)' <<<\"\$1\" && grep -q '(signature valid)' <<<\"\$2\"" _ "$show1" "$show2"
  # Every request's evidence, found by the session id Talon returned with it
  # in `talon audit list --agent <use case> --json`, and verified one by one:
  # a missing record is a failure, never a loop that verifies nothing.
  local spec uc kind name sid rec id cond rec_ok cost cost1="" cost2=""
  for spec in "smoke-support allowed allowed-1" "smoke-support denied denied-1" "smoke-hr allowed allowed-2" "smoke-hr denied denied-2"; do
    read -r uc kind name <<<"$spec"
    sid="$(smoke_header_value "$dir/$name.headers" X-Talon-Session-ID)"
    rec="$(smoke_13_record "$data" "$uc" "$sid")"
    if [[ -z "$rec" ]]; then
      log_failure "onboarding: the $kind request of $uc has its evidence record (talon audit list --agent $uc --json)" "session_id=${sid:-none returned}"
      continue
    fi
    id="$(jq -r '.id' <<<"$rec")"
    case "$kind" in
      allowed) cond='.allowed == true and .cost > 0 and .currency == $cur and .outcome.decision == "allowed" and .outcome.dispatch == "dispatched" and .outcome.downstream == "completed"' ;;
      *) cond='.allowed == false and .cost == 0 and .outcome.decision == "denied" and .outcome.dispatch == "not_dispatched"' ;;
    esac
    rec_ok=0
    assert_pass "onboarding: the $kind request of $uc is evidence $id, attributed to $uc" jq -e --arg cur "$currency" "$cond" <<<"$rec" && rec_ok=1
    assert_pass "onboarding: talon audit verify $id: signature valid" smoke_13_verified "$data" "$id"
    # A record priced on Talon's own estimate (the provider reported no
    # usage) must not pass as provider spend: the signed record carries the
    # provider's token counts.
    if [[ "$kind" = allowed ]]; then
      assert_pass "onboarding: the signed record $id carries the provider's usage report (input and output tokens)" smoke_13_usage_reported "$data" "$id" || rec_ok=0
    fi
    # Only a record the provider completed with a usage report carries
    # provider-reported spend: otherwise Talon books its own estimate.
    case "$rec_ok/$uc/$kind" in
      1/smoke-support/allowed) cost1="$(jq '.cost' <<<"$rec")" ;;
      1/smoke-hr/allowed) cost2="$(jq '.cost' <<<"$rec")" ;;
    esac
  done
  # Spend per use case, in the documented field and currency: exactly the cost
  # of its own provider-completed request, so its denied request added
  # nothing. Without a record that passed that check (a failure above) the
  # spend could equal Talon's estimate, which proves no usage: not checked.
  for spec in "smoke-support $cost1" "smoke-hr $cost2"; do
    read -r uc cost <<<"$spec"
    if [[ -z "$cost" ]]; then
      echo "  -  onboarding: ${uc}'s recorded spend is not checked: its allowed request has no record that passed the check above (completed by the provider, cost > 0)"
      continue
    fi
    assert_pass "onboarding: ${uc}'s recorded spend (costs --json, last 7 days, ${currency}) is the cost of its own provider-completed request, > 0" \
      smoke_13_spend_is "$data" "$uc" "$currency" "$cost"
  done
  t_ver="$(smoke_13_secs "$t0" "$(date +%s.%N)")"
  local up1 up2 e2e1 e2e2
  up1="$(smoke_13_upstream_ms "$pt_log" 1)"; up2="$(smoke_13_upstream_ms "$pt_log" 2)"
  e2e1="$(smoke_13_ms "${a1##* }")"; e2e2="$(smoke_13_ms "${a2##* }")"
  echo "  ONBOARDING SMOKE (governed requests through a counting pass-through to ${upstream})"
  echo "    registration (talon agents add), first / second use case   ${t_reg1}s / ${t_reg2}s"
  echo "    server start                                                ${t_start}s"
  echo "    registration to activation, second use case                 ${t_act}s (to the first non-401 answer, Talon's own denial: no inference; product default agents_reload_interval)"
  echo "    registration to first successful governed request           ${t_ok1}s (includes server start) / ${t_ok2}s (includes activation)"
  echo "    provider latency (dispatch ledger), first / second          ${up1}ms / ${up2}ms"
  echo "    end-to-end request latency (client), first / second         ${e2e1}ms / ${e2e2}ms"
  echo "    local overhead (end-to-end minus provider), first / second  $(smoke_13_minus "$e2e1" "$up1")ms / $(smoke_13_minus "$e2e2" "$up2")ms"
  echo "      includes the pass-through and the measurement boundary; not a precise Talon-only time"
  echo "    verification (agents show, audit list/verify x4, costs)     ${t_ver}s"
  echo "    provider dispatch attempts (dispatch ledger)                $(attempts)"
  kill "$pt_pid" 2>/dev/null || true
  stop_talon_pid "$serve_pid" "$port" || true
  cd "$REPO_ROOT" || true
}
