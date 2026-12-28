#!/usr/bin/env bash
# Smoke test section: 35_failover
# Sourced by tests/smoke_test.sh — do not run directly.

# -----------------------------------------------------------------------------
# SECTION 35 — Provider fallback chains (issue #138, #778)
# Error-driven, sovereignty-respecting failover through the gateway:
#   P) requests that stay on the entry that was asked (#778), against counting
#      stand-ins and the bundled price table, no provider key: embeddings and
#      requests that name state the entry holds never reach the fallback entry
#      under 429, 503 or a dropped connection, and a chat request under the
#      same fault does. Runs always.
#   A) dead primary provider -> transparent failover to an OpenAI-compatible
#      backup (real OpenAI endpoint), evidenced as failed attempt + fallback
#      decision, verified by `talon audit verify --failover`.
#   B) eu_strict with a US-only backup -> request fails closed (no dispatch to
#      the US provider), recorded as a successful governance outcome.
# A and B send real OpenAI requests. `SMOKE_ONLY=35_failover` without an
# OpenAI key runs P and prints A and B as not run; the full suite demands the
# key, so there they always run.
# -----------------------------------------------------------------------------
# Servers are started with run_talon_bg (exact talon PID) and stopped with
# stop_talon_pid: terminate the owned process, reap it, wait for the port.
smoke_stop_gateway_35() {
  stop_owned_talon_server "$1" "$2" || true
}

# The subtests of TestE2E_GatewayFallbackPortability, and what each one shows.
readonly SMOKE_FAILOVER_PINNED_CASES="embeddings,_model_override|embeddings with a model override: 200/429/200, three arrivals at the entry that was asked, none at the fallback entry
embeddings,_no_model_override|embeddings without a model override: the same, the fallback entry is not asked either
pinned_requests|embeddings and requests naming a previous response or an uploaded file stay under 429, 503 and a dropped connection
self-contained_requests_still_recover|the same fallback entries answer chat and self-contained Responses requests under the same faults"

# smoke_failover_pinned_run <log>: the stand-in regression against the talon
# on PATH. Counting stand-ins play both entries, so it needs no provider key
# and sends nothing to a provider.
smoke_failover_pinned_run() {
  (cd "$REPO_ROOT" && TALON_E2E_BINARY="$(command -v talon)" \
    go test -count=1 -tags=e2e -v -run '^TestE2E_GatewayFallbackPortability$' ./tests/e2e/) > "$1" 2>&1
}

# Every named subtest must have run and passed: `go test -run` exits 0 when a
# pattern matches nothing.
smoke_failover_pinned_requests() {
  local dir="$1" log="$1/fallback_portability.log" name label
  if ! assert_pass "requests that stay on the entry that was asked: stand-in regression passes (no provider key)" \
      smoke_failover_pinned_run "$log"; then
    dump_diag_file "section 35 fallback portability" "$log" 80
  fi
  while IFS='|' read -r name label; do
    assert_pass "$label" grep -q -- "^    --- PASS: TestE2E_GatewayFallbackPortability/${name} " "$log"
  done <<< "$SMOKE_FAILOVER_PINNED_CASES"
}

test_section_35_failover() {
  local section="35_failover"
  local gateway_port="8080"
  local gateway_base_url="http://127.0.0.1:${gateway_port}"
  local dir; dir="$(setup_section_dir "$section")"
  cd "$dir" || exit 1
  # --- Scenario P: requests that must not move (stand-ins, no provider key) ---
  smoke_failover_pinned_requests "$dir"
  if ! wait_port_free "$gateway_port" 180 10; then
    log_failure "failover section could not acquire port ${gateway_port}" "port remained busy"
    cd "$REPO_ROOT" || true
    return 0
  fi
  run_talon init --scaffold --name smoke-agent &>/dev/null; true
  # The failover backup is the same OpenAI endpoint under a second provider
  # name. Since budget enforcement refuses unpriced models (CHANGELOG 1.16.0:
  # a failover candidate whose provider is absent from pricing/models.yaml is
  # skipped `pricing_unavailable` under the organization's daily cap), the
  # scaffolded table must price it — as the catalog entry it aliases.
  # The alias changes the prices, so they get their own revision (#583):
  # `talon serve` refuses the shipped revision naming other prices.
  sed -i.bak 's/^revision: .*/revision: "smoke-35-failover"/' "$dir/pricing/models.yaml" && rm -f "$dir/pricing/models.yaml.bak"
  cat >> "$dir/pricing/models.yaml" <<'PRICEOF'
  # Smoke section 35: the failover backup provider is OpenAI under another name.
  backup:
    inherit: openai
PRICEOF
  smoke_bind_agent_key "$dir" "talon-gw-failover-001"
  [[ -n "${OPENAI_API_KEY:-}" ]] && run_talon secrets set openai-api-key "$OPENAI_API_KEY" &>/dev/null; true
  smoke_tighten_limits "$dir"
  if [[ ! -f "$dir/talon.config.yaml" ]]; then
    echo "  -  (skip failover: no config)"
    cd "$REPO_ROOT" || true
    return 0
  fi
  # Scenarios A and B fail over to the real OpenAI endpoint: without a
  # credential they are named as not run rather than asserting a doomed 200.
  if ! run_talon secrets list 2>/dev/null | grep -q openai-api-key; then
    echo "  -  scenarios A and B (real OpenAI endpoint): not run, no openai-api-key credential in vault"
    cd "$REPO_ROOT" || true
    return 0
  fi

  local fo_key="talon-gw-failover-001"
  # Dead primary (nothing listens on this port) + real OpenAI as fallback target.
  local gw_cfg_a="$dir/talon.gateway.failover.yaml"
  cat > "$gw_cfg_a" <<'GWEOF'
gateway:
  enabled: true
  listen_prefix: "/v1/proxy"
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "http://127.0.0.1:59973"
      region: "EU"
      fallback:
        - provider: "backup"
    backup:
      enabled: true
      secret_name: "openai-api-key"
      base_url: "https://api.openai.com"
      region: "EU"
  organization_policy:
    defaults:
      pii_action: "warn"
      daily_cost: 100.00
GWEOF

  # --- Scenario A: transparent failover to the backup provider ---
  local gw_log_a="$dir/gateway_failover_a.log"
  if ! start_owned_talon_server "failover gateway (A)" "$gw_log_a" "$gateway_port" \
      serve --port "$gateway_port" --gateway --gateway-config "$gw_cfg_a"; then
    cd "$REPO_ROOT" || true
    return 0
  fi
  local fo_pid_a="$SMOKE_SERVER_PID"

  local fo_headers="/tmp/talon_fo_headers.txt"
  local fo_body="/tmp/talon_fo_resp.json"
  local code
  code="$(smoke_gw_post_chat_capture "$gateway_base_url" "Bearer $fo_key" "$SMOKE_BODY_SIMPLE" "$fo_headers" "$fo_body")"
  if ! assert_pass "dead primary fails over transparently (POST returns 200)" test "$code" = "200"; then
    dump_diag_kv "section 35 failover POST" "http_code=$code"
    dump_diag_json "failover response body" "$(cat "$fo_body" 2>/dev/null || echo '(missing)')"
    dump_diag_file "section 35 serve log (A)" "$gw_log_a" 50
  fi
  # Correlation ID is recoverable from the session header (sess_<correlation-id>).
  local fo_corr
  fo_corr="$(grep -i '^X-Talon-Session-ID:' "$fo_headers" 2>/dev/null | head -1 | tr -d '\r' | awk '{print $2}' | sed 's/^sess_//')"

  smoke_stop_gateway_35 "$fo_pid_a" "$gateway_port"

  local export_out
  export_out="$(run_talon audit export --format json --from 2020-01-01 --to 2099-12-31 2>/dev/null)"; true
  assert_pass "failed provider attempt is evidenced (gateway_failover_attempt record)" \
    grep -q "gateway_failover_attempt" <<< "$export_out"

  if [[ -n "$fo_corr" ]]; then
    local verify_out verify_rc=0
    verify_out="$(run_talon audit verify --failover "$fo_corr" 2>&1)" || verify_rc=$?
    if [[ $verify_rc -eq 0 ]] && grep -q "valid_fallback" <<< "$verify_out"; then
      echo "  ✓  audit verify --failover confirms valid fallback chain"
      record_pass
    else
      log_failure "audit verify --failover should report valid_fallback" "$verify_out"
    fi
  else
    log_failure "failover response should carry X-Talon-Session-ID for correlation" "headers=$(cat "$fo_headers" 2>/dev/null)"
  fi

  # --- Scenario B: eu_strict with a US-only backup fails closed ---
  if ! grep -q "^sovereignty:" "$dir/talon.config.yaml" 2>/dev/null; then
    cat >> "$dir/talon.config.yaml" <<'SOVEOF'

sovereignty:
  mode: eu_strict
SOVEOF
  fi
  # Backup is US in scenario B: the only region change is the backup provider's.
  local gw_cfg_b="$dir/talon.gateway.failclosed.yaml"
  awk '
    /backup:/ { in_backup=1 }
    in_backup && /region: "EU"/ { sub(/region: "EU"/, "region: \"US\""); in_backup=0 }
    { print }
  ' "$gw_cfg_a" > "$gw_cfg_b"

  if ! wait_port_free "$gateway_port" 60 5; then
    log_failure "failover section (B) could not re-acquire port ${gateway_port}" "port remained busy"
    cd "$REPO_ROOT" || true
    return 0
  fi
  local gw_log_b="$dir/gateway_failover_b.log"
  if ! start_owned_talon_server "failover gateway (B)" "$gw_log_b" "$gateway_port" \
      serve --port "$gateway_port" --gateway --gateway-config "$gw_cfg_b"; then
    cd "$REPO_ROOT" || true
    return 0
  fi
  local fo_pid_b="$SMOKE_SERVER_PID"

  local fo_headers_b="/tmp/talon_fo_headers_b.txt"
  local fo_body_b="/tmp/talon_fo_resp_b.json"
  local code_b
  code_b="$(smoke_gw_post_chat_capture "$gateway_base_url" "Bearer $fo_key" "$SMOKE_BODY_SIMPLE" "$fo_headers_b" "$fo_body_b")"
  if ! assert_pass "eu_strict with US-only backup fails closed (non-200)" test "$code_b" != "200"; then
    dump_diag_kv "section 35 fail-closed POST" "http_code=$code_b"
    dump_diag_json "fail-closed response body" "$(cat "$fo_body_b" 2>/dev/null || echo '(missing)')"
    dump_diag_file "section 35 serve log (B)" "$gw_log_b" 50
  fi
  local fo_corr_b
  fo_corr_b="$(grep -i '^X-Talon-Session-ID:' "$fo_headers_b" 2>/dev/null | head -1 | tr -d '\r' | awk '{print $2}' | sed 's/^sess_//')"

  smoke_stop_gateway_35 "$fo_pid_b" "$gateway_port"

  if [[ -n "$fo_corr_b" ]]; then
    local verify_out_b verify_rc_b=0
    verify_out_b="$(run_talon audit verify --failover "$fo_corr_b" 2>&1)" || verify_rc_b=$?
    if [[ $verify_rc_b -eq 0 ]] && grep -q "valid_fail_closed" <<< "$verify_out_b"; then
      echo "  ✓  audit verify --failover confirms fail-closed governance outcome"
      record_pass
    else
      log_failure "audit verify --failover should report valid_fail_closed" "$verify_out_b"
    fi
  else
    log_failure "fail-closed response should carry X-Talon-Session-ID for correlation" "headers=$(cat "$fo_headers_b" 2>/dev/null)"
  fi

  # Full sweep: every failover chain in the store must verify.
  assert_pass "audit verify --failover (all chains) exits 0" run_talon audit verify --failover

  rm -f "$fo_headers" "$fo_body" "$fo_headers_b" "$fo_body_b" 2>/dev/null || true
  cd "$REPO_ROOT" || true
}
