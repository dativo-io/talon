#!/usr/bin/env bash
# Smoke test section: 46_provider_retention
# Sourced by tests/smoke_test.sh — do not run directly.

# -----------------------------------------------------------------------------
# SECTION 46 — Provider retention limit (issue #766)
# Offline: counting stand-ins play the workspaces of one provider that serve
# the same model, so the section needs no provider key and sends nothing to a
# provider. Against the talon on PATH:
#   M) the acceptance matrix: which workspace each request reached, read from
#      the workspaces' own counters, and the signed record of each decision;
#      a limit added to an agent file and removed again; validate and doctor;
#      the company's limit after a restart.
#   E) examples/provider-retention/demo.sh prints what its README expects.
# The upgrade from the preceding release is not part of this section: it needs
# that release's binary (TestE2E_ProviderRetention_UpgradeFromThePreviousStable).
# -----------------------------------------------------------------------------

# The tests and subtests that must have run and passed, and what each shows.
readonly SMOKE_RETENTION_CASES="TestE2E_ProviderRetention |acceptance matrix: an entry declared within the limit answers; one declared above it, or not declared, is refused with no upstream call; a refused fallback is skipped and an eligible one recovers
    --- PASS: TestE2E_ProviderRetention/a_limit_added_to_an_agent_file_applies_after_the_reload,_and_its_removal_too |a limit added to an agent file applies after the reload, and its removal too
    --- PASS: TestE2E_ProviderRetention/validate_and_doctor_name_the_use_case_left_without_a_provider_entry |talon validate and talon doctor name the use case left without a provider entry
    --- PASS: TestE2E_ProviderRetention/the_company's_stricter_limit_wins_after_a_restart |the company's stricter limit wins after a restart
TestE2E_ProviderRetentionExample |examples/provider-retention/demo.sh prints the output its README states"

# smoke_retention_run <log>: both tests against the talon on PATH.
smoke_retention_run() {
  (cd "$REPO_ROOT" && TALON_E2E_BINARY="$(command -v talon)" \
    go test -count=1 -tags=e2e -v -run '^(TestE2E_ProviderRetention|TestE2E_ProviderRetentionExample)$' ./tests/e2e/) > "$1" 2>&1
}

test_section_46_provider_retention() {
  local section="46_provider_retention"
  local dir; dir="$(setup_section_dir "$section")"
  local log="$dir/provider_retention.log" name label
  if ! assert_pass "provider retention limit: stand-in acceptance passes (no provider key)" \
      smoke_retention_run "$log"; then
    dump_diag_file "section 46 provider retention" "$log" 80
  fi
  # `go test -run` exits 0 when a pattern matches nothing: every named case
  # must be in the log as passed.
  while IFS='|' read -r name label; do
    case "$name" in
      "    --- PASS: "*) assert_pass "$label" grep -qF -- "$name" "$log" ;;
      *) assert_pass "$label" grep -q -- "^--- PASS: ${name}" "$log" ;;
    esac
  done <<< "$SMOKE_RETENTION_CASES"
  cd "$REPO_ROOT" || true
}
