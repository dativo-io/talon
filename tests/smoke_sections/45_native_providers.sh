#!/usr/bin/env bash
# Smoke test section: 45_native_providers
# Sourced by tests/smoke_test.sh — do not run directly.

# -----------------------------------------------------------------------------
# SECTION 45 — Native runs at every provider `talon init` offers (#762)
# (docs/reference/configuration-installation.md#providers-of-native-runs)
#
#   A) Offline, always: the TestE2E_NativeRun_* suite against the talon on
#      PATH. Stand-ins that count requests play the providers: each configured
#      provider gets its request and no other one does, eu_strict holds, and
#      the signed record names provider, model and region. The destination
#      rules of the company and of the use case stop a native run where they
#      stop the gateway (#432): the two-path matrix, the dry run, the
#      confidential tier and the tier a generated configuration cannot send.
#      Each named test must have run and passed; a test or a case that was
#      skipped, or a name that matches nothing, fails the section.
#   B) REAL calls, for each provider whose settings are in the environment:
#      a new installation as `talon init` writes it, then for each model it
#      names one short question. The answer must be right, and the signed
#      record must be valid and carry the provider, the model, the token
#      counts and a cost. Then one run with a wrong key, which the provider
#      must refuse. Two or three requests per provider.
#
# A provider without settings is printed as "not run", never as passed.
# SMOKE_PROVIDERS="mistral azure-openai" runs only these, and then a missing
# setting is a failure.
#
#   openai          OPENAI_API_KEY (or openai-api-key in the vault)
#   anthropic       ANTHROPIC_API_KEY (or anthropic-api-key in the vault)
#   azure-openai    AZURE_OPENAI_KEY AZURE_OPENAI_RESOURCE AZURE_OPENAI_REGION
#   vertex          GOOGLE_CLOUD_PROJECT SMOKE_VERTEX_REGION, and Google's
#                   Application Default Credentials
#   mistral         MISTRAL_API_KEY
#   cohere          COHERE_API_KEY
#   qwen            DASHSCOPE_API_KEY (a key of the international site needs
#                   SMOKE_BASE_URL_QWEN=https://dashscope-intl.aliyuncs.com)
#   bedrock         SMOKE_BEDROCK_REGION, and AWS credentials
#   generic-openai  GENERIC_OPENAI_KEY SMOKE_BASE_URL_GENERIC_OPENAI
#                   SMOKE_MODEL_GENERIC_OPENAI
#   ollama          TALON_SMOKE_OLLAMA_URL SMOKE_MODEL_OLLAMA
#
# SMOKE_MODEL_<PROVIDER> replaces the models init names and
# SMOKE_BASE_URL_<PROVIDER> the address, for example SMOKE_MODEL_AZURE_OPENAI
# for a resource with one deployment.
#
# Bedrock and generic-openai have no price in the shipped list, so the section
# adds one, as an operator has to. It is a placeholder: the cost of these two
# is not what the provider bills.
# -----------------------------------------------------------------------------
readonly SMOKE_NATIVE_PROVIDERS="openai anthropic azure-openai vertex mistral cohere qwen bedrock generic-openai ollama"

# smoke_native_option PREFIX PROVIDER: the value of PREFIX_<PROVIDER>.
smoke_native_option() {
  local name
  name="$1_$(tr 'a-z-' 'A-Z_' <<< "$2")"
  echo "${!name:-}"
}

# smoke_native_missing PROVIDER: the settings that are not there.
smoke_native_missing() {
  local needs="" name
  case "$1" in
    openai) [[ "${VAULT_HAS_OPENAI_KEY:-0}" -eq 1 ]] || needs="OPENAI_API_KEY" ;;
    anthropic) [[ "${VAULT_HAS_ANTHROPIC_KEY:-0}" -eq 1 ]] || needs="ANTHROPIC_API_KEY" ;;
    azure-openai) needs="AZURE_OPENAI_KEY AZURE_OPENAI_RESOURCE AZURE_OPENAI_REGION" ;;
    vertex) needs="GOOGLE_CLOUD_PROJECT SMOKE_VERTEX_REGION" ;;
    mistral) needs="MISTRAL_API_KEY" ;;
    cohere) needs="COHERE_API_KEY" ;;
    qwen) needs="DASHSCOPE_API_KEY" ;;
    bedrock) needs="SMOKE_BEDROCK_REGION" ;;
    generic-openai) needs="GENERIC_OPENAI_KEY SMOKE_BASE_URL_GENERIC_OPENAI SMOKE_MODEL_GENERIC_OPENAI" ;;
    ollama) needs="TALON_SMOKE_OLLAMA_URL SMOKE_MODEL_OLLAMA" ;;
  esac
  for name in $needs; do
    [[ -n "${!name:-}" ]] || echo "$name"
  done
}

# smoke_native_key_env PROVIDER: the variable that holds the key; empty for a
# provider without an API key.
smoke_native_key_env() {
  case "$1" in
    openai) echo OPENAI_API_KEY ;;
    anthropic) echo ANTHROPIC_API_KEY ;;
    azure-openai) echo AZURE_OPENAI_KEY ;;
    mistral) echo MISTRAL_API_KEY ;;
    cohere) echo COHERE_API_KEY ;;
    qwen) echo DASHSCOPE_API_KEY ;;
    generic-openai) echo GENERIC_OPENAI_KEY ;;
  esac
}

# smoke_native_rewrite FILE AWK_ARGS…: run awk over FILE and keep the result.
smoke_native_rewrite() {
  local file="$1" tmp; shift
  tmp="$(mktemp)"
  if awk "$@" "$file" > "$tmp"; then cat "$tmp" > "$file"; fi
  rm -f "$tmp"
}

# smoke_native_set KEY VALUE: a setting of the one provider init configured.
smoke_native_set() {
  [[ -n "$2" ]] || return 0
  smoke_native_rewrite talon.config.yaml -v key="$1" -v value="$2" '
    /^            config:/ { print "            config:"; print "                " key ": \"" value "\""; next }
    /^                [a-z_]+:/ && $1 == key ":" { next }
    { print }'
}

# smoke_native_price PROVIDER MODEL: a placeholder price for MODEL. Talon wants
# a new revision for every change of the list.
smoke_native_price() {
  local listed=0
  grep -q "^  $1:" pricing/models.yaml && listed=1
  smoke_native_rewrite pricing/models.yaml -v provider="$1" -v model="$2" -v listed="$listed" -v revision="smoke-$1-$2" '
    BEGIN { price = "      \"" model "\": {input_per_1m: 1.00, output_per_1m: 5.00}" }
    /^revision:/ { print "revision: \"" revision "\""; next }
    { print }
    /^providers:/ && !listed { print "  " provider ":"; print "    models:"; print price }
    $0 ~ "^  " provider ":" { inside = 1 }
    inside && /^    models:/ { print price; inside = 0 }'
}

# smoke_native_use MODEL: send the prompts of tier 0 to MODEL.
smoke_native_use() {
  smoke_native_rewrite agent.talon.yaml -v model="$1" '
    !done && /^            primary:/ { print "            primary: \"" model "\""; done = 1; next }
    { print }'
}

# smoke_native_answers: a question whose answer an echo of the prompt cannot give.
smoke_native_answers() {
  local out code=0
  out="$(run_talon run "What is 17 times 23? Answer with the number only.")" || code=$?
  echo "$out"
  [[ $code -eq 0 ]] && grep -qw 391 <<< "$out"
}

# smoke_native_recorded PROVIDER MODEL: the newest signed record. Ollama's
# models are free, and its client estimates the tokens from the length of the
# text, which gives 0 for an answer this short.
smoke_native_recorded() {
  local id record
  id="$(run_talon audit list --json --limit 1 | jq -r '.[0].id')"
  record="$(run_talon audit show "$id" --json)" || return 1
  jq '{verification, destination: .record.data_flow.items[0].destination, execution: .record.execution}' <<< "$record"
  jq -e --arg provider "$1" --arg model "$2" '
    .verification.state == "valid"
    and (.record.data_flow.items[0].destination | .name == $provider and .model == $model)
    and (.record.execution | .tokens.input > 0 and ($provider == "ollama" or (.tokens.output > 0 and .cost > 0)))
  ' <<< "$record" > /dev/null
}

# smoke_native_refuses_wrong_key KEY_ENV: the provider refuses it, and the run says so.
smoke_native_refuses_wrong_key() {
  local out
  if out="$(env "$1=smoke-wrong-key" TALON_DATA_DIR="$TALON_DATA_DIR" talon run "hello" 2>&1)"; then
    echo "$out"
    return 1
  fi
  echo "$out"
  grep -qE 'HTTP 40[013]' <<< "$out"
}

# smoke_native_offline: every named test must have run and passed; `go test
# -run` exits 0 when a pattern matches nothing.
smoke_native_offline() {
  local out code=0 t
  out="$(cd "$REPO_ROOT" && TALON_E2E_BINARY="$(command -v talon)" \
    go test -count=1 -tags=e2e -v -run '^TestE2E_NativeRun_' ./tests/e2e/ 2>&1)" || code=$?
  echo "$out"
  [[ $code -eq 0 ]] || return "$code"
  for t in EachConfiguredProvider OnlyTheConfiguredProvider EUStrictNeedsAnEURegion EUStrictBedrockProfiles \
    SameDestinationRulesAsGateway DryRunAndPolicyFileGetTheRunsAnswer ConfidentialTierDryRunAgreesWithTheRun \
    GeneratedConfigurationNamesTheTierItCannotSend EntryIsTheAddressItSendsTo \
    CompanyRulesFollowTheConfigThatWasRead DataTierCapBindsEveryPath \
    RegionIsOfTheAddressNotOfTheProviderType RefusedDestinationsDoNotSuspendTheUseCase; do
    grep -q "^--- PASS: TestE2E_NativeRun_$t " <<< "$out" || { echo "TestE2E_NativeRun_$t did not run and pass" >&2; return 1; }
  done
  # A skipped case proves nothing: none of these tests, nor a case of one, may skip.
  if grep -qE '^ *--- SKIP: TestE2E_NativeRun_' <<< "$out"; then
    echo "a TestE2E_NativeRun_ test or case was skipped" >&2
    return 1
  fi
}

smoke_native_provider() {
  local provider="$1" dir="$2" model models key_env
  mkdir -p "$dir/$provider"
  cd "$dir/$provider" || return 1
  if ! run_talon init --provider "$provider" --name "smoke-$provider" --data-sovereignty global --skip-verify &> init.log; then
    log_failure "$provider: talon init"
    dump_diag_file "talon init" init.log
    return 0
  fi
  smoke_native_set base_url "$(smoke_native_option SMOKE_BASE_URL "$provider")"
  case "$provider" in
    azure-openai)
      smoke_native_set resource_name "$AZURE_OPENAI_RESOURCE"
      smoke_native_set region "$AZURE_OPENAI_REGION"
      ;;
    vertex) smoke_native_set region "$SMOKE_VERTEX_REGION" ;;
    bedrock) smoke_native_set region "$SMOKE_BEDROCK_REGION" ;;
    generic-openai) smoke_native_set key_env GENERIC_OPENAI_KEY ;;
    ollama) smoke_native_set base_url "$TALON_SMOKE_OLLAMA_URL" ;;
  esac
  models="$(smoke_native_option SMOKE_MODEL "$provider")"
  [[ -n "$models" ]] || models="$(awk '/^            primary:/ && !seen[$2]++ { print $2 }' agent.talon.yaml)"
  for model in $models; do
    case "$provider" in bedrock | generic-openai) smoke_native_price "$provider" "$model" ;; esac
    smoke_native_use "$model"
    assert_pass "$provider: $model answers a native run (real call)" smoke_native_answers || continue
    assert_pass "$provider: the signed record of $model has provider, tokens and cost" smoke_native_recorded "$provider" "$model"
  done
  key_env="$(smoke_native_key_env "$provider")"
  if [[ -n "$key_env" ]]; then
    assert_pass "$provider: a wrong key is refused by the provider, and the run says so (real call)" smoke_native_refuses_wrong_key "$key_env"
  fi
}

test_section_45_native_providers() {
  local section="45_native_providers" dir provider missing
  dir="$(setup_section_dir "$section")"
  echo ""
  echo "=== SECTION 45 — Native runs at every provider talon init offers (#762) ==="

  assert_pass "TestE2E_NativeRun_*: every provider against counting stand-ins (offline)" smoke_native_offline

  # The keys stay in the environment: a command line or a log never holds one.
  for provider in ${SMOKE_PROVIDERS:-$SMOKE_NATIVE_PROVIDERS}; do
    if [[ " $SMOKE_NATIVE_PROVIDERS " != *" $provider "* ]]; then
      log_failure "SMOKE_PROVIDERS names $provider, which is none of: $SMOKE_NATIVE_PROVIDERS"
      continue
    fi
    missing="$(smoke_native_missing "$provider" | tr '\n' ' ')"
    if [[ -z "$missing" ]]; then
      smoke_native_provider "$provider" "$dir"
    elif [[ -n "${SMOKE_PROVIDERS:-}" ]]; then
      log_failure "$provider: named in SMOKE_PROVIDERS, but not set: ${missing% }"
    else
      echo "  -  $provider: not run, not set: ${missing% }"
    fi
  done
  cd "$REPO_ROOT" || true
}
