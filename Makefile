# Variables
BINARY_NAME=talon
VERSION=$(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
COMMIT=$(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE=$(shell date -u +"%Y-%m-%dT%H:%M:%SZ")
LDFLAGS=-ldflags "-s -w \
	-X github.com/dativo-io/talon/internal/cmd.Version=$(VERSION) \
	-X github.com/dativo-io/talon/internal/cmd.Commit=$(COMMIT) \
	-X github.com/dativo-io/talon/internal/cmd.BuildDate=$(BUILD_DATE)"

# On macOS, force system clang and clear any CC from the environment so CGO linking works.
# Homebrew LLVM (often in PATH or as CC) can fail with "unsupported tapi file type '!tapi-tbd'".
UNAME_S := $(shell uname -s)
GO_ENV := CGO_ENABLED=1
ifeq ($(UNAME_S),Darwin)
  GO_ENV := env -u CC CC=/usr/bin/clang CGO_ENABLED=1
endif

.PHONY: help build install test test-integration test-e2e test-smoke test-mcp-smoke test-mcp-governance-smoke test-action-catalog-smoke test-console-smoke test-console-compose-smoke test-browser-console test-people-analytics-live test-onboarding test-fleet-quickstart test-fleet-quickstart-browser console-frontend test-console-frontend test-openshell-live test-openshell-showcase-contract test-release-verify verify-release openshell-showcase-validate openshell-agent-image showcase-bundle test-all test-ssot-gate conformance benchmarks benchmark-regression benchmark-baseline-update proof-gates auditor-pack verify-newcomer shortlist-demo verify-shortlist-demo coding-agents-demo product-demo smoke-product-demo lint fmt clean vet mod-tidy check docker-build demo-gateway demo-full demo-clean verify-flow0 nosec-count

# Conformance suite: the evidence + policy paths whose passing test/subtest
# count is published as Talon's honest conformance number. See
# docs/reference/conformance.md.
CONFORMANCE_PKGS := ./internal/policy/... ./internal/evidence/...

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

build: ## Build the binary to ./bin/talon (run from repo root: ./bin/talon)
	@echo "Building $(BINARY_NAME) $(VERSION)..."
	@mkdir -p bin
	@$(GO_ENV) go build $(LDFLAGS) -o bin/$(BINARY_NAME) ./cmd/talon/
	@echo "Binary: $$(pwd)/bin/$(BINARY_NAME)"

install: ## Install to $GOPATH/bin (or go env GOPATH/bin)
	@$(GO_ENV) go install $(LDFLAGS) ./cmd/talon/

test: test-ssot-gate ## Run tests (SSOT gate + unit + integration). Coverage excludes cmd/talon, the testutil packages and generated protobuf code. Uses -count=1 so cache is disabled.
	@$(GO_ENV) go test -count=1 -race -coverprofile=coverage.out $$(go list ./internal/... ./cmd/... | grep -v internal/testutil | grep -v internal/llm/testutil | grep -v internal/openshell/proto/gen | grep -v 'cmd/talon')
	@$(GO_ENV) go test -count=1 -race -tags=integration ./tests/integration/...
	@$(GO_ENV) go test -count=1 ./tests

test-coverage: test ## Show test coverage
	@go tool cover -html=coverage.out -o coverage.html
	@echo "Coverage report: coverage.html"

test-integration: ## Run integration tests
	@go test -race -tags=integration ./tests/integration/...

test-e2e: ## Run e2e tests (builds binary in TestMain). Uses -count=1 so cache is disabled.
	@go test -count=1 -tags=e2e -timeout 5m ./tests/e2e/...

test-mcp-smoke: ## MCP 2026-07-28 protocol smoke (#447): discover/list/call/integrity against the built binary with a mock upstream (no keys)
	@bash scripts/mcp-smoke.sh

test-mcp-governance-smoke: ## MCP governance-contract smoke (#372): extension + committed signed evidence + forbidden action + protocol errors + ambiguous effect against the built binary (no keys, no Docker); also smoke section 37 and a PR CI gate
	@bash scripts/mcp-governance-smoke.sh

test-action-catalog-smoke: ## Trusted action catalog smoke (#427): CLI inspection, catalog in the runtime generation, mcp-sourced action not executable, source refresh/last-known-good against the built binary (no keys)
	@bash scripts/action-catalog-smoke.sh

test-action-smoke: ## Exact governed-action smoke (#458) + one company action policy (#425/#426/#428): DENY = 0 dispatch, approval = 0 until a reviewer decides, one dispatch, replay/conflict/unknown, company rule over two use cases, stale approval invalidated across a restart, audit verify; argument rules (#205): one typed rule form over refund amount, deletion count/dry-run and deployment environment — against the built binary (no keys); also smoke section 41 and a PR CI step
	@bash scripts/action-smoke.sh

test-console-smoke: ## Operations-console smoke (#535/#536/#537, no keys, no Docker): read model opened read-only on a live `talon serve --gateway` store == `talon agents/costs/session/audit --json`, across a restart and after the data plane stops; `talon metrics` fails loudly without the admin key or server; `talon ui serve` real-binary pairing, read-only boundary, reissue and restart independence; also smoke section 43 and a PR CI step
	@bash scripts/console-smoke.sh

test-people-analytics-live: ## People Analytics over real processes (#545, no keys, no Docker): HR MCP backend with its own counters as the use case's MCP action source + `talon serve` (governed MCP endpoint) + `talon ui serve`; allowed executed once, forbidden never reaches the backend, backend rejection after dispatch shown as unknown, console = CLI = browser, SIGKILL/restart, tamper, negative auth; also the CI e2e (processes) and browser (Chromium) jobs
	@bash scripts/people-analytics-live.sh

test-onboarding: ## Onboarding acceptance over real processes (#472, no keys, no Docker): `talon agents add` for a first and a second application, the pinned OpenAI Node SDK against `talon serve --gateway` with a counting upstream, verified activation/traffic/policy (CLI = console), key replacement and revocation, concurrent registration; prints how long each onboarding step took (reported, never asserted); needs node >= 22 and npm; also the CI browser job
	@bash scripts/onboarding-acceptance.sh

test-fleet-quickstart: build ## Fleet quickstart acceptance (#575, no keys, no Docker): `talon init --pack fleet-quickstart` and the generated quickstart.sh with ./bin/talon as the talon on PATH; file modes, the paired console over HTTP, a request while it is open, stopping, a second run; times the init, the verified requests and the usable console
	@bash scripts/fleet-quickstart-acceptance.sh bin/talon

test-fleet-quickstart-browser: ## Fleet quickstart console in a real browser (#575, no keys, no Docker; needs node): the generated quickstart.sh runs, Chromium pairs with its console by typing the code and checks the rendered use cases against `talon agents --json` and two records as verified. SHOTS=<dir> also writes the screenshots of that run
	@bash scripts/fleet-quickstart-browser.sh $(SHOTS)

console-frontend: ## Build the console frontend into internal/console/web/static (embedded in the binary; needs node 22; commit the result)
	@cd internal/console/frontend && npm ci --no-audit --no-fund && npm run build

test-console-frontend: ## Console frontend: type-check, unit tests, and fail if the committed embedded assets differ from a fresh build
	@cd internal/console/frontend && npm ci --no-audit --no-fund && npm run typecheck && npm test && npm run build
	@bash scripts/check-console-assets.sh

test-browser-console: build ## Real-browser console tests (#537, #539-#544): Playwright/Chromium against `talon ui serve` over a seeded signed installation (needs node >= 18; installs the pinned Playwright and Chromium on first run); also smoke section 44 and the CI browser job
	@TALON_BINARY=$(CURDIR)/bin/talon bash scripts/console-browser-smoke.sh

test-console-compose-smoke: ## Console Compose smoke (#536/#537, Docker): the no-key examples/docker-compose stack starts `talon-ui` on 127.0.0.1:8787 only; pair with the logged one-time code, read the live store, no privileged route through the console, reissue via `docker compose exec talon-ui talon ui pair`, console restart leaves the data plane serving
	@bash scripts/console-compose-smoke.sh

test-openshell-smoke: ## OpenShell composition smoke (#482): fixture supervisor replays the pinned v0.1.3 middleware contract against the built binary (no OpenShell install, no keys)
	@bash scripts/openshell-smoke.sh

test-openshell-live: ## REAL OpenShell live smoke (#482/#457): pinned released gateway + CLI + sandbox (docker driver; OPENSHELL_VERSION=v0.1.3 default, v0.1.4 pinned) with Talon as supervisor middleware, a mock provider and a protected action target; model cases A–F, response cases O–R and Action Gateway cases G–N; needs Docker >= 28 on Linux, no keys
	@bash scripts/openshell-live.sh

test-openshell-live-claude-code: ## REAL Claude Code (pinned executable, built into a local workload image) inside the REAL OpenShell sandbox through Talon's PRE_CREDENTIALS/PRE_RETURN middleware against an Anthropic-shaped mock provider (#528, C01–C03: allowed SSE turn, PII redaction, DENY = 0 provider calls, unbound sandbox, Talon down, bypass refused by OpenShell, credential isolation, truncated stream, evidence); needs Docker >= 28 on Linux, no keys
	@TALON_OPENSHELL_LANE=claude-code bash scripts/openshell-live.sh

test-openshell-live-claude-code-anthropic: ## Opt-in REAL-provider mode of the claude-code lane (#528 mode B): same sandbox, policy and client against api.anthropic.com; the key enters only through OpenShell's provider store (export ANTHROPIC_API_KEY); spends real money, never runs in CI; mock-only assertions are replaced by Talon's signed records
	@TALON_OPENSHELL_LANE=claude-code TALON_CLAUDE_LIVE_ANTHROPIC=1 bash scripts/openshell-live.sh

test-openshell-showcase-contract: build ## Offline contract test of the canonical OpenShell showcase runner (vocabulary, embedded contract, standalone prepare validated by doctor, release-manifest gate) and of the bundle + customer path (#507); no Docker
	@TALON_SHOWCASE_TALON_BIN="$(CURDIR)/bin/talon" bash ./examples/openshell/showcase/test-contract.sh
	@TALON_SHOWCASE_TALON_BIN="$(CURDIR)/bin/talon" bash ./scripts/test-showcase-bundle.sh

install-opa: ## Install the pinned, checksum-verified OPA binary to $$OPA_INSTALL_DIR (default ~/.local/bin); the same installer CI uses
	@bash scripts/install-opa.sh

test-install-opa: ## Failure-injection test of scripts/install-opa.sh against a local fake release host: HTML 504 page, truncated download, checksum mismatch, wrong reported version install nothing; a good asset installs atomically; no network
	@bash scripts/test-install-opa.sh

test-rego: install-opa ## OPA/Rego policy tests with the pinned OPA (installs it first if missing)
	@"$${OPA_INSTALL_DIR:-$$HOME/.local/bin}/opa" test internal/policy/rego/ -v

test-release-verify: ## Offline failure-injection tests of the published-artifact path (#359): scripts/verify-release.sh + scripts/install.sh against a fake release on 127.0.0.1 (altered binary, modified/missing manifest digest, version/commit mismatch, registry without digest, unparseable metadata, private image, draft, relative paths) and scripts/release-platform-report.sh (darwin outcome classification); no Docker, no network
	@bash ./scripts/test-verify-release.sh
	@bash ./scripts/test-release-platform-report.sh
	@bash ./scripts/test-release-toolchain-check.sh

verify-release: ## Verify a PUBLISHED release from the public artifacts (TAG=vX.Y.Z, default latest): checksums, executable version/commit, showcase manifest digest, bundle, anonymous image pulls, install.sh
	@bash ./scripts/verify-release.sh --tag "$(or $(TAG),latest)" --install "$(CURDIR)/dist/verify-release-install"

openshell-showcase-validate: ## Canonical OpenShell showcase against the REAL released runtime (SDK agent inside the sandbox, host-side approval and rejection, resume, evidence); needs Docker >= 28 on Linux, no keys
	@bash ./examples/openshell/showcase/demo.sh validate

openshell-agent-image: ## Build the sandbox agent image locally (talon-openshell-agent:local-<commit>)
	@docker build -t "talon-openshell-agent:local-$$(git rev-parse --short HEAD)" --build-arg VERSION=local --build-arg COMMIT="$$(git rev-parse --short HEAD)" examples/openshell/agent

showcase-bundle: build ## Build the versioned OpenShell showcase bundle + manifest into ./dist around ./bin/talon (customer path: published artifacts, no source checkout)
	@bash ./scripts/build-showcase-bundle.sh "$(VERSION)" "$(CURDIR)/dist" "ghcr.io/dativo-io/talon-openshell-agent:$(VERSION)" "$(CURDIR)/bin/talon"

openshell-proto: ## Regenerate Go types from the pinned OpenShell v0.1.3 protos (buf via go run; generated code is checked in)
	@bash scripts/openshell-proto-gen.sh

test-smoke: build ## Run black-box smoke test against the REAL providers (prereqs: TALON_SECRETS_KEY, OPENAI_API_KEY and ANTHROPIC_API_KEY — section 42 sends real Anthropic requests; node >= 18 for section 44, the operations console in Chromium; see tests/smoke_test.sh; SMOKE_ONLY selects sections; sections 37/38/43/44 embed the MCP governance, OpenShell, console contract and console browser smokes; section 45 runs every provider of talon init, with real calls where its settings are in the environment; section 35 selected on its own runs its stand-in fallback case without a key; section 46 runs the provider retention limit against stand-ins, without a key)
	@PATH="$(CURDIR)/bin:$$PATH" bash ./tests/smoke_test.sh

test-all: test test-e2e ## Run unit, integration, and e2e tests (does not include test-smoke)

test-ssot-gate: ## Run consolidated SSOT parity/resilience gate tests
	@$(GO_ENV) go test -count=1 ./internal/server -run SSOTGate

conformance: ## Run the evidence + policy conformance suite and print the passing count
	@out=$$($(GO_ENV) go test -count=1 -run . -v $(CONFORMANCE_PKGS) 2>&1); rc=$$?; \
	count=$$(printf '%s\n' "$$out" | grep -c -- '--- PASS:'); \
	if [ $$rc -ne 0 ]; then printf '%s\n' "$$out" | tail -20; echo "conformance: FAILED ($$count passing before failure)"; exit 1; fi; \
	echo "Conformance: $$count passing tests across evidence + policy paths ($(CONFORMANCE_PKGS))"

benchmarks: ## Run reproducible micro-benchmarks (gateway overhead, PII scan, evidence write)
	@bash scripts/run-benchmarks.sh

benchmark-regression: ## Enforce BenchmarkPIIScan <=10% vs platform baseline artifact
	@bash scripts/check-pii-benchmark-regression.sh

benchmark-baseline-update: ## Regenerate BenchmarkPIIScan baseline for this GOOS/GOARCH
	@bash scripts/update-pii-benchmark-baseline.sh

proof-gates: ## Run Epic #112 proof gates (matrix/parity/egress/fuzz/benchmark)
	@$(GO_ENV) go test -count=1 ./internal/classifier/... -run 'TestRecognizerMatrix_AllBuiltInsHavePositiveAndNegativeCoverage|TestBuiltInScannerNormalizationParity|TestPresidioOffsetUnicodeMatrixRoundTrip'
	@$(GO_ENV) go test -count=1 ./internal/gateway/... -run 'PII|Egress|Residual|NoPIIEgress|ExternalScanner'
	@$(GO_ENV) go test -count=1 ./internal/mcp/... -run 'PII|Egress|Residual|NoPIIEgress'
	@$(GO_ENV) go test -count=1 ./internal/agent/... -run 'PII|Tool|Residual|NoPIIEgress|Remediation|ScannerFailure'
	@$(GO_ENV) go test -count=1 ./internal/classifier/adapter/... -run 'TestAnalyze|TestRedactText|TestVerifyEgress'
	@$(GO_ENV) go test -count=1 ./internal/scanner/... -run 'TestBuild|TestValidateEndpointLocality'
	@# Exec-count fuzztime (Nx), never a duration: duration deadlines race in Go's fuzz coordinator (golang/go#72104) and flake the gate.
	@$(GO_ENV) go test -run '^$$' -fuzz=FuzzPIIRedactVerify -fuzztime=40000x ./internal/classifier
	@$(GO_ENV) go test -run '^$$' -fuzz=FuzzNormalizeResultsOffsets -fuzztime=150000x ./internal/classifier/presidio
	@$(GO_ENV) go test -run '^$$' -fuzz=FuzzAdapterResponseDecode -fuzztime=20000x ./internal/classifier/adapter
	@if [ "${SKIP_BENCHMARK_REGRESSION:-}" = "1" ]; then \
		echo "Skipping benchmark regression (SKIP_BENCHMARK_REGRESSION=1)"; \
	else \
		bash scripts/check-pii-benchmark-regression.sh; \
	fi

auditor-pack: ## Generate sample auditor pack from docker-compose demo (examples/auditor-pack/)
	@bash scripts/generate-auditor-pack.sh

verify-newcomer: ## Smoke-test cold-start path (talon init + dry-run)
	@bash scripts/verify-newcomer-path.sh

lint: ## Run linter
	@golangci-lint run ./...

fmt: ## Format code
	@gofumpt -w .
	@goimports -w .

vet: ## Run go vet
	@go vet ./...

mod-tidy: ## Tidy go modules
	@go mod tidy

clean: ## Clean build artifacts
	@rm -rf bin/ coverage.out coverage.html dist/

check: lint vet test ## Run all checks (CI equivalent)

docker-build: ## Build Docker image
	@docker build -t $(BINARY_NAME):$(VERSION) .

docker-run: ## Run in Docker
	@docker run --rm -p 8080:8080 $(BINARY_NAME):$(VERSION)

run: build ## Run agent with PROMPT="...". Example: make run PROMPT="Summarize EU AI Act"
	@if [ -z "$(PROMPT)" ]; then echo "Usage: make run PROMPT=\"your query\""; exit 1; fi
	@./bin/$(BINARY_NAME) run "$(PROMPT)"

demo-gateway: build ## Run minimal gateway example (requires OpenAI key in vault)
	@bash examples/gateway-minimal/run.sh

demo-full: ## Run full docker-compose demo (no API key needed)
	@cd examples/docker-compose && docker compose up --build

demo-clean: ## Clean up docker-compose demo
	@cd examples/docker-compose && docker compose down -v

verify-flow0: ## Verify Flow 0 end-to-end (docker-compose demo)
	@bash scripts/verify-flow0.sh --in-place

shortlist-demo: ## Start #107 shortlist demo stack (enforce mode, mock provider)
	@bash scripts/shortlist-demo-up.sh

verify-shortlist-demo: ## Run full #107 shortlist demo verification (Docker)
	@bash scripts/verify-shortlist-demo.sh

coding-agents-demo: ## Run #203 coding-agents demo (multi-model orchestration, offline mock, Docker)
	@cd examples/coding-agents-demo && docker compose up -d --build --wait && ./demo.sh all

product-demo: ## Run the product demo — 3 AI use cases through one Talon (real providers; needs OPENAI_API_KEY + ANTHROPIC_API_KEY, Ollama down)
	@bash examples/product-demo/demo.sh all

smoke-product-demo: ## CI smoke test: run the product demo's orchestration + evidence assertions against the offline mock (no keys, no spend)
	@bash scripts/smoke-product-demo.sh

governed-session: ## Start #107 governed-session demo stack (REAL providers; needs ANTHROPIC_API_KEY + OPENAI_API_KEY)
	@bash scripts/governed-session-up.sh

# Provider registry and EU routing
provider-list: build ## List registered LLM providers (compliance metadata)
	@./bin/$(BINARY_NAME) provider list

provider-new: ## Copy _scaffold to a new provider dir. Usage: make provider-new NAME=myprovider
	@name=$(NAME); if [ -z "$$name" ]; then echo "Usage: make provider-new NAME=myprovider"; exit 1; fi; \
	cp -r internal/llm/providers/_scaffold internal/llm/providers/$$name; \
	echo "✅ Scaffold at internal/llm/providers/$$name — edit provider.go and metadata.go, then add blank import in providers.go"

test-provider: ## Run tests for one provider. Usage: make test-provider PROVIDER=openai
	@if [ -z "$(PROVIDER)" ]; then echo "Usage: make test-provider PROVIDER=openai"; exit 1; fi; \
	go test ./internal/llm/providers/$(PROVIDER)/... -v -count=1

test-provider-compliance: ## Run compliance metadata checks for all registered providers (run from providers pkg so registry is populated)
	go test ./internal/llm/providers/... -v -run 'TestAllProviders_|TestListForWizard_AllRealProviders' -count=1

opa-test: ## Run OPA policy tests (routing.rego and others)
	@command -v opa >/dev/null 2>&1 || { echo "opa not installed (brew install opa)"; exit 1; }; \
	opa test internal/policy/rego/ -v

nosec-count: ## Count #nosec directives (track gosec suppressions; review before adding more)
	@echo "=== #nosec directive count ==="; \
	grep -r '#nosec' --include='*.go' . 2>/dev/null | grep -v vendor | wc -l | tr -d ' '; \
	echo "locations:"; \
	grep -rn '#nosec' --include='*.go' . 2>/dev/null | grep -v vendor || true

.DEFAULT_GOAL := help
