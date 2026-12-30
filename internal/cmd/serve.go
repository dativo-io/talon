package cmd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/action/mcpsource"
	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/attachment"
	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/compliance"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/mcp"
	"github.com/dativo-io/talon/internal/memory"
	"github.com/dativo-io/talon/internal/metrics"
	"github.com/dativo-io/talon/internal/openshell"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
	talonprompt "github.com/dativo-io/talon/internal/prompt"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/scanner"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/server"
	talonsession "github.com/dativo-io/talon/internal/session"
	"github.com/dativo-io/talon/internal/sovereignty"
	"github.com/dativo-io/talon/internal/trigger"
	"github.com/dativo-io/talon/internal/workload"
)

var (
	servePort            int
	serveHost            string
	serveProxyConfig     string
	serveGateway         bool
	serveGatewayConfig   string
	serveProxyQuickstart bool
	serveUnsafeListen    bool
)

var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the Talon server with cron triggers and webhook endpoints",
	RunE:  runServe,
}

func init() {
	serveCmd.Flags().IntVar(&servePort, "port", 8080, "HTTP server port")
	serveCmd.Flags().StringVar(&serveHost, "host", "", "HTTP server host (when not given: serve.host of the config file, else every interface)")
	serveCmd.Flags().StringVar(&serveProxyConfig, "proxy-config", "", "removed (#431): declare the upstream MCP server under actions.sources and its tools under actions.definitions")
	_ = serveCmd.Flags().MarkHidden("proxy-config")
	serveCmd.Flags().BoolVar(&serveGateway, "gateway", false, "Enable LLM API gateway at /v1/proxy/*")
	serveCmd.Flags().StringVar(&serveGatewayConfig, "gateway-config", "talon.config.yaml", "Path to config file with gateway block (used when --gateway is set)")
	serveCmd.Flags().BoolVar(&serveProxyQuickstart, "proxy-quickstart", false, "Enable local/dev OpenAI-compatible quickstart proxy at host-root /v1/*")
	serveCmd.Flags().BoolVar(&serveUnsafeListen, "unsafe-listen", false, "Allow --proxy-quickstart to bind non-loopback addresses")
	rootCmd.AddCommand(serveCmd)
}

//nolint:gocyclo // orchestration flow is inherently branched
func runServe(cmd *cobra.Command, args []string) (err error) {
	if serveProxyConfig != "" {
		return errProxyConfigRemoved("talon serve --proxy-config")
	}
	serveStartedAt = time.Time{} // stamped below, once the vault is open
	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	gatewayConfigExplicit := cmd.Flags().Changed("gateway-config")
	if err := validateServeModeFlags(serveProxyQuickstart, serveGateway, gatewayConfigExplicit); err != nil {
		return err
	}
	// Trigger definitions are validated against the serve mode at startup,
	// on every reload and offline (validate/doctor) with ONE rule set (#479):
	// gateway and quickstart modes refuse triggers, because trigger runs go
	// through the native runner and bypass gateway.organization_policy.
	triggerRules := trigger.ServeRules{GatewayServed: serveGateway || serveProxyQuickstart}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}
	if err := cfg.EnsureDataDir(); err != nil {
		return fmt.Errorf("creating data directory: %w", err)
	}
	cfg.WarnIfDefaultKeys()
	// A process that fails before it publishes leaves one "failed to start"
	// record with a fixed cause category, so the console says the gateway
	// failed (and why, by category) instead of "never reported" (#533 PR 1).
	runtimePublished := false
	defer func() {
		if err != nil && !runtimePublished {
			recordServeStartupFailure(cfg, err)
		}
	}()

	// server/discover and every MCP result's serverInfo advertise the real
	// build version (#367, #447).
	mcp.ServerVersion = resolvedVersion()

	policyBaseDir := "."
	policyPath := cfg.DefaultPolicy
	safePath, err := policy.ResolvePathUnderBase(policyBaseDir, policyPath)
	if err != nil {
		return fmt.Errorf("policy path: %w", err)
	}
	polIsSynthetic := false
	pol, err := policy.LoadPolicy(ctx, policyPath, false, policyBaseDir)
	if err != nil {
		gatewayOnly := serveGateway || serveProxyQuickstart
		// agents_dir mode (#267): fleet membership comes from the directory
		// scan, so the default single file is optional — the minimal default
		// only backs the process-wide surfaces that remain single-policy
		// (MCP/graph interception, #114); native runs resolve the catalog.
		if (gatewayOnly || cfg.AgentsDir != "") && errors.Is(err, os.ErrNotExist) {
			pol = &policy.Policy{
				Agent: policy.AgentConfig{Name: "gateway", Version: "0.0.0"},
			}
			polIsSynthetic = true
			log.Warn().Str("path", policyPath).Msg("agent policy not found; using minimal default (gateway-only or agents_dir mode)")
		} else {
			return fmt.Errorf("loading policy: %w", err)
		}
	}
	policyPath = safePath

	policyEngine, err := policy.NewEngine(ctx, pol)
	if err != nil {
		return fmt.Errorf("policy engine: %w", err)
	}

	cls, err := scanner.Build(ctx, cfg, pol, policyEngine)
	if err != nil {
		return fmt.Errorf("initializing PII scanner: %w", err)
	}
	attScanner := attachment.MustNewScanner()
	extractor := attachment.NewExtractor(cfg.MaxAttachmentMB)

	if serveGateway {
		if err := config.ResolveSovereigntyForGateway(cfg, serveGatewayConfig); err != nil {
			return fmt.Errorf("resolving sovereignty config: %w", err)
		}
	}

	var openshellServer *openshell.Server
	var preloadedGatewayCfg *gateway.GatewayConfig
	loadedGatewayConfigDigest = ""
	if serveGateway {
		// The digest is of the bytes this configuration was parsed from. It
		// is what the runtime record publishes: the process says which
		// gateway config it RUNS, not what the file holds later.
		preloadedGatewayCfg, loadedGatewayConfigDigest, err = gateway.LoadGatewayConfigWithDigest(serveGatewayConfig)
		if err != nil {
			return fmt.Errorf("loading gateway config for sovereignty: %w", err)
		}
	}
	sovereignty.ApplySovereigntyGate(cfg, preloadedGatewayCfg)
	// The company action policy (#425) is loaded ONCE here and frozen into
	// every generation this process builds (startup and reloads); a changed
	// company policy activates at the next restart.
	// Without the gateway, --gateway-config names the company file only when
	// it was passed: its default is the working directory's file, the last
	// place gatewayConfigPath looks in.
	companyConfig := serveGatewayConfig
	if !serveGateway && !gatewayConfigExplicit {
		companyConfig = ""
	}
	org, err := serveOrganizationPolicy(serveGateway, serveProxyQuickstart, companyConfig, preloadedGatewayCfg, loadedGatewayConfigDigest)
	if err != nil {
		return err
	}
	// The runtime record names the company config this process read, in
	// every serve mode (#431): a native (MCP-only) serve applies its
	// organization policy too, so its activation must be provable.
	loadedGatewayConfigPath, loadedGatewayConfigDigest = org.Path, org.Digest
	companyPolicy := org.companyActionPolicy()
	if companyPolicy != nil {
		log.Info().Str("source", companyPolicy.Source).Str("digest", shortGeneration(companyPolicy.Digest())).Int("forbidden", len(companyPolicy.ForbiddenActions)).Int("approval_rules", len(companyPolicy.Rules)).Msg("company_action_policy_active")
	}

	providers := buildProviders(cfg)
	// Pricing is SHARED process infrastructure (#267 review round 2): the
	// SAME root-resolution helper the CLI uses — fleet mode resolves from the
	// project root, never from the default_policy directory, so `talon run`
	// and `talon serve` can never sign different cost estimates for one fleet.
	pricingBaseDir := cliPricingBaseDir(cfg, "", safePath)
	pricingTable := loadPricingTable(cfg, pricingBaseDir)
	injectPricingInProviders(providers, pricingTable)
	gatewayEstimator := gatewayCostEstimator(pricingTable)
	// Reuse the policy already loaded above; re-loading here would parse and
	// re-validate the same file a second time, double-logging routing warnings.
	routing, costLimits := pol.Policies.ModelRouting, pol.Policies.CostLimits
	router := llm.NewRouter(routing, providers, costLimits)

	secretsStore, err := secrets.NewSecretStore(cfg.SecretsDBPath(), cfg.SecretsKey)
	if err != nil {
		return fmt.Errorf("initializing secrets: %w", err)
	}
	defer secretsStore.Close()
	// The vault is open (and, on the first start after an upgrade, records
	// value versions from now on); no agent key has been read yet. See
	// serveStartedAt for why the start time is taken exactly here.
	serveStartedAt = time.Now().UTC()

	adminKey := os.Getenv("TALON_ADMIN_KEY")
	if adminKey == "" {
		log.Warn().Msg("TALON_ADMIN_KEY not set — the admin API answers 401, also to talon agents, talon costs, talon metrics and talon events. Set it and restart talon serve to use them.")
		if serveGateway || serveProxyQuickstart {
			// Native execution routes fail CLOSED in gateway mode without an
			// admin key (they bypass gateway.organization_policy, #266 round 6).
			log.Warn().Msg("gateway mode without TALON_ADMIN_KEY: native execution routes (/v1/agents/run, native /v1/chat/completions, /mcp, /mcp/proxy, /v1/graph/events) are DISABLED (401) — agent traffic goes through /v1/proxy; set TALON_ADMIN_KEY to enable operator-native execution")
		}
	}

	// The optional principal mapping (#644) is part of the agent source in
	// either mode: scanned, validated and activated with the agent files.
	// Quickstart is keyless by design and binds no credentials.
	principalsFile := cfg.PrincipalsFile
	if serveProxyQuickstart {
		principalsFile = ""
	}
	var identityRegistry *gateway.IdentityRegistry
	var fleetScan, singleScan *agentcatalog.ScanResult
	if cfg.AgentsDir != "" && !serveProxyQuickstart {
		// agents_dir discovery (#267): the directory is authoritative for
		// fleet membership — every agent.talon.yaml found is one AI use case
		// with its own key. Scan or registry failures are terminal in every
		// serve mode (deliberate fleet configuration, no degrade affordance).
		identityRegistry, fleetScan, err = buildServeIdentityRegistryFromDir(ctx, cfg.AgentsDir, principalsFile, secretsStore, adminKey)
		if err != nil {
			return err
		}
		log.Info().
			Int("agents", len(fleetScan.Agents)).
			Str("generation", shortGeneration(fleetScan.Digest)).
			Str("agents_dir", cfg.AgentsDir).
			Msg("agents_dir_discovered")
	} else {
		var consumers []gateway.ConsumerCredential
		switch {
		case !polIsSynthetic:
			singleScan, err = agentcatalog.Source{File: policyPath, Principals: principalsFile}.Scan(ctx)
			if err != nil {
				return fmt.Errorf("scanning agent policy for the runtime catalog: %w", err)
			}
			if loaded := singleScan.LoadedAgents(); len(loaded) == 1 {
				consumers = loaded[0].ConsumerCredentials
			}
		case principalsFile != "":
			return fmt.Errorf("principals_file %s is set but no AI use case is configured: a principal credential binds to an existing use case (set agents_dir or provide an agent file)", principalsFile)
		}
		identityRegistry, err = buildServeIdentityRegistry(ctx, pol, policyPath, consumers, secretsStore, adminKey, serveGateway, serveProxyQuickstart)
		if err != nil {
			return err
		}
	}
	// ONE fleet generation (#267): catalog + compiled per-agent bundles +
	// identity registry, published together behind ONE atomic pointer.
	// Every consumer — native execution, gateway auth, server agent-key
	// auth, budget caps, metrics scope — derives its view from this
	// holder, so a reload swap can never split authentication and execution
	// across two generations. Both membership modes run the IDENTICAL
	// catalog pipeline (same Source scanner, same digest algorithm — a
	// reload re-scan of unchanged files must reproduce the generation).
	// Bundles recompile the engine/scanner serve built above for its
	// process-wide surfaces — one extra Rego compile (and, for external
	// scanner engines, one extra health probe) at startup, in exchange for
	// one pipeline with no drift.
	// Trusted action sources (#427): every generation discovers its MCP
	// sources through this ONE discoverer and compiles the agent's action
	// catalog into the bundle, so the catalog is part of the atomic
	// generation and never a separately mutable object.
	sourceDiscoverer := mcpsource.New(secretsStore)
	sourceDiscoverer.Version = resolvedVersion()
	deps := agentcatalog.BundleDeps{Config: cfg, Providers: providers, Sources: sourceDiscoverer, CompanyPolicy: companyPolicy}
	var runtimeSnapshot *agentcatalog.RuntimeSnapshot
	switch {
	case fleetScan != nil:
		bundles, bundleErr := agentcatalog.BuildRuntimeAgents(ctx, fleetScan, deps)
		if bundleErr != nil {
			return fmt.Errorf("compiling agent runtime bundles: %w", bundleErr)
		}
		runtimeSnapshot = agentcatalog.NewRuntimeSnapshot(fleetScan, bundles, identityRegistry, time.Now().UTC())
	case polIsSynthetic:
		// Gateway-only mode with no agent file at all: a minimal synthetic
		// one-agent snapshot backs the process-wide surfaces. Its digest can
		// never match a real scan, so the first real file is a new generation.
		ca := agentcatalog.CatalogAgent{
			Name: pol.Agent.Name, TenantID: pol.Agent.TenantID, Path: policyPath,
			PolicyDigest: pol.Hash, Enabled: true, Policy: pol,
		}
		syntheticScan := &agentcatalog.ScanResult{Source: policyPath, Digest: "synthetic:" + pol.Hash, Agents: []agentcatalog.CatalogAgent{ca}}
		single := &agentcatalog.RuntimeAgent{CatalogAgent: ca, Engine: policyEngine, Classifier: cls, Router: router}
		runtimeSnapshot = agentcatalog.NewRuntimeSnapshot(syntheticScan, []*agentcatalog.RuntimeAgent{single}, identityRegistry, time.Now().UTC())
	default:
		bundles, bundleErr := agentcatalog.BuildRuntimeAgents(ctx, singleScan, deps)
		if bundleErr != nil {
			return fmt.Errorf("compiling agent runtime bundle: %w", bundleErr)
		}
		runtimeSnapshot = agentcatalog.NewRuntimeSnapshot(singleScan, bundles, identityRegistry, time.Now().UTC())
	}
	// Accepted-but-unenforced agent keys (#714): one warning per use case
	// of the loaded files; startup is otherwise unchanged.
	agentcatalog.LogUnenforced(fleetScan, nil)
	agentcatalog.LogUnenforced(singleScan, nil)
	logNativeModels(cfg, fleetScan, singleScan)
	runtimeHolder := agentcatalog.NewRuntimeHolder(runtimeSnapshot)
	// The gateway-facing registry view over the SAME holder (#267 review):
	// there is no independently swappable registry pointer.
	registrySource := runtimeHolder.RegistrySource()

	evidenceStore, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	if err != nil {
		return fmt.Errorf("initializing evidence: %w", err)
	}
	defer evidenceStore.Close()
	// Pricing identity (#583): refuse a revision that names other prices
	// than before, then record what this process loaded. Restart-required:
	// the table is never reloaded while serving.
	if err := activatePricing(ctx, evidenceStore, pricingTable.Provenance(), evidence.PricingProcessServe, time.Now()); err != nil {
		return err
	}
	// Configured models without a price (#760): serve starts, and says now
	// what an application would otherwise find out through a refused request.
	priceWarnings := newPriceWarnings(pricingTable, cfg.PricingPath(pricingBaseDir), preloadedGatewayCfg, cfg)
	if fleetScan != nil {
		priceWarnings.log(fleetScan)
	} else {
		priceWarnings.log(singleScan)
	}

	// Periodic safe config reload (#269): re-scan the agent source on an
	// interval; a valid change activates as ONE atomic generation swap
	// (catalog + bundles + registry together), an invalid edit keeps the
	// last-known-good generation serving with a loud, signed rejection.
	// Quickstart is keyless-by-design and has nothing to reload.
	reloadInterval, err := parseReloadInterval(cfg.AgentsReloadInterval)
	if err != nil {
		return err
	}
	var reloader *agentcatalog.Reloader
	if reloadInterval > 0 && !serveProxyQuickstart {
		src := agentcatalog.Source{File: policyPath, Principals: principalsFile}
		if cfg.AgentsDir != "" {
			src = agentcatalog.Source{Dir: cfg.AgentsDir, Principals: principalsFile}
		}
		// The reload registry builder mirrors serve's BOOT mode (#269
		// review): single-file plain serve allows keyless native-only agents
		// (nil/degraded registry), gateway and agents_dir require keyed
		// agents. It reuses unchanged key material from the previous
		// generation, so an emergency disable never re-reads the vault
		// binding it is disabling.
		allowUnkeyed := cfg.AgentsDir == "" && !serveGateway
		buildRegistry := func(bctx context.Context, scan *agentcatalog.ScanResult, previous *agentcatalog.RuntimeSnapshot) (*gateway.IdentityRegistry, error) {
			var prior gateway.PriorKeyLookup
			if previous != nil {
				prior = previous.Registry.PriorKeys()
			}
			return gateway.BuildIdentityRegistryWith(bctx, scan.LoadedAgents(), secretsStore, adminKey,
				gateway.BuildOptions{AllowUnkeyed: allowUnkeyed, PriorKeys: prior})
		}
		// A reload that introduces a trigger definition startup would refuse
		// is rejected (last-known-good keeps serving) instead of activating
		// silently; definitions themselves stay restart-required (#297).
		validateScan := func(scan *agentcatalog.ScanResult) error {
			policies := make([]*policy.Policy, 0, len(scan.Agents))
			for i := range scan.Agents {
				policies = append(policies, scan.Agents[i].Policy)
			}
			return trigger.ValidateFleetTriggers(policies, triggerRules)
		}
		reloader = agentcatalog.NewReloader(agentcatalog.ReloadConfig{
			Source: src, Deps: deps, BuildRegistry: buildRegistry,
			Holder: runtimeHolder, Evidence: evidenceStore, RequireNonEmpty: serveGateway,
			ValidateScan: validateScan, OnActivated: priceWarnings.log,
		})
		go reloader.Run(ctx, reloadInterval)
		log.Info().Dur("interval", reloadInterval).Str("source", src.String()).Msg("agent_config_reload_enabled")
	}

	sessionStore, err := talonsession.NewStore(cfg.EvidenceDBPath())
	if err != nil {
		return fmt.Errorf("initializing sessions: %w", err)
	}
	defer sessionStore.Close()
	promptStore, err := talonprompt.NewStore(cfg.EvidenceDBPath())
	if err != nil {
		return fmt.Errorf("initializing prompt store: %w", err)
	}
	defer promptStore.Close()

	var planReviewStore *agent.PlanReviewStore
	dbPlan, err := sql.Open("sqlite3", cfg.EvidenceDBPath()+"?_journal_mode=WAL&_busy_timeout=5000")
	if err == nil {
		defer dbPlan.Close()
		planReviewStore, err = agent.NewPlanReviewStore(dbPlan)
		if err != nil {
			log.Warn().Err(err).Msg("plan review store unavailable")
			planReviewStore = nil
		}
	} else {
		log.Warn().Err(err).Msg("plan review DB unavailable")
	}

	var idempotencyStore *agent.IdempotencyStore
	dbIdem, err := sql.Open("sqlite3", cfg.EvidenceDBPath()+"?_journal_mode=WAL&_busy_timeout=5000")
	if err == nil {
		defer dbIdem.Close()
		idempotencyStore, err = agent.NewIdempotencyStore(dbIdem)
		if err != nil {
			log.Warn().Err(err).Msg("idempotency store unavailable")
			idempotencyStore = nil
		}
	} else {
		log.Warn().Err(err).Msg("idempotency DB unavailable")
	}

	var memStore *memory.Store
	memStore, err = memory.NewStore(cfg.MemoryDBPath())
	if err != nil {
		log.Warn().Err(err).Msg("memory store unavailable")
	} else {
		defer memStore.Close()
	}

	activeRunTracker := &agent.ActiveRunTracker{}
	runRegistry := agent.NewRunRegistry()
	overrideStore := agent.NewOverrideStore()
	toolApprovalStore := agent.NewToolApprovalStore(5 * time.Minute)

	// Trackers carry process defaults only (#267 review): each run evaluates
	// under ITS agent's rate_limits thresholds, derived from the resolved
	// bundle policy — one agent's circuit-breaker config never governs
	// another's.
	circuitBreaker := agent.NewCircuitBreaker(0, 0)

	toolFailureTracker := agent.NewToolFailureTracker(0, 0)

	var serveCacheStore *cache.Store
	var serveCacheEmbedder *cache.BM25
	var serveCacheScrubber *cache.PIIScrubber
	var serveCachePolicy *cache.Evaluator
	if cfg.Cache != nil && cfg.Cache.Enabled {
		cacheStore, err := cache.NewStore(cfg.CacheDBPath(), cfg.SigningKey)
		if err != nil {
			log.Warn().Err(err).Msg("cache store unavailable, running without semantic cache")
		} else {
			defer cacheStore.Close()
			serveCacheStore = cacheStore
			cachePolicy, err := cache.NewEvaluator(ctx)
			if err != nil {
				log.Warn().Err(err).Msg("cache policy evaluator unavailable, running without semantic cache")
			} else {
				serveCachePolicy = cachePolicy
				serveCacheEmbedder = cache.NewBM25()
				serveCacheScrubber = cache.NewPIIScrubber(cls)
			}
		}
	}
	// ONE destination decision for this process (#432): the runner below and
	// the gateway further down judge model destinations through this
	// instance, over one compiled policy and the company layer read at start.
	modelPolicy, err := policy.NewGatewayEngine(ctx)
	if err != nil {
		return fmt.Errorf("model policy engine: %w", err)
	}
	modelGovernance, err := newModelGovernanceOver(modelPolicy, cfg, providers, org.Config, org.Path)
	if err != nil {
		return err
	}
	runnerCfg := agent.RunnerConfig{
		// The catalog is the ONE resolution source (#267): every run resolves
		// its agent's compiled bundle (policy + engine + scanner + router)
		// from the current generation — no per-process classifier/router.
		Catalog:          runtimeHolder,
		PolicyDir:        ".",
		SovereigntyMode:  cfg.EffectiveSovereigntyMode(),
		ModelGovernance:  modelGovernance,
		AttScanner:       attScanner,
		Extractor:        extractor,
		Secrets:          secretsStore,
		Evidence:         evidenceStore,
		SessionStore:     sessionStore,
		PromptStore:      promptStore,
		PlanReview:       planReviewStore,
		ActiveRunTracker: activeRunTracker,
		RunRegistry:      runRegistry,
		Overrides:        overrideStore,
		ToolApprovals:    toolApprovalStore,
		CircuitBreaker:   circuitBreaker,
		ToolFailures:     toolFailureTracker,
		Memory:           memStore,
		Pricing:          pricingTable,
		Idempotency:      idempotencyStore,
	}
	if serveCacheStore != nil && serveCachePolicy != nil {
		runnerCfg.CacheStore = serveCacheStore
		runnerCfg.CacheEmbedder = serveCacheEmbedder
		runnerCfg.CachePolicy = serveCachePolicy
		runnerCfg.CacheConfig = &agent.RunnerCacheConfig{
			Enabled:             cfg.Cache.Enabled,
			DefaultTTL:          cfg.Cache.DefaultTTL,
			TTLByTier:           cfg.Cache.TTLByTier,
			SimilarityThreshold: cfg.Cache.SimilarityThreshold,
			MaxEntriesPerTenant: cfg.Cache.MaxEntriesPerTenant,
		}
	}
	runner := agent.NewRunner(runnerCfg)
	startPlanAutoDispatcher(ctx, planReviewStore, runner)

	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				toolApprovalStore.Cleanup(30 * time.Minute)
			case <-ctx.Done():
				return
			}
		}
	}()

	// orphanRetentionDays is the FIXED org-level floor for cleaning up rows
	// whose agent has left the catalog (#269 review) — independent of any
	// live policy, so orphaned data always ages out.
	orphanRetentionDays := cfg.OrphanRetentionDays
	if orphanRetentionDays <= 0 {
		orphanRetentionDays = config.DefaultOrphanRetentionDays
	}

	// Memory retention is PER AGENT under THAT agent's policy (#267): in a
	// fleet, agent A's retention_days must never purge agent B's rows. The
	// loop re-reads the current generation each tick (reload-aware); ORPHANED
	// rows — agents removed from the catalog by a reload — age out under the
	// fixed orphanRetentionDays floor (never indefinite, #269 review).
	if memStore != nil {
		go func() {
			ticker := time.NewTicker(24 * time.Hour)
			defer ticker.Stop()
			sweep := func() {
				snap := runtimeHolder.Current()
				inCatalog := make(map[string]bool, snap.Len())
				for _, ra := range snap.List() {
					tenant := normalizedTenant(ra.TenantID)
					inCatalog[tenant+":"+ra.Name] = true
					memory.RunRetentionForAgent(ctx, memStore, tenant, ra.Name, ra.Policy)
				}
				// Orphaned rows age out under a FIXED org-level floor
				// (orphanRetentionDays), independent of the live fleet — so
				// removed-agent data can never persist indefinitely even when
				// no live agent declares retention (#269 review).
				pairs, err := memStore.DistinctAgents(ctx)
				if err != nil {
					log.Warn().Err(err).Msg("memory_orphan_sweep_list_failed")
					return
				}
				for _, pair := range pairs {
					if inCatalog[pair[0]+":"+pair[1]] {
						continue
					}
					if n, err := memStore.PurgeExpired(ctx, pair[0], pair[1], orphanRetentionDays); err != nil {
						log.Warn().Err(err).Str("agent_id", pair[1]).Msg("memory_orphan_purge_failed")
					} else if n > 0 {
						log.Info().Int64("purged", n).Str("tenant_id", pair[0]).Str("agent_id", pair[1]).Int("orphan_retention_days", orphanRetentionDays).Msg("memory_orphan_retention_sweep")
					}
				}
			}
			sweep()
			for {
				select {
				case <-ticker.C:
					sweep()
				case <-ctx.Done():
					return
				}
			}
		}()
	}

	// Session rows follow audit.retention_days (#198, #214) PER AGENT (#267
	// review): each agent's own policy governs its rows — one agent's 30-day
	// data-minimisation window must be honored even while another retains for
	// a year. Orphaned rows (agents removed by a reload) age out under the
	// fixed orphanRetentionDays floor (#269 review). Re-read per tick.
	go func() {
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				sweepSessionRetention(ctx, sessionStore, runtimeHolder.Current().List(), orphanRetentionDays, time.Now().UTC())
			case <-ctx.Done():
				return
			}
		}
	}()

	// Schedules and webhook routes register at startup for EVERY discovered
	// agent (#267); dispatch re-resolves the agent from the CURRENT
	// generation, so a reload's policy edits and enabled state govern the
	// next firing. Trigger DEFINITION changes stay restart-required (#297).
	// Registration fails closed (#479): no triggers at all in gateway mode,
	// and every webhook resolves its vault-bound bearer secret here.
	scheduler := trigger.NewScheduler(runner)
	webhookHandler := trigger.NewWebhookHandler(runner, secretsStore)
	for _, ra := range runtimeHolder.Current().List() {
		if err := trigger.ValidatePolicyTriggers(ra.Policy, triggerRules); err != nil {
			return fmt.Errorf("triggers: %w", err)
		}
		if err := scheduler.RegisterSchedules(ra.Policy); err != nil {
			return fmt.Errorf("registering schedules for agent %q: %w", ra.Name, err)
		}
		if err := webhookHandler.Register(ctx, ra.Policy); err != nil {
			return fmt.Errorf("registering webhooks: %w", err)
		}
	}
	scheduler.Start()
	defer scheduler.Stop()

	evidenceGen := evidence.NewGenerator(evidenceStore)

	// Action Gateway (#458): services resolve from the CURRENT runtime
	// generation's compiled catalog (#427), so a reload reaches it.
	actionGW, err := buildActionGateway(ctx, runtimeHolder, evidenceStore, sessionStore, cfg.EvidenceDBPath(), cfg.SecretsKey, secretsStore)
	if err != nil {
		return fmt.Errorf("initializing action gateway: %w", err)
	}
	if actionGW != nil && actionGW.approvers != nil {
		defer actionGW.approvers.Close()
	}
	opts := []server.Option{
		server.WithPlanReviewStore(planReviewStore),
		server.WithMemoryStore(memStore),
		server.WithSessionStore(sessionStore),
		server.WithCORSOrigins([]string{"*"}),
		// Apply the configured data-sovereignty routing mode to server-side
		// agent runs, matching the `talon run` CLI (previously the server
		// silently skipped compliance routing — the SovereigntyMode fix).
		server.WithSovereigntyMode(cfg.EffectiveSovereigntyMode()),
	}
	if actionGW != nil {
		opts = append(opts, server.WithActionGateway(actionGW.resolver(), actionGW.ownerResolver(), actionGW.approvers),
			server.WithApprovalReader(actionGW.repo.Reader(), actionGW.currentConfig))
	}
	opts = append(opts, []server.Option{
		server.WithActiveRunTracker(activeRunTracker),
		server.WithRunRegistry(runRegistry),
		server.WithOverrideStore(overrideStore),
		server.WithToolApprovalStore(toolApprovalStore),
		server.WithGraphEventsHandler(policyEngine, evidenceGen, evidenceStore),
		// Declared compliance facts for /v1/compliance/* auditor exports.
		// Loaded per request (like the compliance CLI) so config edits are
		// picked up without a restart; load warnings surface as document
		// warnings, not log noise.
		server.WithComplianceDeclarations(func(ctx context.Context) compliance.Declarations {
			return loadComplianceDeclarations(ctx, policyPath, io.Discard)
		}),
	}...)

	// Governed MCP (#431): every tools/call is an operation of the
	// authenticated use case's Action Gateway service; PII follows the use
	// case's effective policy over the company baseline resolved above for
	// THIS serve mode (native or gateway), passed by value: frozen for the
	// process like the company action policy, while each use case's own
	// override is read from the current generation at every call.
	var mcpOrg gateway.OrganizationPolicy
	if org.Policy != nil {
		mcpOrg = *org.Policy
	}
	mcpCfg := mcp.Config{Evidence: evidenceStore, Classifier: cls, PII: mcpPIIResolver(runtimeHolder, mcpOrg)}
	if actionGW != nil {
		mcpCfg.Services = mcp.ServiceResolver(actionGW.resolver())
	}
	mcpHandler := mcp.NewHandler(mcpCfg)
	// MCP Origin validation (DNS rebinding): loopback and same-origin are
	// always accepted; explicitly configured origins are added. There is no
	// wildcard — the server's "*" CORS default does not apply to MCP.
	mcpHandler.Transport.AllowedOrigins = serveMCPOrigins()
	opts = append(opts, server.WithMCPServer(mcpHandler))

	var gatewayHandler http.Handler
	var gatewayCfgForMode *gateway.GatewayConfig
	// Server tenant-API auth resolves against the registry HOLDER — one
	// agent key works for /v1/proxy and the tenant-scoped APIs alike, and a
	// reload swap propagates to server auth without middleware rebuilds
	// (#289). The FULL identity (agent name, tenant, team) travels through
	// so native handlers bind attribution to the authenticated agent, not a
	// client-asserted name (#266 review). A server without any key refuses
	// these routes.
	if identityRegistry != nil {
		log.Info().Int("agents", identityRegistry.Len()).Int("tenants", len(identityRegistry.TenantIDs())).Msg("agent_identity_registry_loaded")
	}
	opts = append(opts, server.WithAgentKeyResolver(holderKeyResolver{holder: runtimeHolder}))
	// Fleet runtime state (#269): GET /v1/agents/fleet reports the ACTIVE
	// generation and the reloader's accept/reject state from ONE coherent
	// read — the running server is the operational source of truth. When the
	// reload loop is off, the holder is read directly (no rejection info).
	fleetHolder := runtimeHolder
	var fleetView func() agentcatalog.FleetView
	if reloader != nil {
		fleetView = reloader.View
	} else {
		fleetView = func() agentcatalog.FleetView {
			return agentcatalog.FleetView{Snapshot: fleetHolder.Current()}
		}
	}
	opts = append(opts, server.WithFleetStatus(fleetView))
	opts = append(opts, server.WithFleetCurrency(pricingTable.CurrencyCode()))
	// Per-agent caps power the attention queue's COST/budget-health AND the
	// /v1/costs/budget denominator in EVERY serve mode — native agents still
	// enforce their own policies.cost_limits, so a native serve must NOT report
	// them uncapped (#270 review round 1, P1). Wire a bundle-derived resolver
	// with no org baseline here; gateway mode overrides it below to also tighten
	// with the organization constraints.
	if runtimeHolder != nil {
		// /v1/costs/budget keeps the holder-backed lookup (it does not label its
		// response with a fleet generation). The fleet endpoint resolves caps AND
		// deny-all from its captured snapshot instead (#270 review round 3), so it
		// only needs the org baseline + providers — native passes a zero org and
		// no providers; gateway mode overrides both below.
		opts = append(opts, server.WithAgentCapsLookup(agentCapsLookupFor(runtimeHolder, gateway.OrganizationPolicy{})))
		opts = append(opts, server.WithFleetPolicyContext(gateway.OrganizationPolicy{}, nil))
	}
	if serveGateway {
		gatewayCfg := preloadedGatewayCfg
		if err := sovereignty.ValidateAirGap(cfg, gatewayCfg); err != nil {
			return fmt.Errorf("air-gap validation: %w", err)
		}
		guard, err := sovereignty.ApplyAirGapPreset(cfg, gatewayCfg)
		if err != nil {
			return fmt.Errorf("air-gap preset: %w", err)
		}
		if guard != nil {
			gatewayCfg.UpstreamTransport = guard
		}
		if err := gatewayCfg.ApplyDefaults(); err != nil {
			return fmt.Errorf("gateway defaults: %w", err)
		}
		// Agent identity (#266): gateway mode with zero keyed agents is a
		// startup error — such a gateway would reject every request, which is
		// never what an operator meant.
		if identityRegistry == nil || identityRegistry.Len() == 0 {
			if cfg.AgentsDir != "" {
				return fmt.Errorf("%w: no agent.talon.yaml found under agents_dir %s (#267)", errNoKeyedAgents, cfg.AgentsDir)
			}
			return fmt.Errorf("%w: add agent.key.secret_name to %s and run `talon secrets set <name> <key>` (#266)", errNoKeyedAgents, policyPath)
		}
		// --gateway flag explicitly opts in; override config's enabled field
		if !gatewayCfg.Enabled {
			log.Info().Msg("--gateway flag set; enabling gateway (config had enabled: false)")
			gatewayCfg.Enabled = true
		}
		gatewayCfg.EffectiveSovereigntyMode = cfg.EffectiveSovereigntyMode()
		{
			gw, err := gateway.NewGateway(gatewayCfg, registrySource, cls, evidenceStore, secretsStore, modelPolicy, gatewayEstimator)
			if err != nil {
				return fmt.Errorf("initializing gateway: %w", err)
			}
			gw.SetModelGovernance(modelGovernance)
			gw.SetPricingCurrency(pricingTable.CurrencyCode())
			gw.SetPricingProvenance(pricingTable.Provenance())
			if serveCacheStore != nil && serveCachePolicy != nil && cfg.Cache != nil {
				gw.SetCache(serveCacheStore, serveCacheEmbedder, serveCacheScrubber, serveCachePolicy,
					cfg.Cache.Enabled, cfg.Cache.DefaultTTL, cfg.Cache.TTLByTier, cfg.Cache.SimilarityThreshold, cfg.Cache.MaxEntriesPerTenant)
			}
			gatewayHandler = gw
			gatewayCfgForMode = gatewayCfg
			opts = append(opts, server.WithGateway(gatewayHandler))
			// OpenShell delegated boundary (#482): Talon serves OpenShell's
			// supervisor-middleware contract over the SAME gateway instance,
			// so a delegated decision consumes the same compiled policy,
			// registry generation, evidence store and accounting as /v1/proxy.
			if oc := gatewayCfg.OpenShell; oc != nil && oc.Enabled {
				// Self-destination hop (#457/#482): sandbox requests addressed
				// to Talon's own Action Gateway are bound to their use case
				// at the hop and carried to ingress as a workload assertion
				// signed under the deployment root key.
				var hopSigner *workload.HopSigner
				if oc.SelfDestination != nil {
					hopSigner, err = workload.NewHopSigner(cfg.SecretsKey, oc.SelfDestination.AssertionTTLDuration())
					if err != nil {
						return fmt.Errorf("openshell self_destination: %w", err)
					}
					opts = append(opts, server.WithWorkloadHop(hopSigner, hopBinderFor(runtimeHolder)))
				}
				svc, err := openshell.NewService(gw, *oc, resolvedVersion(), openshell.WithHopSigner(hopSigner))
				if err != nil {
					return fmt.Errorf("initializing openshell middleware: %w", err)
				}
				if oc.ResponseGovernanceEnabled() {
					// Settles decided requests whose response never came back
					// within the settlement window (estimate stands, record
					// says unobserved).
					go gw.RunDelegatedSettlementSweeper(ctx)
				}
				openshellServer, err = openshell.NewServer(*oc, svc.Handler())
				if err != nil {
					return fmt.Errorf("initializing openshell listener: %w", err)
				}
			}
			// The /v1/costs/budget view reads per-agent caps through the same
			// effective-policy computation enforcement uses (#266), against
			// the CURRENT registry snapshot (#289).
			opts = append(opts, server.WithAgentCapsLookup(agentCapsLookupFor(runtimeHolder, gatewayCfg.OrganizationPolicy)))
			// The fleet endpoint resolves caps + deny-all from its captured
			// snapshot against this org baseline + configured providers (#270
			// review round 3), so an empty provider-allowlist intersection is
			// detectable in addition to a categorical model block.
			opts = append(opts, server.WithFleetPolicyContext(gatewayCfg.OrganizationPolicy, gatewayCfg.Providers))
		}
	} else if serveProxyQuickstart {
		quickstartCfg, err := gateway.QuickstartConfig(gateway.QuickstartOptions{
			UnsafeListen: serveUnsafeListen,
		})
		if err != nil {
			return fmt.Errorf("building quickstart gateway config: %w", err)
		}
		if err := sovereignty.ValidateAirGap(cfg, quickstartCfg); err != nil {
			return fmt.Errorf("air-gap validation: %w", err)
		}
		guard, err := sovereignty.ApplyAirGapPreset(cfg, quickstartCfg)
		if err != nil {
			return fmt.Errorf("air-gap preset: %w", err)
		}
		if guard != nil {
			quickstartCfg.UpstreamTransport = guard
		}
		quickstartCfg.EffectiveSovereigntyMode = cfg.EffectiveSovereigntyMode()
		gw, err := gateway.NewGateway(quickstartCfg, registrySource, cls, evidenceStore, secretsStore, modelPolicy, gatewayEstimator)
		if err != nil {
			return fmt.Errorf("initializing quickstart gateway: %w", err)
		}
		gw.SetModelGovernance(modelGovernance)
		gw.SetPricingCurrency(pricingTable.CurrencyCode())
		gw.SetPricingProvenance(pricingTable.Provenance())
		if serveCacheStore != nil && serveCachePolicy != nil && cfg.Cache != nil {
			gw.SetCache(serveCacheStore, serveCacheEmbedder, serveCacheScrubber, serveCachePolicy,
				cfg.Cache.Enabled, cfg.Cache.DefaultTTL, cfg.Cache.TTLByTier, cfg.Cache.SimilarityThreshold, cfg.Cache.MaxEntriesPerTenant)
		}
		gatewayHandler = gw
		gatewayCfgForMode = quickstartCfg
		opts = append(opts,
			server.WithGateway(gatewayHandler),
			server.WithQuickstartEnabled(true),
			server.WithProxyQuickstart(server.NewQuickstartFacade(gw, quickstartCfg.ListenPrefix, gateway.NewQuickstartIdentity())),
		)
		// Intentionally do NOT register a synthetic agent key here. Quickstart is
		// a host-root OpenAI-compatibility facade backed by a synthetic in-process
		// identity; it must not silently unlock the tenant-auth surface. Tenant
		// agent chat is not mounted in quickstart at all — govern real agents
		// with `talon serve --gateway` (#285).
	}

	// Gateway metrics collector (GET /api/v1/metrics, `talon metrics`)
	var metricsCollector *metrics.Collector
	if gatewayHandler != nil {
		// Metrics scope derives from the identity registry — the same source
		// as gateway auth and cache scoping — read through the holder on
		// every snapshot so a reload re-scopes the metrics snapshot (#289).
		// Quickstart mode (nil registry) scopes to its synthetic tenant.
		// ONE scope function for the aggregate fills (#291 review round 2):
		// tenant filter AND budget denominators derive from a SINGLE
		// registry-holder read per snapshot, so a reload (#269) can never
		// mix one registry generation's limits with another's spend scope.
		// The budget half: what enforcement actually gates on (#288) — in
		// gateway mode, the SUM of per-agent BINDING effective caps
		// (registry + ResolveEffectivePolicy, the enforcement path; with
		// #266's single loaded agent, exactly that agent's cap; agents with
		// no positive cap contribute nothing — per-agent refinement is the
		// fleet view #270). Quickstart resolves its synthetic identity the
		// same way. Native mode uses the agent policy's own cost_limits —
		// what the runner enforces. The default agent FILE is never
		// consulted first anymore. The org policy is captured by value:
		// config has no reload seam yet (#269).
		var orgPolForScope gateway.OrganizationPolicy
		if gatewayCfgForMode != nil {
			orgPolForScope = gatewayCfgForMode.OrganizationPolicy
		}
		metricsScope := func() metrics.Scope {
			reg := registrySource.Current() // the ONE snapshot this scope derives from
			scope := metrics.Scope{TenantID: "default"}
			idents := reg.Identities()
			if len(idents) > 0 {
				scope.TenantID = reg.MetricsTenantScope()
			} else if serveProxyQuickstart {
				scope.TenantID = gateway.NewQuickstartIdentity().TenantID
			}
			switch {
			case gatewayCfgForMode != nil:
				if len(idents) == 0 && serveProxyQuickstart {
					idents = []*gateway.ResolvedIdentity{gateway.NewQuickstartIdentity()}
				}
				for _, id := range idents {
					eff := gateway.ResolveEffectivePolicy(orgPolForScope, gateway.ProviderConfig{}, id.Override)
					scope.BudgetDaily += eff.BindingDailyCap()
					scope.BudgetMonthly += eff.BindingMonthlyCap()
				}
			case pol.Policies.CostLimits != nil:
				scope.BudgetDaily = pol.Policies.CostLimits.Daily
				scope.BudgetMonthly = pol.Policies.CostLimits.Monthly
			}
			return scope
		}
		collectorOpts := []metrics.CollectorOption{
			metrics.WithActiveRunsFn(func() int {
				return activeRunTracker.Count(metricsScope().TenantID)
			}),
			metrics.WithScopeFn(metricsScope),
			metrics.WithCurrency(pricingTable.CurrencyCode()),
			// Sessions panel (#199): re-derived from evidence at snapshot
			// time via the same aggregation as `talon audit --session`.
			metrics.WithSessionQuerier(evidenceStore),
		}
		if planReviewStore != nil {
			collectorOpts = append(collectorOpts, metrics.WithPlanStatsFn(func(ctx context.Context, tenantID string) (metrics.PlanStats, error) {
				stats, err := planReviewStore.Stats(ctx, tenantID)
				if err != nil {
					return metrics.PlanStats{}, err
				}
				return metrics.PlanStats{
					Pending:          stats.Pending,
					Approved:         stats.Approved,
					Rejected:         stats.Rejected,
					Modified:         stats.Modified,
					Dispatched:       stats.Dispatched,
					DispatchFailures: stats.DispatchFailures,
				}, nil
			}))
		}

		metricsCollector = metrics.NewCollector(evidenceStore, collectorOpts...)
		defer metricsCollector.Close()
		evidenceStore.SetStoreObserver(func(ctx context.Context, ev *evidence.Evidence) {
			metricsCollector.Record(metrics.GatewayEventFromEvidence(ev))
		})

		if err := metricsCollector.BackfillFromStore(ctx, evidenceStore); err != nil {
			log.Warn().Err(err).Msg("metrics backfill failed")
		}
		reconcileCfg := metrics.DefaultReconcileLoopConfig()
		if raw := strings.TrimSpace(os.Getenv("TALON_METRICS_RECONCILE_INTERVAL")); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil {
				reconcileCfg.Interval = d
			}
		}
		if raw := strings.TrimSpace(os.Getenv("TALON_METRICS_RECONCILE_WINDOW")); raw != "" {
			if d, err := time.ParseDuration(raw); err == nil {
				reconcileCfg.Window = d
			}
		}
		stopReconcile := metricsCollector.StartReconcileLoop(ctx, evidenceStore, reconcileCfg)
		defer stopReconcile()

		if gw, ok := gatewayHandler.(*gateway.Gateway); ok {
			gw.SetSessionStore(sessionStore)
		}

		opts = append(opts, server.WithMetricsCollector(metricsCollector))
	}

	srv := server.NewServer(
		runner,
		evidenceStore,
		webhookHandler,
		policyEngine,
		pol,
		policyPath,
		secretsStore,
		adminKey,
		nil, // agent-key auth resolves through the registry holder (#289)
		opts...,
	)
	srv.SetClassifier(cls)

	addr, err := resolveServeAddress(serveListenHost(cmd), servePort, serveProxyQuickstart, serveUnsafeListen)
	if err != nil {
		return err
	}
	if serveProxyQuickstart {
		if serveUnsafeListen {
			log.Warn().Msg("proxy quickstart exposed on non-loopback address; local/dev use only")
		}
		log.Info().
			Str("openai_base_url", "http://"+addr).
			Str("pii_default", "redact").
			Str("auth_precedence", "client bearer > OPENAI_API_KEY > 401").
			Msg("proxy_quickstart_enabled")
	}
	httpServer := &http.Server{
		Addr:         addr,
		Handler:      srv.Routes(),
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 30 * time.Minute,
		IdleTimeout:  60 * time.Second,
	}

	log.Info().
		Str("addr", addr).
		Int("cron_entries", scheduler.Entries()).
		Str("agent", pol.Agent.Name).
		Bool("metrics_api", metricsCollector != nil).
		Bool("mcp_governed", actionGW != nil).
		Bool("gateway", gatewayHandler != nil).
		Bool("openshell_middleware", openshellServer != nil).
		Msg("talon_serve_started")

	// Runtime status record for the console (#538): written from now on,
	// with a final "stopped" record after the listeners shut down. It states
	// the reload interval this process runs at (#575), so operator commands
	// report when an agent-file change can become active, and the address it
	// listens on (#575), so talon doctor can check it.
	var reloadEvery time.Duration
	if reloader != nil {
		reloadEvery = reloadInterval
	}
	stopRuntimeStatus := startRuntimeStatus(ctx, cfg, fleetView, reloadEvery, addr)
	runtimePublished = true
	defer stopRuntimeStatus()

	errCh := make(chan error, 1)
	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()
	if openshellServer != nil {
		go func() {
			if err := openshellServer.ListenAndServe(ctx); err != nil && err != http.ErrServerClosed {
				errCh <- fmt.Errorf("openshell middleware listener: %w", err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		log.Info().Msg("shutdown_signal_received")
	case err := <-errCh:
		return fmt.Errorf("server error: %w", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if openshellServer != nil {
		if err := openshellServer.Shutdown(shutdownCtx); err != nil {
			log.Warn().Err(err).Msg("openshell_middleware_shutdown")
		}
	}
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	log.Info().Msg("server_stopped")
	return nil
}

// agentCapsLookupFor builds the per-agent effective-cap lookup the budget API
// budget endpoint AND the attention queue consume: the ACTIVE runtime bundles
// (through the shared holder, #289) + ResolveEffectivePolicy — the same path
// enforcement uses, so the displayed denominator can never disagree with the
// cap the runtime gated on (#288). It iterates the runtime BUNDLES rather than
// the identity registry so a keyless native agent (which never enters the
// registry) still projects its own cost_limits — otherwise native serve would
// report every agent uncapped while the runner enforces its caps (#270 review
// round 1, P1). Caps are provider-independent, so the destination constraints
// are empty. The org policy is captured by value (config has no reload seam
// yet, #269): zero in native serve, the gateway's organization baseline in
// gateway serve — so an org ceiling tighter than the agent's own cap is what
// both display and enforcement gate on (#287). An empty agentID resolves the
// tenant's SINGLE agent when exactly one exists; ambiguity reports false.
func agentCapsLookupFor(holder *agentcatalog.RuntimeHolder, orgPolicy gateway.OrganizationPolicy) func(tenantID, agentID string) (float64, float64, bool) {
	return func(tenantID, agentID string) (float64, float64, bool) {
		override, ok := runtimeAgentOverride(holder.Current(), tenantID, agentID)
		if !ok {
			return 0, 0, false
		}
		eff := gateway.ResolveEffectivePolicy(orgPolicy, gateway.ProviderConfig{}, override)
		daily, monthly := eff.BindingDailyCap(), eff.BindingMonthlyCap()
		return daily, monthly, daily > 0 || monthly > 0
	}
}

func resolveServeAddress(host string, port int, quickstartEnabled, unsafeListen bool) (string, error) {
	cleanHost := strings.TrimSpace(host)
	if !quickstartEnabled {
		if cleanHost == "" {
			return fmt.Sprintf(":%d", port), nil
		}
		return net.JoinHostPort(cleanHost, fmt.Sprintf("%d", port)), nil
	}

	if cleanHost == "" {
		return net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)), nil
	}
	normalizedHost := strings.Trim(cleanHost, "[]")
	if isLoopbackHost(normalizedHost) {
		return net.JoinHostPort(normalizedHost, fmt.Sprintf("%d", port)), nil
	}
	if !unsafeListen {
		return "", fmt.Errorf("quickstart cannot bind to %s:%d: use --unsafe-listen to override", normalizedHost, port)
	}
	return net.JoinHostPort(normalizedHost, fmt.Sprintf("%d", port)), nil
}

// serveListenHost is --host when given, else serve.host of the config file
// (#575), else --host's default (every interface).
func serveListenHost(cmd *cobra.Command) string {
	if h := config.ServeHost(); h != "" && !cmd.Flags().Changed("host") {
		return h
	}
	return serveHost
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// gatewayCostEstimator prices a gateway request against the routed provider's
// entry in the pricing table, cache-aware (#196). Provider is the gateway
// provider name; when it isn't in the pricing table (e.g. an aliased endpoint),
// the estimate falls back to a flat default and pricing_known is false so the
// signed evidence records that the cost is an estimate, not a table figure.
func gatewayCostEstimator(pricingTable *pricing.PricingTable) gateway.CostEstimator {
	return gateway.PricingTableEstimator(pricingTable)
}

// validateServeModeFlags enforces mutual exclusivity between the quickstart
// facade and the full gateway. gatewayConfigExplicit should be true only when
// the user passed --gateway-config explicitly (detected via cobra's
// Flags().Changed), so the check does not depend on the default string value.
func validateServeModeFlags(proxyQuickstart, gatewayEnabled, gatewayConfigExplicit bool) error {
	if !proxyQuickstart {
		return nil
	}
	if gatewayEnabled || gatewayConfigExplicit {
		return fmt.Errorf("--proxy-quickstart cannot be combined with --gateway or --gateway-config")
	}
	return nil
}

// serveMCPOrigins returns the explicitly configured browser origins allowed
// to reach the MCP endpoints (TALON_MCP_ALLOWED_ORIGINS, comma-separated).
// Empty means loopback and same-origin only; "*" is never honoured.
func serveMCPOrigins() []string {
	raw := strings.TrimSpace(os.Getenv("TALON_MCP_ALLOWED_ORIGINS"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, o := range strings.Split(raw, ",") {
		if o = strings.TrimSpace(o); o != "" && o != "*" {
			out = append(out, o)
		}
	}
	return out
}

// errProxyConfigRemoved is the migration message for the removed
// --proxy-config flag (#431).
func errProxyConfigRemoved(flag string) error {
	return fmt.Errorf("%s was removed: the MCP proxy (/mcp/proxy) is folded into the governed POST /mcp (#431). "+
		"Declare the upstream MCP server under actions.sources and each tool under actions.definitions in the AI use case's agent.talon.yaml; "+
		"see docs/guides/mcp-governed-tools.md", flag)
}

// mcpPIIResolver resolves a use case's effective PII handling for governed
// MCP calls through the same path the LLM gateway uses: the organization
// baseline and the use case's override, merged monotonically (a use case
// can only tighten). The scanner is the use case's policy-aware one.
func mcpPIIResolver(holder *agentcatalog.RuntimeHolder, org gateway.OrganizationPolicy) mcp.PIIResolver {
	return func(id requestctx.AgentIdentity) mcp.UseCasePII {
		snap := holder.Current()
		override, _ := runtimeAgentOverride(snap, id.TenantID, id.AgentID)
		eff := gateway.ResolveEffectivePolicy(org, gateway.ProviderConfig{}, override)
		out := mcp.UseCasePII{Request: eff.PIIAction, Response: eff.ResponsePIIAction}
		if ra, ok := snap.Get(id.AgentID); ok {
			out.Classifier = ra.Classifier
		}
		return out
	}
}

// sweepSessionRetention is one tick of talon serve's daily session retention
// sweep, separate from the ticker so it runs under a test clock. For each use
// case in the catalog it deletes the sessions rows (and their
// session_stage_counts) whose updated_at is older than now minus that use
// case's audit.retention_days; a use case without a positive value is
// skipped. Rows of (tenant, agent) pairs no longer in the catalog age out
// under orphanRetentionDays. Evidence is never touched.
func sweepSessionRetention(ctx context.Context, store *talonsession.Store, agents []*agentcatalog.RuntimeAgent, orphanRetentionDays int, now time.Time) {
	inCatalog := make(map[string]bool, len(agents))
	for _, ra := range agents {
		tenant := normalizedTenant(ra.TenantID)
		inCatalog[tenant+":"+ra.Name] = true
		if ra.Policy == nil || ra.Policy.Audit == nil || ra.Policy.Audit.RetentionDays <= 0 {
			continue
		}
		cutoff := now.Add(-time.Duration(ra.Policy.Audit.RetentionDays) * 24 * time.Hour)
		if n, err := store.PurgeOlderThanForAgent(ctx, tenant, ra.Name, cutoff); err != nil {
			log.Warn().Err(err).Str("agent_id", ra.Name).Msg("session_retention_sweep_failed")
		} else if n > 0 {
			log.Info().Int64("purged", n).Str("agent_id", ra.Name).Int("retention_days", ra.Policy.Audit.RetentionDays).Msg("session_retention_sweep")
		}
	}
	// Orphaned rows age out under a FIXED org-level floor,
	// independent of the live fleet (#269 review).
	pairs, err := store.DistinctAgents(ctx)
	if err != nil {
		log.Warn().Err(err).Msg("session_orphan_sweep_list_failed")
		return
	}
	cutoff := now.Add(-time.Duration(orphanRetentionDays) * 24 * time.Hour)
	for _, pair := range pairs {
		if inCatalog[pair[0]+":"+pair[1]] {
			continue
		}
		if n, err := store.PurgeOlderThanForAgent(ctx, pair[0], pair[1], cutoff); err != nil {
			log.Warn().Err(err).Str("agent_id", pair[1]).Msg("session_orphan_purge_failed")
		} else if n > 0 {
			log.Info().Int64("purged", n).Str("tenant_id", pair[0]).Str("agent_id", pair[1]).Int("orphan_retention_days", orphanRetentionDays).Msg("session_orphan_retention_sweep")
		}
	}
}
