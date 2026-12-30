package agentcatalog

import (
	"context"
	"errors"
	"fmt"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/scanner"
)

// BundleDeps is the SHARED process infrastructure a runtime bundle is
// compiled over: the operator config (scanner engine selection, sovereignty)
// and the provider clients (operator-level credentials, one client per
// provider, shared by every agent's router). Everything per-agent lives in
// the bundle itself.
type BundleDeps struct {
	Config    *config.Config
	Providers map[string]llm.Provider
	// Sources discovers the trusted MCP action sources of an agent so its
	// action catalog can be compiled INTO the generation (#427). This is
	// the one action-catalog build seam of runtime composition. Explicit
	// catalogs compile with or without it; an agent that configures MCP
	// sources fails closed when it is nil.
	Sources SourceDiscoverer
	// CompanyPolicy is the operator-owned company action policy (#425)
	// loaded ONCE at process start from the gateway config; every bundle's
	// effective action policy is compiled over it, and reloads keep this
	// frozen snapshot — a changed company policy activates at restart. nil =
	// no company action policy configured.
	CompanyPolicy *action.CompanyActionPolicy
}

// SourceDiscoverer produces the credential-free snapshots of every trusted
// source an agent configures (all-or-nothing). internal/action/mcpsource
// is the implementation; tests use fakes.
type SourceDiscoverer interface {
	DiscoverSources(ctx context.Context, tenantID, agentID string, cfg *policy.ActionsConfig) (map[string]*action.SourceSnapshot, error)
}

// BuildBundle compiles one agent's runtime bundle (#267): the OPA engine
// (the expensive Rego compile — done once per agent per generation, never
// per run), the policy-aware PII scanner (including semantic enrichment when
// the policy enables it; external engines derive their entity set from THIS
// agent's policy), and the router (this agent's routing rules + cost limits
// over the shared provider clients). A native run captures one bundle at
// entry and uses it through completion, so agent A's config can never
// execute under agent B's engine, scanner, or routing.
//
// Note for external scanner engines: each bundle build runs the engine's
// startup health probe, so a fleet of N agents probes N times at
// startup/reload — the price of per-agent entity derivation.
func BuildBundle(ctx context.Context, ca CatalogAgent, deps BundleDeps) (*RuntimeAgent, error) {
	engine, err := policy.NewEngine(ctx, ca.Policy)
	if err != nil {
		return nil, fmt.Errorf("agent %q (%s): compiling policy engine: %w", ca.Name, ca.Path, err)
	}
	var cls classifier.Facade
	cls, err = scanner.Build(ctx, deps.Config, ca.Policy, engine)
	if err != nil {
		return nil, fmt.Errorf("agent %q (%s): building PII scanner: %w", ca.Name, ca.Path, err)
	}
	router := llm.NewRouter(ca.Policy.Policies.ModelRouting, deps.Providers, ca.Policy.Policies.CostLimits)
	destinations, err := Destinations(ca.Policy, ca.Path)
	if err != nil {
		return nil, err
	}
	ra := &RuntimeAgent{
		CatalogAgent: ca,
		Engine:       engine,
		Classifier:   cls,
		Router:       router,
		Destinations: destinations,
	}
	if deps.Config != nil {
		ra.SovereigntyMode = deps.Config.EffectiveSovereigntyMode()
	}
	if err := buildActionCatalog(ctx, ca, deps, ra); err != nil {
		return nil, err
	}
	return ra, nil
}

// Destinations is what the policies of one agent file say about where a model
// request may go (#432). It is read through the bridge and the resolution the
// gateway registry uses, so the gateway and a native run cannot read the same
// file two ways. An agent the gateway would reject is rejected here.
func Destinations(pol *policy.Policy, path string) (modelgov.Layer, error) {
	loaded := agentbridge.LoadedAgentFromPolicy(pol, path)
	layer, err := gateway.UseCaseDestinations(loaded.Override, fmt.Sprintf("agent %q (%s)", loaded.Name, path))
	if err != nil {
		return modelgov.Layer{}, err
	}
	return layer, nil
}

// ErrSourceDiscovererRequired: the agent binds actions to trusted MCP
// sources but this process has no source discoverer. The catalog is a
// property of the trusted configuration, so the generation fails closed —
// the explicit subset never activates on its own.
var ErrSourceDiscovererRequired = errors.New("agent configures actions.sources but this process has no MCP source discoverer (BundleDeps.Sources); the action catalog cannot be built")

// buildActionCatalog compiles the agent's trusted action catalog into the
// bundle. The catalog is a property of the agent's trusted configuration
// and of the generation, never of which infrastructure a process injected:
//
//	no actions declared                     → no catalog (nil)
//	explicit definitions only               → compiled ALWAYS, no discoverer needed
//	MCP sources configured, discoverer set  → every source discovered, complete catalog
//	MCP sources configured, no discoverer   → fail closed (ErrSourceDiscovererRequired)
//
// Any failure rejects the whole generation — a partial catalog never
// activates, and a reload keeps last-known-good.
func buildActionCatalog(ctx context.Context, ca CatalogAgent, deps BundleDeps, ra *RuntimeAgent) error {
	if ca.Policy == nil || ca.Policy.Actions == nil || len(ca.Policy.Actions.Definitions) == 0 {
		return nil
	}
	tenant := ca.TenantID
	if tenant == "" {
		tenant = "default"
	}
	var snapshots map[string]*action.SourceSnapshot
	if len(ca.Policy.Actions.Sources) > 0 {
		if deps.Sources == nil {
			return fmt.Errorf("agent %q (%s): %w", ca.Name, ca.Path, ErrSourceDiscovererRequired)
		}
		var err error
		snapshots, err = deps.Sources.DiscoverSources(ctx, tenant, ca.Name, ca.Policy.Actions)
		if err != nil {
			return fmt.Errorf("agent %q (%s): discovering action sources: %w", ca.Name, ca.Path, err)
		}
	}
	cat, err := action.CompileCatalog(ca.Policy.Actions, snapshots)
	if err != nil {
		return fmt.Errorf("agent %q (%s): action catalog: %w", ca.Name, ca.Path, err)
	}
	ap, err := action.CompileEffectiveActionPolicy(ca.Policy, deps.CompanyPolicy)
	if err != nil {
		return fmt.Errorf("agent %q (%s): effective action policy: %w", ca.Name, ca.Path, err)
	}
	// Argument rules are resolved against the trusted catalog (#205): a rule
	// whose argument is undeclared, optional or of another type is refused
	// at load, never evaluated loosely at request time.
	if err := ap.ValidateAgainstCatalog(cat); err != nil {
		return fmt.Errorf("agent %q (%s): effective action policy: %w", ca.Name, ca.Path, err)
	}
	ra.Actions, ra.Approvals = cat, ap
	return nil
}

// BuildRuntimeAgents compiles the whole scanned set, all-or-nothing: one
// agent whose bundle fails to compile rejects the generation (the same
// fail-closed contract as the scan itself — a partially compiled fleet never
// activates).
func BuildRuntimeAgents(ctx context.Context, scan *ScanResult, deps BundleDeps) ([]*RuntimeAgent, error) {
	agents := make([]*RuntimeAgent, 0, len(scan.Agents))
	for i := range scan.Agents {
		ra, err := BuildBundle(ctx, scan.Agents[i], deps)
		if err != nil {
			return nil, err
		}
		agents = append(agents, ra)
	}
	return agents, nil
}
