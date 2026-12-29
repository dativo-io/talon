package cmd

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/sovereignty"
)

// The destination decision (#432) is composed here, once for a process, from
// the installation: the compiled model policy, the company's layer of the
// gateway config and the provider entries native runs send to. serve gives the
// one instance to its runner and to its gateway; `talon run` and `talon plan`
// compose the same implementation from the same files. There is no loopback
// through HTTP and no second policy path.

// newModelGovernance composes the decision. gwCfg is the gateway config of
// the installation, nil when it has none: then no company layer applies and
// only the use case's own rules bind. source names the file for errors.
func newModelGovernance(ctx context.Context, cfg *config.Config, providers map[string]llm.Provider, gwCfg *gateway.GatewayConfig, source string) (*modelgov.Service, error) {
	engine, err := policy.NewGatewayEngine(ctx)
	if err != nil {
		return nil, fmt.Errorf("model governance: compiling the model policy: %w", err)
	}
	return newModelGovernanceOver(engine, cfg, providers, gwCfg, source)
}

// newModelGovernanceOver composes the decision over a compiled policy the
// caller already has.
func newModelGovernanceOver(engine modelgov.Engine, cfg *config.Config, providers map[string]llm.Provider, gwCfg *gateway.GatewayConfig, source string) (*modelgov.Service, error) {
	company := modelgov.Company{}
	if gwCfg != nil {
		company = gwCfg.CompanyDestinations(source)
	}
	company.Native = nativeDestinations(cfg, providers, gwCfg)
	return modelgov.New(engine, company)
}

// cliModelGovernance composes the decision for a command that runs a use case
// without serve. It reads the gateway config serve would read. A file that is
// present and invalid is an error, as it is for serve: a company policy that
// does not load is never taken for no company policy.
func cliModelGovernance(ctx context.Context, cfg *config.Config, providers map[string]llm.Provider) (*modelgov.Service, error) {
	offline, err := offlineServeContextFromGateway()
	if err != nil {
		return nil, err
	}
	return newModelGovernance(ctx, cfg, providers, offline.Gateway, offline.Path)
}

// nativeDestinations names the provider entry behind each provider type a
// native run can call. The router of a native run knows providers by type and
// has one entry for each (#762); policy rules name entries. An entry is the
// one of the same configured name in gateway.providers: the name is what
// binds the two sections, never the model, the vendor or the API family,
// which several entries can share. An entry only native runs have keeps its
// own name and the region its provider states.
func nativeDestinations(cfg *config.Config, providers map[string]llm.Provider, gwCfg *gateway.GatewayConfig) map[string]modelgov.Entry {
	out := map[string]modelgov.Entry{}
	mode := ""
	if cfg != nil {
		mode = cfg.EffectiveSovereigntyMode()
	}
	entries, named := nativeEntries(cfg)
	// The same choice as buildProviders: the first entry of a type that the
	// sovereignty mode admits; an excluded one only when the type has no other.
	chosen, excluded := map[string]nativeEntry{}, map[string]nativeEntry{}
	for _, e := range entries {
		region, _ := e.settings["region"].(string)
		pick := chosen
		if !sovereignty.AllowsProviderRegion(mode, e.providerType, region) {
			pick = excluded
		}
		if _, taken := pick[e.providerType]; !taken {
			pick[e.providerType] = e
		}
	}
	for t, e := range excluded {
		if _, ok := chosen[t]; !ok {
			chosen[t] = e
		}
	}
	for t, e := range chosen {
		out[t] = nativeDestination(e, named, providers[t], gwCfg)
	}
	return out
}

func nativeDestination(e nativeEntry, named bool, p llm.Provider, gwCfg *gateway.GatewayConfig) modelgov.Entry {
	entry := modelgov.Entry{Name: e.id, Region: modelgov.NormalizeRegion("")}
	if p != nil {
		entry.Region = modelgov.NormalizeRegion(p.Metadata().Jurisdiction)
	}
	if gwCfg == nil {
		return entry
	}
	gw, ok := gwCfg.Provider(e.id)
	if !ok {
		return entry
	}
	bound := gwCfg.DestinationEntry(e.id)
	native, _ := e.settings["base_url"].(string)
	if a, b := endpointHost(native), endpointHost(gw.BaseURL); a != "" && b != "" && a != b {
		section := "llm.providers." + e.id
		if !named {
			section = "the environment of native runs"
		}
		bound.Unresolved = fmt.Sprintf("%s sends %s requests to %s and gateway.providers.%s to %s; give the two destinations different names, or the same address", section, e.id, a, e.id, b)
	}
	return bound
}

// endpointHost is the host and port of an address, "" when it states none.
func endpointHost(address string) string {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// destinationChecker says, before any run, which data tiers of a use case no
// native run can be sent for (#432): the destination its routing names is
// refused by the sovereignty routing or by a destination rule of the company
// or the use case. It asks the selection a run makes (agent.Reach), with the
// decision and the provider entries a run of this installation has, so the
// check and the run cannot disagree. Nothing is sent and no key is read.
type destinationChecker struct {
	cfg       *config.Config
	providers map[string]llm.Provider
	models    *modelgov.Service
	company   string // the file with the company's rules, "" when it has none
}

// newDestinationChecker composes the check for the operator configuration cfg
// and the gateway config gw read from gwPath (nil: the installation has no
// company layer). It returns nil when cfg is nil: which providers a run may
// call is then unknown.
func newDestinationChecker(ctx context.Context, cfg *config.Config, gw *gateway.GatewayConfig, gwPath string) (*destinationChecker, error) {
	if cfg == nil {
		return nil, nil
	}
	c := &destinationChecker{cfg: cfg, providers: buildProviders(cfg)}
	if gw != nil {
		c.company = gwPath
	}
	var err error
	if c.models, err = newModelGovernance(ctx, cfg, c.providers, gw, gwPath); err != nil {
		return nil, err
	}
	return c, nil
}

var tierData = [3]string{
	"tier 0 data (nothing detected)",
	"tier 1 data (personal data, such as an email address)",
	"tier 2 data (confidential data, such as an IBAN)",
}

// problems lists the tiers of the use case in pol, read from path, that no
// native run is sent for, each with what to change.
func (c *destinationChecker) problems(ctx context.Context, pol *policy.Policy, path string) []nativeProblem {
	if c == nil || pol == nil || pol.Policies.ModelRouting == nil {
		return nil
	}
	layer, err := agentcatalog.Destinations(pol, path)
	if err != nil {
		return nil // the file's own validation names it
	}
	engine, err := policy.NewEngine(ctx, pol)
	if err != nil {
		return nil
	}
	mode := c.cfg.EffectiveSovereigntyMode()
	router := llm.NewRouter(pol.Policies.ModelRouting, c.providers, pol.Policies.CostLimits)
	reach, err := agent.Reach(ctx, router, engine, mode, c.models, layer)
	if err != nil {
		return nil
	}
	var problems []nativeProblem
	for _, r := range reach {
		if r.Refusal == "" {
			continue
		}
		routing := fmt.Sprintf("policies.model_routing.tier_%d", r.Tier)
		p := nativeProblem{What: fmt.Sprintf("talon run refuses every run with %s: %s", tierData[r.Tier], r.Refusal)}
		switch {
		case r.Routing && r.Tier == 2:
			p.Fix = fmt.Sprintf("Route %s to a model of a local provider such as ollama: with a sovereignty mode set (%s), confidential data goes to a local provider only", routing, mode)
		case r.Routing:
			p.Fix = fmt.Sprintf("Route %s to a provider the sovereignty mode %s allows", routing, mode)
		case r.Unresolved:
			p.What = fmt.Sprintf("talon run refuses every run with %s: %s/%s: %s", tierData[r.Tier], r.Provider, r.Model, r.Refusal)
			p.Fix = fmt.Sprintf("Give llm.providers.%s and gateway.providers.%s the same address, or name one of the two entries differently", r.Provider, r.Provider)
		default:
			p.What = fmt.Sprintf("talon run refuses every run with %s: %s/%s: %s", tierData[r.Tier], r.Provider, r.Model, r.Refusal)
			rules := "the use case's rules are policies.allowed_providers, policies.models and policies.egress in this file"
			if c.company != "" {
				rules = "the company's rules are gateway.organization_policy.constraints in " + c.company + ", " + rules
			}
			p.Fix = fmt.Sprintf("Route %s to a destination the rule allows, or change the rule: %s", routing, rules)
		}
		problems = append(problems, p)
	}
	return problems
}

// warn prints problems for the agent file source. It is advisory: a rule
// that keeps a tier from every destination can be what the operator wants.
func (c *destinationChecker) warn(ctx context.Context, w io.Writer, source string, pol *policy.Policy) {
	for _, p := range c.problems(ctx, pol, source) {
		fmt.Fprintf(w, "⚠ %s: %s\n    → %s\n", source, p.What, p.Fix)
	}
}
