package cmd

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/dativo-io/talon/internal/agent"
	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/modelgov"
	"github.com/dativo-io/talon/internal/policy"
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
// without serve, and says which file its company rules were read from. It
// reads the gateway config a serve without the gateway reads
// (gatewayConfigPath). A file that is present and invalid is an error, as it
// is for serve: a company policy that does not load is never taken for no
// company policy.
func cliModelGovernance(ctx context.Context, cfg *config.Config, providers map[string]llm.Provider) (*modelgov.Service, companyFile, error) {
	offline, err := offlineServeContextFromGateway()
	if err != nil {
		return nil, companyFile{}, err
	}
	company := companyFile{Path: offline.Path, Found: offline.Gateway != nil}
	if !company.Found {
		company.Path = gatewayConfigPath("")
	}
	models, err := newModelGovernance(ctx, cfg, providers, offline.Gateway, offline.Path)
	return models, company, err
}

// nativeDestinations names the provider entry behind each provider type a
// native run can call. The router of a native run knows providers by type and
// has one entry for each (#762); policy rules name entries. An entry is the
// one of the same configured name in gateway.providers: the name is what
// binds the two sections, never the model, the vendor or the API family,
// which several entries can share. An entry only native runs have keeps its
// own name and the region its own settings establish (nativeRegion).
func nativeDestinations(cfg *config.Config, providers map[string]llm.Provider, gwCfg *gateway.GatewayConfig) map[string]modelgov.Entry {
	out := map[string]modelgov.Entry{}
	// The entry buildProviders built the provider of, from the one choice.
	choices, named, _ := nativeChoices(cfg)
	for _, c := range choices {
		if c.chosen {
			out[c.providerType] = nativeDestination(c.nativeEntry, named, providers[c.providerType], gwCfg)
		}
	}
	return out
}

// nativeDestination is the entry of a native run as rules name it. The entry
// states the region its own settings establish (nativeRegion). A gateway
// entry of the same name adds its model lists, which bind by the name, and
// its region when the native run demonstrably sends to that entry's address:
// the region there is the operator's statement about one address, and a
// native run that sends elsewhere must not carry it. When the two addresses
// differ, or the native
// one cannot be established, the configuration does not show which
// destination a rule about that name means: the entry is unresolved, and the
// decision refuses it as soon as a rule tells destinations apart.
func nativeDestination(e nativeEntry, named bool, p llm.Provider, gwCfg *gateway.GatewayConfig) modelgov.Entry {
	entry := modelgov.Entry{Name: e.id, Region: modelgov.NormalizeRegion("")}
	if p != nil {
		entry.Region = nativeRegion(e.providerType, p)
	}
	if gwCfg == nil {
		return entry
	}
	gw, ok := gwCfg.Provider(e.id)
	if !ok {
		return entry
	}
	bound := gwCfg.DestinationEntry(e.id)
	entry.AllowedModels, entry.BlockedModels = bound.AllowedModels, bound.BlockedModels
	section := "llm.providers." + e.id
	if !named {
		section = "the environment of native runs"
	}
	native := nativeEndpoint(p)
	switch {
	case native == "":
		entry.Unresolved = fmt.Sprintf("Talon cannot tell which address %s sends %s requests to, and gateway.providers.%s is %s; give the two destinations different names", section, e.id, e.id, shownAddress(gw.BaseURL))
	case !addressUnder(native, gw.BaseURL):
		entry.Unresolved = fmt.Sprintf("%s sends %s requests to %s and gateway.providers.%s to %s; give the two destinations different names, or the same address", section, e.id, shownAddress(native), e.id, shownAddress(gw.BaseURL))
	default:
		entry.Region = bound.Region
	}
	return entry
}

// nativeRegion is where the provider of a native entry processes requests, as
// far as the entry's own settings establish it. The jurisdiction a provider
// type registers is that of the vendor's own service (OpenAI, Anthropic,
// Mistral, Cohere, Qwen) and holds only at that service's address: the same
// type at another base_url is a proxy, a regional endpoint or somebody else's
// deployment, and where that processes data nothing here says (#432 review).
// Its region is unknown, which satisfies no region rule, unless a gateway
// entry of its name and address states one (nativeDestination). A local
// provider is local wherever it listens. A provider whose settings give its
// region or jurisdiction (Azure OpenAI, Vertex AI, Amazon Bedrock, an
// OpenAI-compatible endpoint) has no vendor address and keeps what they say.
func nativeRegion(providerType string, p llm.Provider) string {
	region := modelgov.NormalizeRegion(p.Metadata().Jurisdiction)
	vendor := llm.VendorEndpoint(providerType)
	if vendor == "" || region == "LOCAL" || addressUnder(nativeEndpoint(p), vendor) {
		return region
	}
	return modelgov.NormalizeRegion("")
}

// nativeEndpoint is the address the provider of a native run sends to, as the
// provider itself builds it: its default, the address a resource name stands
// for, the path of a project or workspace. "" for a provider that cannot say.
func nativeEndpoint(p llm.Provider) string {
	if a, ok := p.(llm.AddressedProvider); ok {
		return a.Endpoint()
	}
	return ""
}

// addressUnder reports whether address lies under base: the same scheme, host
// and port, and a path that begins with every segment of base's. Two
// workspaces of one host are two destinations.
func addressUnder(address, base string) bool {
	a, errA := url.Parse(strings.TrimSpace(address))
	b, errB := url.Parse(strings.TrimSpace(base))
	if errA != nil || errB != nil || a.Host == "" || b.Host == "" {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) || hostAndPort(a) != hostAndPort(b) {
		return false
	}
	path, prefix := strings.Trim(a.EscapedPath(), "/"), strings.Trim(b.EscapedPath(), "/")
	return prefix == "" || path == prefix || strings.HasPrefix(path, prefix+"/")
}

// hostAndPort is the host of u with the port its scheme implies when it
// states none.
func hostAndPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port
}

// shownAddress is an address as a message may state it: scheme, host and
// path, never credentials or a query.
func shownAddress(address string) string {
	u, err := url.Parse(strings.TrimSpace(address))
	if err != nil || u.Host == "" {
		return "an address Talon cannot read"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/")}).String()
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
		if r.Refusal != "" {
			problems = append(problems, c.problem(r, mode))
		}
	}
	return problems
}

// problem words one tier no native run is sent for, and what to change.
func (c *destinationChecker) problem(r agent.TierReach, mode string) nativeProblem {
	routing := fmt.Sprintf("policies.model_routing.tier_%d", r.Tier)
	p := nativeProblem{What: fmt.Sprintf("talon run refuses every run with %s: %s", tierData[r.Tier], r.Refusal)}
	// inFile names the settings of both layers: the company's when its file
	// was read, then the use case's, which are in the file being checked.
	inFile := func(company, useCase string) string {
		if c.company == "" {
			return useCase
		}
		return company + " in " + c.company + ", " + useCase
	}
	switch {
	case r.Routing && r.Tier == 2:
		p.Fix = fmt.Sprintf("Route %s to a model of a local provider such as ollama: with a sovereignty mode set (%s), confidential data goes to a local provider only", routing, mode)
	case r.Routing:
		p.Fix = fmt.Sprintf("Route %s to a provider the sovereignty mode %s allows", routing, mode)
	case r.Unresolved:
		p.What = fmt.Sprintf("talon run refuses every run with %s: %s/%s: %s", tierData[r.Tier], r.Provider, r.Model, r.Refusal)
		p.Fix = fmt.Sprintf("Give llm.providers.%s and gateway.providers.%s the same address, or name one of the two entries differently", r.Provider, r.Provider)
	case strings.HasPrefix(r.Refusal, modelgov.EgressReasonRetention+":"):
		// No other route helps: the limit is put to what an entry of
		// gateway.providers declares, and the provider of a native run
		// declares nothing, also when a gateway entry has its name and
		// address (the two may use different accounts of the provider).
		p.What = fmt.Sprintf("talon run refuses every run with %s: %s/%s: %s", tierData[r.Tier], r.Provider, r.Model, r.Refusal)
		p.Fix = "A retention limit refuses every native run (talon run, the run API, triggers), whatever the model: only an entry of gateway.providers can declare provider_retention_days. Send this use case's model requests through the gateway, or remove the limit: " +
			inFile("the company's limit is gateway.organization_policy.constraints.egress.max_provider_retention_days", "the use case's limit is policies.egress.max_provider_retention_days in this file")
	case r.TierCap:
		// The cap refuses the data, whatever the destination: another
		// route does not help.
		p.Fix = "No destination takes data above max_data_tier. Raise or remove the cap if such runs are meant to be sent: " +
			inFile("the company's cap is gateway.organization_policy.constraints.max_data_tier", "the use case's cap is policies.data_classification.max_data_tier in this file")
	default:
		p.What = fmt.Sprintf("talon run refuses every run with %s: %s/%s: %s", tierData[r.Tier], r.Provider, r.Model, r.Refusal)
		p.Fix = fmt.Sprintf("Route %s to a destination the rule allows, or change the rule: %s", routing,
			inFile("the company's rules are gateway.organization_policy.constraints", "the use case's rules are policies.allowed_providers, policies.models and policies.egress in this file"))
	}
	return p
}

// warnRetention says when the retention limit in force for the use case in
// pol leaves it no provider entry of the gateway (#766): each of its gateway
// requests would be refused. It reads the configuration only.
func warnRetention(w io.Writer, source string, gw *gateway.GatewayConfig, gwPath string, pol *policy.Policy) {
	if gw == nil || pol == nil {
		return
	}
	reach := gw.RetentionReach(agentbridge.LoadedAgentFromPolicy(pol, source).Override)
	if reach.Blocked() {
		fmt.Fprintf(w, "⚠ %s: %s\n    → %s\n", source, reach.Problem(), reach.Fix(gwPath))
	}
}

// warn prints problems for the agent file source. It is advisory: a rule
// that keeps a tier from every destination can be what the operator wants.
func (c *destinationChecker) warn(ctx context.Context, w io.Writer, source string, pol *policy.Policy) {
	for _, p := range c.problems(ctx, pol, source) {
		fmt.Fprintf(w, "⚠ %s: %s\n    → %s\n", source, p.What, p.Fix)
	}
}
