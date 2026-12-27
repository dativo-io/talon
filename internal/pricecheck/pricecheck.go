// Package pricecheck finds the models an installation's configuration names and
// its price list has no price for (#760). `talon serve`, `talon validate`,
// `talon doctor` and the Operations Console report what Check returns, so they
// name the same models for the same reasons.
//
// It reads configuration only. Where no rule lists the allowed models, an
// application may ask for any, and nothing can be said in advance: those
// providers are in Report.Open, and refused requests are in the evidence.
package pricecheck

import (
	"fmt"
	"sort"
	"strings"

	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricing"
)

// Route is how a configured model is called.
type Route string

const (
	// RouteGateway: applications, through the LLM gateway.
	RouteGateway Route = "gateway"
	// RouteNative: talon run, plans and triggers, through model_routing.
	RouteNative Route = "native"
)

// UseCase is one AI use case and the file that configures it.
type UseCase struct {
	Name   string
	Path   string
	Policy *policy.Policy
}

// UseCases adapts scanned agent files.
func UseCases(agents []agentcatalog.CatalogAgent) []UseCase {
	out := make([]UseCase, 0, len(agents))
	for i := range agents {
		out = append(out, UseCase{Name: agents[i].Name, Path: agents[i].Path, Policy: agents[i].Policy})
	}
	return out
}

// Input is the configuration to check.
type Input struct {
	Prices *pricing.PricingTable
	// File is where this installation's price file is, or would be.
	File string
	// Gateway is nil when no gateway is configured.
	Gateway  *gateway.GatewayConfig
	UseCases []UseCase
	// Native reports which types of provider native runs may use
	// (config.Config.UsesProvider). Nil stands for an installation without
	// llm.providers.
	Native func(providerType string) bool
}

// Remedy is what gives model a price at a provider of this configuration.
func (in *Input) Remedy(provider, model string) pricing.Remedy {
	var baseURL string
	if in.Gateway != nil {
		baseURL = in.Gateway.Providers[provider].BaseURL
	}
	return in.Prices.RemedyAt(provider, baseURL, model)
}

// Blocks reports whether a rule keeps the named use case from calling model at
// provider: what a rule blocks needs no price. A provider that the gateway
// configuration does not have is not known to be blocked.
func (in *Input) Blocks(useCase, provider, model string) bool {
	if in.Gateway == nil || !in.Gateway.Providers[provider].Enabled {
		return false
	}
	var override *gateway.PolicyOverride
	for i := range in.UseCases {
		if uc := &in.UseCases[i]; uc.Name == useCase && uc.Policy != nil {
			override = agentbridge.LoadedAgentFromPolicy(uc.Policy, uc.Path).Override
		}
	}
	eff := gateway.ResolveEffectivePolicy(in.Gateway.OrganizationPolicy, in.Gateway.Providers[provider], override)
	return !eff.ProviderAllowed(provider) || !eff.PermitsModel(model)
}

// Missing is one configured model without a price, or a provider without any.
type Missing struct {
	// Model is "" when no model of the provider has a price: the price list
	// has no entry for it, or one that states no prices.
	Model string `json:"model"`
	// Providers are those that would receive the request and have no price for
	// the model.
	Providers []string `json:"providers"`
	Route     Route    `json:"route"`
	// ConfiguredIn names every setting the model comes from.
	ConfiguredIn []string `json:"configured_in"`
	// UseCases are the use cases that may call it. Empty: none is registered
	// that does, and the company or provider rules alone name it.
	UseCases []string `json:"use_cases,omitempty"`
	// Remedies say, per provider, what gives the model a price there.
	Remedies []pricing.Remedy `json:"-"`
}

// Report is the result of one check.
type Report struct {
	File    string             `json:"file"`
	Prices  pricing.Provenance `json:"prices"`
	Missing []Missing          `json:"missing"`
	// Problems are the entries of the price file that do not state their prices.
	Problems []pricing.Problem `json:"problems"`
	// Checked is how many configured models were looked up.
	Checked int `json:"checked"`
	// Open are the enabled gateway providers for which no company or provider
	// rule lists the allowed models.
	Open []OpenProvider `json:"open,omitempty"`
}

// OpenProvider is a provider an application may ask for any model of, and how
// many of its models have a price.
type OpenProvider struct {
	Provider string `json:"provider"`
	Priced   int    `json:"priced"`
}

// Clean reports that every configured model has a price and every entry of the
// price file states one.
func (r *Report) Clean() bool { return len(r.Missing) == 0 && len(r.Problems) == 0 }

// Check looks up every model the configuration names.
func Check(in Input) *Report {
	if in.Native == nil {
		in.Native = (*config.Config)(nil).UsesProvider
	}
	c := checker{in: in, found: map[string]*Missing{}, checked: map[string]bool{}}
	if in.Gateway != nil {
		for name := range in.Gateway.Providers {
			if in.Gateway.Providers[name].Enabled {
				c.providers = append(c.providers, name)
			}
		}
		sort.Strings(c.providers)
		// The company and provider rules, which a use case registered later
		// inherits, then each use case under its own effective policy.
		c.gatewayModels(nil)
		for i := range in.UseCases {
			c.gatewayModels(&in.UseCases[i])
		}
	}
	for i := range in.UseCases {
		c.nativeModels(&in.UseCases[i])
	}
	r := &Report{File: in.File, Prices: in.Prices.Provenance(), Missing: []Missing{}, Problems: in.Prices.Problems(), Checked: len(c.checked), Open: c.open}
	for _, m := range c.found {
		sort.Strings(m.Providers)
		r.Missing = append(r.Missing, *m)
	}
	sort.Slice(r.Missing, func(i, j int) bool {
		a, b := r.Missing[i], r.Missing[j]
		switch {
		case a.Route != b.Route:
			return a.Route < b.Route
		case a.Model != b.Model:
			return a.Model < b.Model
		}
		return a.Providers[0] < b.Providers[0]
	})
	return r
}

type checker struct {
	in        Input
	providers []string // enabled gateway providers, sorted
	open      []OpenProvider
	found     map[string]*Missing // by route and model
	checked   map[string]bool
}

func (c *checker) priced(provider, model string) bool {
	_, known, _ := c.in.Prices.Rates(provider, model)
	return known
}

// noPrices reports a provider none of whose models has a price, and which the
// list does not declare free either.
func (c *checker) noPrices(provider string) bool {
	return c.in.Prices.ModelCount(provider) == 0 && !c.priced(provider, "")
}

// gatewayModels checks the models uc may call through the gateway, under the
// policy the gateway enforces for it: a model another rule blocks is not
// configured. uc nil is the company's and the providers' rules alone.
func (c *checker) gatewayModels(uc *UseCase) {
	var override *gateway.PolicyOverride
	if uc != nil {
		if uc.Policy == nil {
			return
		}
		override = agentbridge.LoadedAgentFromPolicy(uc.Policy, uc.Path).Override
	}
	offers, open := c.offeredModels(uc, override)
	served := map[string][]string{} // provider → models it is expected to serve
	for _, model := range sortedKeys(offers) {
		c.checked[string(RouteGateway)+"|"+model] = true
		missing := c.unpriced(model, offers[model])
		if len(missing) > 0 {
			c.add(RouteGateway, model, missing, c.gatewaySources(uc, override, model, missing), uc)
		}
		for _, p := range offers[model] {
			if c.priced(p, model) || contains(missing, p) {
				served[p] = append(served[p], model)
			}
		}
	}
	for _, name := range c.providers {
		if open[name] || len(served[name]) > 0 {
			c.fallbackModels(uc, override, name, served[name])
		}
	}
}

// offeredModels returns, for each model uc may ask for, the providers that
// would receive it (offers), and the providers that take any model (open). A
// provider without any price is reported here and in neither: every request to
// it is refused, which is one finding and not one per model.
func (c *checker) offeredModels(uc *UseCase, override *gateway.PolicyOverride) (offers map[string][]string, open map[string]bool) {
	offers, open = map[string][]string{}, map[string]bool{}
	for _, name := range c.providers {
		eff := gateway.ResolveEffectivePolicy(c.in.Gateway.OrganizationPolicy, c.in.Gateway.Providers[name], override)
		if !eff.ProviderAllowed(name) {
			continue
		}
		models, unrestricted := eff.PermittedModels()
		if c.noPrices(name) {
			if unrestricted || len(models) > 0 {
				c.add(RouteGateway, "", []string{name}, []string{"gateway.providers." + name}, uc)
			}
			continue
		}
		open[name] = unrestricted
		if unrestricted && uc == nil {
			c.open = append(c.open, OpenProvider{Provider: name, Priced: c.in.Prices.ModelCount(name)})
		}
		for _, m := range models {
			if m != "" { // an empty entry of a list names no model
				offers[m] = append(offers[m], name)
			}
		}
	}
	return offers, open
}

// unpriced returns the providers that need a price for model and have none. A
// model the company or a use case lists is fine when one of its providers has a
// price: the others do not offer it. A provider whose own list names the model
// is expected to serve it.
func (c *checker) unpriced(model string, providers []string) []string {
	var missing, named []string
	for _, p := range providers {
		if c.priced(p, model) {
			continue
		}
		missing = append(missing, p)
		if contains(c.in.Gateway.Providers[p].AllowedModels, model) {
			named = append(named, p)
		}
	}
	if len(missing) < len(providers) {
		return named
	}
	// None has a price: name the provider the model's own name points to, when
	// it is one of them, instead of every provider.
	p, err := llm.ProviderFor(model, false, func(p string) bool { return contains(missing, p) })
	if err == nil && len(named) == 0 && contains(missing, p) {
		return []string{p}
	}
	return missing
}

// fallbackModels checks the targets of provider's fallback chain. A target
// without a model of its own receives the model of the request: one of
// requested, the models provider serves.
func (c *checker) fallbackModels(uc *UseCase, override *gateway.PolicyOverride, provider string, requested []string) {
	for _, t := range c.in.Gateway.Providers[provider].Fallback {
		target, ok := c.in.Gateway.Providers[t.Provider]
		if !ok || !target.Enabled {
			continue
		}
		eff := gateway.ResolveEffectivePolicy(c.in.Gateway.OrganizationPolicy, target, override)
		if !eff.ProviderAllowed(t.Provider) || c.noPrices(t.Provider) {
			continue // not reachable, or reported as a provider
		}
		models := requested
		if t.Model != "" {
			models = []string{t.Model}
		}
		for _, m := range models {
			if !eff.PermitsModel(m) {
				continue
			}
			c.checked[string(RouteGateway)+"|"+m] = true
			if !c.priced(t.Provider, m) {
				c.add(RouteGateway, m, []string{t.Provider}, []string{"gateway.providers." + provider + ".fallback"}, uc)
			}
		}
	}
}

// gatewaySources names the settings that list model.
func (c *checker) gatewaySources(uc *UseCase, override *gateway.PolicyOverride, model string, providers []string) []string {
	var out []string
	for _, p := range providers {
		if contains(c.in.Gateway.Providers[p].AllowedModels, model) {
			out = append(out, "gateway.providers."+p+".allowed_models")
		}
	}
	if contains(c.in.Gateway.OrganizationPolicy.Constraints.AllowedModels, model) {
		out = append(out, "gateway.organization_policy.constraints.allowed_models")
	}
	if override != nil && contains(override.AllowedModels, model) {
		out = append(out, uc.Path+" policies.models.allowed")
	}
	return out
}

// nativeModels checks the models talon run may call for uc: its routing tiers
// and the model it falls back to when a budget runs low.
func (c *checker) nativeModels(uc *UseCase) {
	if uc.Policy == nil {
		return
	}
	check := func(model, field string, bedrockOnly bool) {
		model = strings.TrimSpace(model)
		if model == "" {
			return
		}
		provider, err := llm.ProviderFor(model, bedrockOnly, c.in.Native)
		if err != nil {
			return // the router refuses it before any price matters
		}
		c.checked[string(RouteNative)+"|"+model] = true
		if !c.priced(provider, model) {
			c.add(RouteNative, model, []string{provider}, []string{uc.Path + " policies." + field}, uc)
		}
	}
	if r := uc.Policy.Policies.ModelRouting; r != nil {
		for i, tier := range []*policy.TierConfig{r.Tier0, r.Tier1, r.Tier2} {
			if tier == nil {
				continue
			}
			field := fmt.Sprintf("model_routing.tier_%d", i)
			check(tier.Primary, field+".primary", tier.BedrockOnly)
			check(tier.Fallback, field+".fallback", tier.BedrockOnly)
			for _, m := range tier.FallbackChain {
				check(m, field+".fallback_chain", tier.BedrockOnly)
			}
		}
	}
	if model := c.budgetFallback(uc.Policy); model != "" {
		check(model, "cost_limits.degradation.fallback_model", false)
	}
}

// budgetFallback is the model a native run falls back to when its daily budget
// runs low, and "" when the router never does (llm.Router.GracefulRoute):
// without a daily budget, without a tier to route, or when every tier takes
// Bedrock models only and this is not one.
func (c *checker) budgetFallback(pol *policy.Policy) string {
	limits, routing := pol.Policies.CostLimits, pol.Policies.ModelRouting
	if limits == nil || limits.Daily <= 0 || limits.Degradation == nil || !limits.Degradation.Enabled || routing == nil {
		return ""
	}
	model := strings.TrimSpace(limits.Degradation.FallbackModel)
	provider, _ := llm.ProviderFor(model, false, c.in.Native)
	for _, tier := range []*policy.TierConfig{routing.Tier0, routing.Tier1, routing.Tier2} {
		if tier != nil && (!tier.BedrockOnly || provider == "bedrock") {
			return model
		}
	}
	return ""
}

func (c *checker) add(route Route, model string, providers, sources []string, uc *UseCase) {
	key := string(route) + "|" + model
	if model == "" {
		key += "|" + providers[0]
	}
	m := c.found[key]
	if m == nil {
		m = &Missing{Model: model, Route: route}
		c.found[key] = m
	}
	for _, p := range providers {
		if !contains(m.Providers, p) {
			m.Providers = append(m.Providers, p)
			m.Remedies = append(m.Remedies, c.in.Remedy(p, model))
		}
	}
	for _, s := range sources {
		m.ConfiguredIn = appendNew(m.ConfiguredIn, s)
	}
	if uc != nil {
		m.UseCases = appendNew(m.UseCases, uc.Name)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func appendNew(list []string, s string) []string {
	if contains(list, s) {
		return list
	}
	return append(list, s)
}

func sortedKeys(m map[string][]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
