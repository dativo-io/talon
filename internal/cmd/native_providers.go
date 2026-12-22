package cmd

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
)

// nativeProviderTypes are the providers buildProviders can build: the ones a
// native run can call.
var nativeProviderTypes = []string{"openai", "anthropic", "ollama", "bedrock"}

// namedProviders returns the provider types llm.providers enables, sorted, and
// whether the section names any provider. When it does, a native run may use
// no other one (#762): the router finds a provider by the model's name, so the
// gpt- models of an Azure installation would go to OpenAI.
func namedProviders(cfg *config.Config) (enabled []string, named bool) {
	if cfg == nil || cfg.LLM == nil || len(cfg.LLM.Providers) == 0 {
		return nil, false
	}
	for id := range cfg.LLM.Providers {
		p := cfg.LLM.Providers[id]
		if !p.Enabled {
			continue
		}
		if p.Type == "" {
			p.Type = id
		}
		enabled = append(enabled, p.Type)
	}
	slices.Sort(enabled)
	return slices.Compact(enabled), true
}

// nativeProviderAllowed reports whether a native run may call providerType.
func nativeProviderAllowed(cfg *config.Config, providerType string) bool {
	enabled, named := namedProviders(cfg)
	if !named || slices.Contains(enabled, providerType) {
		return true
	}
	// OPENAI_BASE_URL is how a native run reaches an OpenAI-compatible endpoint.
	return providerType == "openai" && slices.Contains(enabled, "generic-openai") && os.Getenv("OPENAI_BASE_URL") != ""
}

// nativeModel is a model of an agent file and the provider the router takes
// for it, "" when it knows none.
type nativeModel struct {
	Model, Provider string
}

// nativeModels lists the models pol can send a native run to, in file order.
func nativeModels(pol *policy.Policy) (models []nativeModel) {
	add := func(model string, bedrockOnly bool) {
		m := nativeModel{Model: strings.TrimSpace(model)}
		if m.Model == "" {
			return
		}
		if p, err := llm.InferProvider(m.Model); err == nil {
			m.Provider = p
			if bedrockOnly {
				m.Provider = "bedrock"
			}
		}
		if !slices.Contains(models, m) {
			models = append(models, m)
		}
	}
	if r := pol.Policies.ModelRouting; r != nil {
		for _, tier := range []*policy.TierConfig{r.Tier0, r.Tier1, r.Tier2} {
			if tier == nil {
				continue
			}
			for _, m := range append([]string{tier.Primary, tier.Fallback}, tier.FallbackChain...) {
				add(m, tier.BedrockOnly)
			}
		}
	}
	if c := pol.Policies.CostLimits; c != nil && c.Degradation != nil && c.Degradation.Enabled {
		add(c.Degradation.FallbackModel, false)
	}
	return models
}

// nativeModelProblem is a group of models a native run refuses for one reason.
type nativeModelProblem struct {
	What, Fix string
}

// nativeModelProblems says which models of pol a native run refuses because of
// llm.providers. It is empty when the section names no provider.
func nativeModelProblems(cfg *config.Config, pol *policy.Policy) []nativeModelProblem {
	enabled, named := namedProviders(cfg)
	if !named {
		return nil
	}
	refused := map[string][]string{}
	var order []string
	for _, m := range nativeModels(pol) {
		if m.Provider != "" && nativeProviderAllowed(cfg, m.Provider) {
			continue
		}
		if refused[m.Provider] == nil {
			order = append(order, m.Provider)
		}
		refused[m.Provider] = append(refused[m.Provider], m.Model)
	}
	gatewayOnly := slices.DeleteFunc(enabled, func(p string) bool { return slices.Contains(nativeProviderTypes, p) })

	problems := make([]nativeModelProblem, 0, len(order))
	for _, p := range order {
		list := strings.Join(refused[p], ", ")
		var problem nativeModelProblem
		if p == "" {
			problem.What = fmt.Sprintf("talon run refuses %s: it knows no provider for a model of this name", list)
			problem.Fix = "use a model of openai, anthropic, ollama or bedrock"
		} else {
			belongs := "it belongs"
			if len(refused[p]) > 1 {
				belongs = "they belong"
			}
			problem.What = fmt.Sprintf("talon run refuses %s: by name %s to %s, and llm.providers in talon.config.yaml does not enable it", list, belongs, p)
			problem.Fix = fmt.Sprintf("enable %s under llm.providers", p)
		}
		switch {
		case len(gatewayOnly) > 0:
			if slices.ContainsFunc(gatewayOnly, gatewayCanCall) {
				problem.Fix = "send its requests through the LLM gateway, or " + problem.Fix
			}
			problem.Fix = fmt.Sprintf("talon run cannot call %s yet: %s", strings.Join(gatewayOnly, ", "), problem.Fix)
		default:
			problem.Fix = strings.ToUpper(problem.Fix[:1]) + problem.Fix[1:]
			if p != "" {
				problem.Fix += ", or change the model"
			}
		}
		problems = append(problems, problem)
	}
	return problems
}

// warnNativeModels prints nativeModelProblems for the agent file source. It is
// advisory: the router refuses such a model, and only when a run asks for it.
func warnNativeModels(w io.Writer, source string, cfg *config.Config, pol *policy.Policy) {
	for _, p := range nativeModelProblems(cfg, pol) {
		fmt.Fprintf(w, "⚠ %s: %s\n    → %s\n", source, p.What, p.Fix)
	}
}

// logNativeModels is warnNativeModels for talon serve, whose native API runs
// agents too. A nil scan logs nothing.
func logNativeModels(cfg *config.Config, scans ...*agentcatalog.ScanResult) {
	for _, scan := range scans {
		if scan == nil {
			continue
		}
		for i := range scan.Agents {
			a := &scan.Agents[i]
			for _, p := range nativeModelProblems(cfg, a.Policy) {
				log.Warn().Str("file", a.Path).Str("agent", a.Name).Str("why", p.What).Str("fix", p.Fix).Msg("native_model_refused")
			}
		}
	}
}
