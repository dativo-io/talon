package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/sovereignty"
)

// nativeEntry is a provider a native run may call.
type nativeEntry struct {
	id, providerType string
	settings         map[string]any
	keyWithheld      bool // key_env names OpenAI's key for another address
}

// nativeEntries lists the providers native runs may call, sorted by id, and
// whether llm.providers names them. When it does, no other provider may get a
// request (#762). Without it, these are the providers that need nothing but a
// key, an address or a region from the environment.
func nativeEntries(cfg *config.Config) (entries []nativeEntry, named bool) {
	if cfg == nil {
		cfg = &config.Config{}
	}
	if cfg.LLM == nil || len(cfg.LLM.Providers) == 0 {
		for _, t := range []string{"anthropic", "bedrock", "ollama", "openai"} {
			if cfg.UsesProvider(t) {
				entries = append(entries, newNativeEntry(cfg, t, t, nil))
			}
		}
		return entries, false
	}
	for _, id := range slices.Sorted(maps.Keys(cfg.LLM.Providers)) {
		if p := cfg.LLM.Providers[id]; p.Enabled {
			entries = append(entries, newNativeEntry(cfg, id, cmp.Or(p.Type, id), p.Config))
		}
	}
	return entries, true
}

// newNativeEntry completes the settings of an entry from the environment. The
// key comes only from there or, at the run, from the vault: one written into
// the configuration file is not read.
func newNativeEntry(cfg *config.Config, id, providerType string, configured map[string]any) nativeEntry {
	settings := maps.Clone(configured)
	if settings == nil {
		settings = map[string]any{}
	}
	keyEnv, _ := settings["key_env"].(string)
	delete(settings, "key_env")
	delete(settings, "api_key")
	missing := func(name string) bool { v := settings[name]; return v == nil || v == "" }
	setDefault := func(name, value string) {
		if missing(name) && value != "" {
			settings[name] = value
		}
	}
	keyWithheld := false
	if _, env := llm.KeyNames(providerType); env != "" {
		if providerType == "generic-openai" && !missing("base_url") {
			keyEnv, keyWithheld = endpointKeyEnv(keyEnv)
		} else {
			keyEnv = cmp.Or(keyEnv, env)
		}
		if key := os.Getenv(keyEnv); key != "" {
			log.Debug().Str("provider", providerType).Str("env", keyEnv).Msg("provider key from the environment (use the vault for production)")
			settings["api_key"] = key
		}
	}
	switch providerType {
	case "openai", "generic-openai":
		setDefault("base_url", os.Getenv("OPENAI_BASE_URL"))
	case "ollama":
		setDefault("base_url", cmp.Or(cfg.OllamaBaseURL, "http://localhost:11434"))
		// Opt-in output ceiling for slow local hosts; without it the provider
		// honors the caller's MaxTokens.
		if _, set := settings["max_num_predict"]; !set && cfg.OllamaMaxNumPredict > 0 {
			settings["max_num_predict"] = cfg.OllamaMaxNumPredict
		}
	case "bedrock":
		setDefault("region", os.Getenv("AWS_REGION"))
	case "vertex":
		setDefault("project", os.Getenv(cmp.Or(keyEnv, "GOOGLE_CLOUD_PROJECT")))
	}
	return nativeEntry{id: id, providerType: providerType, settings: settings, keyWithheld: keyWithheld}
}

// endpointKeyEnv returns the variable with the key of a generic-openai entry
// that states its address, "" for none. The address may be another vendor's, who
// must not get OpenAI's key. That key_env names OPENAI_API_KEY does not show the
// operator's will: talon init wrote it into every such entry up to v1.18.5.
func endpointKeyEnv(configured string) (keyEnv string, withheld bool) {
	if _, openAI := llm.KeyNames("openai"); configured == openAI {
		return "", true
	}
	return configured, false
}

func (e nativeEntry) build() (llm.Provider, error) {
	configYAML, err := yaml.Marshal(e.settings)
	if err != nil {
		return nil, fmt.Errorf("%s config: %w", e.id, err)
	}
	return llm.NewProvider(e.providerType, configYAML)
}

// unusable stands for an enabled provider whose settings cannot be read. Its
// models are refused with the reason; they must not move to another provider.
type unusable struct {
	llm.Provider
	err error
}

func (u unusable) Generate(context.Context, *llm.Request) (*llm.Response, error) { return nil, u.err }
func (u unusable) WithHTTPClient(*http.Client) llm.Provider                      { return u }

// buildProviders creates the providers of native runs, by type: the enabled
// entries of llm.providers, or the ones the environment offers when it names
// none. A provider without a key is included, because the key may be in the
// vault: talon secrets set openai-api-key <key>.
//
// When the effective sovereignty mode is eu_strict, providers that are not
// EU/LOCAL (and have no EU regions) are left out; explicitly declared
// non-sovereign providers are logged at ERROR by ApplySovereigntyGate. One that
// llm.providers names is included as llm.Excluded, for the text of a refusal.
func buildProviders(cfg *config.Config) map[string]llm.Provider {
	providers := make(map[string]llm.Provider)
	choices, named, mode := nativeChoices(cfg)
	for _, c := range choices {
		if c.excluded {
			log.Debug().
				Str("provider", c.providerType).
				Str("region", c.region).
				Str("sovereignty_mode", mode).
				Msg("provider excluded by sovereignty mode")
		}
		switch {
		case !c.chosen:
		case c.excluded:
			if blank, err := llm.NewProvider(c.providerType, nil); named && err == nil {
				providers[c.providerType] = llm.Excluded{Provider: blank, Reason: sovereignty.OperatorExclusionReason(c.id, c.providerType, c.region, mode)}
			}
		default:
			p, err := c.build()
			if err != nil {
				log.Error().Err(err).Str("entry", c.id).Msg("llm_provider_unusable")
				blank, blankErr := llm.NewProvider(c.providerType, nil)
				if blankErr != nil {
					continue // no such type, so no model is routed to it
				}
				p = unusable{Provider: blank, err: err}
			}
			providers[c.providerType] = p
		}
	}
	return providers
}

// nativeChoice is an entry of native runs and what the sovereignty mode makes
// of it.
type nativeChoice struct {
	nativeEntry
	region   string // the entry's region setting, which the mode judges
	excluded bool   // the mode rules the entry out: configured, never sent to
	chosen   bool   // the entry of its provider type
}

// nativeChoices says which entry stands for each provider type. The router
// of a native run knows providers by type and has one for each (#762): the
// first entry of the type, by id, that the sovereignty mode admits, or, when
// it admits none, the first it excludes, which is named in the refusal and
// never sent to. It lists every entry, in that order, with the mode it judged
// them by.
//
// buildProviders builds the provider of the chosen entry and
// nativeDestinations names the destination that rules judge. Both take the
// choice from here: two copies of it that drift apart would have Talon judge
// one entry and send to another (#432 review).
func nativeChoices(cfg *config.Config) (choices []nativeChoice, named bool, mode string) {
	if cfg != nil {
		mode = cfg.EffectiveSovereigntyMode()
	}
	entries, named := nativeEntries(cfg)
	chosen := map[string]int{} // provider type → index of its entry
	for i, e := range entries {
		region, _ := e.settings["region"].(string)
		c := nativeChoice{nativeEntry: e, region: region, excluded: !sovereignty.AllowsProviderRegion(mode, e.providerType, region)}
		// An admitted entry comes before an excluded one of its type.
		if at, taken := chosen[e.providerType]; !taken || (choices[at].excluded && !c.excluded) {
			chosen[e.providerType] = i
		}
		choices = append(choices, c)
	}
	for _, i := range chosen {
		choices[i].chosen = true
	}
	return choices, named, mode
}

// nativeModel is a model an agent file sends native runs to.
type nativeModel struct {
	name        string
	bedrockOnly bool
}

// nativeModels lists the models pol can send a native run to, in file order.
func nativeModels(pol *policy.Policy) (models []nativeModel) {
	add := func(name string, bedrockOnly bool) {
		m := nativeModel{name: strings.TrimSpace(name), bedrockOnly: bedrockOnly}
		if m.name != "" && !slices.Contains(models, m) {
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

// nativeProblem is a reason why a native run refuses some models.
type nativeProblem struct {
	What, Fix string
}

// nativeProblems says which models of pol a native run refuses because of
// llm.providers. It is empty when the section names no provider.
func nativeProblems(cfg *config.Config, pol *policy.Policy) (problems []nativeProblem) {
	entries, named := nativeEntries(cfg)
	if !named {
		return nil
	}
	entryOf := func(providerType string) int {
		return slices.IndexFunc(entries, func(e nativeEntry) bool { return e.providerType == providerType })
	}
	models := map[string][]string{} // by the provider that serves them, "" for none
	var order []string
	for _, m := range nativeModels(pol) {
		p, _ := llm.ProviderFor(m.name, m.bedrockOnly, cfg.UsesProvider)
		if models[p] == nil {
			order = append(order, p)
		}
		models[p] = append(models[p], m.name)
	}
	for _, p := range order {
		list := strings.Join(models[p], ", ")
		i := entryOf(p)
		switch {
		case i >= 0:
			problems = append(problems, entries[i].problems(entries)...)
		case p == "":
			problems = append(problems, nativeProblem{
				What: fmt.Sprintf("talon run refuses %s: it knows no provider for a model of this name", list),
				Fix:  "Change the model, or enable generic-openai under llm.providers with the endpoint that serves it",
			})
		default:
			belongs := "it belongs"
			if len(models[p]) > 1 {
				belongs = "they belong"
			}
			problems = append(problems, nativeProblem{
				What: fmt.Sprintf("talon run refuses %s: by name %s to %s, and llm.providers in talon.config.yaml does not enable it", list, belongs, p),
				Fix:  fmt.Sprintf("Enable %s under llm.providers, or change the model", p),
			})
		}
	}
	return problems
}

// problems says what keeps native runs from calling an enabled provider, as far
// as the configuration shows: a missing key may be in the vault.
func (e nativeEntry) problems(entries []nativeEntry) (problems []nativeProblem) {
	p, err := e.build()
	if err == nil {
		err = p.ValidateConfig()
	}
	var missing *llm.MissingSettingError
	switch {
	case err == nil, errors.Is(err, llm.ErrNoAPIKey):
	case errors.As(err, &missing):
		problems = append(problems, nativeProblem{
			What: fmt.Sprintf("talon run cannot call %s: llm.providers.%s.config in talon.config.yaml has no %s", e.providerType, e.id, missing.Setting),
			Fix:  "Set it to " + missing.Hint,
		})
	default:
		problems = append(problems, nativeProblem{
			What: fmt.Sprintf("talon run cannot call %s: %v", e.providerType, err),
			Fix:  fmt.Sprintf("Correct llm.providers.%s in talon.config.yaml", e.id),
		})
	}
	if e.keyWithheld {
		secret, env := llm.KeyNames(e.providerType)
		problems = append(problems, nativeProblem{
			What: fmt.Sprintf("talon run does not send %s to the base_url of llm.providers.%s: it may be OpenAI's own key", env, e.id),
			Fix:  fmt.Sprintf("Remove key_env there, and store the endpoint's key with talon secrets set %s, or name another variable", secret),
		})
	}
	var others []string
	for _, o := range entries {
		if o.providerType == e.providerType && o.id != e.id {
			others = append(others, o.id)
		}
	}
	if len(others) > 0 {
		problems = append(problems, nativeProblem{
			What: fmt.Sprintf("talon run uses %s for %s models and not %s: a native run has one entry for each type", e.id, e.providerType, strings.Join(others, ", ")),
			Fix:  "Disable the entries under llm.providers that you do not need",
		})
	}
	return problems
}

// warnNativeModels prints nativeProblems for the agent file source. It is
// advisory: the run refuses such a model, and only when it asks for it.
func warnNativeModels(w io.Writer, source string, cfg *config.Config, pol *policy.Policy) {
	for _, p := range nativeProblems(cfg, pol) {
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
			for _, p := range nativeProblems(cfg, a.Policy) {
				log.Warn().Str("file", a.Path).Str("agent", a.Name).Str("why", p.What).Str("fix", p.Fix).Msg("native_model_refused")
			}
		}
	}
}
