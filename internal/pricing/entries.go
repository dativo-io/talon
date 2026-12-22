package pricing

import (
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Free is only what a price file says is free (#760): a price of 0, or
// `models: {}` for a self-hosted provider. The YAML decoder alone cannot tell
// those from a mistake: a misspelled price field decodes to 0, and a provider
// whose `models:` key is missing decodes to a provider without models, which
// means free. Either one would let every request through at no cost, with no
// spending cap counting it. This file finds such entries and leaves them out,
// so that they are unknown, like a model that is not listed.

// Problem is one entry of a price file that does not state its prices.
type Problem struct {
	Provider string `json:"provider,omitempty"` // "" is the file itself
	Model    string `json:"model,omitempty"`    // "" is the provider's entry
	Detail   string `json:"detail"`
	// Unpriced: the entry is not used. Its provider or model has no price, as
	// if it were not in the file. False is a warning about an entry in use.
	Unpriced bool `json:"unpriced"`
}

// String names the entry and what is wrong with it.
func (p Problem) String() string {
	entry := "the file"
	if p.Provider != "" {
		entry = "providers." + p.Provider
		if p.Model != "" {
			entry += ".models." + p.Model
		}
	}
	return entry + " " + p.Detail
}

// Problems returns the entries of the loaded file that do not state their
// prices, in file-independent order. Nil-safe.
func (t *PricingTable) Problems() []Problem {
	if t == nil {
		return nil
	}
	return append([]Problem(nil), t.problems...)
}

const (
	keyInput   = "input_per_1m"
	keyOutput  = "output_per_1m"
	keyModels  = "models"
	keyInherit = "inherit"
)

// modelKeys and providerKeys are the keys an entry can have
// (TestEntryKeys_MatchTheDecodedFields compares them with the structs).
var (
	modelKeys = map[string]bool{
		keyInput: true, keyOutput: true, "cache_read_per_1m": true, "cache_write_per_1m": true,
		"cache_write_extended_per_1m": true, "highest_prompt_tier": true,
	}
	providerKeys = map[string]bool{keyModels: true, keyInherit: true}
)

// dropUnstatedPrices removes from providers the entries of data that state no
// price and reports them, with the entries that state only a part.
func dropUnstatedPrices(data []byte, providers map[string]ProviderPricing) ([]Problem, error) {
	var doc struct {
		Providers map[string]any `yaml:"providers"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Providers) == 0 {
		return []Problem{{Detail: "lists no providers: no model has a price", Unpriced: true}}, nil
	}
	var problems []Problem
	for _, id := range sortedKeys(doc.Providers) {
		entry, _ := doc.Providers[id].(map[string]any)
		if detail := providerProblem(entry); detail != "" {
			problems = append(problems, Problem{Provider: id, Detail: detail, Unpriced: true})
			delete(providers, id)
			continue
		}
		models, _ := entry[keyModels].(map[string]any)
		for _, model := range sortedKeys(models) {
			fields, _ := models[model].(map[string]any)
			detail, unpriced := modelProblem(fields)
			if detail == "" {
				continue
			}
			problems = append(problems, Problem{Provider: id, Model: model, Detail: detail, Unpriced: unpriced})
			if unpriced {
				delete(providers[id].Models, model)
			}
		}
		// Every model of the entry was left out: an entry without models means
		// free, which this one never said.
		if _, aliased := entry[keyInherit]; len(models) > 0 && len(providers[id].Models) == 0 && !aliased {
			delete(providers, id)
		}
	}
	return append(problems, dropDanglingAliases(providers, doc.Providers)...), nil
}

// dropDanglingAliases removes the providers that inherit from an entry that
// was left out. An alias of a provider the file never names stays, and the
// loader refuses it.
func dropDanglingAliases(providers map[string]ProviderPricing, listed map[string]any) []Problem {
	var problems []Problem
	for _, id := range sortedKeys(listed) {
		pp, ok := providers[id]
		if !ok || pp.Inherit == "" {
			continue
		}
		_, inFile := listed[pp.Inherit]
		if _, priced := providers[pp.Inherit]; inFile && !priced {
			problems = append(problems, Problem{Provider: id, Detail: "inherits from " + pp.Inherit + ", which states no price: it has no price either", Unpriced: true})
			delete(providers, id)
		}
	}
	return problems
}

// providerProblem says why a provider's entry is neither priced nor declared
// free ("" when it is one of the two).
func providerProblem(entry map[string]any) string {
	if _, ok := entry[keyInherit]; ok {
		return ""
	}
	models, ok := entry[keyModels]
	switch {
	case ok && models != nil:
		return ""
	case ok:
		return "has an empty `models:` key: its models have no price. List them, or write `models: {}` if every model is free"
	}
	detail := "has no `models:` key: its models have no price"
	if extra := unknownKeys(entry, providerKeys); len(extra) > 0 {
		return detail + ". Put " + strings.Join(extra, ", ") + " under `models:`"
	}
	return detail + ". List them, or write `models: {}` if every model is free"
}

// modelProblem says what a model's entry leaves unstated. An entry without
// either price has none. One with a single price is used as written: the
// other kind of token is counted at 0.
func modelProblem(fields map[string]any) (detail string, unpriced bool) {
	_, in := fields[keyInput]
	_, out := fields[keyOutput]
	unknown := ""
	if extra := unknownKeys(fields, modelKeys); len(extra) > 0 {
		unknown = fmt.Sprintf(" (unknown: %s)", strings.Join(extra, ", "))
	}
	switch {
	case !in && !out:
		return "states no price" + unknown + ": write " + keyInput + " and " + keyOutput, true
	case !in:
		return "has no " + keyInput + unknown + ": input tokens are counted at 0", false
	case !out:
		return "has no " + keyOutput + unknown + ": output tokens are counted at 0. Write " + keyOutput + ": 0 if the provider does not charge for them", false
	case unknown != "":
		return "has keys Talon does not read" + unknown, false
	}
	return "", false
}

func unknownKeys(entry map[string]any, known map[string]bool) []string {
	var out []string
	for _, k := range sortedKeys(entry) {
		if !known[k] {
			out = append(out, k)
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
