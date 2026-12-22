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
		Providers fields `yaml:"providers"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Providers) == 0 {
		return []Problem{{Detail: "lists no providers: no model has a price", Unpriced: true}}, nil
	}
	var problems []Problem
	for _, id := range sortedKeys(doc.Providers) {
		entry, err := doc.Providers.under(id)
		if err != nil {
			return nil, err
		}
		if detail := providerProblem(entry); detail != "" {
			problems = append(problems, Problem{Provider: id, Detail: detail, Unpriced: true})
			delete(providers, id)
			continue
		}
		models, err := entry.under(keyModels)
		if err != nil {
			return nil, err
		}
		for _, model := range sortedKeys(models) {
			stated, err := models.under(model)
			if err != nil {
				return nil, err
			}
			detail, unpriced := modelProblem(stated)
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
		if len(models) > 0 && len(providers[id].Models) == 0 && !entry.states(keyInherit) {
			delete(providers, id)
		}
	}
	return append(problems, dropDanglingAliases(providers, doc.Providers)...), nil
}

// fields is a YAML mapping whose values are not decoded yet, so that a key
// without a value can be told from one that says 0, and a key YAML reads as a
// number has the name it has in the file.
type fields map[string]yaml.Node

// states reports whether key is there and has a value.
func (f fields) states(key string) bool {
	n, ok := f[key]
	if ok && n.Kind == yaml.AliasNode {
		n = *n.Alias
	}
	return ok && n.ShortTag() != "!!null" && (n.Kind != yaml.ScalarNode || n.Value != "")
}

// under returns the mapping at key, nil when it is absent or empty.
func (f fields) under(key string) (fields, error) {
	if !f.states(key) {
		return nil, nil
	}
	var out fields
	n := f[key]
	return out, n.Decode(&out)
}

// dropDanglingAliases reports the providers that inherit from an entry with no
// models to take over, and removes those that list none themselves: an entry
// without models means free. That is an entry that was left out, and an alias:
// inheriting is one step deep. An alias of a provider the file never names
// stays, and the loader refuses it.
func dropDanglingAliases(providers map[string]ProviderPricing, listed fields) []Problem {
	var problems []Problem
	for _, id := range sortedKeys(listed) {
		pp, ok := providers[id]
		if !ok || pp.Inherit == "" {
			continue
		}
		parent, priced := providers[pp.Inherit]
		own := len(pp.Models)
		detail, fix := "", ""
		switch _, inFile := listed[pp.Inherit]; {
		case inFile && !priced:
			detail = "inherits from " + pp.Inherit + ", which states no price"
			pp.Inherit = "" // nothing to take over; what it lists itself stays
			providers[id] = pp
		case pp.Inherit == id:
			detail = "inherits from itself"
		case priced && parent.Inherit != "":
			detail = "inherits from " + pp.Inherit + ", which itself inherits from " + parent.Inherit
			fix = ". Write `inherit: " + parent.Inherit + "`"
			own += len(parent.Models)
		default:
			continue
		}
		if own == 0 {
			problems = append(problems, Problem{Provider: id, Detail: detail + ": its models have no price" + fix, Unpriced: true})
			delete(providers, id)
			continue
		}
		problems = append(problems, Problem{Provider: id, Detail: detail + ": only the models listed by name have a price" + fix})
	}
	return problems
}

// providerProblem says why a provider's entry is neither priced nor declared
// free ("" when it is one of the two).
func providerProblem(entry fields) string {
	_, inherits := entry[keyInherit]
	_, lists := entry[keyModels]
	switch {
	case entry.states(keyInherit), entry.states(keyModels):
		return ""
	case inherits:
		return "has an empty `inherit:`: its models have no price. Name the provider it is priced like"
	case lists:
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
func modelProblem(entry fields) (detail string, unpriced bool) {
	in, out := entry.states(keyInput), entry.states(keyOutput)
	unknown := ""
	if extra := unknownKeys(entry, modelKeys); len(extra) > 0 {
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

func unknownKeys(entry fields, known map[string]bool) []string {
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
