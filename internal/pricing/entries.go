package pricing

import (
	"fmt"
	"maps"
	"slices"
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
func (p Problem) String() string { return p.Entry() + " " + p.Detail }

// Entry is where in the file it is.
func (p Problem) Entry() string {
	switch {
	case p.Provider == "":
		return "the file"
	case p.Model == "":
		return "providers." + p.Provider
	}
	return "providers." + p.Provider + ".models." + p.Model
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
		"cache_write_extended_per_1m": true, keyHighestTier: true, keyPromptTiers: true,
	}
	providerKeys = map[string]bool{keyModels: true, keyInherit: true, keyVerified: true}
)

// writtenList is a price file as it is written: before aliases are resolved,
// and with the entries that state no price.
type writtenList struct {
	entries map[string]writtenEntry
	// stated are the entries that can be used, with the models that state a
	// price. Read only: tables derived from the list share it.
	stated map[string]ProviderPricing
	// problems are those of single entries. What is wrong between two entries
	// is found when the aliases are resolved.
	problems []Problem
}

type writtenEntry struct {
	inherit string
	// lists: the entry has a `models:` mapping. An empty one means free.
	lists bool
	// models are the models the entry names, and whether each states a price.
	models map[string]bool
	// verified is the day the entry states (PricingTable.Verified).
	verified string
}

// free reports a provider the file declares free: `models: {}`.
func (e writtenEntry) free() bool { return e.lists && len(e.models) == 0 && e.inherit == "" }

// readEntries returns the entries of data, whose decoded providers are given.
func readEntries(data []byte, decoded map[string]ProviderPricing) (writtenList, error) {
	w := writtenList{entries: map[string]writtenEntry{}, stated: map[string]ProviderPricing{}}
	var doc struct {
		Providers fields `yaml:"providers"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return w, err
	}
	if len(doc.Providers) == 0 {
		w.problems = []Problem{{Detail: "lists no providers: no model has a price", Unpriced: true}}
		return w, nil
	}
	for _, id := range sortedKeys(doc.Providers) {
		entry, err := doc.Providers.under(id)
		if err != nil {
			return w, err
		}
		if detail := providerProblem(entry); detail != "" {
			w.problems = append(w.problems, Problem{Provider: id, Detail: detail, Unpriced: true})
			w.entries[id] = writtenEntry{}
			continue
		}
		if detail := verifiedProblem(decoded[id].Verified); detail != "" {
			w.problems = append(w.problems, Problem{Provider: id, Detail: detail})
		}
		models, err := entry.under(keyModels)
		if err != nil {
			return w, err
		}
		written := writtenEntry{inherit: decoded[id].Inherit, lists: entry.states(keyModels), models: map[string]bool{}, verified: decoded[id].Verified}
		stated := ProviderPricing{Inherit: written.inherit, Models: map[string]ModelPricing{}}
		for _, model := range sortedKeys(models) {
			row, err := models.under(model)
			if err != nil {
				return w, err
			}
			detail, unpriced := modelProblem(row, decoded[id].Models[model])
			if detail != "" {
				w.problems = append(w.problems, Problem{Provider: id, Model: model, Detail: detail, Unpriced: unpriced})
			}
			written.models[model] = !unpriced
			if !unpriced {
				stated.Models[model] = decoded[id].Models[model]
			}
		}
		w.entries[id] = written
		// An entry without models means free. One whose models were all left
		// out never said that.
		if len(stated.Models) > 0 || written.free() || written.inherit != "" {
			w.stated[id] = stated
		}
	}
	return w, nil
}

// resolvedList is a writtenList with its aliases resolved.
type resolvedList struct {
	providers map[string]ProviderPricing
	unpriced  unpricedModels
}

// unpricedModels are, per provider, the models that an entry names without
// stating a price, and the provider whose entry that is: the provider itself or
// the one it inherits from. Such a name is unknown. It is not priced by the
// entry it overrides, nor by the entry of its model when it is a dated ID: the
// operator wrote that it costs something else, and not what.
type unpricedModels map[string]map[string]string

// resolve gives every alias the models of its parent (one step deep) under its
// own, and reports the aliases that have none to take over. It judges each one
// by the file as written, never by what became of another alias: the names of
// the entries would decide otherwise.
func (w writtenList) resolve() (resolvedList, []Problem, error) {
	out := resolvedList{providers: make(map[string]ProviderPricing, len(w.stated)), unpriced: unpricedModels{}}
	for id := range w.entries {
		out.unpriced.add(id, id, w.entries[id])
	}
	var problems []Problem
	for _, id := range sortedKeys(w.stated) {
		pp, entry := w.stated[id], w.entries[id]
		models, free := maps.Clone(pp.Models), entry.free()
		if pp.Inherit != "" {
			parent, listed := w.entries[pp.Inherit]
			if !listed {
				return out, nil, fmt.Errorf("provider %q inherits from unknown provider %q", id, pp.Inherit)
			}
			for model, rates := range w.stated[pp.Inherit].Models {
				if _, overridden := entry.models[model]; !overridden {
					models[model] = rates
				}
			}
			out.unpriced.add(id, pp.Inherit, parent)
			free = len(models) == 0 && parent.free()
			if detail, fix := w.aliasProblem(id, pp.Inherit); detail != "" {
				left := ": only the models listed by name have a price"
				if len(models) == 0 {
					left = ": its models have no price"
				}
				problems = append(problems, Problem{Provider: id, Detail: detail + left + fix, Unpriced: len(models) == 0})
			}
		}
		resolved := ProviderPricing{Models: models}
		if err := validateProviderPricing(id, resolved); err != nil {
			return out, nil, err
		}
		if len(models) > 0 || free {
			out.providers[id] = resolved
		}
	}
	return out, problems, nil
}

// aliasProblem says why id does not take over all that parent, which it
// inherits from, seems to offer, and what to write instead when that is known.
// Inheriting is one step deep.
func (w writtenList) aliasProblem(id, parent string) (detail, fix string) {
	pp, usable := w.stated[parent]
	switch {
	case parent == id:
		return "inherits from itself", ""
	case !usable:
		return "inherits from " + parent + ", which states no price", ""
	case pp.Inherit != "":
		if top, ok := w.stated[pp.Inherit]; ok && top.Inherit == "" {
			fix = ". Write `inherit: " + pp.Inherit + "`"
		}
		return "inherits from " + parent + ", which itself inherits from " + pp.Inherit, fix
	}
	return "", ""
}

// table is the price list the entries make.
func (w writtenList) table(currency string) (*PricingTable, error) {
	list, problems, err := w.resolve()
	if err != nil {
		return nil, err
	}
	digest, err := semanticDigest(currency, list)
	if err != nil {
		return nil, err
	}
	t := &PricingTable{
		Currency: currency, Providers: list.providers, written: w, unpriced: list.unpriced,
		problems: slices.Concat(w.problems, problems),
		prov:     Provenance{Digest: digest, Currency: currency},
	}
	for _, pp := range w.stated {
		t.listed += len(pp.Models)
	}
	return t, nil
}

// add records for provider id the models that owner's entry names without a
// price, except those id's own entry names.
func (u unpricedModels) add(id, owner string, entry writtenEntry) {
	for model, priced := range entry.models {
		if priced {
			continue
		}
		if u[id] == nil {
			u[id] = map[string]string{}
		}
		if _, own := u[id][model]; !own {
			u[id][model] = owner
		}
	}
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
func modelProblem(entry fields, decoded ModelPricing) (detail string, unpriced bool) {
	in, out := entry.states(keyInput), entry.states(keyOutput)
	unknown := unknownNote(unknownKeys(entry, modelKeys))
	tiers, untiered := tiersProblem(entry, decoded)
	switch {
	case !in && !out:
		return "states no price" + unknown + ": write " + keyInput + " and " + keyOutput, true
	case untiered:
		return tiers, true
	case !in:
		return "has no " + keyInput + unknown + ": input tokens are counted at 0", false
	case !out:
		return "has no " + keyOutput + unknown + ": output tokens are counted at 0. Write " + keyOutput + ": 0 if the provider does not charge for them", false
	case unknown != "":
		return "has keys Talon does not read" + unknown, false
	}
	return tiers, false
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
