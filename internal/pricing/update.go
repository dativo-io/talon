package pricing

import (
	"maps"
	"net/url"
	"reflect"
	"strings"
)

// What `talon costs pricing update` adds to a price list, and what is left for
// the operator to do (#760). The command and every message that names it decide
// with the same UpdatePlan: a message that names the command for a model the
// command does not price sends the operator in a circle.

// UpdatePlan is what UpdateCommand would add to one price list.
type UpdatePlan struct {
	// Refused says why the command cannot change the list ("" when it can).
	Refused string
	// Additions are the shipped entries the list lacks, by provider.
	Additions []Addition
	// Uncovered are the models this Talon prices and the list does not, also
	// not after the update. Entries that state no price are in Problems.
	Uncovered []Uncovered
	// After is the list with the additions, and the list itself without any.
	After *PricingTable
}

// Addition is what the update adds for one provider.
type Addition struct {
	Provider string
	// New: the list has no entry for the provider yet.
	New bool
	// Models are the added models. A new alias or free provider has none.
	Models []string
}

// Uncovered are the models of one provider that only an entry by hand prices.
type Uncovered struct {
	Provider string
	// Inherits is the provider the list prices it like, "" when it is no alias.
	Inherits string
	Models   []string
}

// UpdatePlan returns what UpdateCommand would add to this list. It is worked
// out once per table, from the entries read when it was loaded. Nil-safe.
func (t *PricingTable) UpdatePlan() *UpdatePlan {
	if t == nil || t.plan == nil {
		return &UpdatePlan{After: t}
	}
	return t.plan()
}

func planUpdate(list, shipped *PricingTable) *UpdatePlan {
	p := &UpdatePlan{After: list}
	switch {
	case shipped == nil || list.prov.Source == SourceEmbedded:
		return p
	case list.prov.RevisionProblem != "":
		p.Refused = list.prov.RevisionProblem + ". Correct `revision` in the file and run this again"
		return p
	case list.CurrencyCode() != shipped.CurrencyCode():
		p.Refused = "this list is in " + list.CurrencyCode() + " and the built-in one in " + shipped.CurrencyCode() +
			": Talon does not convert prices, add the missing models by hand"
		return p
	}
	merged := writtenList{entries: maps.Clone(list.written.entries), stated: maps.Clone(list.written.stated), problems: list.written.problems}
	for _, id := range sortedKeys(shipped.written.entries) {
		if add, ok := list.addition(id, shipped); ok {
			p.Additions = append(p.Additions, add)
			merged.apply(add, shipped.written)
		}
	}
	if len(p.Additions) > 0 {
		// That the file lists no providers is not true of the result.
		if len(list.written.entries) == 0 {
			merged.problems = nil
		}
		after, err := merged.table(list.Currency)
		if err != nil { // two lists that load merge into one that does
			return &UpdatePlan{After: list, Refused: err.Error()}
		}
		p.After = after
	}
	p.Uncovered = p.After.uncovered(shipped)
	return p
}

// SameEntries reports whether two lists have the same entries: the providers,
// what each inherits from, the free ones, the models, their prices and the
// entries that state none.
func (t *PricingTable) SameEntries(o *PricingTable) bool {
	return t.Currency == o.Currency && reflect.DeepEqual(t.written, o.written)
}

// Stated returns the prices that the list's own entry for the provider states,
// without those it takes over from another one, and whether it says the
// provider is free.
func (t *PricingTable) Stated(providerID string) (models map[string]ModelPricing, free bool) {
	return t.written.stated[providerID].Models, t.written.entries[providerID].free()
}

// addition is what the update adds for one shipped provider. Nothing the list
// says is changed: not a price, not the one a dated ID gets from the entry of
// its model, not an alias, a free provider or an entry that states no price.
func (t *PricingTable) addition(id string, shipped *PricingTable) (Addition, bool) {
	theirs := shipped.written.entries[id]
	mine, listed := t.written.entries[id]
	add := Addition{Provider: id, New: !listed}
	if !listed {
		add.Models = sortedKeys(theirs.models)
		return add, theirs.inherit == "" || t.canPriceAliasOf(theirs.inherit, shipped)
	}
	if mine.inherit != "" || len(mine.models) == 0 {
		return add, false
	}
	for _, model := range sortedKeys(theirs.models) {
		_, known, _ := t.Rates(id, model)
		if _, unstated := t.entryWithoutPrice(id, model); !known && !unstated {
			add.Models = append(add.Models, model)
		}
	}
	return add, len(add.Models) > 0
}

// canPriceAliasOf reports whether an endpoint that the shipped list prices like
// parent can be added. An alias in the list cannot be its parent, because
// inheriting is one step deep. One declared free there says nothing about
// another endpoint. One whose entry states no price has none to give.
func (t *PricingTable) canPriceAliasOf(parent string, shipped *PricingTable) bool {
	mine, listed := t.written.entries[parent]
	switch {
	case !listed:
		return shipped.written.entries[parent].inherit == "" // it is added too
	case mine.inherit != "":
		return false
	case mine.free():
		return shipped.written.entries[parent].free()
	}
	if _, priced := t.written.stated[parent]; priced {
		return true
	}
	_, added := t.addition(parent, shipped)
	return added
}

// apply adds to the list what add takes from another one.
func (w writtenList) apply(add Addition, from writtenList) {
	entry, stated := w.entries[add.Provider], w.stated[add.Provider]
	if add.New {
		theirs := from.entries[add.Provider]
		entry.inherit, entry.lists, entry.verified, stated.Inherit = theirs.inherit, theirs.lists, theirs.verified, theirs.inherit
	}
	models, rates := map[string]bool{}, map[string]ModelPricing{}
	maps.Copy(models, entry.models)
	maps.Copy(rates, stated.Models)
	for _, model := range add.Models {
		models[model], rates[model] = true, from.stated[add.Provider].Models[model]
	}
	entry.models, stated.Models = models, rates
	w.entries[add.Provider], w.stated[add.Provider] = entry, stated
}

// uncovered lists the shipped models the list has no price for, without those
// that one of its problems names.
func (t *PricingTable) uncovered(shipped *PricingTable) []Uncovered {
	var out []Uncovered
	for _, id := range sortedKeys(shipped.Providers) {
		if t.providerProblem(id) {
			continue
		}
		u := Uncovered{Provider: id, Inherits: t.written.entries[id].inherit}
		for _, model := range sortedKeys(shipped.Providers[id].Models) {
			_, known, _ := t.Rates(id, model)
			if _, unstated := t.entryWithoutPrice(id, model); !known && !unstated {
				u.Models = append(u.Models, model)
			}
		}
		if len(u.Models) > 0 {
			out = append(out, u)
		}
	}
	return out
}

// providerProblem reports that a provider's own entry is not used.
func (t *PricingTable) providerProblem(id string) bool {
	for _, p := range t.problems {
		if p.Unpriced && p.Provider == id && p.Model == "" {
			return true
		}
	}
	return false
}

// RemedyKind is what gives a model without a price one.
type RemedyKind string

const (
	// RemedyUpdate: UpdateCommand adds a price.
	RemedyUpdate RemedyKind = "update"
	// RemedyCorrect: an entry states no price. No command changes an entry.
	RemedyCorrect RemedyKind = "correct"
	// RemedyAdd: this Talon ships no price that the command could add.
	RemedyAdd RemedyKind = "add"
)

// Remedy says what gives a model without a price one, and names the entry to
// correct or to add. Model is "" for the entry of the provider.
type Remedy struct {
	Kind            RemedyKind
	Provider, Model string
	// Inherit is the entry that the provider can take all its prices from, ""
	// when that is not known (RemedyAt).
	Inherit string
}

// Remedy returns what gives (provider, model), which has no price in this list,
// one. An empty model asks about a provider none of whose models has a price.
// It is cheap enough for a refused request: the update is planned once.
func (t *PricingTable) Remedy(providerID, model string) Remedy {
	add := Remedy{Kind: RemedyAdd, Provider: providerID, Model: model}
	if t == nil || (model == "" && t.prices(providerID, "")) {
		return add
	}
	if name, unstated := t.entryWithoutPrice(providerID, model); unstated {
		return Remedy{Kind: RemedyCorrect, Provider: t.unpriced[providerID][name], Model: name}
	}
	if after := t.UpdatePlan().After; after != t && after.prices(providerID, model) {
		return Remedy{Kind: RemedyUpdate, Provider: providerID, Model: model}
	}
	if !t.providerProblem(providerID) {
		return add
	}
	// An alias of an entry that states no price is right: its parent is not.
	entry := t.written.entries[providerID]
	if parent, listed := t.written.entries[entry.inherit]; listed && parent.inherit == "" {
		providerID = entry.inherit
	}
	return Remedy{Kind: RemedyCorrect, Provider: providerID}
}

// vendorHosts are the addresses at which a provider's published prices hold for
// every account. Regional addresses are not among them: some cost more.
var vendorHosts = map[string]string{
	"api.anthropic.com": "anthropic",
	"api.cohere.ai":     "cohere",
	"api.cohere.com":    "cohere",
	"api.mistral.ai":    "mistral",
	"api.openai.com":    "openai",
}

// RemedyAt is Remedy for a provider whose address is known. One that the list
// does not name, at the address of a provider it has prices for, is the same
// provider under another name, for example with the key of a second workspace.
func (t *PricingTable) RemedyAt(providerID, baseURL, model string) Remedy {
	r := t.Remedy(providerID, model)
	if t == nil || r.Kind != RemedyAdd {
		return r
	}
	address, err := url.Parse(baseURL)
	// generic-openai is an endpoint of the operator's own. The address that
	// talon init writes for it is an example to replace.
	if err != nil || providerID == "generic-openai" {
		return r
	}
	vendor := vendorHosts[strings.ToLower(address.Hostname())]
	_, listed := t.written.entries[providerID]
	// Inheriting is one step deep, from an entry that lists prices.
	if listed || t.written.entries[vendor].inherit != "" || len(t.written.stated[vendor].Models) == 0 {
		return r
	}
	if model == "" || t.prices(vendor, model) {
		r.Inherit = vendor
	}
	return r
}

// prices reports whether the list has a price for the model, or for an empty
// model whether it has any for the provider.
func (t *PricingTable) prices(providerID, model string) bool {
	if model == "" {
		_, listed := t.Providers[providerID]
		return listed
	}
	_, known, _ := t.Rates(providerID, model)
	return known
}
