package pricecheck

import (
	"fmt"
	"strings"

	"github.com/dativo-io/talon/internal/pricing"
)

// Name is the model with the provider it lacks a price for.
func (m Missing) Name() string {
	if m.Model == "" {
		return "provider " + m.Providers[0]
	}
	return m.Model + " (" + strings.Join(m.Providers, ", ") + ")"
}

// Consequence says what happens when the model is called.
func (m Missing) Consequence() string {
	if m.Model == "" {
		return "the gateway refuses every request to it (pricing_unavailable)"
	}
	if m.Route == RouteNative {
		return "talon run does not refuse it, but its cost is unknown and no spending cap counts it"
	}
	return "the gateway refuses every request for it (pricing_unavailable)"
}

// ConsequenceOfSeveral is Consequence for a list of models of one route.
func ConsequenceOfSeveral(r Route) string {
	if r == RouteNative {
		return "talon run does not refuse them, but their cost is unknown and no spending cap counts it"
	}
	return "the gateway refuses every request for them (pricing_unavailable)"
}

// Message is the whole warning in one line, without the fix.
func (m Missing) Message() string {
	if m.Model == "" {
		return m.Name() + " has no model with a price: " + m.Consequence() + ". Configured in " + strings.Join(m.ConfiguredIn, ", ")
	}
	return m.Name() + " has no price: " + m.Consequence() + ". Configured in " + strings.Join(m.ConfiguredIn, ", ")
}

// Fix says what gives the models a price, for one or several findings.
func (r *Report) Fix(missing ...Missing) string {
	var remedies []pricing.Remedy
	for i := range missing {
		remedies = append(remedies, missing[i].Remedies...)
	}
	return Fix(r.File, r.Prices, remedies)
}

// Fix is the one wording of what an operator does about models without a price
// in file, whose provenance is prices. Every provider keeps its own remedy:
// UpdateCommand adds the price one of them lacks, and does nothing about an
// entry that another one needs by hand.
func Fix(file string, prices pricing.Provenance, remedies []pricing.Remedy) string {
	var updated, corrected, aliased, listed, addedTo []string
	added := map[string][]string{} // provider → models
	for _, r := range remedies {
		switch {
		case r.Kind == pricing.RemedyUpdate:
			updated = appendNew(updated, Missing{Model: r.Model, Providers: []string{r.Provider}}.Name())
		case r.Kind == pricing.RemedyCorrect:
			corrected = appendNew(corrected, pricing.Problem{Provider: r.Provider, Model: r.Model}.Entry())
		case r.Inherit != "":
			aliased = appendNew(aliased, "`"+r.Provider+": { inherit: "+r.Inherit+" }`")
		case r.Model == "":
			listed = appendNew(listed, r.Provider)
		default:
			addedTo = appendNew(addedTo, r.Provider)
			added[r.Provider] = appendNew(added[r.Provider], r.Model)
		}
	}
	if len(corrected)+len(aliased)+len(listed)+len(addedTo) == 0 {
		return "This Talon has " + pricesFor(remedies) + " that " + file + " lacks: run `" + pricing.UpdateCommand + "`, then restart talon serve"
	}

	var steps []string
	in := " in " + file // named with the first entry to write
	switch {
	case len(updated) > 0:
		steps = append(steps, "run `"+pricing.UpdateCommand+"` for "+firstNames(updated))
	case prices.Source == pricing.SourceFile:
	case prices.FallbackReason == "" || prices.FallbackReason == "missing":
		steps = append(steps, "write the price list with `"+pricing.UpdateCommand+"`")
	default:
		steps, in = append(steps, "correct "+file+", which Talon cannot use"), ""
	}
	for _, e := range corrected {
		steps, in = append(steps, "correct "+e+in+", which states no price"), ""
	}
	if len(aliased) > 0 {
		steps, in = append(steps, "add "+strings.Join(aliased, " and ")+" under providers"+in), ""
	}
	for _, p := range listed {
		steps, in = append(steps, "list its models under providers."+p+in+" (or write `inherit: <provider>` for an endpoint priced like another one, `models: {}` for a self-hosted one)"), ""
	}
	for _, p := range addedTo {
		steps, in = append(steps, "add "+firstNames(added[p])+" under providers."+p+".models"+in), ""
	}
	all := strings.Join(steps, ", ") + ", give `revision` a new name and restart talon serve"
	return strings.ToUpper(all[:1]) + all[1:]
}

// pricesFor says of how many models or providers the remedies are.
func pricesFor(remedies []pricing.Remedy) string {
	var models, providers []string
	for _, r := range remedies {
		if r.Model == "" {
			providers = appendNew(providers, r.Provider)
		} else {
			models = appendNew(models, r.Model)
		}
	}
	switch {
	case len(models) == 1 && len(providers) == 0:
		return "a price for it"
	case len(models)+len(providers) == 1:
		return "prices for it"
	}
	return "prices for them"
}

// firstNames lists up to five names and says how many more there are.
func firstNames(names []string) string {
	if len(names) <= 5 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:5], ", "), len(names)-5)
}

// Summary says what was checked and what cannot be when nothing is missing:
// without a model list, an application may ask for a model nobody configured.
func (r *Report) Summary() string {
	var parts []string
	if r.Checked > 0 {
		parts = append(parts, fmt.Sprintf("every configured model has a price (%d checked)", r.Checked))
	}
	for _, o := range r.Open {
		if o.Priced == 0 {
			continue
		}
		priced := fmt.Sprintf("%d models have a price", o.Priced)
		if o.Priced == 1 {
			priced = "1 model has a price"
		}
		parts = append(parts, o.Provider+": "+priced+", and a request for any other is refused (no model list is configured)")
	}
	if len(parts) == 0 {
		return "no model is configured by name, so there is nothing to check"
	}
	return strings.Join(parts, "; ")
}

// ProblemMessage is one entry of the price file that does not state its price.
func (r *Report) ProblemMessage(p pricing.Problem) string {
	return r.File + ": " + p.String()
}
