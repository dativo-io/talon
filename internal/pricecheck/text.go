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

// Fix says what to do about one model.
func (r *Report) Fix(m Missing) string {
	if m.Unstated && m.Model != "" {
		return fmt.Sprintf("Correct its entry under providers.%s.models in %s, which states no price. Give `revision` a new name and restart talon serve", m.Providers[0], r.File)
	}
	if m.Shipped && r.Prices.Source == pricing.SourceFile {
		price := "a price"
		if m.Model == "" {
			price = "prices"
		}
		return fmt.Sprintf("This Talon has %s for it that %s lacks: run `%s`, then restart talon serve", price, r.File, pricing.UpdateCommand)
	}
	add := fmt.Sprintf("add %s under providers.%s.models in %s, give `revision` a new name and restart talon serve", m.Model, m.Providers[0], r.File)
	if m.Model == "" {
		add = fmt.Sprintf("list its models under providers.%s in %s (or write `inherit: <provider>` for an endpoint priced like another one, `models: {}` for a self-hosted one), give `revision` a new name and restart talon serve", m.Providers[0], r.File)
	}
	if r.Prices.Source != pricing.SourceFile {
		return fmt.Sprintf("Write the price list with `%s`, %s", pricing.UpdateCommand, add)
	}
	return strings.ToUpper(add[:1]) + add[1:]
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
