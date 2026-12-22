package pricecheck

import (
	"fmt"
	"strings"

	"github.com/dativo-io/talon/internal/pricing"
)

// UpdateCommand adds the prices this Talon ships to the installation's list.
const UpdateCommand = "talon costs pricing update"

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

// Message is the whole warning in one line, without the fix.
func (m Missing) Message() string {
	if m.Model == "" {
		return m.Name() + " has no model with a price: " + m.Consequence() + ". Configured in " + strings.Join(m.ConfiguredIn, ", ")
	}
	return m.Name() + " has no price: " + m.Consequence() + ". Configured in " + strings.Join(m.ConfiguredIn, ", ")
}

// Fix says what to do about one model.
func (r *Report) Fix(m Missing) string {
	if m.Shipped && r.Prices.Source == pricing.SourceFile {
		return fmt.Sprintf("This Talon has a price for it that %s lacks: run `%s`, then restart talon serve", r.File, UpdateCommand)
	}
	add := fmt.Sprintf("add %s under providers.%s.models in %s, give `revision` a new name and restart talon serve", m.Model, m.Providers[0], r.File)
	if m.Model == "" {
		add = fmt.Sprintf("list its models under providers.%s in %s (or write `inherit: <provider>` for an endpoint priced like another one, `models: {}` for a self-hosted one), give `revision` a new name and restart talon serve", m.Providers[0], r.File)
	}
	if r.Prices.Source != pricing.SourceFile {
		return fmt.Sprintf("Write the price list with `%s`, %s", UpdateCommand, add)
	}
	return strings.ToUpper(add[:1]) + add[1:]
}

// ProblemMessage is one entry of the price file that does not state its price.
func (r *Report) ProblemMessage(p pricing.Problem) string {
	return r.File + ": " + p.String()
}
