package cmd

import (
	"fmt"
	"io"
	"sync"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/pricing"
)

// priceWarnings tells the operator of a serving process which models its
// configuration names and its price list has no price for (#760): when it
// starts, and again when a reload brings in a model it has not named yet. The
// process serves either way; only requests for those models are refused.
type priceWarnings struct {
	prices  *pricing.PricingTable
	file    string
	gateway *gateway.GatewayConfig // nil in a native-only serve
	native  func(providerType string) bool

	mu     sync.Mutex
	logged map[string]bool
}

func newPriceWarnings(prices *pricing.PricingTable, file string, gw *gateway.GatewayConfig, cfg *config.Config) *priceWarnings {
	return &priceWarnings{prices: prices, file: file, gateway: gw, native: cfg.UsesProvider, logged: map[string]bool{}}
}

// log checks the configuration with the use cases of scan (nil: none) and logs
// each finding once per process.
func (w *priceWarnings) log(scan *agentcatalog.ScanResult) {
	in := pricecheck.Input{Prices: w.prices, File: w.file, Gateway: w.gateway, Native: w.native}
	if scan != nil {
		in.UseCases = pricecheck.UseCases(scan.Agents)
	}
	report := pricecheck.Check(in)
	w.mu.Lock()
	defer w.mu.Unlock()
	first := func(key string) bool {
		if w.logged[key] {
			return false
		}
		w.logged[key] = true
		return true
	}
	for _, p := range report.Problems {
		if first("entry|" + p.String()) {
			log.Warn().Str("price_list", report.File).Bool("priced", !p.Unpriced).Msg("price list: " + p.String())
		}
	}
	for i := range report.Missing {
		m := &report.Missing[i]
		if !first(string(m.Route) + "|" + m.Name()) {
			continue
		}
		what := "configured model has no price: "
		if m.Model == "" {
			what = "configured provider has no model with a price: "
		}
		ev := log.Warn().Str("model", m.Model).Strs("providers", m.Providers).Strs("configured_in", m.ConfiguredIn)
		if len(m.UseCases) > 0 {
			ev = ev.Strs("use_cases", m.UseCases)
		}
		ev.Str("fix", report.Fix(*m)).Msg(what + m.Consequence())
	}
}

// printPriceCheck prints the findings of `talon validate` to w, one per
// configured model and per price list entry, each with its fix. It returns how
// many there are.
func printPriceCheck(w io.Writer, r *pricecheck.Report) int {
	for _, p := range r.Problems {
		fmt.Fprintf(w, "⚠ %s\n", r.ProblemMessage(p))
	}
	for i := range r.Missing {
		fmt.Fprintf(w, "⚠ %s\n    → %s\n", r.Missing[i].Message(), r.Fix(r.Missing[i]))
	}
	return len(r.Problems) + len(r.Missing)
}

// validatePrices is the price part of `talon validate`: every model the
// gateway configuration and the checked use cases name must have a price. A
// finding is a warning; with --strict it fails, so that CI can stop a change
// whose first request would be refused.
func validatePrices(w io.Writer, cfg *config.Config, osc offlineServeContext, useCases []pricecheck.UseCase, strict bool) error {
	file := cfg.ServedPricingPath()
	table, loadErr := pricing.InEffect(file)
	n := 0
	if loadErr != nil && table.Provenance().FallbackReason != "missing" {
		n++
		fmt.Fprintf(w, "⚠ %v\n    → Fix the file: until then Talon uses the prices built into it, not yours\n", loadErr)
	}
	n += printPriceCheck(w, pricecheck.Check(pricecheck.Input{Prices: table, File: file, Gateway: osc.Gateway, UseCases: useCases, Native: cfg.UsesProvider}))
	if n > 0 && strict {
		return fmt.Errorf("strict validation: %d price finding(s), listed above", n)
	}
	return nil
}
