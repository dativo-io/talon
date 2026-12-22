package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/pricing"
)

// checkPrices reports the price list `talon serve` of this installation would
// load and the configured models it has no price for (#760): price_list fails
// when serve would refuse to start on the file or would not use it, and
// model_prices warns with the models whose requests are refused.
func checkPrices(ctx context.Context, cfg *config.Config, gatewayConfigPath string, agents []agentcatalog.CatalogAgent) []CheckResult {
	file := cfg.ServedPricingPath()
	table, loadErr := pricing.InEffect(file)
	var gw *gateway.GatewayConfig
	if gatewayConfigPath != "" {
		// A configuration that does not load is reported by gateway_config_valid.
		if loaded, err := gateway.LoadGatewayConfig(gatewayConfigPath); err == nil {
			gw = loaded
		}
	}
	report := pricecheck.Check(pricecheck.Input{Prices: table, File: file, Gateway: gw, UseCases: pricecheck.UseCases(agents)})
	out := []CheckResult{checkPriceList(ctx, cfg, table, loadErr, file)}
	for _, p := range report.Problems {
		out = append(out, CheckResult{
			Name: "price_list_entry", Category: "config", Status: "warn",
			Message: report.ProblemMessage(p),
			Fix:     "Correct the entry, give `revision` a new name and restart talon serve",
		})
	}
	return append(out, modelPriceResults(report, table)...)
}

func checkPriceList(ctx context.Context, cfg *config.Config, table *pricing.PricingTable, loadErr error, file string) CheckResult {
	r := CheckResult{Name: "price_list", Category: "config"}
	prov := table.Provenance()
	switch prov.FallbackReason {
	case "":
	case "missing":
		r.Status = "pass"
		r.Message = fmt.Sprintf("no file at %s: Talon uses the list built into it (%s). `%s` writes the file", file, priceListFacts(table), pricecheck.UpdateCommand)
		return r
	default:
		r.Status = "fail"
		r.Message = fmt.Sprintf("%v: talon serve would ignore the file and use the prices built into Talon", loadErr)
		r.Fix = "Correct the file, or move it aside to use the built-in list on purpose"
		return r
	}
	if err := pricing.CheckProvenance(prov); err != nil {
		r.Status, r.Message = "fail", fmt.Sprintf("talon serve refuses to start: %v", err)
		var conflict *pricing.ErrRevisionConflict
		if errors.As(err, &conflict) {
			r.Message = fmt.Sprintf("talon serve refuses to start: the prices in %s are not the shipped ones, but the file still carries their revision %q", file, conflict.Revision)
		}
		r.Fix = "Give `revision` in " + file + " a name of your own, for example \"acme-" + time.Now().Format("2006-01-02") + "\""
		return r
	}
	if prior, at := priceRevisionConflict(ctx, cfg, prov); prior != nil {
		r.Status = "fail"
		r.Message = fmt.Sprintf("talon serve refuses to start: revision %q already names other prices in this installation (loaded %s)", prov.Revision, at.Format(time.RFC3339))
		r.Fix = "Give `revision` in " + file + " a new name: the prices changed since that start"
		return r
	}
	r.Status, r.Message = "pass", file+" ("+priceListFacts(table)+")"
	return r
}

// priceListFacts names a list and its size in a few words.
func priceListFacts(t *pricing.PricingTable) string {
	prov := t.Provenance()
	rev := "no revision"
	if prov.Revision != "" {
		rev = "revision " + prov.Revision
	}
	return fmt.Sprintf("%s, %d models, %s", rev, t.PricedModels(), prov.Currency)
}

// priceRevisionConflict asks this installation's activation history, read
// only, whether the revision has already named other prices. A store that does
// not exist or cannot be read answers nothing: evidence_db reports it.
func priceRevisionConflict(ctx context.Context, cfg *config.Config, prov pricing.Provenance) (*evidence.PricingActivation, time.Time) {
	path := cfg.EvidenceDBPath()
	if _, err := os.Stat(path); err != nil {
		return nil, time.Time{}
	}
	store, err := evidence.OpenReadOnly(path, cfg.SigningKey)
	if err != nil {
		return nil, time.Time{}
	}
	defer store.Close()
	prior, at, err := store.PricingRevisionConflict(ctx, evidence.PricingActivation{Revision: prov.Revision, Digest: prov.Digest})
	if err != nil {
		return nil, time.Time{}
	}
	return prior, at
}

func modelPriceResults(report *pricecheck.Report, table *pricing.PricingTable) []CheckResult {
	if len(report.Missing) == 0 {
		return []CheckResult{{Name: "model_prices", Category: "config", Status: "pass", Message: pricedMessage(report, table)}}
	}
	out := make([]CheckResult, 0, len(report.Missing))
	for _, m := range report.Missing {
		out = append(out, CheckResult{Name: "model_prices", Category: "config", Status: "warn", Message: m.Message(), Fix: report.Fix(m)})
	}
	return out
}

// pricedMessage says what was checked and what cannot be: without a model
// list, an application may ask for a model nobody configured.
func pricedMessage(report *pricecheck.Report, table *pricing.PricingTable) string {
	var parts []string
	if report.Checked > 0 {
		parts = append(parts, fmt.Sprintf("every configured model has a price (%d checked)", report.Checked))
	}
	for _, p := range report.Open {
		if n := table.ModelCount(p); n > 0 {
			parts = append(parts, fmt.Sprintf("%s: %d models have a price, and a request for any other is refused (no model list is configured)", p, n))
		}
	}
	if len(parts) == 0 {
		return "no model is configured by name, so there is nothing to check"
	}
	return strings.Join(parts, "; ")
}
