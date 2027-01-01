package doctor

import (
	"context"
	"errors"
	"fmt"
	"os"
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
// when serve would refuse to start on the prices or would not use the file, and
// model_prices warns with the models whose requests are refused. price_dates and
// price_region say what the prices rest on.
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
	report := pricecheck.Check(pricecheck.Input{Prices: table, File: file, Gateway: gw, UseCases: pricecheck.UseCases(agents), Native: cfg.UsesProvider})
	out := []CheckResult{checkPriceList(ctx, cfg, table, loadErr, file)}
	for _, p := range report.Problems {
		out = append(out, CheckResult{
			Name: "price_list_entry", Category: "config", Status: "warn",
			Message: report.ProblemMessage(p),
			Fix:     "Correct the entry, give `revision` a new name and restart talon serve",
		})
	}
	out = append(out, modelPriceResults(report)...)
	called := calledProviders(cfg, gw, table)
	out = append(out, checkPriceDates(table, called, file, time.Now())...)
	return append(out, checkPriceRegions(table, called, gw, file)...)
}

func checkPriceList(ctx context.Context, cfg *config.Config, table *pricing.PricingTable, loadErr error, file string) CheckResult {
	r := CheckResult{Name: "price_list", Category: "config", Status: "pass"}
	prov, now := table.Provenance(), time.Now()
	switch prov.FallbackReason {
	case "":
		r.Message = file + " (" + priceListFacts(table) + ")"
	case "missing":
		r.Message = fmt.Sprintf("no file at %s: Talon uses the list built into it (%s). `%s` writes the file", file, priceListFacts(table), pricing.UpdateCommand)
	default:
		r.Status = "fail"
		r.Message = fmt.Sprintf("%v: talon serve would ignore the file and use the prices built into Talon", loadErr)
		r.Fix = "Correct the file, or move it aside to use the built-in list on purpose"
	}
	start := nextStart(ctx, cfg, prov, now)
	switch {
	case start.Refusal != nil && r.Status == "fail":
		r.Message += ", and refuses to start with those: " + pricecheck.RefusalText(start.Refusal, file)
	case start.Refusal != nil:
		r.Status, r.Message = "fail", "talon serve refuses to start: "+pricecheck.RefusalText(start.Refusal, file)
		r.Fix = pricecheck.StartFix(start.Refusal, file, now)
	case r.Status == "fail":
	case start.HistoryError != nil:
		r.Status = "warn"
		r.Message += fmt.Sprintf(". Whether talon serve starts on it is not known: the prices of earlier starts cannot be read (%v)", start.HistoryError)
		r.Fix = "Run talon doctor as the user, and with the signing key, that talon serve runs with"
	case start.Unverified > 0:
		r.Status = "warn"
		r.Message += fmt.Sprintf(". %d record(s) of earlier starts fail signature verification, so neither talon serve nor this check uses them", start.Unverified)
		r.Fix = "Check that TALON_SIGNING_KEY is the one talon serve runs with. If it is, these records were changed after they were written"
	}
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

// nextStart asks the installation's activation history, read only, what a start
// with these prices does. Without an evidence store there is no history.
func nextStart(ctx context.Context, cfg *config.Config, prov pricing.Provenance, now time.Time) pricecheck.Start {
	path := cfg.EvidenceDBPath()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return pricecheck.NextStart(ctx, nil, prov, now)
	}
	store, err := evidence.OpenForInspection(path, cfg.SigningKey)
	if err != nil {
		start := pricecheck.NextStart(ctx, nil, prov, now)
		start.HistoryError = err
		return start
	}
	defer store.Close()
	return pricecheck.NextStart(ctx, store, prov, now)
}

func modelPriceResults(report *pricecheck.Report) []CheckResult {
	if len(report.Missing) == 0 {
		return []CheckResult{{Name: "model_prices", Category: "config", Status: "pass", Message: report.Summary()}}
	}
	out := make([]CheckResult, 0, len(report.Missing))
	for i := range report.Missing {
		out = append(out, CheckResult{Name: "model_prices", Category: "config", Status: "warn", Message: report.Missing[i].Message(), Fix: report.Fix(report.Missing[i])})
	}
	return out
}
