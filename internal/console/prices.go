package console

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/fleetview"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/pricing"
)

// Model prices in the readiness (#760). Two different facts are reported. The
// configuration names a model the price list has no price for: known before any
// request, from the files on disk (pricecheck, which talon serve, validate and
// doctor use too). And requests were refused today for a missing price: the
// only sign when no model list is configured, from the signed evidence. Prices
// are read when Talon starts, so a list edited since then is reported too:
// otherwise a corrected file would clear the warning while the gateway still
// refuses the model.

// priceFacts is what the console established about prices just now.
type priceFacts struct {
	table  *pricing.PricingTable
	report *pricecheck.Report
	// unusable says why the price file cannot be used ("" when it can, or
	// when there is none and the built-in list applies).
	unusable string
	// gatewayError says why the gateway configuration could not be read, so
	// that the models it names are not known.
	gatewayError string
	// loaded is the pricing the last `talon serve` start recorded, and nil
	// when none was recorded or its signature does not verify.
	loaded   *evidence.PricingActivation
	loadedAt time.Time
}

func (s *Service) priceFacts(ctx context.Context) *priceFacts {
	src := s.cfg.ConfigSources
	if src.PriceList == "" {
		return nil
	}
	f := &priceFacts{}
	var err error
	if f.table, err = pricing.InEffect(src.PriceList); err != nil && f.table.Provenance().FallbackReason != "missing" {
		f.unusable = err.Error()
	}
	in := pricecheck.Input{Prices: f.table, File: src.PriceList}
	if src.GatewayConfig != "" {
		gw, err := gateway.LoadGatewayConfig(src.GatewayConfig)
		switch {
		case err == nil:
			in.Gateway = gw
		case !errors.Is(err, os.ErrNotExist):
			f.gatewayError = err.Error()
		}
	}
	if src.AgentsDir != "" || src.DefaultPolicy != "" {
		if scan, err := fleetview.Scan(ctx, src.AgentsDir, src.DefaultPolicy); err == nil {
			in.UseCases = pricecheck.UseCases(scan.Agents)
		}
	}
	f.report = pricecheck.Check(in)
	if s.cfg.Evidence != nil {
		if act, at, verified, err := s.cfg.Evidence.LatestPricingActivation(ctx, evidence.PricingProcessServe); err == nil && verified && act != nil {
			f.loaded, f.loadedAt = act, at
		}
	}
	return f
}

// stale reports that the last start loaded other prices than those on disk.
func (f *priceFacts) stale() bool {
	return f.loaded != nil && f.loaded.Digest != f.table.Provenance().Digest
}

// modelPricesDimension answers whether every configured model has a price,
// from the files on disk.
func modelPricesDimension(f *priceFacts, rt Runtime, now time.Time) (ReadinessDimension, []Finding) {
	at := now.UTC()
	d := ReadinessDimension{Key: DimModelPrices, Label: "Model prices", State: ReadyOK, Source: SourceConfigFiles, ObservedAt: &at}
	var findings []Finding
	add := func(code, title, affected, why string) {
		findings = append(findings, Finding{Severity: SeverityWarning, Code: code, Title: title, Affected: affected, Why: why, Source: SourceConfigFiles, ObservedAt: &at, Link: "/system"})
	}
	file := f.report.File
	if f.unusable != "" {
		add("price_list_unusable", "The price list cannot be used", "every cost and spending cap",
			f.unusable+". When talon serve starts it ignores the file and uses the prices built into Talon")
	}
	if n := len(f.report.Problems); n > 0 {
		var entries []string
		for _, p := range f.report.Problems {
			entries = append(entries, p.String())
		}
		title := "An entry of the price list does not state its price"
		if n > 1 {
			title = fmt.Sprintf("%d entries of the price list do not state their price", n)
		}
		add("price_list_entries", title, "requests for the models of these entries", plainText(file+": "+strings.Join(entries, "; ")))
	}
	for _, route := range []pricecheck.Route{pricecheck.RouteGateway, pricecheck.RouteNative} {
		if title, affected, why := missingPrices(f.report, route); title != "" {
			add("models_without_price", title, affected, why)
		}
	}
	if f.stale() && len(runningDataPlane(rt)) > 0 {
		add("price_list_not_loaded", "Prices on disk are not in use yet", "costs, caps and refusals until talon serve restarts",
			fmt.Sprintf("talon serve loaded %s on %s; %s now holds other prices (%s). They apply when talon serve restarts",
				revisionName(f.loaded.Revision), f.loadedAt.UTC().Format("2006-01-02 15:04 UTC"), file, revisionName(f.table.Provenance().Revision)))
	}
	switch {
	case len(findings) > 0:
		d.State = ReadyDegraded
		why := make([]string, len(findings))
		for i := range findings {
			why[i] = findings[i].Title + ": " + findings[i].Why
		}
		d.Reason = strings.Join(why, ". ")
	case f.gatewayError != "":
		d.State, d.Reason = ReadyUnknown, "the gateway configuration cannot be read, so which models it names is unknown: "+f.gatewayError
	default:
		d.Reason = f.report.Summary() + "; prices from " + priceSource(f)
	}
	return d, findings
}

// missingPrices words the configured models without a price of one route as a
// single finding: they share the consequence and the remedy.
func missingPrices(r *pricecheck.Report, route pricecheck.Route) (title, affected, why string) {
	var names, useCases []string
	var first *pricecheck.Missing
	models, shipped := 0, true
	for i := range r.Missing {
		m := &r.Missing[i]
		if m.Route != route {
			continue
		}
		if first == nil {
			first = m
		}
		if m.Model != "" {
			models++
		}
		names = append(names, m.Name())
		useCases = append(useCases, m.UseCases...)
		shipped = shipped && m.Shipped
	}
	if first == nil {
		return "", "", ""
	}
	affected = "any use case that calls them"
	if len(useCases) > 0 {
		slices.Sort(useCases)
		affected = strings.Join(slices.Compact(useCases), ", ")
	}
	consequence, remedy := first.Consequence(), r.Fix(*first)
	if len(names) > 1 {
		consequence = pricecheck.ConsequenceOfSeveral(route)
		remedy = "Add their prices to " + r.File + ", give revision a new name and restart talon serve"
		if shipped && r.Prices.Source == pricing.SourceFile {
			remedy = "This Talon has prices for them that " + r.File + " lacks: run " + pricing.UpdateCommand + ", then restart talon serve"
		}
	}
	return missingTitle(models, len(names)-models), affected, strings.Join(names, ", ") + ": " + consequence + ". " + plainText(remedy)
}

func missingTitle(models, providers int) string {
	switch {
	case models > 0 && providers > 0:
		return "Configured models and providers have no price"
	case models == 1:
		return "1 configured model has no price"
	case models > 1:
		return fmt.Sprintf("%d configured models have no price", models)
	case providers == 1:
		return "1 configured provider has no prices"
	}
	return fmt.Sprintf("%d configured providers have no prices", providers)
}

// plainText drops the backticks of a message written for a terminal: the
// console shows findings as text.
func plainText(s string) string { return strings.ReplaceAll(s, "`", "") }

// refusedForPrice is one finding per use case whose requests were refused today
// because the model had no price. A model that has one now, loaded by the
// running process, is history and is left out.
func (s *Service) refusedForPrice(ctx context.Context, tenant, agent string, f *priceFacts) []Finding {
	if f == nil || s.cfg.Evidence == nil {
		return nil
	}
	w := costs.WindowAt(s.now())
	refused, err := s.cfg.Evidence.UnpricedRefusals(ctx, tenant, agent, w.DayStart, w.DayEnd)
	if err != nil {
		return nil // the evidence store's own dimension reports it
	}
	var groups []*refusedModels // the rows come ordered by use case
	for _, r := range refused {
		_, priced, _ := f.table.Rates(r.Provider, r.Model)
		if priced && !f.stale() {
			continue
		}
		if n := len(groups); n == 0 || groups[n-1].key != r.UseCaseKey {
			groups = append(groups, &refusedModels{key: r.UseCaseKey, priced: true, shipped: f.table.Provenance().Source == pricing.SourceFile})
		}
		groups[len(groups)-1].add(r, priced)
	}
	out := make([]Finding, len(groups))
	for i, g := range groups {
		out[i] = g.finding(f.report.File)
	}
	return out
}

// refusedModels is what one use case was refused today for a missing price.
type refusedModels struct {
	key      evidence.UseCaseKey
	models   []string
	requests int
	newest   time.Time
	// priced: the list on disk has a price for every one of them by now.
	// shipped: that list or the one built into this Talon has.
	priced, shipped bool
}

func (g *refusedModels) add(r evidence.UnpricedRefusal, priced bool) {
	g.models = append(g.models, r.Model+" on provider "+r.Provider)
	g.requests += r.Count
	if r.NewestAt.After(g.newest) {
		g.newest = r.NewestAt.UTC()
	}
	_, ships, _ := pricing.Embedded().Rates(r.Provider, r.Model)
	g.priced, g.shipped = g.priced && priced, g.shipped && (priced || ships)
}

func (g *refusedModels) finding(file string) Finding {
	it := "it"
	if len(g.models) > 1 {
		it = "them"
	}
	remedy := "Add " + it + " to " + file + " and restart talon serve"
	switch {
	case g.priced:
		remedy = "The price list has a price now: restart talon serve to use it"
	case g.shipped:
		remedy = "This Talon has a price for " + it + " that " + file + " lacks: run " + pricing.UpdateCommand + ", then restart talon serve"
	}
	return Finding{
		Severity: SeverityWarning, Code: "requests_refused_no_price", Scope: FindingUseCase,
		Title:    g.key.AgentID + ": " + plural(g.requests, "request") + " refused today for a missing price",
		Affected: "AI use case " + g.key.AgentID + " (tenant " + g.key.TenantID + ")",
		Why:      strings.Join(g.models, ", ") + ". " + remedy,
		Source:   SourceEvidenceStore, ObservedAt: &g.newest,
		Link:     "/use-cases/" + url.PathEscape(g.key.AgentID) + "?tenant=" + url.QueryEscape(g.key.TenantID),
		TenantID: g.key.TenantID, UseCase: g.key.AgentID,
	}
}

func revisionName(rev string) string {
	if rev == "" {
		return "a list without a revision"
	}
	return "revision " + rev
}

func priceSource(f *priceFacts) string {
	p := f.table.Provenance()
	if p.Source == pricing.SourceFile {
		return f.report.File + " (" + revisionName(p.Revision) + ")"
	}
	return "the list built into Talon (" + revisionName(p.Revision) + "): there is no file at " + f.report.File
}
