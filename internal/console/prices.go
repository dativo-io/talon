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
	in     pricecheck.Input
	table  *pricing.PricingTable
	report *pricecheck.Report
	// unusable says why the price file cannot be used ("" when it can, or
	// when there is none and the built-in list applies).
	unusable string
	// gatewayError says why the gateway configuration could not be read, so
	// that the models it names are not known.
	gatewayError string
	// loaded is the pricing the last `talon serve` start recorded, nil when
	// that is not known, and then unknownWhy says why.
	loaded     *evidence.PricingActivation
	loadedAt   time.Time
	unknownWhy string
	// next is what the next start does with the prices on disk.
	next pricecheck.Start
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
	in := pricecheck.Input{Prices: f.table, File: src.PriceList, Native: src.NativeProvider}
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
	f.in, f.report = in, pricecheck.Check(in)
	f.loadedPrices(ctx, s.cfg.Evidence)
	f.next = pricecheck.NextStart(ctx, s.cfg.Evidence, f.table.Provenance(), s.now())
	return f
}

// loadedPrices reads which prices the last start of talon serve recorded.
func (f *priceFacts) loadedPrices(ctx context.Context, store *evidence.Store) {
	if store == nil {
		f.unknownWhy = "there is no evidence store"
		return
	}
	act, at, verified, err := store.LatestPricingActivation(ctx, evidence.PricingProcessServe)
	switch {
	case err != nil:
		f.unknownWhy = "its record cannot be read: " + err.Error()
	case act == nil:
		f.unknownWhy = "no start recorded its prices"
	case !verified:
		f.unknownWhy = "the signature of its record does not verify"
	default:
		f.loaded, f.loadedAt = act, at
	}
}

// stale reports that the last start loaded other prices than those on disk. It
// is false as well when it is not known what was loaded: see inUse.
func (f *priceFacts) stale() bool {
	return f.loaded != nil && f.loaded.Digest != f.table.Provenance().Digest
}

// inUse reports that the prices on disk are proven to be the ones talon serve
// has loaded, by a start after at.
func (f *priceFacts) inUse(at time.Time) bool {
	return f.loaded != nil && f.loaded.Digest == f.table.Provenance().Digest && f.loadedAt.After(at)
}

// restart says what restarting does for prices that are on disk only.
func (f *priceFacts) restart(now time.Time) string {
	switch {
	case f.next.Refusal != nil:
		return "But talon serve refuses to start with this list. " + plainText(pricecheck.StartFix(f.next.Refusal, f.report.File, now)) + ", then restart talon serve"
	case f.loaded == nil:
		return "Which prices talon serve uses is not known (" + f.unknownWhy + "). Restart it to use this list"
	case f.next.HistoryError != nil:
		return "Whether talon serve starts with it is not known: the prices of earlier starts cannot be read"
	}
	return "Restart talon serve to use it"
}

// notLoaded words the difference between the prices in use and those on disk.
func (f *priceFacts) notLoaded() string {
	return fmt.Sprintf("talon serve loaded %s on %s; %s now holds other prices (%s). They apply when talon serve restarts",
		revisionName(f.loaded.Revision), f.loadedAt.UTC().Format("2006-01-02 15:04 UTC"), f.report.File, revisionName(f.table.Provenance().Revision))
}

// refused words why the next start fails, and which prices a running process
// uses until then.
func (f *priceFacts) refused(running bool, now time.Time) string {
	why := pricecheck.RefusalText(f.next.Refusal, f.report.File)
	why = strings.ToUpper(why[:1]) + why[1:] + ". " + pricecheck.StartFix(f.next.Refusal, f.report.File, now)
	if f.stale() && running {
		why += fmt.Sprintf(". The running talon serve still uses %s, loaded on %s", revisionName(f.loaded.Revision), f.loadedAt.UTC().Format("2006-01-02 15:04 UTC"))
	}
	return plainText(why)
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
	running := len(runningDataPlane(rt)) > 0
	switch {
	case f.next.Refusal != nil:
		add("price_list_refused", "talon serve would refuse to start with the prices on disk", "every AI use case at the next start", f.refused(running, now))
	case f.stale() && running:
		add("price_list_not_loaded", "Prices on disk are not in use yet", "costs, caps and refusals until talon serve restarts", f.notLoaded())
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
	case f.loaded == nil && running:
		d.State, d.Reason = ReadyUnknown, "which prices talon serve uses is not known: "+f.unknownWhy+". On disk, "+f.report.Summary()
	default:
		d.Reason = f.report.Summary() + "; prices from " + priceSource(f)
	}
	return d, findings
}

// missingPrices words the configured models without a price of one route as a
// single finding: they share the consequence and the remedy.
func missingPrices(r *pricecheck.Report, route pricecheck.Route) (title, affected, why string) {
	var names, useCases []string
	var found []pricecheck.Missing
	models := 0
	for i := range r.Missing {
		m := &r.Missing[i]
		if m.Route != route {
			continue
		}
		found = append(found, *m)
		if m.Model != "" {
			models++
		}
		names = append(names, m.Name())
		useCases = append(useCases, m.UseCases...)
	}
	if len(found) == 0 {
		return "", "", ""
	}
	affected = "any use case that calls them"
	if len(useCases) > 0 {
		slices.Sort(useCases)
		affected = strings.Join(slices.Compact(useCases), ", ")
	}
	consequence := found[0].Consequence()
	if len(found) > 1 {
		consequence = pricecheck.ConsequenceOfSeveral(route)
	}
	return missingTitle(models, len(names)-models), affected, strings.Join(names, ", ") + ": " + consequence + ". " + plainText(r.Fix(found...))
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
// because the model had no price. A refusal is history, and left out, when a rule
// blocks the model by now, or when the list on disk has a price and a later start
// is proven to have loaded it.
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
		if priced && f.inUse(r.NewestAt) || f.in.Blocks(r.AgentID, r.Provider, r.Model) {
			continue
		}
		if n := len(groups); n == 0 || groups[n-1].key != r.UseCaseKey {
			groups = append(groups, &refusedModels{key: r.UseCaseKey})
		}
		g := groups[len(groups)-1]
		g.models = append(g.models, r.Model+" on provider "+r.Provider)
		g.requests += r.Count
		if r.NewestAt.After(g.newest) {
			g.newest = r.NewestAt.UTC()
		}
		if !priced {
			g.unpriced = append(g.unpriced, f.in.Remedy(r.Provider, r.Model))
		}
	}
	out := make([]Finding, len(groups))
	for i, g := range groups {
		out[i] = g.finding(f, s.now())
	}
	return out
}

// refusedModels is what one use case was refused today for a missing price.
type refusedModels struct {
	key      evidence.UseCaseKey
	models   []string
	requests int
	newest   time.Time
	// unpriced are the remedies of those the list on disk has no price for
	// either. The others have one that is not proven to be in use.
	unpriced []pricing.Remedy
}

func (g *refusedModels) finding(f *priceFacts, now time.Time) Finding {
	remedy := "The price list has a price now. " + f.restart(now)
	if len(g.unpriced) > 0 {
		remedy = plainText(pricecheck.Fix(f.report.File, f.table.Provenance(), g.unpriced))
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
