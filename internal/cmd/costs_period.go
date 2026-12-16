package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
)

// `talon costs --period` prints the period report (#645): the projection
// the Operations Console reads, built by the same function. This file only
// chooses the query and renders the result.

var (
	costsPeriod string
	costsBy     string
	// costsSessions adds the period's identified sessions to the report.
	costsSessions bool
	// costsCurrency is the recorded currency the breakdown is ranked in.
	costsCurrency string
)

// periodDimension is the breakdown --period reads: --by, or the historical
// grouping flags, which keep their meaning (--by-team is the team
// configured on the AI use case).
func periodDimension() (costs.Dimension, error) {
	chosen := map[costs.Dimension]bool{}
	if by := strings.TrimSpace(costsBy); by != "" {
		chosen[costs.Dimension(by)] = true
	}
	if costsByModel {
		chosen[costs.DimensionModel] = true
	}
	if costsByProvider {
		chosen[costs.DimensionProvider] = true
	}
	if costsByTeam {
		chosen[costs.DimensionApplicationTeam] = true
	}
	switch len(chosen) {
	case 0:
		return costs.DimensionApplication, nil
	case 1:
		for d := range chosen {
			return d, nil
		}
	}
	return "", fmt.Errorf("choose one grouping: --by, --by-model, --by-provider or --by-team")
}

func costsPeriodReport(ctx context.Context, cmd *cobra.Command, cfg *config.Config, store *evidence.Store, currency string) error {
	dimension, err := periodDimension()
	if err != nil {
		return err
	}
	query := costs.PeriodQuery{
		TenantID: strings.TrimSpace(costsTenant), AllTenants: costsAllTenants, AgentID: strings.TrimSpace(costsAgent),
		Preset: costs.Preset(strings.TrimSpace(costsPeriod)), Dimension: dimension,
		SessionList: costsSessions, Currency: strings.TrimSpace(costsCurrency),
	}
	if !costsAllTenants { // caps are per AI use case: the installation has none
		query.Budgets = cliBudgetResolver{cfg: cfg, notes: cmd.ErrOrStderr()}
	}
	rep, err := costs.BuildPeriodReport(ctx, store, query, currency)
	if err != nil {
		return err
	}
	out := cmd.OutOrStdout()
	if costsJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	renderPeriodReport(out, rep)
	return nil
}

var presetLabels = map[costs.Preset]string{
	costs.PresetToday: "Today", costs.Preset7Days: "Last 7 days", costs.Preset30Days: "Last 30 days", costs.PresetMonth: "This month",
}

var dimensionLabels = map[costs.Dimension]string{
	costs.DimensionApplication: "Application", costs.DimensionModel: "Model", costs.DimensionProvider: "Provider",
	costs.DimensionConsumerDepartment: "Consumer department", costs.DimensionConsumerTeam: "Consumer team",
	costs.DimensionConsumer: "Person or service", costs.DimensionApplicationTeam: "Application team",
}

// periodAmount prints an amount per currency, never added across units; an
// amount without a recorded currency is printed without one.
func periodAmount(a costs.Amount) string {
	s := "none recorded"
	if len(a.Amounts) > 0 {
		s = receiptAmounts(a.Amounts)
	}
	if a.UnknownCurrency != nil {
		s += fmt.Sprintf(" + %s in no recorded currency", formatCost(a.UnknownCurrency.Amount))
	}
	return s
}

func signedMoney(currency string, v float64) string {
	if v < 0 {
		return "-" + formatMoney(currency, -v)
	}
	return "+" + formatMoney(currency, v)
}

func joinCodes[T ~string](codes []T) string {
	parts := make([]string, len(codes))
	for i, c := range codes {
		parts[i] = string(c)
	}
	return strings.Join(parts, ", ")
}

// periodChange prints a change, or why there is none. format renders the
// absolute difference.
func periodChange(c costs.Change, format func(float64) string) string {
	if c.Absolute == nil {
		return "not compared (" + joinCodes(c.Reasons) + ")"
	}
	s := format(*c.Absolute)
	if c.Relative != nil {
		s += fmt.Sprintf(" (%+.1f%%)", *c.Relative*100)
	}
	return s
}

func signedCount(v float64) string { return fmt.Sprintf("%+d", int(v)) }

// countNoun is n with its noun in the matching number: "1 request", "2
// requests" (#721). plural is the noun's plural form.
func countNoun(n int, singular, plural string) string {
	if n == 1 {
		return "1 " + singular
	}
	return fmt.Sprintf("%d %s", n, plural)
}

// ofTotal is "n of total <noun>", the noun agreeing with the total: "1 of 1
// record", "1 of 2 records".
func ofTotal(n, total int, singular, plural string) string {
	return fmt.Sprintf("%d of %s", n, countNoun(total, singular, plural))
}

// agree is the verb form for a subject counted n: singular for 1.
func agree(n int, singular, plural string) string {
	if n == 1 {
		return singular
	}
	return plural
}

func periodRatio(r costs.Ratio, format func(float64) string) string {
	if r.Value == nil {
		return "n/a (" + joinCodes(r.Unavailable) + ")"
	}
	return format(*r.Value)
}

// cacheCoverage states which records cache figures were computed over: how
// many of those with usage, which were left out, and which of the included
// ones qualify the figures. Two scopes with the same amounts and different
// coverage must not read alike.
func cacheCoverage(c costs.CacheCoverage) string {
	out := ofTotal(c.RecordsIncluded, c.RecordsWithUsage, "record", "records") + " with usage in input cost"
	for _, n := range []struct {
		records int
		what    string
	}{
		{c.RatesNotRecorded, "left out, no recorded rates"},
		{c.CacheWriteEstimated, "left out, cache-write amount estimated"},
		{c.SettlementAdjustment, "left out, settlement adjustment of an earlier estimate"},
		{c.CacheCountUnknown, "without a complete cache count"},
		{c.CacheAtInputRate, "with cache tokens priced at the input rate"},
		{c.PromptTierEstimated, "at highest-tier rates, an upper estimate"},
	} {
		if n.records > 0 {
			out += fmt.Sprintf("; %d %s", n.records, n.what)
		}
	}
	return out
}

// printCacheEconomics prints the input cost at recorded rates against the
// same tokens at the recorded fresh-input rate (#584), for the scope and,
// when it has several, for each model. The second amount is a price-list
// estimate and the difference is not a saving; a negative difference is
// printed as one.
func printCacheEconomics(w io.Writer, ce *costs.CacheEconomics, byModel []costs.ModelCacheEconomics) {
	cov := ce.Coverage
	if cov.RecordsWithUsage == 0 {
		return
	}
	money := func(r costs.Ratio, format func(string, float64) string) string {
		return periodRatio(r, func(v float64) string { return format(r.Currency, v) })
	}
	fmt.Fprintf(w, "  Input cost at recorded rates: %s (%s)\n", money(ce.InputCost, formatMoney), cacheCoverage(cov))
	fmt.Fprintf(w, "    Same tokens uncached, estimated at recorded prices: %s · difference: %s · effective input per 1M tokens: %s\n",
		money(ce.InputCostUncachedEstimate, formatMoney), money(ce.DifferenceEstimate, signedMoney), money(ce.EffectiveInputPer1M, formatMoney))
	if len(byModel) < 2 {
		return
	}
	for i := range byModel {
		m := &byModel[i]
		fmt.Fprintf(w, "    %s/%s: input cost %s · difference: %s (%s)\n", m.Provider, m.Model,
			money(m.InputCost, formatMoney), money(m.DifferenceEstimate, signedMoney), cacheCoverage(m.Coverage))
	}
}

func percent(v float64) string { return fmt.Sprintf("%.1f%%", v*100) }

func sortedCurrencies[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for c := range m {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func renderPeriodReport(w io.Writer, r *costs.PeriodReport) {
	scope := "all tenants"
	if r.Scope.TenantScope == costs.TenantScopeTenant {
		scope = "tenant " + r.Scope.TenantID
		if r.Scope.AgentID != "" {
			scope += ", AI use case " + r.Scope.AgentID
		}
	}
	const stamp = "2006-01-02 15:04"
	fmt.Fprintf(w, "%s: %s, %s to %s UTC\n", presetLabels[r.Period.Preset], scope, r.Period.From.Format(stamp), r.Period.To.Format(stamp))
	fmt.Fprintf(w, "  Compared with %s to %s UTC. Talon-calculated from recorded traffic, not an invoice.\n\n",
		r.PreviousPeriod.From.Format(stamp), r.PreviousPeriod.To.Format(stamp))

	cur := &r.Current
	spend := costs.Amount{Amounts: cur.Receipt.Amounts, UnknownCurrency: cur.Receipt.UnknownCurrency}
	spendChanges := make([]string, 0, len(r.Change.Spend))
	for _, c := range sortedCurrencies(r.Change.Spend) {
		spendChanges = append(spendChanges, periodChange(r.Change.Spend[c], func(v float64) string { return signedMoney(c, v) }))
	}
	fmt.Fprintf(w, "  Observed spend     %s   %s\n", periodAmount(spend), strings.Join(spendChanges, ", "))
	fmt.Fprintf(w, "  Model requests     %d   %s\n", cur.ModelRequests, periodChange(r.Change.ModelRequests, signedCount))
	perRequest := func(v float64) string { return formatMoney(cur.CostPerRequest.Currency, v) }
	fmt.Fprintf(w, "  Cost per request   %s   %s\n", periodRatio(cur.CostPerRequest, perRequest),
		periodChange(r.Change.CostPerRequest, func(v float64) string { return signedMoney(cur.CostPerRequest.Currency, v) }))
	// A count of people measures only the requests that identify their
	// consumer: with none identified there is no count, and no zero.
	people, a := fmt.Sprintf("%d", cur.ActiveConsumers.Humans), cur.ActiveConsumers
	if a.Unmeasured() {
		people = "not measured"
	}
	fmt.Fprintf(w, "  Active people      %s   %s   (services: %d)\n", people, periodChange(r.Change.ActiveHumans, signedCount), a.Services)
	if a.Unidentified > 0 {
		// "Shared key" (#644) is the use case's own key with no principal
		// mapping; printed bare it read as one key shared by use cases (#721).
		fmt.Fprintf(w, "                     %s %s no individual consumer (use-case key, no principal mapping)\n",
			ofTotal(a.Unidentified, a.Requests, "governed request", "governed requests"), agree(a.Unidentified, "identifies", "identify"))
	}
	windows := make([]string, 0, len(r.Consumers.ActiveWindows))
	for _, a := range r.Consumers.ActiveWindows {
		windows = append(windows, fmt.Sprintf("%s %d", a.Window, a.Humans))
	}
	fmt.Fprintf(w, "                     distinct people to now: %s\n", strings.Join(windows, ", "))

	for _, g := range cur.Receipt.Completeness {
		fmt.Fprintf(w, "  ! %s: %s\n", g.Code, g.Detail)
	}
	if s := cur.Settlement; s.CarriedIn > 0 {
		fmt.Fprintf(w, "  ! %s %s in this period (%s)\n", countNoun(s.CarriedIn, "settlement record of an earlier request", "settlement records of earlier requests"),
			agree(s.CarriedIn, "is", "are"), periodAmount(s.CarriedInAmount))
	}

	printTokens(w, &cur.Receipt.Tokens)
	printCacheEconomics(w, &cur.CacheEconomics, cur.CacheEconomicsByModel)
	if d := r.BudgetDenials; d != nil && d.Total > 0 {
		fmt.Fprintf(w, "  ! %s denied by a spending cap before dispatch (newest evidence %s)\n", countNoun(d.Total, "request", "requests"), d.NewestEvidenceID)
	}
	if b := r.Budgets; b != nil {
		if len(b.Unavailable) > 0 {
			fmt.Fprintf(w, "  Budget utilization: n/a (%s)\n", joinCodes(b.Unavailable))
		}
		printBudgetUtilization(w, r.Currency, b.Daily, b.Monthly)
	}

	renderPeriodBreakdown(w, r)
	renderPeriodDrivers(w, r)
	renderPeriodSessions(w, r)
}

func renderPeriodBreakdown(w io.Writer, r *costs.PeriodReport) {
	fmt.Fprintf(w, "\n  By %s", strings.ToLower(dimensionLabels[r.Breakdown.Dimension]))
	if r.Breakdown.Currency != r.Currency {
		fmt.Fprintf(w, ", ranked and shared in %s", r.Breakdown.Currency)
	}
	fmt.Fprintln(w)
	if len(r.Breakdown.Rows) == 0 {
		fmt.Fprintln(w, "    no recorded activity in this period")
		return
	}
	for i := range r.Breakdown.Rows {
		row := &r.Breakdown.Rows[i]
		name := row.Key
		switch {
		case row.UnknownConsumer:
			name = "(no consumer established)"
		case name == "":
			name = "(none recorded)"
		}
		if row.TenantID != "" && r.Scope.TenantScope == costs.TenantScopeAllTenants {
			name = row.TenantID + "/" + name
		}
		if row.PrincipalType != "" {
			name += " [" + row.PrincipalType + "]"
		}
		line := fmt.Sprintf("    %-32s %s", name, periodAmount(row.Spend))
		if row.Share != nil {
			line += "  " + percent(*row.Share)
		}
		line += "  " + countNoun(row.ModelRequests, "request", "requests")
		if row.CostPerRequest.Value != nil {
			line += "  " + formatMoney(row.CostPerRequest.Currency, *row.CostPerRequest.Value) + "/request"
		}
		switch {
		case row.ConsumersUnidentified:
			line += "  people not measured"
		case row.ActiveHumans != nil:
			line += fmt.Sprintf("  %d people", *row.ActiveHumans)
		}
		for _, c := range sortedCurrencies(row.SpendChange) {
			line += "  " + periodChange(row.SpendChange[c], func(v float64) string { return signedMoney(c, v) })
		}
		fmt.Fprintln(w, line)
	}
}

func renderPeriodDrivers(w io.Writer, r *costs.PeriodReport) {
	d := &r.Drivers
	if d.Total == nil {
		fmt.Fprintf(w, "\n  Spending change: not decomposed (%s)\n", joinCodes(d.Unavailable))
		return
	}
	fmt.Fprintf(w, "\n  Spending change %s: measured contributions, not causes\n", signedMoney(d.Currency, *d.Total))
	line := func(label string, v *float64) {
		if v != nil {
			fmt.Fprintf(w, "    %-34s %s\n", label, signedMoney(d.Currency, *v))
		}
	}
	line("Request volume", d.RequestVolume)
	line("Model mix", d.ModelMix)
	line("Recorded prices", d.RecordedPrices)
	line("Tokens per request", d.TokensPerRequest)
	line("Within a model, not separated", d.WithinModelNotSeparated)
	line("Tool and other activity", d.OtherActivity)
	line("Not explained", d.NotExplained)
}

func renderPeriodSessions(w io.Writer, r *costs.PeriodReport) {
	s := &r.Sessions
	if s.Sessions == 0 {
		fmt.Fprintf(w, "\n  Sessions: no identified session in this period (%s)\n", economics.UnavailableNoIdentifiedSessions)
		return
	}
	fmt.Fprintf(w, "\n  Sessions: %d identified, %s", s.Sessions, periodAmount(s.Identified.Spend))
	if s.Coverage.Value != nil {
		fmt.Fprintf(w, " (%s of spend)", percent(*s.Coverage.Value))
	}
	if v := s.CostPerSession.Value; v != nil {
		fmt.Fprintf(w, ", %s per session in this period", formatMoney(s.CostPerSession.Currency, *v))
	}
	fmt.Fprintf(w, "\n    Ungrouped activity: %s over %s\n", periodAmount(s.Ungrouped.Spend), countNoun(s.Ungrouped.Records, "record", "records"))
	if n := s.AmbiguousIdentifiers; n > 0 {
		fmt.Fprintf(w, "    %s with more than one owner %s\n", countNoun(n, "identifier", "identifiers"), agree(n, "is not counted as a session", "are not counted as sessions"))
	}
	for i := range s.List {
		row := &s.List[i]
		owner := row.OwnerPrincipalID
		if owner == "" {
			owner = "unknown consumer"
		}
		earlier := ""
		if row.BeganEarlier {
			earlier = "  (began before the period)"
		}
		fmt.Fprintf(w, "    %s  %s/%s  %s  %s, %d denied, %d failed  %s  last %s%s\n",
			row.SessionID, row.TenantID, row.AgentID, owner, countNoun(row.Requests, "request", "requests"), row.Denied, row.Failed, periodAmount(row.Spend), row.LastActivity.UTC().Format("2006-01-02 15:04"), earlier)
	}
	if len(s.List) > 0 && len(s.List) < s.Sessions {
		fmt.Fprintf(w, "    the %d most recently active of %d\n", len(s.List), s.Sessions)
	}
}

// periodFlagHelp lists the presets for the flag's help.
func periodFlagHelp() string {
	names := make([]string, 0, len(costs.Presets()))
	for _, p := range costs.Presets() {
		names = append(names, string(p))
	}
	return "the period to report, one of " + strings.Join(names, ", ") + " (default " + string(costs.DefaultPreset) + "): spend, model requests, cost per request and active people against the previous period of equal length, UTC"
}

func byFlagHelp() string {
	names := make([]string, 0, len(costs.Dimensions()))
	for _, d := range costs.Dimensions() {
		names = append(names, string(d))
	}
	return "rank by " + strings.Join(names, ", ") + " (default application); the consumer dimensions and application_team need one tenant"
}

func init() {
	costsCmd.Flags().StringVar(&costsPeriod, "period", "", periodFlagHelp())
	costsCmd.Flags().StringVar(&costsBy, "by", "", byFlagHelp())
	costsCmd.Flags().BoolVar(&costsSessions, "sessions", false, "list the identified sessions of the period (owner, requests, denials, recorded cost)")
	costsCmd.Flags().StringVar(&costsCurrency, "currency", "", "rank and share the breakdown in this recorded currency, for example EUR (default: the pricing table's); nothing is converted")
}
