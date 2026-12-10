//go:build e2e

package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
)

// Receipt comparison (#583 Part B, D33–D42) is benchmark tooling outside
// the runtime: it reads two `talon costs receipt --json` documents of named
// workload runs and states, per metric, what may be compared. Talon ships
// no comparison command, API, configuration or stored experiment object;
// this file is the reproducible matched-workload proof, and its rules are
// the documented ones (docs/reference/financial-semantics.md, "Comparing
// receipts"), expressed in the vocabulary's comparison terms.

// runDeclaration is what the tooling, not Talon, knows about a comparison:
// the task cohort of each run, the variables it declares (controlled
// experiments only), and independent acceptance results when evaluated.
type runDeclaration struct {
	BaselineCohort, CandidateCohort string
	Variables                       []string // "model", "pricing_revision"
	BaselineQuality                 *float64 // independent acceptance rate; nil: not measured
	CandidateQuality                *float64
}

// metric is one figure on both sides. Delta is candidate − baseline;
// Relative is Delta / Baseline, absent for a zero baseline. Partial marks a
// figure that covers only part of the workload (the known-currency
// records), never its complete amount.
type metric struct {
	Available           bool
	Partial             bool
	Baseline, Candidate float64
	Delta               float64
	Relative            *float64
	Reasons             []economics.NotComparableReason
}

type comparison struct {
	Class         economics.ComparisonClass
	Comparability economics.Comparability
	Reasons       []economics.NotComparableReason
	// Pricing is the pricing identity comparison (D39): "same", "different"
	// or "unknown". Never repriced, normalized or simulated.
	Pricing string
	// Currency is the unit of Amount, or of KnownCurrencyAmount when only
	// that is available; empty when neither is.
	Currency string
	// Amount is the complete workload amount. KnownCurrencyAmount is set
	// only when either side also charged records of unknown currency: the
	// known-currency totals, labeled partial, an observation on its own and
	// never the workload's cost.
	Amount              metric
	KnownCurrencyAmount *metric
	Input               metric
	Output              metric
	Cache               metric
	Latency             metric // mean ms at Talon's boundary, reported on its own (D41)
}

func gapSet(r *costs.Receipt) map[economics.Completeness]bool {
	out := map[economics.Completeness]bool{}
	for _, g := range r.Completeness {
		out[g.Code] = true
	}
	return out
}

// pricingIdentity is a receipt's set of declared pricing identities, or ok
// false when any record's identity is unknown or only a digest.
func pricingIdentity(r *costs.Receipt) (ids []string, ok bool) {
	for _, p := range r.Pricing {
		if p.Provenance != economics.ProvenanceRevisionRecorded {
			return nil, false
		}
		ids = append(ids, p.Revision+"|"+p.Digest)
	}
	slices.Sort(ids)
	return ids, true
}

func modelSet(r *costs.Receipt) []string {
	var out []string
	for _, m := range r.Models {
		out = append(out, m.Provider+"/"+m.Model)
	}
	slices.Sort(out)
	return out
}

func newMetric(b, c float64) metric {
	m := metric{Available: true, Baseline: b, Candidate: c, Delta: c - b}
	if b > 0 {
		rel := m.Delta / b
		m.Relative = &rel
	} else {
		m.Reasons = append(m.Reasons, economics.ReasonZeroBaseline)
	}
	return m
}

func unavailable(reasons ...economics.NotComparableReason) metric {
	return metric{Reasons: reasons}
}

// reasons collects not-comparable reasons once each, in order of finding.
type reasons []economics.NotComparableReason

func (r *reasons) add(rs ...economics.NotComparableReason) {
	for _, x := range rs {
		if !slices.Contains(*r, x) {
			*r = append(*r, x)
		}
	}
}

// compareReceipts applies the matched/controlled comparison rules to two
// receipts. Every metric keeps its own availability (D38); overall
// comparability is strict. It never names a winner or a saving (D40).
func compareReceipts(class economics.ComparisonClass, base, cand *costs.Receipt, d runDeclaration) comparison {
	out := comparison{Class: class, Pricing: "unknown"}
	var overall reasons
	if base.Records == 0 || cand.Records == 0 {
		none := unavailable(economics.ReasonEmptySide)
		out.Amount, out.Input, out.Output, out.Cache, out.Latency = none, none, none, none, none
		out.Comparability, out.Reasons = economics.NotComparable, []economics.NotComparableReason{economics.ReasonEmptySide}
		return out
	}
	out.Pricing = compareConditions(class, base, cand, d, &overall)
	out.Amount, out.KnownCurrencyAmount = compareAmount(base, cand)
	if !out.Amount.Available {
		overall.add(out.Amount.Reasons...) // a zero baseline only drops the relative delta, so it never gets here
	}
	if out.Amount.Available || (out.KnownCurrencyAmount != nil && out.KnownCurrencyAmount.Available) {
		out.Currency = base.Currency
	}
	// Usage: provider-reported counts are observations on their own; cache
	// counts need a cache count on every record that reported usage.
	out.Input = newMetric(float64(base.Tokens.Input), float64(cand.Tokens.Input))
	out.Output = newMetric(float64(base.Tokens.Output), float64(cand.Tokens.Output))
	if gapSet(base)[economics.IncompleteCacheCounts] || gapSet(cand)[economics.IncompleteCacheCounts] {
		out.Cache = unavailable(economics.ReasonIncompleteUsage)
		overall.add(economics.ReasonIncompleteUsage)
	} else {
		out.Cache = newMetric(float64(base.Tokens.CacheRead), float64(cand.Tokens.CacheRead))
	}
	// Latency is measured independently and reported, never combined.
	out.Latency = unavailable(economics.ReasonIncompleteUsage)
	if base.Latency != nil && cand.Latency != nil {
		out.Latency = newMetric(base.Latency.MeanMS, cand.Latency.MeanMS)
	}
	out.Reasons = overall
	out.Comparability = economics.Comparable
	if len(overall) > 0 {
		out.Comparability = economics.NotComparable
	}
	return out
}

// compareConditions checks what must match for the class (cohort, pricing
// identity, models, independent quality for a controlled experiment) and
// returns the pricing identity comparison: "same", "different" or
// "unknown" (D39).
func compareConditions(class economics.ComparisonClass, base, cand *costs.Receipt, d runDeclaration, overall *reasons) string {
	declared := func(v string) bool { return class == economics.ComparisonControlled && slices.Contains(d.Variables, v) }
	if d.BaselineCohort != d.CandidateCohort {
		overall.add(economics.ReasonCohortMismatch)
	}
	pricing := "unknown"
	bi, bok := pricingIdentity(base)
	ci, cok := pricingIdentity(cand)
	switch {
	case !bok || !cok:
		overall.add(economics.ReasonRevisionUnknown)
	case slices.Equal(bi, ci):
		pricing = "same"
	default:
		pricing = "different"
		if !declared("pricing_revision") {
			overall.add(economics.ReasonUndeclaredDifference)
		}
	}
	if !slices.Equal(modelSet(base), modelSet(cand)) && !declared("model") {
		overall.add(economics.ReasonUndeclaredDifference)
	}
	// An experimental conclusion needs independent quality on both sides.
	if class == economics.ComparisonControlled && (d.BaselineQuality == nil || d.CandidateQuality == nil) {
		overall.add(economics.ReasonQualityNotMeasured)
	}
	return pricing
}

// compareAmount compares the complete workload amounts only when both
// sides have a total in one known currency, neither has charged records of
// unknown currency, and neither has unpriced, estimated or pending amounts;
// otherwise the amount is unavailable with its reasons, never a zero delta.
//
// A total sits beside unknown_currency when some records carry the
// currency and others none: the total is then only the known-currency
// part, so the complete amount is not comparable (currency_mismatch). The
// known-currency totals stay available as a separate observation labeled
// partial, unavailable in turn for the other amount reasons.
func compareAmount(base, cand *costs.Receipt) (whole metric, known *metric) {
	sameKnown := base.Total != nil && cand.Total != nil && base.Currency == cand.Currency
	unknownUnit := base.UnknownCurrency != nil || cand.UnknownCurrency != nil
	others := amountGaps(base, cand)
	rs := others
	if !sameKnown || unknownUnit {
		rs = append([]economics.NotComparableReason{economics.ReasonCurrencyMismatch}, others...)
	}
	if len(rs) > 0 {
		whole = unavailable(rs...)
	} else {
		whole = newMetric(*base.Total, *cand.Total)
	}
	if sameKnown && unknownUnit {
		part := unavailable(others...)
		if len(others) == 0 {
			part = newMetric(*base.Total, *cand.Total)
		}
		part.Partial = true
		known = &part
	}
	return whole, known
}

// amountGaps are the reasons, other than currency, that make an amount
// incomplete on either side, in sorted order (after currency_mismatch).
func amountGaps(base, cand *costs.Receipt) []economics.NotComparableReason {
	var rs []economics.NotComparableReason
	for _, g := range []struct {
		code   economics.Completeness
		reason economics.NotComparableReason
	}{
		{economics.IncompleteEstimatedAmounts, economics.ReasonEstimatedAmounts},
		{economics.IncompletePendingSettlement, economics.ReasonPendingSettlement},
		{economics.IncompleteUnpricedUsage, economics.ReasonUnpricedUsage},
	} {
		if gapSet(base)[g.code] || gapSet(cand)[g.code] {
			rs = append(rs, g.reason)
		}
	}
	return rs
}

// workloadCohort is the fixed task cohort of the matched workload: support,
// email-classification and document-extraction style prompts. Its digest
// names the cohort; both runs send the same prompts in the same order.
var workloadCohort = []string{
	"Classify this email: 'Invoice 4471 is overdue, please advise.'",
	"Extract the invoice number and total from: 'Invoice 9120, total 1,240.50 EUR, due 2026-04-01.'",
	"Draft a short reply to a customer asking how to reset their password.",
	"Classify this email: 'Team offsite moved to Thursday.'",
	"Extract the supplier name from: 'Supplier: Nordwind Logistics GmbH, VAT DE811234567.'",
	"Summarize this support ticket in one sentence: 'App crashes when exporting a PDF report.'",
}

func cohortDigest(tasks []string) string {
	h := sha256.Sum256([]byte(strings.Join(tasks, "\n")))
	return "sha256:" + hex.EncodeToString(h[:8])
}

// deterministicUpstream answers like an OpenAI-compatible provider with
// usage derived from the request alone, so the same task always reports
// the same tokens: prompt tokens from the prompt length, a fixed share of
// them cached, output from a model-dependent factor.
func deterministicUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	return scriptedUpstream(t, nil)
}

// scriptedUpstream is deterministicUpstream whose answer text comes from
// answer(prompt) instead of "ok"; usage still follows the prompt length.
func scriptedUpstream(t *testing.T, answer func(prompt string) string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		n := 0
		for _, m := range req.Messages {
			n += len(m.Content)
		}
		prompt := 200 + 3*n
		cached := 50 + n%100
		completion := 40 + n%60
		if req.Model == "gpt-4o" {
			completion *= 2
		}
		text := "ok"
		if answer != nil && len(req.Messages) > 0 {
			text = answer(req.Messages[0].Content)
		}
		content, _ := json.Marshal(text)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"chatcmpl_cmp","object":"chat.completion","model":%q,"choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":%d,"completion_tokens":%d,"total_tokens":%d,"prompt_tokens_details":{"cached_tokens":%d}}}`,
			req.Model, content, prompt, completion, prompt+completion, cached)
	}))
}

func sendThroughGateway(t *testing.T, baseURL, key, session, model, prompt string) {
	t.Helper()
	content, _ := json.Marshal(prompt)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, baseURL+"/v1/proxy/openai/v1/chat/completions",
		strings.NewReader(`{"model":`+fmt.Sprintf("%q", model)+`,"messages":[{"role":"user","content":`+string(content)+`}]}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("X-Talon-Session-ID", session)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("gateway request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("run %s, model %s: HTTP %d: %s", session, model, resp.StatusCode, b)
	}
}

// TestE2E_ReceiptComparison_MatchedWorkload (#583 Part B): one reproducible
// matched-workload comparison over two named runs of the same task cohort
// through the real gateway, read back as receipt JSON by the CLI.
//   - Matched runs: comparable, the same pricing identity, and identical
//     amounts and token counts; latency is reported per side, not equated.
//   - A receipt read twice is identical except its read time.
//   - A run on another model is not a matched workload (undeclared
//     difference), yet its measured amount and usage stay available.
//   - Declared as a controlled experiment without independent quality, it
//     is still not comparable (quality_not_measured): a cheaper side is no
//     win (D40).
func TestE2E_ReceiptComparison_MatchedWorkload(t *testing.T) {
	const agent, key = "receipt-cmp-agent", "talon-gw-e2e-receipt-cmp-01"
	dir, serverURL, stop := startComparisonGateway(t, agent, key)
	defer stop()
	runs := []struct{ session, model string }{
		{"run-baseline", "gpt-4o-mini"}, {"run-candidate", "gpt-4o-mini"}, {"run-other-model", "gpt-4o"},
	}
	for _, run := range runs {
		for _, task := range workloadCohort {
			sendThroughGateway(t, serverURL, key, run.session, run.model, task)
		}
	}
	base, baseJSON := readRunReceipt(t, dir, agent, "run-baseline")
	cand, _ := readRunReceipt(t, dir, agent, "run-candidate")
	other, _ := readRunReceipt(t, dir, agent, "run-other-model")
	for name, r := range map[string]*costs.Receipt{"baseline": base, "candidate": cand, "other": other} {
		assertComparisonFacts(t, name, r)
	}

	// Reproducible: a second read of the same run differs only in read time.
	again, againJSON := readRunReceipt(t, dir, agent, "run-baseline")
	if again.GeneratedAt.Before(base.GeneratedAt) {
		t.Fatalf("generated_at went backwards: %s then %s", base.GeneratedAt, again.GeneratedAt)
	}
	if stripGeneratedAt(t, baseJSON) != stripGeneratedAt(t, againJSON) {
		t.Fatalf("a receipt of a finished run must read identically:\n%s\n%s", baseJSON, againJSON)
	}

	cohort := cohortDigest(workloadCohort)
	same := runDeclaration{BaselineCohort: cohort, CandidateCohort: cohort}
	assertMatchedRunsIdentical(t, compareReceipts(economics.ComparisonMatched, base, cand, same))

	// Another model under the matched class: an undeclared difference, with
	// the measured amount and usage still available beside the verdict (D38).
	c := compareReceipts(economics.ComparisonMatched, base, other, same)
	assertReasons(t, "a different model is not a matched workload", c, economics.ReasonUndeclaredDifference)
	if !c.Amount.Available || c.Amount.Delta <= 0 || !c.Output.Available || c.Output.Delta <= 0 {
		t.Fatalf("measured amount and usage stay available beside the verdict (D38): %+v %+v", c.Amount, c.Output)
	}

	// Declared as a controlled experiment, still no conclusion without
	// independent quality; and a mismatched cohort is never comparable.
	c = compareReceipts(economics.ComparisonControlled, base, other, runDeclaration{BaselineCohort: cohort, CandidateCohort: cohort, Variables: []string{"model"}})
	assertReasons(t, "a controlled experiment without independent quality", c, economics.ReasonQualityNotMeasured)
	c = compareReceipts(economics.ComparisonMatched, base, cand, runDeclaration{BaselineCohort: cohort, CandidateCohort: cohortDigest(workloadCohort[1:])})
	assertReasons(t, "different task cohorts", c, economics.ReasonCohortMismatch)
}

// startComparisonGateway runs `talon serve --gateway` for one use case in
// front of the deterministic upstream and returns its directory, its URL
// and a stop function.
func startComparisonGateway(t *testing.T, agent, key string) (dir, serverURL string, stop func()) {
	t.Helper()
	upstream := deterministicUpstream(t)
	dir, serverURL, stopServe := startGatewayWithUpstream(t, agent, key, upstream.URL)
	return dir, serverURL, func() { stopServe(); upstream.Close() }
}

// startGatewayWithUpstream starts `talon serve` with one use case (agent,
// authenticated by key) and an OpenAI-compatible provider at upstreamURL.
func startGatewayWithUpstream(t *testing.T, agent, key, upstreamURL string) (dir, serverURL string, stop func()) {
	t.Helper()
	dir = t.TempDir()
	if _, stderr, code := RunTalon(t, dir, nil, "init", "--scaffold", "--name", agent); code != 0 {
		t.Fatalf("talon init: %d\n%s", code, stderr)
	}
	cfgPath := filepath.Join(dir, "talon.config.yaml")
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gatewayBlock := fmt.Sprintf("\ngateway:\n  enabled: true\n  listen_prefix: \"/v1/proxy\"\n  providers:\n    openai:\n      enabled: true\n      secret_name: \"openai-api-key\"\n      base_url: %q\n", upstreamURL)
	if err := os.WriteFile(cfgPath, append(cfg, []byte(gatewayBlock)...), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"openai-api-key": "sk-fake-e2e-provider-key", agent + "-talon-key": key} {
		if _, stderr, code := RunTalon(t, dir, nil, "secrets", "set", name, value); code != 0 {
			t.Fatalf("secrets set %s: %d\n%s", name, code, stderr)
		}
	}
	port := freePort(t)
	stop = startConsoleServe(t, dir, port, nil)
	return dir, fmt.Sprintf("http://127.0.0.1:%d", port), stop
}

// readRunReceipt reads the receipt of one named run (a session) today, as
// benchmark tooling does: `talon costs receipt --json`.
func readRunReceipt(t *testing.T, dir, agent, session string) (r *costs.Receipt, raw string) {
	t.Helper()
	day := time.Now().UTC().Format("2006-01-02")
	out, stderr, code := RunTalon(t, dir, nil, "costs", "receipt", "--agent", agent, "--session", session, "--from", day, "--to", day, "--json")
	if code != 0 {
		t.Fatalf("costs receipt %s: %d\n%s", session, code, stderr)
	}
	r = &costs.Receipt{}
	mustJSON(t, out, r)
	return r, out
}

// assertComparisonFacts: a run's receipt carries what an external
// comparison needs: exact scope, read time, records, one currency and
// total, its pricing identity and measured latency.
func assertComparisonFacts(t *testing.T, name string, r *costs.Receipt) {
	t.Helper()
	if r.Records != len(workloadCohort) || r.Total == nil || r.Currency != "USD" || len(r.Pricing) != 1 || r.Latency == nil || r.GeneratedAt.IsZero() {
		t.Fatalf("%s receipt lacks comparison facts: %s", name, mustMarshal(t, r))
	}
	if r.Scope.SessionID == "" || r.Scope.From.IsZero() || r.Scope.To.IsZero() {
		t.Fatalf("%s receipt scope is not exact: %+v", name, r.Scope)
	}
}

// assertMatchedRunsIdentical: matched runs are comparable with the same
// pricing identity, identical amounts and token counts; latency is
// reported on both sides, not equated.
func assertMatchedRunsIdentical(t *testing.T, c comparison) {
	t.Helper()
	if c.Comparability != economics.Comparable || len(c.Reasons) != 0 || c.Pricing != "same" || c.Currency != "USD" || c.KnownCurrencyAmount != nil {
		t.Fatalf("matched runs must be comparable with the same pricing identity and a complete amount: %+v", c)
	}
	for name, m := range map[string]metric{"amount": c.Amount, "input tokens": c.Input, "output tokens": c.Output, "cache tokens": c.Cache} {
		if !m.Available || m.Baseline <= 0 || m.Delta != 0 || m.Relative == nil || *m.Relative != 0 {
			t.Fatalf("identical work at identical prices: %s must be identical: %+v", name, m)
		}
	}
	if !c.Latency.Available || c.Latency.Baseline <= 0 || c.Latency.Candidate <= 0 {
		t.Fatalf("latency is measured on both sides and reported, not equated: %+v", c.Latency)
	}
}

func assertReasons(t *testing.T, what string, c comparison, want ...economics.NotComparableReason) {
	t.Helper()
	if c.Comparability != economics.NotComparable || !slices.Equal(c.Reasons, want) {
		t.Fatalf("%s: got %s %v, want not_comparable %v", what, c.Comparability, c.Reasons, want)
	}
}

// TestE2E_ReceiptComparison_Rules: the comparison rules on receipts built
// to each edge, without a binary: zero baseline, unknown and foreign
// currency, incomplete pricing, pending settlement, pricing identity
// unknown, different and declared, and an empty side.
func TestE2E_ReceiptComparison_Rules(t *testing.T) {
	priced := pricedReceipt
	with := func(r *costs.Receipt, mut func(*costs.Receipt)) *costs.Receipt { mut(r); return r }
	d := runDeclaration{BaselineCohort: "c", CandidateCohort: "c"}
	q := 0.9

	cases := []struct {
		name           string
		class          economics.ComparisonClass
		base, cand     *costs.Receipt
		decl           runDeclaration
		reasons        []economics.NotComparableReason
		pricing        string
		amount         bool
		relativeAbsent bool
	}{
		{"zero baseline: absolute delta, no relative", economics.ComparisonMatched, priced(0, "r1"), priced(0.002, "r1"), d, nil, "same", true, true},
		{"unknown currency is never zero", economics.ComparisonMatched, with(priced(0.001, "r1"), func(r *costs.Receipt) {
			r.Total, r.Amounts = nil, map[string]float64{}
			r.UnknownCurrency = &costs.UnknownCurrency{Records: 3, Amount: 0.001}
			r.Completeness = []costs.Gap{{Code: economics.IncompleteCurrencyNotRecorded, Records: 3}}
		}), priced(0.001, "r1"), d, []economics.NotComparableReason{economics.ReasonCurrencyMismatch}, "same", false, false},
		{
			"foreign currency", economics.ComparisonMatched, priced(0.001, "r1"), with(priced(0.001, "r1"), func(r *costs.Receipt) { r.Currency = "EUR" }), d,
			[]economics.NotComparableReason{economics.ReasonCurrencyMismatch},
			"same", false, false,
		},
		{"unpriced, estimated and pending", economics.ComparisonMatched, with(priced(0.001, "r1"), func(r *costs.Receipt) {
			r.Completeness = []costs.Gap{{Code: economics.IncompleteUnpricedUsage}, {Code: economics.IncompleteEstimatedAmounts}, {Code: economics.IncompletePendingSettlement}}
		}), priced(0.001, "r1"), d, []economics.NotComparableReason{economics.ReasonEstimatedAmounts, economics.ReasonPendingSettlement, economics.ReasonUnpricedUsage}, "same", false, false},
		{"pricing identity unknown", economics.ComparisonMatched, with(priced(0.001, "r1"), func(r *costs.Receipt) {
			r.Pricing = []costs.PricingFigures{{Provenance: economics.ProvenanceUnknown, Records: 3}}
		}), priced(0.001, "r1"), d, []economics.NotComparableReason{economics.ReasonRevisionUnknown}, "unknown", true, false},
		{"digest only counts as not declared", economics.ComparisonMatched, with(priced(0.001, "r1"), func(r *costs.Receipt) {
			r.Pricing = []costs.PricingFigures{{Digest: "sha256:x", Provenance: economics.ProvenanceDigestOnly, Records: 3}}
		}), priced(0.001, "r1"), d, []economics.NotComparableReason{economics.ReasonRevisionUnknown}, "unknown", true, false},
		{
			"different revision, undeclared", economics.ComparisonMatched, priced(0.001, "r1"), priced(0.0012, "r2"), d,
			[]economics.NotComparableReason{economics.ReasonUndeclaredDifference},
			"different", true, false,
		},
		{
			"different revision declared, quality measured", economics.ComparisonControlled, priced(0.001, "r1"), priced(0.0012, "r2"),
			runDeclaration{BaselineCohort: "c", CandidateCohort: "c", Variables: []string{"pricing_revision"}, BaselineQuality: &q, CandidateQuality: &q},
			nil, "different", true, false,
		},
		{
			"a matched class cannot declare variables", economics.ComparisonMatched, priced(0.001, "r1"), priced(0.0012, "r2"),
			runDeclaration{BaselineCohort: "c", CandidateCohort: "c", Variables: []string{"pricing_revision"}},
			[]economics.NotComparableReason{economics.ReasonUndeclaredDifference},
			"different", true, false,
		},
		{
			"empty side", economics.ComparisonMatched, with(priced(0, "r1"), func(r *costs.Receipt) { r.Records = 0 }), priced(0.001, "r1"), d,
			[]economics.NotComparableReason{economics.ReasonEmptySide},
			"unknown", false, false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := compareReceipts(tc.class, tc.base, tc.cand, tc.decl)
			if !slices.Equal(c.Reasons, tc.reasons) {
				t.Fatalf("reasons: got %v, want %v", c.Reasons, tc.reasons)
			}
			if want := map[bool]economics.Comparability{true: economics.Comparable, false: economics.NotComparable}[len(tc.reasons) == 0]; c.Comparability != want {
				t.Fatalf("comparability %s, want %s", c.Comparability, want)
			}
			if c.Pricing != tc.pricing {
				t.Fatalf("pricing identity %q, want %q", c.Pricing, tc.pricing)
			}
			if c.Amount.Available != tc.amount {
				t.Fatalf("amount available %v, want %v: %+v", c.Amount.Available, tc.amount, c.Amount)
			}
			if !c.Amount.Available && (c.Amount.Delta != 0 || c.Amount.Relative != nil || len(c.Amount.Reasons) == 0) {
				t.Fatalf("an unavailable amount carries reasons and no number, never a zero difference: %+v", c.Amount)
			}
			if tc.relativeAbsent && (c.Amount.Relative != nil || !slices.Contains(c.Amount.Reasons, economics.ReasonZeroBaseline)) {
				t.Fatalf("a zero baseline has no relative delta: %+v", c.Amount)
			}
			if c.KnownCurrencyAmount != nil {
				t.Fatalf("a known-currency part exists only beside a total: %+v", c.KnownCurrencyAmount)
			}
		})
	}
}

// pricedReceipt is a complete receipt of three answered records in USD
// under one declared pricing identity.
func pricedReceipt(total float64, rev string) *costs.Receipt {
	return &costs.Receipt{
		Currency: "USD", Total: &total, Amounts: map[string]float64{"USD": total}, Records: 3,
		Pricing: []costs.PricingFigures{{Revision: rev, Digest: "sha256:" + rev, Provenance: economics.ProvenanceRevisionRecorded, Records: 3}},
		Models:  []costs.ModelFigures{{Provider: "openai", Model: "gpt-4o-mini", Records: 3}},
		Latency: &costs.Latency{Records: 3, MeanMS: 100},
	}
}

// TestE2E_ReceiptComparison_MixedKnownAndUnknownCurrency: a receipt has a
// total and unknown_currency at once when some records carry the currency
// and others none (written before every path stamped one). The total is
// then only the known-currency part, so the complete workload amount is
// not comparable; the known-currency totals stay available as a separate
// observation labeled partial.
func TestE2E_ReceiptComparison_MixedKnownAndUnknownCurrency(t *testing.T) {
	mixed := func(r *costs.Receipt, gaps ...costs.Gap) *costs.Receipt {
		r.Records++
		r.UnknownCurrency = &costs.UnknownCurrency{Records: 1, Amount: 0.0004}
		r.Completeness = append([]costs.Gap{{Code: economics.IncompleteCurrencyNotRecorded, Records: 1}}, gaps...)
		if r.Total == nil {
			t.Fatal("fixture: the total must sit beside unknown_currency")
		}
		return r
	}
	d := runDeclaration{BaselineCohort: "c", CandidateCohort: "c"}

	t.Run("complete amount not comparable, known part partial", func(t *testing.T) {
		c := compareReceipts(economics.ComparisonMatched, mixed(pricedReceipt(0.001, "r1")), pricedReceipt(0.0015, "r1"), d)
		assertReasons(t, "mixed known and unknown currency", c, economics.ReasonCurrencyMismatch)
		if c.Amount.Available || c.Amount.Partial || c.Amount.Delta != 0 || !slices.Equal(c.Amount.Reasons, []economics.NotComparableReason{economics.ReasonCurrencyMismatch}) {
			t.Fatalf("the complete amount is unavailable, never the known part's difference: %+v", c.Amount)
		}
		assertKnownPart(t, c, 0.001, 0.0015)
		if !c.Input.Available || !c.Output.Available || !c.Latency.Available {
			t.Fatalf("usage and latency stay available: %+v", c)
		}
	})
	t.Run("known part unavailable for the other amount reasons", func(t *testing.T) {
		pending := costs.Gap{Code: economics.IncompletePendingSettlement, Records: 1}
		c := compareReceipts(economics.ComparisonMatched, pricedReceipt(0.001, "r1"), mixed(pricedReceipt(0.0015, "r1"), pending), d)
		assertReasons(t, "mixed currency and pending", c, economics.ReasonCurrencyMismatch, economics.ReasonPendingSettlement)
		assertKnownPart(t, c, 0, 0, economics.ReasonPendingSettlement)
	})
}

// assertKnownPart: the known-currency part is a separate observation
// labeled partial. With no other amount reason it is available in USD;
// otherwise it carries those reasons and no number.
func assertKnownPart(t *testing.T, c comparison, base, cand float64, reasons ...economics.NotComparableReason) {
	t.Helper()
	k := c.KnownCurrencyAmount
	if k == nil || !k.Partial || !slices.Equal(k.Reasons, reasons) {
		t.Fatalf("the known-currency part must be labeled partial with reasons %v: %+v", reasons, k)
	}
	if len(reasons) > 0 {
		if k.Available || k.Delta != 0 || k.Relative != nil || c.Currency != "" {
			t.Fatalf("an unavailable known part carries no number: %+v (currency %q)", k, c.Currency)
		}
		return
	}
	if !k.Available || k.Baseline != base || k.Candidate != cand || k.Relative == nil || c.Currency != "USD" {
		t.Fatalf("the known-currency totals stay available in USD: %+v (currency %q)", k, c.Currency)
	}
}

func stripGeneratedAt(t *testing.T, raw string) string {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	delete(m, "generated_at")
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mustMarshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
