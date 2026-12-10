//go:build e2e

package e2e

import (
	"encoding/json"
	"maps"
	"slices"
	"testing"

	"github.com/dativo-io/talon/internal/costs"
	"github.com/dativo-io/talon/internal/economics"
)

// Regressions for the external benchmark calculation (#583 Part C): inputs
// that are not a complete cost keep their partial facts and never yield
// complete task economics. They exercise the tooling on constructed
// receipts; no gateway is started.

// usdReceipt is a session receipt of records charged amount in USD,
// qualified by gaps.
func usdReceipt(amount float64, records int, gaps ...economics.Completeness) *costs.Receipt {
	r := &costs.Receipt{Currency: "USD", Records: records, Amounts: map[string]float64{"USD": amount}}
	r.Total = &amount
	for _, g := range gaps {
		r.Completeness = append(r.Completeness, costs.Gap{Code: g})
	}
	return r
}

// calcFixture: support tasks s1 (accepted, session a) and s2 (rejected,
// session b), and classification task c1 (accepted, session c).
func calcFixture() (tasks map[string]benchmarkTask, mapping map[string][]string, outcomes map[string]bool, receipts map[string]*costs.Receipt) {
	tasks = map[string]benchmarkTask{
		"s1": {cohort: "support", id: "s1"},
		"s2": {cohort: "support", id: "s2"},
		"c1": {cohort: "classification", id: "c1"},
	}
	mapping = map[string][]string{"s1": {"a"}, "s2": {"b"}, "c1": {"c"}}
	outcomes = map[string]bool{"s1": true, "s2": false, "c1": true}
	receipts = map[string]*costs.Receipt{"a": usdReceipt(0.001, 1), "b": usdReceipt(0.002, 1), "c": usdReceipt(0.004, 1)}
	return tasks, mapping, outcomes, receipts
}

func TestSessionEconomics_CompleteInputsGiveCostPerAcceptedTask(t *testing.T) {
	report := benchmarkEconomics(calcFixture())
	sup := report.Cohorts["support"]
	if sup.Cost == nil || *sup.Cost != 0.003 || sup.CostPerAcceptedTask == nil || *sup.CostPerAcceptedTask != 0.003 || len(sup.CostGaps) > 0 {
		t.Fatalf("complete inputs: %s", mustMarshal(t, sup))
	}
}

// TestSessionEconomics_IncompleteCostsStayPartial: an unpriced or estimated
// amount, a pending settlement, an unknown or foreign currency, a session
// with no records and a missing receipt each make the cohort's cost
// incomplete. What the receipts do record stays, per currency; the outcome
// counts, the acceptance rate and the cost of a task whose own session is
// complete stay; no cost per accepted task is given.
func TestSessionEconomics_IncompleteCostsStayPartial(t *testing.T) {
	for _, tc := range []struct {
		name     string
		b        *costs.Receipt // session b's receipt; nil: none was read
		gaps     []string
		recorded map[string]float64
	}{
		{"unpriced usage", usdReceipt(0.002, 1, economics.IncompleteUnpricedUsage), []string{"unpriced_usage"}, map[string]float64{"USD": 0.003}},
		{"estimated amounts", usdReceipt(0.002, 1, economics.IncompleteEstimatedAmounts), []string{"estimated_amounts"}, map[string]float64{"USD": 0.003}},
		{"pending settlement", usdReceipt(0.002, 1, economics.IncompletePendingSettlement), []string{"pending_settlement"}, map[string]float64{"USD": 0.003}},
		{"unknown currency", func() *costs.Receipt {
			r := usdReceipt(0.002, 2)
			r.UnknownCurrency = &costs.UnknownCurrency{Records: 1, Amount: 0.0005}
			return r
		}(), []string{"currency_not_recorded"}, map[string]float64{"USD": 0.003}},
		{"foreign currency", &costs.Receipt{
			Currency: "USD", Records: 1, Amounts: map[string]float64{"EUR": 0.002},
			Completeness: []costs.Gap{{Code: economics.IncompleteForeignCurrency}},
		}, []string{"foreign_currency"}, map[string]float64{"USD": 0.001, "EUR": 0.002}},
		{"session without records", &costs.Receipt{
			Currency: "USD", Amounts: map[string]float64{},
			Completeness: []costs.Gap{{Code: economics.IncompleteNoRecords}},
		}, []string{"no_records"}, map[string]float64{"USD": 0.001}},
		{"missing receipt", nil, []string{"receipt_missing"}, map[string]float64{"USD": 0.001}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tasks, mapping, outcomes, receipts := calcFixture()
			receipts["b"] = tc.b
			if tc.b == nil {
				delete(receipts, "b")
			}
			report := benchmarkEconomics(tasks, mapping, outcomes, receipts)
			sup := report.Cohorts["support"]
			if sup.Cost != nil || sup.CostPerAcceptedTask != nil || !slices.Equal(sup.Reasons, []string{"cost_incomplete"}) || !slices.Equal(sup.CostGaps, tc.gaps) {
				t.Fatalf("an incomplete cost is never complete task economics: %s", mustMarshal(t, sup))
			}
			assertPartialFacts(t, sup, tc.recorded)
			if cls := report.Cohorts["classification"]; cls.CostPerAcceptedTask == nil || *cls.CostPerAcceptedTask != 0.004 {
				t.Fatalf("another cohort's complete economics stay: %s", mustMarshal(t, cls))
			}
		})
	}
}

func assertPartialFacts(t *testing.T, e cohortEconomics, recorded map[string]float64) {
	t.Helper()
	if !maps.Equal(e.RecordedAmounts, recorded) || e.Accepted != 1 || e.Rejected != 1 || e.AcceptanceRate == nil || *e.AcceptanceRate != 0.5 {
		t.Fatalf("partial facts: recorded amounts %v, outcomes and acceptance rate stay: %s", recorded, mustMarshal(t, e))
	}
	if e.TaskCost["s1"] == nil || *e.TaskCost["s1"] != 0.001 || e.TaskCost["s2"] != nil {
		t.Fatalf("a task's own complete session keeps its cost; the incomplete one has none: %s", mustMarshal(t, e))
	}
}

// TestSessionEconomics_RepeatedMappingCountsOnce: a task→session pair listed
// twice is one claim: the session is neither ambiguous nor a duplicate run,
// and its cost counts once.
func TestSessionEconomics_RepeatedMappingCountsOnce(t *testing.T) {
	tasks, mapping, outcomes, receipts := calcFixture()
	mapping["s1"] = []string{"a", "a"}
	report := benchmarkEconomics(tasks, mapping, outcomes, receipts)
	sup := report.Cohorts["support"]
	if !slices.Equal(report.RepeatedMappings, []string{"s1→a"}) || len(sup.AmbiguousSessions) > 0 || len(sup.DuplicateOf) > 0 {
		t.Fatalf("a repeated pair is reported and counted once: %s", mustMarshal(t, report))
	}
	if sup.Cost == nil || *sup.Cost != 0.003 || sup.Records != 2 || sup.TaskCost["s1"] == nil || *sup.TaskCost["s1"] != 0.001 {
		t.Fatalf("the session's cost counts once: %s", mustMarshal(t, sup))
	}
}

// TestSessionEconomics_SessionClaimedByTwoCohorts: a session claimed by
// tasks of two cohorts belongs to neither. Its spend is contested, outside
// both cohorts' amounts, and both costs are incomplete; nothing is counted
// twice, and cohorts plus contested spend still reconcile to the whole.
func TestSessionEconomics_SessionClaimedByTwoCohorts(t *testing.T) {
	tasks, mapping, outcomes, receipts := calcFixture()
	mapping["c1"] = []string{"c", "a"}
	report := benchmarkEconomics(tasks, mapping, outcomes, receipts)
	sup, cls := report.Cohorts["support"], report.Cohorts["classification"]
	if !slices.Equal(report.ContestedSessions, []string{"a"}) || !slices.Equal(sup.ContestedSessions, []string{"a"}) || !slices.Equal(cls.ContestedSessions, []string{"a"}) {
		t.Fatalf("session a is contested: %s", mustMarshal(t, report))
	}
	for _, e := range []*cohortEconomics{&sup, &cls} {
		if e.Cost != nil || e.CostPerAcceptedTask != nil || !slices.Equal(e.CostGaps, []string{"session_claimed_by_another_cohort"}) {
			t.Fatalf("%s: a contested session leaves the cost incomplete: %s", e.Cohort, mustMarshal(t, e))
		}
	}
	if sup.RecordedAmounts["USD"] != 0.002 || cls.RecordedAmounts["USD"] != 0.004 || sup.TaskCost["s1"] != nil || cls.TaskCost["c1"] != nil {
		t.Fatalf("the contested amount is in neither cohort, and neither task has a cost of its own: %s", mustMarshal(t, report))
	}
	cohorts, contested, unallocated, _ := allocation(report, receipts)
	if contested["USD"] != 0.001 || len(unallocated) > 0 {
		t.Fatalf("contested %v, unallocated %v", contested, unallocated)
	}
	assertAmountsReconcile(t, "cohorts + contested", map[string]float64{"USD": 0.007}, cohorts, contested)
}

// TestSessionEconomics_EvaluatorControls: positive and negative controls of
// the evaluator on every dataset task. The model's correct answer is
// accepted and its wrong answer rejected; an extraction is accepted within
// the stated tolerances and rejected when any single field is wrong.
func TestSessionEconomics_EvaluatorControls(t *testing.T) {
	tasks := loadBenchmarkTasks(t)
	for _, id := range slices.Sorted(maps.Keys(tasks)) {
		task := tasks[id]
		if !evaluate(t, task, scriptedAnswer(t, task, false)) || evaluate(t, task, scriptedAnswer(t, task, true)) {
			t.Fatalf("%s: the correct answer is accepted and the wrong one rejected", id)
		}
	}
	inv := tasks["inv-01"]
	var truth invoiceFields
	mustJSON(t, string(inv.expect), &truth)
	for _, tc := range []struct {
		name   string
		edit   func(f *invoiceFields)
		accept bool
	}{
		{"exact", func(f *invoiceFields) {}, true},
		{"vendor contained in the true vendor", func(f *invoiceFields) { f.Vendor = "Northwind Office Supplies" }, true},
		{"vendor containing the true vendor", func(f *invoiceFields) { f.Vendor += " (Berlin)" }, true},
		{"document number punctuation", func(f *invoiceFields) { f.DocumentNumber = "inv 2026 0412" }, true},
		{"total within 0.01", func(f *invoiceFields) { f.TotalAmount += 0.005 }, true},
		{"currency in lower case", func(f *invoiceFields) { f.Currency = "eur" }, true},
		{"due date with a time", func(f *invoiceFields) { f.DueDate += "T00:00:00Z" }, true},
		{"empty vendor", func(f *invoiceFields) { f.Vendor = "" }, false},
		{"other vendor", func(f *invoiceFields) { f.Vendor = "Contoso" }, false},
		{"document number", func(f *invoiceFields) { f.DocumentNumber = "INV-2026-0413" }, false},
		{"total off by more than 0.01", func(f *invoiceFields) { f.TotalAmount += 0.011 }, false},
		{"currency", func(f *invoiceFields) { f.Currency = "USD" }, false},
		{"due date", func(f *invoiceFields) { f.DueDate = "2026-12-30" }, false},
		{"blank summary", func(f *invoiceFields) { f.Summary = " " }, false},
	} {
		f := truth
		f.Summary = "invoice"
		tc.edit(&f)
		answer, _ := json.Marshal(f)
		if got := evaluate(t, inv, string(answer)); got != tc.accept {
			t.Errorf("inv-01 %s: accepted %v, want %v (%s)", tc.name, got, tc.accept, answer)
		}
	}
}
