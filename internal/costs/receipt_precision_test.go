package costs

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// accumulationTolerance is the documented relative error bound of an
// accumulated amount (docs/reference/financial-semantics.md, "Monetary
// precision"), relative to the sum of the absolute amounts: SQLite sums
// each group with compensated summation, the receipt adds the group sums in
// a fixed order, and each priced amount is within 1e-15 of its exact value.
const accumulationTolerance = 1e-12

// ledger accumulates the exact references of a fixture: per currency (""
// for no recorded currency) the exact sum of the amounts as stored, the
// exact sum of their decimal definitions, and the sum of absolute values.
type ledger struct {
	stored, decimal, abs map[string]*big.Rat
}

func newLedger() *ledger {
	return &ledger{stored: map[string]*big.Rat{}, decimal: map[string]*big.Rat{}, abs: map[string]*big.Rat{}}
}

func (l *ledger) add(cur string, v float64, exact *big.Rat) {
	for _, m := range []map[string]*big.Rat{l.stored, l.decimal, l.abs} {
		if m[cur] == nil {
			m[cur] = new(big.Rat)
		}
	}
	f := new(big.Rat).SetFloat64(v)
	l.stored[cur].Add(l.stored[cur], f)
	l.decimal[cur].Add(l.decimal[cur], exact)
	l.abs[cur].Add(l.abs[cur], f.Abs(f))
}

// within asserts |got − want| <= tol × scale in exact arithmetic.
func within(t *testing.T, got float64, want, scale *big.Rat, tol float64, msg string) {
	t.Helper()
	diff := new(big.Rat).Sub(new(big.Rat).SetFloat64(got), want)
	diff.Abs(diff)
	bound := new(big.Rat).Mul(scale, new(big.Rat).SetFloat64(tol))
	wf, _ := want.Float64()
	df, _ := diff.Float64()
	assert.True(t, diff.Cmp(bound) <= 0, "%s: got %v, exact %v, error %.3g", msg, got, wf, df)
}

// decimalRates are the fixture's rates per 1M tokens as decimal text
// (input, output, cache read, cache write): the exact definitions the
// reference prices with.
var decimalRates = [][4]string{
	{"0.15", "0.6", "0.075", "0"},
	{"3", "15", "0.3", "3.75"},
	{"1.234567", "9.876543", "0.1", "0"},
	{"75", "150", "7.5", "93.75"},
	{"0.00001", "0.00003", "0", "0"},
}

// priced returns the float64 amount Talon records (pricing.ModelPricing.Cost)
// and its exact decimal value for one token breakdown at rate set rs.
func priced(t *testing.T, rs [4]string, in, out, cr, cw int) (float64, *big.Rat) {
	t.Helper()
	f := func(s string) float64 {
		v, err := strconv.ParseFloat(s, 64)
		require.NoError(t, err)
		return v
	}
	m := pricing.ModelPricing{InputPer1M: f(rs[0]), OutputPer1M: f(rs[1]), CacheReadPer1M: f(rs[2]), CacheWritePer1M: f(rs[3])}
	got, _ := m.Cost(in, cr, cw, out)
	rat := func(s string) *big.Rat { r, _ := new(big.Rat).SetString(s); return r }
	rin, rout, rcr, rcw := rat(rs[0]), rat(rs[1]), rat(rs[2]), rat(rs[3])
	if rcr.Sign() == 0 {
		rcr = rin
	}
	if rcw.Sign() == 0 {
		rcw = rin
	}
	exact := new(big.Rat)
	for _, p := range []struct {
		n int
		r *big.Rat
	}{{in, rin}, {cr, rcr}, {cw, rcw}, {out, rout}} {
		exact.Add(exact, new(big.Rat).Mul(new(big.Rat).SetInt64(int64(p.n)), p.r))
	}
	return got, exact.Quo(exact, big.NewRat(1_000_000, 1))
}

// rawStore opens an evidence store and a raw connection to its file. The
// accumulation fixtures are inserted raw: signing is not what is measured,
// and the receipt reads do not verify signatures.
func rawStore(t *testing.T) (*evidence.Store, *sql.DB) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "evidence.db")
	store, err := evidence.NewStore(path, "receipt-precision-test-signing-key1")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	raw, err := sql.Open("sqlite3", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	return store, raw
}

// TestReceipt_AccumulationMatchesExactReference (#583 Part B, D33/D34): a
// realistic ledger of 60,000 records, with priced answers at five rate sets
// (cache rates and the cache-at-input-rate fallback included), declared
// retries, failed attempts booked at their estimate, late reconciliations
// below and above their estimate, cache answers and zero-cost calls, and
// amounts down to 1e-11, beside records in another currency and records
// without a recorded currency. Against independent exact sums:
//   - the receipt total and every breakdown agree with the exact sum of the
//     stored amounts and with the exact sum of their decimal definitions,
//     within accumulationTolerance;
//   - the amount in another currency and the amount of unknown unit are
//     each exact to the same bound, never added to the total;
//   - the cap read (CostTotal) is the exact numeric sum of every stored
//     amount of the use case, as documented for budgets (no conversion);
//   - the receipt JSON carries every figure as the identical float64.
func TestReceipt_AccumulationMatchesExactReference(t *testing.T) {
	if testing.Short() {
		t.Skip("accumulation fixture")
	}
	store, raw := rawStore(t)
	ctx := context.Background()
	tx, err := raw.BeginTx(ctx, nil)
	require.NoError(t, err)
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature, session_id) VALUES (?, ?, ?, 'default', 'acc', ?, ?, 'sig', ?)`)
	require.NoError(t, err)

	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(31 * 24 * time.Hour)
	rng := rand.New(rand.NewPCG(583, 2)) // fixed seed: a reproducible fixture
	session := newLedger()               // session "usd-run": USD only
	whole := newLedger()                 // the whole use case
	all := new(big.Rat)                  // every stored amount, any unit (the cap read)
	const n = 60_000
	step := to.Sub(from) / (n + 400)
	insert := func(i int, typ, sess, cur string, v float64, exact *big.Rat, execExtra, extra string) {
		currency := ""
		if cur != "" {
			currency = fmt.Sprintf(`,"currency":%q`, cur)
		}
		body := fmt.Sprintf(`{"id":"r%06d","policy_decision":{"allowed":true},"routing_decision":{"selected_provider":"p"},"execution":{"model_used":"m","cost":%s%s%s}%s}`,
			i, strconv.FormatFloat(v, 'g', -1, 64), currency, execExtra, extra)
		_, err := stmt.ExecContext(ctx, fmt.Sprintf("r%06d", i), fmt.Sprintf("c%06d", i), from.Add(time.Duration(i)*step), typ, body, sess)
		require.NoError(t, err)
		if sess == "usd-run" {
			session.add(cur, v, exact)
		}
		whole.add(cur, v, exact)
		all.Add(all, new(big.Rat).SetFloat64(v))
	}
	const stamped = `,"pricing_revision":"2026-12-08.1","pricing_digest":"sha256:d"`
	for i := 0; i < n; i++ {
		rs := decimalRates[i%len(decimalRates)]
		in, out := 1+rng.IntN(200_000), 1+rng.IntN(8_000)
		cr, cw := rng.IntN(100_000), rng.IntN(20_000)*(i%2)
		switch {
		case i%29 == 0: // a single token at the tiniest rate
			v, exact := priced(t, decimalRates[4], 1, 0, 0, 0)
			insert(i, "gateway", "usd-run", "USD", v, exact, `,"tokens":{"input":1},"pricing_basis":"table","pricing_known":true`+stamped, "")
		case i%23 == 0: // late reconciliation: actual minus the booked estimate, either sign
			actual, ea := priced(t, rs, in, out, cr, cw)
			est, ee := priced(t, rs, 500, 500, 0, 0)
			v := actual - est
			insert(i, "gateway_response", "usd-run", "USD", v, new(big.Rat).Sub(ea, ee),
				fmt.Sprintf(`,"tokens":{"input":%d,"output":%d},"pricing_basis":"late_reconciliation","pricing_known":true%s`, in, out, stamped), "")
		case i%19 == 0: // a cache answer: no charge
			insert(i, "gateway", "usd-run", "USD", 0, new(big.Rat), "", `,"cache_hit":true`)
		case i%13 == 0: // a failed attempt booked at its estimate
			v, exact := priced(t, rs, 500, 500, 0, 0)
			insert(i, "gateway_failover_attempt", "usd-run", "USD", v, exact, "", `,"status":"failed"`)
		default: // an answered request, every 17th a declared retry
			v, exact := priced(t, rs, in, out, cr, cw)
			extra := ""
			if i%17 == 0 {
				extra = `,"retry_attempt":"1"`
			}
			insert(i, "gateway", "usd-run", "USD", v, exact,
				fmt.Sprintf(`,"tokens":{"input":%d,"output":%d,"cache_read":%d,"cache_write":%d},"pricing_basis":"table","pricing_known":true,"duration_ms":%d%s`, in, out, cr, cw, 100+i%900, stamped), extra)
		}
	}
	for i := n; i < n+400; i++ { // another currency, and no recorded currency
		cur := "EUR"
		if i%2 == 1 {
			cur = ""
		}
		v, exact := priced(t, decimalRates[i%4], 1+rng.IntN(50_000), 1+rng.IntN(4_000), 0, 0)
		insert(i, "gateway", "mixed", cur, v, exact, `,"pricing_basis":"table","pricing_known":true`, "")
	}
	require.NoError(t, stmt.Close())
	require.NoError(t, tx.Commit())

	// The session holds USD only: one total.
	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "acc", SessionID: "usd-run", From: from, To: to}, "USD")
	require.NoError(t, err)
	require.NotNil(t, r.Total)
	within(t, *r.Total, session.stored["USD"], session.abs["USD"], accumulationTolerance, "total vs exact sum of stored amounts")
	within(t, *r.Total, session.decimal["USD"], session.abs["USD"], accumulationTolerance, "total vs exact decimal definitions")
	for name, figs := range map[string]map[string]Figures{
		"source": toFigures(r.BySource), "pricing": toFigures(r.ByPricing), "settlement": toFigures(r.BySettlement),
		"outcome": toFigures(r.ByOutcome), "sequence": toFigures(r.BySequence),
	} {
		sum := 0.0
		for _, f := range figs {
			sum += f.Amounts["USD"]
		}
		within(t, sum, session.stored["USD"], session.abs["USD"], accumulationTolerance, "breakdown by "+name)
	}
	assert.Positive(t, r.BySettlement[economics.SettlementAdjustment].Records, "the fixture has adjustments")
	assert.Positive(t, r.ByOutcome[economics.OutcomeFailed].Records, "the fixture has failed attempts")

	// The whole use case: per currency, never added.
	r, err = BuildReceipt(ctx, store, ReceiptScope{AgentID: "acc", From: from, To: to}, "USD")
	require.NoError(t, err)
	assert.Nil(t, r.Total, "records in another currency: no single total")
	within(t, r.Amounts["USD"], whole.stored["USD"], whole.abs["USD"], accumulationTolerance, "USD amount")
	within(t, r.Amounts["EUR"], whole.stored["EUR"], whole.abs["EUR"], accumulationTolerance, "EUR amount")
	require.NotNil(t, r.UnknownCurrency)
	within(t, r.UnknownCurrency.Amount, whole.stored[""], whole.abs[""], accumulationTolerance, "amount of unknown unit")
	assert.NotContains(t, r.Amounts, "", "an unknown unit is never a currency key")

	// The cap read sums every stored amount of the use case numerically.
	capSum, err := store.CostTotal(ctx, "default", "acc", from, to)
	require.NoError(t, err)
	absAll := new(big.Rat)
	for _, a := range whole.abs {
		absAll.Add(absAll, a)
	}
	within(t, capSum, all, absAll, accumulationTolerance, "cap read (CostTotal)")

	// JSON carries the identical float64 values.
	blob, err := json.Marshal(r)
	require.NoError(t, err)
	var back Receipt
	require.NoError(t, json.Unmarshal(blob, &back))
	assert.Equal(t, math.Float64bits(r.Amounts["USD"]), math.Float64bits(back.Amounts["USD"]))
	assert.Equal(t, math.Float64bits(r.Amounts["EUR"]), math.Float64bits(back.Amounts["EUR"]))
	assert.Equal(t, math.Float64bits(r.UnknownCurrency.Amount), math.Float64bits(back.UnknownCurrency.Amount))
}

// TestReceipt_TinyIncrementsOnALargeTotalAreNotLost (#583 Part B, D34):
// 100,000 amounts of 1e-7 after one amount of 1,000,000 in the same group.
// Summed naively in float64, each addition rounds to the large total's last
// place, losing 7.6e-8 in all (measured, 76 times the bound); the receipt
// and the cap read keep the exact sum to within 1e-9, because SQLite sums with compensated
// summation (bundled SQLite >= 3.43). A regression here means a SQLite
// build or a summation path that drops accumulated small charges.
func TestReceipt_TinyIncrementsOnALargeTotalAreNotLost(t *testing.T) {
	if testing.Short() {
		t.Skip("accumulation fixture")
	}
	store, raw := rawStore(t)
	ctx := context.Background()
	var version string
	require.NoError(t, raw.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&version))
	t.Logf("SQLite %s", version)
	tx, err := raw.BeginTx(ctx, nil)
	require.NoError(t, err)
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature) VALUES (?, 'c', ?, 'default', 'large', 'gateway', ?, 'sig')`)
	require.NoError(t, err)
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	exact := new(big.Rat)
	put := func(i int, v float64) {
		body := fmt.Sprintf(`{"id":"l%06d","policy_decision":{"allowed":true},"execution":{"model_used":"m","cost":%s,"currency":"USD","tokens":{"input":1},"pricing_basis":"table","pricing_known":true,"pricing_revision":"r","pricing_digest":"sha256:d"}}`,
			i, strconv.FormatFloat(v, 'g', -1, 64))
		_, err := stmt.ExecContext(ctx, fmt.Sprintf("l%06d", i), from.Add(time.Duration(i)*time.Second), body)
		require.NoError(t, err)
		exact.Add(exact, new(big.Rat).SetFloat64(v))
	}
	put(0, 1_000_000)
	for i := 1; i <= 100_000; i++ {
		put(i, 1e-7)
	}
	require.NoError(t, stmt.Close())
	require.NoError(t, tx.Commit())

	r, err := BuildReceipt(ctx, store, ReceiptScope{AgentID: "large", From: from, To: from.Add(31 * 24 * time.Hour)}, "USD")
	require.NoError(t, err)
	require.NotNil(t, r.Total)
	one := big.NewRat(1, 1)
	within(t, *r.Total, exact, one, 1e-9, "receipt total")
	capSum, err := store.CostTotal(ctx, "default", "large", from, from.Add(31*24*time.Hour))
	require.NoError(t, err)
	within(t, capSum, exact, one, 1e-9, "cap read (CostTotal)")
}

// toFigures turns a breakdown keyed by a vocabulary type into one keyed by
// string, so the breakdowns can be checked in one loop.
func toFigures[K ~string](m map[K]Figures) map[string]Figures {
	out := make(map[string]Figures, len(m))
	for k, v := range m {
		out[string(k)] = v
	}
	return out
}
