package pricing

import (
	"fmt"
	"math"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// costTolerance is the documented relative error bound of one priced amount
// (docs/reference/financial-semantics.md, "Monetary precision"): the
// float64 calculation of ModelPricing.Cost against the exact decimal result
// of the rates as written in the pricing file. Each term is a division, a
// multiplication and a decimal rate rounded to binary once, and the terms
// are non-negative, so the error stays within a few units in the last place
// (about 1.1e-16 each); 1e-15 bounds it with margin.
const costTolerance = 1e-15

// exactCost is the reference: tokens × rate / 1,000,000 per category, summed
// as exact rationals from the rates' decimal text. A zero cache rate prices
// cache tokens at the input rate, as ModelPricing.Cost does.
func exactCost(t *testing.T, rates [4]string, tokens [4]int) *big.Rat {
	t.Helper()
	rat := func(s string) *big.Rat {
		r, ok := new(big.Rat).SetString(s)
		require.True(t, ok, s)
		return r
	}
	in, out, cr, cw := rat(rates[0]), rat(rates[1]), rat(rates[2]), rat(rates[3])
	if cr.Sign() == 0 {
		cr = in
	}
	if cw.Sign() == 0 {
		cw = in
	}
	sum := new(big.Rat)
	for i, r := range []*big.Rat{in, cr, cw, out} {
		term := new(big.Rat).Mul(new(big.Rat).SetInt64(int64(tokens[i])), r)
		sum.Add(sum, term)
	}
	return sum.Quo(sum, big.NewRat(1_000_000, 1))
}

// relErr is |got − want| / |want| in exact arithmetic (0 when both are 0).
func relErr(got float64, want *big.Rat) float64 {
	g := new(big.Rat).SetFloat64(got)
	diff := new(big.Rat).Sub(g, want)
	if want.Sign() == 0 {
		f, _ := diff.Abs(diff).Float64()
		return f
	}
	q := new(big.Rat).Quo(diff.Abs(diff), new(big.Rat).Abs(want))
	f, _ := q.Float64()
	return f
}

// TestCost_MatchesExactDecimalReference (#583 Part B, D33/D34): every priced
// amount Talon records comes from ModelPricing.Cost in float64. Against an
// independent exact calculation it stays within costTolerance from a single
// token at a tiny rate to a billion tokens at the highest rates, cache rates
// and the cache-at-input-rate fallback included; zero stays exactly zero and
// a positive amount never becomes zero.
func TestCost_MatchesExactDecimalReference(t *testing.T) {
	// input, output, cache read, cache write per 1M tokens, as decimal text.
	rateSets := [][4]string{
		{"0.15", "0.6", "0.075", "0"},        // gpt-4o-mini class, no cache-write rate
		{"3", "15", "0.3", "3.75"},           // explicit cache rates
		{"5", "30", "0.5", "0"},              // read discount, write at input rate
		{"0.02", "0", "0", "0"},              // embedding-style: input only
		{"0.00001", "0.00003", "0", "0"},     // a tiny custom rate
		{"75", "150", "7.5", "93.75"},        // the most expensive class
		{"1.234567", "9.876543", "0.1", "0"}, // rates without a short binary form
		{"600", "2400", "60", "750"},         // beyond any shipped rate
	}
	tokenSets := [][4]int{ // input, cache read, cache write, output
		{0, 0, 0, 0},
		{1, 0, 0, 0},
		{0, 0, 0, 1},
		{7, 3, 1, 1},
		{1000, 500, 0, 200},
		{123_457, 65_432, 1_024, 4_321},
		{1_000_000, 1_000_000, 1_000_000, 1_000_000},
		{2_000_000, 0, 0, 64_000},
		{1_000_000_000, 250_000_000, 10_000_000, 100_000_000},
	}
	worst := 0.0
	for _, rs := range rateSets {
		table, err := loadFromData([]byte(fmt.Sprintf(`version: "1"
providers:
  p:
    models:
      m:
        input_per_1m: %s
        output_per_1m: %s
        cache_read_per_1m: %s
        cache_write_per_1m: %s
`, rs[0], rs[1], rs[2], rs[3])))
		require.NoError(t, err, rs)
		for _, tk := range tokenSets {
			got, known, _ := table.EstimateCached("p", "m", tk[0], tk[1], tk[2], tk[3])
			require.True(t, known)
			want := exactCost(t, rs, tk)
			name := fmt.Sprintf("rates %s tokens %v", strings.Join(rs[:], "/"), tk)
			require.False(t, math.IsNaN(got) || math.IsInf(got, 0), name)
			if want.Sign() == 0 {
				assert.Zero(t, got, "%s: zero stays exactly zero", name)
				continue
			}
			assert.Positive(t, got, "%s: a positive amount is never zero", name)
			e := relErr(got, want)
			worst = math.Max(worst, e)
			assert.LessOrEqual(t, e, costTolerance, "%s: got %v, exact %s", name, got, want.FloatString(20))
		}
	}
	t.Logf("worst relative error of one priced amount: %.3g (tolerance %g)", worst, costTolerance)
}

// TestCost_SmallestPositiveAmountIsNotZero: the smallest amount a pricing
// table can produce (one token at the smallest positive rate a file can
// state with six decimals) is positive and exact to the tolerance; float64
// underflow is hundreds of orders of magnitude away.
func TestCost_SmallestPositiveAmountIsNotZero(t *testing.T) {
	m := ModelPricing{InputPer1M: 0.000001}
	got, _ := m.Cost(1, 0, 0, 0)
	want := new(big.Rat).SetFrac64(1, 1_000_000_000_000) // 1e-12
	assert.Positive(t, got)
	assert.LessOrEqual(t, relErr(got, want), costTolerance)
}
