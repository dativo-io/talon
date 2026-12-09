package cmd

import (
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFormatCost(t *testing.T) {
	assert.Equal(t, "0.000000", formatCost(0))
	assert.Equal(t, "< 0.0001", formatCost(0.00005))
	assert.Equal(t, "0.000100", formatCost(0.0001))
	assert.Equal(t, "1.234567", formatCost(1.234567))
}

func TestFormatCostNumeric(t *testing.T) {
	assert.Equal(t, "0.000000", formatCostNumeric(0))
	assert.Equal(t, "0.000050", formatCostNumeric(0.00005))
	assert.Equal(t, "1.234567", formatCostNumeric(1.234567))
}

// TestFormatCostNumeric_ExportNeverLosesAnAmount (#583 Part B, D34): the
// per-record CSV and HTML exports are machine-readable, so an amount is
// written exactly. Six decimals stay when they hold the amount; otherwise
// the shortest plain decimal that reads back as the same float64. A
// positive amount below 0.0000005 never exports as 0.000000.
func TestFormatCostNumeric_ExportNeverLosesAnAmount(t *testing.T) {
	assert.Equal(t, "0.0000004", formatCostNumeric(4e-7), "3 tokens at 0.15/1M is not zero")
	assert.Equal(t, "0.00003225", formatCostNumeric(0.00003225))
	assert.Equal(t, "0.000000000015", formatCostNumeric(1.5e-11))
	assert.Equal(t, "-0.0000001", formatCostNumeric(-1e-7), "an adjustment below its estimate")
	for _, v := range []float64{4e-7, 1e-12, 0.00003225, 0.1 + 0.2, 1.0 / 3.0, 12345.678901234567, -1.0 / 7.0, 0.0010000000000000002} {
		s := formatCostNumeric(v)
		assert.NotContains(t, s, "e", "%v: a plain decimal spreadsheets parse", v)
		back, err := strconv.ParseFloat(s, 64)
		require.NoError(t, err)
		assert.Equal(t, math.Float64bits(v), math.Float64bits(back), "%v exported as %q", v, s)
	}
}
