package pricing

import (
	"math"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAmountNumbers(t *testing.T) {
	for _, tt := range []struct {
		v                      float64
		display, detail, exact string
	}{
		{0, "0.00", "0.0000", "0"},
		{0.1249, "0.12", "0.1249", "0.1249"},
		{0.12, "0.12", "0.1200", "0.12"},
		{0.1 + 0.2, "0.30", "0.3000", "0.3"},
		{1.0004, "1.00", "1.0004", "1.0004"},
		{0.0018, "0.0018", "0.0018", "0.0018"},
		{4e-7, "0.0000004", "0.0000004", "0.0000004"},
		{1e-12, "< 0.0000000001", "< 0.0000000001", "0.000000000001"},
		{1234.5, "1234.50", "1234.5000", "1234.5"},
	} {
		assert.Equal(t, []string{tt.display, tt.detail, tt.exact}, []string{DisplayNumber(tt.v), DetailNumber(tt.v), ExactNumber(tt.v)}, "%v", tt.v)
	}
}

// A message that says one amount is above another shows two amounts: also
// neighbouring numbers, of any size, and the sum that is not quite its cap.
func TestExactNumber_DistinctAmountsNeverReadTheSame(t *testing.T) {
	tenth, fifth := 0.1, 0.2
	assert.Equal(t, "0.30000000000000004", ExactNumber(tenth+fifth), "compared with 0.3 it is above it")
	for _, v := range []float64{math.SmallestNonzeroFloat64, 1e-12, 4e-7, 0.0018, 0.01, 0.02, tenth + fifth, 1, 1234.5, 1e9} {
		above := math.Nextafter(v, math.Inf(1))
		require.Greater(t, above, v)
		assert.NotEqual(t, ExactNumber(v), ExactNumber(above), "%v", v)
		for _, amount := range []float64{v, above} {
			back, err := strconv.ParseFloat(ExactNumber(amount), 64)
			require.NoError(t, err)
			assert.Equal(t, amount, back, "reads back as the compared number")
			assert.NotContains(t, ExactNumber(amount), "e", "plain decimal")
		}
	}
}

func TestFormatByCurrency(t *testing.T) {
	assert.Empty(t, FormatByCurrency(nil, DisplayNumber))
	assert.Equal(t, "€0.12 + $0.0018 + 0.50 (no currency)", FormatByCurrency(map[string]float64{"": 0.5, "USD": 0.0018, "EUR": 0.1249}, DisplayNumber))
	assert.Equal(t, "€0.1249", FormatByCurrency(map[string]float64{"EUR": 0.1249}, DetailNumber))
}
