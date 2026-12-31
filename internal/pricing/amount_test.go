package pricing

import (
	"testing"

	"github.com/stretchr/testify/assert"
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

func TestFormatByCurrency(t *testing.T) {
	assert.Empty(t, FormatByCurrency(nil, DisplayNumber))
	assert.Equal(t, "€0.12 + $0.0018 + 0.50 (no currency)", FormatByCurrency(map[string]float64{"": 0.5, "USD": 0.0018, "EUR": 0.1249}, DisplayNumber))
	assert.Equal(t, "€0.1249", FormatByCurrency(map[string]float64{"EUR": 0.1249}, DetailNumber))
}
