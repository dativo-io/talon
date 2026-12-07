package fleet

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/pricing"
)

// WhyString renders the WHY column for a row: an em dash when there is no cause,
// otherwise the first cause's detail (the causes are already in the fixed #270
// priority order) plus a "(+N more)" suffix when several matched.
func WhyString(causes []Cause) string {
	if len(causes) == 0 {
		return "—"
	}
	why := causes[0].Detail
	if n := len(causes) - 1; n > 0 {
		why = fmt.Sprintf("%s (+%d more)", why, n)
	}
	return why
}

// formatMoney renders an amount in the given ISO-4217 currency using the shared
// pricing formatter (USD → $, EUR → €), so the attention queue reads in the
// same currency and symbol as `talon costs`. An empty code defaults to USD, the
// honest default for the shipped pricing tables (#216).
//
// Precision is adaptive: two decimals for ordinary amounts, four for non-zero
// amounts under a dime. LLM spend routinely lives in that range; at two decimals
// a blocked agent's WHY rendered "daily budget exhausted ($0.00 / $0.00)" — and
// with spend $0.0126 against a cap of $0.0114, "($0.01 / $0.01)" — true, but
// useless to the operator deciding what to act on.
//
// Below four decimals a positive amount keeps two significant digits (a $0.000001
// cap reads "$0.000001", not "$0.0000"); below the precision floor it reads as an
// explicit nonzero bound. Only true zero renders as zero.
func formatMoney(currency string, v float64) string {
	av := math.Abs(v)
	digits := 2
	switch {
	case av > 0 && av < minDisplayAmount:
		return pricing.FormatAmount(currency, "< "+strconv.FormatFloat(minDisplayAmount, 'f', -1, 64))
	case av > 0 && av < 0.0001:
		digits = 1 - int(math.Floor(math.Log10(av)))
		s := strings.TrimRight(strconv.FormatFloat(v, 'f', digits, 64), "0")
		return pricing.FormatAmount(currency, s)
	case av > 0 && av < 0.1:
		digits = 4
	}
	return pricing.FormatAmount(currency, strconv.FormatFloat(v, 'f', digits, 64))
}

// minDisplayAmount is the smallest positive amount rendered with digits; anything
// smaller (but not zero) reads as "< 0.0000000001".
const minDisplayAmount = 1e-10

// FormatMoney is the exported form used by the CLI/handler renderers so the COST
// column is formatted in exactly one place.
func FormatMoney(currency string, v float64) string { return formatMoney(currency, v) }

// humanWindow renders a rolling-window duration compactly ("1h", "24h", "30m")
// for cause details.
func humanWindow(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	s := strings.TrimSuffix(d.String(), "0s")
	if s == "" {
		return d.String()
	}
	return s
}
