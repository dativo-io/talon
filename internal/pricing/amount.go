package pricing

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// NoCurrency follows an amount whose record carries no currency. The amount is
// a number of unknown unit: it is never given one (#583, #751).
const NoCurrency = " (no currency)"

// minDisplayAmount is the smallest positive amount rendered with digits; anything
// smaller (but not zero) reads as "< 0.0000000001".
const minDisplayAmount = 1e-10

// DisplayNumber renders an amount for a person, without its unit.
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
func DisplayNumber(v float64) string {
	av := math.Abs(v)
	digits := 2
	switch {
	case av > 0 && av < minDisplayAmount:
		return "< " + strconv.FormatFloat(minDisplayAmount, 'f', -1, 64)
	case av > 0 && av < 0.0001:
		digits = 1 - int(math.Floor(math.Log10(av)))
		return strings.TrimRight(strconv.FormatFloat(v, 'f', digits, 64), "0")
	case av > 0 && av < 0.1:
		digits = 4
	}
	return strconv.FormatFloat(v, 'f', digits, 64)
}

// DetailNumber is DisplayNumber with four decimals from a dime up: for outputs
// that put the amounts of agents or periods side by side.
func DetailNumber(v float64) string {
	if v == 0 || math.Abs(v) >= 0.1 {
		return strconv.FormatFloat(v, 'f', 4, 64)
	}
	return DisplayNumber(v)
}

// ExactNumber renders an amount with every digit it has, for a text that says
// one amount is above another: rounded, both can read the same.
func ExactNumber(v float64) string {
	rounded, err := strconv.ParseFloat(strconv.FormatFloat(v, 'g', 12, 64), 64)
	if err != nil {
		rounded = v
	}
	return strconv.FormatFloat(rounded, 'f', -1, 64)
}

// FormatMoney is DisplayNumber in a known currency (FormatAmount).
func FormatMoney(currency string, v float64) string {
	return FormatAmount(currency, DisplayNumber(v))
}

// FormatRecorded renders an already-formatted amount of a record in the
// currency the record carries, and without one when it carries none.
func FormatRecorded(currency, amount string) string {
	if strings.TrimSpace(currency) == "" {
		return amount + NoCurrency
	}
	return FormatAmount(currency, amount)
}

// FormatByCurrency renders recorded amounts keyed by currency ("" for none),
// each with number in its own unit and never added across units. It is empty
// for no amount.
func FormatByCurrency(amounts map[string]float64, number func(float64) string) string {
	codes := make([]string, 0, len(amounts))
	for c := range amounts {
		codes = append(codes, c)
	}
	slices.SortFunc(codes, func(a, b string) int { // no currency last
		if (a == "") != (b == "") {
			return strings.Compare(b, a)
		}
		return strings.Compare(a, b)
	})
	parts := make([]string, len(codes))
	for i, c := range codes {
		parts[i] = FormatRecorded(c, number(amounts[c]))
	}
	return strings.Join(parts, " + ")
}
