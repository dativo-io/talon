package cmd

import (
	"fmt"
	"strconv"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// formatCost formats cost for display: zero as "0.000000", sub-cent as 6 decimals or "< 0.0001" for tiny positive amounts.
func formatCost(c float64) string {
	if c == 0 {
		return "0.000000"
	}
	if c > 0 && c < 0.0001 {
		return "< 0.0001"
	}
	return fmt.Sprintf("%.6f", c)
}

// formatCostNumeric formats cost as a numeric string for machine-readable export (e.g. CSV).
// Always returns a valid number parseable by spreadsheets and BI tools; never "< 0.0001".
// An export never rounds an amount away (#583 Part B): six decimals when they
// hold the amount exactly, otherwise the shortest plain decimal that reads
// back as the same float64, so a positive amount never exports as 0.000000.
func formatCostNumeric(c float64) string {
	s := strconv.FormatFloat(c, 'f', 6, 64)
	if v, err := strconv.ParseFloat(s, 64); err == nil && v == c {
		return s
	}
	return strconv.FormatFloat(c, 'f', -1, 64)
}

// formatMoney renders a cost with its currency unit (#216): the symbol for
// USD/EUR, the code as a prefix otherwise. A charge of a record that carries no
// currency is shown without one: a native run of v1.18.6 or earlier recorded
// none, whatever its pricing table said (#751). Zero is zero in any currency.
func formatMoney(currency string, c float64) string {
	return recordedMoney(currency, c, formatCost(c))
}

// detailMoney is an amount in the installation's currency, in an output that
// puts several side by side.
func detailMoney(currency string, v float64) string {
	return pricing.FormatAmount(currency, pricing.DetailNumber(v))
}

// chargesMoney renders the recorded costs of a group of records, each amount
// with number and in the currency of its records, never added to those of
// another. Where nothing was charged it is zero in currency.
func chargesMoney(charges map[string]evidence.CurrencyAmount, currency string, number func(float64) string) string {
	if len(charges) == 0 {
		return recordedMoney(currency, 0, number(0))
	}
	amounts := make(map[string]float64, len(charges))
	for c, charge := range charges {
		amounts[c] = charge.Amount
	}
	return pricing.FormatByCurrency(amounts, number)
}

func recordedMoney(currency string, c float64, amount string) string {
	if currency == "" && c == 0 {
		return amount
	}
	return pricing.FormatRecorded(currency, amount)
}

// recordedCost is formatMoney of one record, with what the record says about
// its amount when that is not a calculated price: a model without a price has
// no cost to show, which is not a cost of zero, and an estimate is not usage.
// amount is the cost as the output writes it.
func recordedCost(f economics.Facts, currency string, c float64, amount string) string {
	source := economics.Classify(f).Source
	switch {
	case source == economics.SourceUnpriced && c == 0 && f.PricingBasis == "" && currency == "":
		// Native runs of v1.18.6 and earlier: a free model and one without a
		// price left the same record.
		return amount + " (no pricing basis)"
	case source == economics.SourceUnpriced && c == 0, economics.CostUnknown(f, currency):
		return "unknown (no price for the model)"
	case source == economics.SourceUnpriced && f.PricingBasis == "" && currency == "":
		return amount + " (no currency, no pricing basis)"
	case source == economics.SourceUnpriced && f.PricingBasis == "":
		return recordedMoney(currency, c, amount) + " (no pricing basis)"
	case source == economics.SourceUnpriced, source == economics.SourceEstimated:
		return recordedMoney(currency, c, amount) + " (estimate)"
	default:
		return recordedMoney(currency, c, amount)
	}
}

// evidenceCost is recordedCost of a stored record, for a person to read.
func evidenceCost(ev *evidence.Evidence) string {
	return recordedCost(evidence.EconomicFactsOf(ev), ev.Execution.Currency, ev.Execution.Cost, formatCost(ev.Execution.Cost))
}

// exportCurrency is the machine-readable currency column value (#216):
// records that predate the currency stamp default to USD, the unit the
// shipped pricing tables were always denominated in.
func exportCurrency(currency string) string {
	if currency == "" {
		return pricing.DefaultCurrency
	}
	return currency
}
