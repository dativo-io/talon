package pricecheck

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// Activation is the record a process that starts with these prices makes.
func Activation(prov pricing.Provenance) evidence.PricingActivation {
	return evidence.PricingActivation{
		Source: prov.Source, Path: prov.Path, Version: prov.Version, Revision: prov.Revision,
		Digest: prov.Digest, Currency: prov.Currency, FallbackReason: prov.FallbackReason,
	}
}

// StartRefusal is why a process refuses to start with these prices, given what
// the installation's history says about them, and nil when it starts. `talon
// serve` returns it; `talon doctor` and the console predict it.
func StartRefusal(prov pricing.Provenance, history evidence.PricingActivationResult) error {
	if err := pricing.CheckProvenance(prov); err != nil {
		return err
	}
	if c := history.Conflict; c != nil {
		return &pricing.ErrRevisionConflict{
			Revision: prov.Revision, Digest: prov.Digest, PreviousDigest: c.Digest,
			Where: "this installation activated at " + history.ConflictAt.Format(time.RFC3339),
		}
	}
	if c := history.CurrencyConflict; c != nil {
		return &pricing.ErrCurrencyChange{
			Currency: prov.Currency, Accounting: c.Accounting, Reason: c.Reason, EstablishedAt: c.EstablishedAt,
		}
	}
	return nil
}

// Start is what the next `talon serve` start does with a price list.
type Start struct {
	// Refusal is why it does not start, nil when it does.
	Refusal error
	// HistoryError is why the installation's history could not be read. A
	// refusal that depends on it is then not known.
	HistoryError error
	// Unverified counts history records whose signature does not verify. A
	// start does not use them, nor does this check.
	Unverified int
}

// NextStart predicts the start, reading only. store is nil for an installation
// without an evidence store: nothing was recorded that could refuse it.
func NextStart(ctx context.Context, store *evidence.Store, prov pricing.Provenance, now time.Time) Start {
	var history evidence.PricingActivationResult
	var err error
	if store != nil {
		history, err = store.CheckPricingActivation(ctx, Activation(prov), evidence.PricingProcessServe, now)
	}
	return Start{Refusal: StartRefusal(prov, history), HistoryError: err, Unverified: history.Unverified}
}

// RefusalText is a refusal to start with the prices of file in an operator's
// words. The error itself, with both digests, is what talon serve prints.
func RefusalText(refusal error, file string) string {
	var conflict *pricing.ErrRevisionConflict
	var currency *pricing.ErrCurrencyChange
	switch {
	case errors.As(refusal, &conflict) && conflict.PreviousDigest == pricing.EmbeddedProvenance().Digest:
		return fmt.Sprintf("the prices in %s are not the shipped ones, but the file still carries their revision %q", file, conflict.Revision)
	case errors.As(refusal, &conflict):
		return fmt.Sprintf("the prices in %s changed, but revision %q already names the ones %s", file, conflict.Revision, conflict.Where)
	case errors.As(refusal, &currency) && currency.EstablishedAt.IsZero():
		return fmt.Sprintf("the prices are in %s, and the costs recorded this month are in %s", currency.Currency, currency.Accounting)
	case errors.As(refusal, &currency):
		return fmt.Sprintf("the prices are in %s, and this installation has counted costs in %s since %s", currency.Currency, currency.Accounting, currency.EstablishedAt.Format("2006-01-02"))
	}
	return refusal.Error()
}

// StartFix says what to do about a refusal to start with the prices of file.
func StartFix(refusal error, file string, now time.Time) string {
	var currency *pricing.ErrCurrencyChange
	if errors.As(refusal, &currency) {
		return fmt.Sprintf("Talon does not convert between currencies: write the prices in %s and `currency: %s` in %s", currency.Accounting, currency.Accounting, file)
	}
	return "Give `revision` in " + file + " a name of your own that no other prices had, for example \"acme-" + now.Format("2006-01-02") + "\""
}
