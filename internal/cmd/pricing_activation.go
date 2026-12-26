package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/pricing"
)

// activatePricing is the one gate every process that records costs passes
// before it serves or runs (#583, D23): `talon serve` (process
// evidence.PricingProcessServe, one activation per start) and `talon run` /
// `talon plan execute` (evidence.PricingProcessRun, recorded once per
// distinct pricing). It refuses pricing whose identity cannot be trusted: a
// malformed revision, the embedded catalogue's revision with other prices,
// a revision this installation activated before with other prices, or a
// currency other than the installation's accounting currency (established
// by its first activation); only history records whose signature verifies
// count. It never falls back to
// other prices: the process does not start, so no cap or pricing_unavailable
// decision is made on prices the operator did not intend.
func activatePricing(ctx context.Context, store *evidence.Store, prov pricing.Provenance, process string, now time.Time) error {
	if err := pricing.CheckProvenance(prov); err != nil {
		return fmt.Errorf("pricing: %w", err)
	}
	res, err := store.ActivatePricing(ctx, pricecheck.Activation(prov), process, now, process == evidence.PricingProcessRun)
	if res.Unverified > 0 {
		log.Warn().Int("records", res.Unverified).
			Msg("pricing activation records fail signature verification (tampered, or written by another installation) and were not used to establish the revision history; run `talon audit verify`")
	}
	if err == nil {
		err = pricecheck.StartRefusal(prov, res)
	}
	if err != nil {
		return fmt.Errorf("pricing: %w", err)
	}
	if res.UnknownCurrencyRecords > 0 {
		log.Warn().Int("records", res.UnknownCurrencyRecords).Str("currency", prov.Currency).
			Msg("charged records of this month carry no recorded currency (written before every path recorded one); their currency is not established: receipts list them apart, and spending caps keep counting their amounts until the month ends")
	}
	if res.Recorded == nil {
		return nil // `talon run` of pricing already recorded
	}
	ev := log.Info().Str("pricing_source", prov.Source).Str("revision", prov.Revision).Str("digest", prov.Digest).Str("currency", prov.Currency)
	if prov.Path != "" {
		ev = ev.Str("path", prov.Path)
	}
	ev.Msg("pricing_activated")
	if prov.Revision == "" {
		log.Warn().Str("digest", prov.Digest).Msg("pricing declares no revision: costs are identified by the pricing digest only; add `revision:` to the pricing file")
	}
	return nil
}
