package cmd

import (
	"context"
	"fmt"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// checkPricingIdentity refuses pricing whose revision cannot be trusted
// (#583, D23): a malformed revision, the embedded catalogue's revision with
// other prices, or a revision this installation activated before with other
// prices. It never falls back to other prices: the process does not start,
// so no cap is enforced against prices the operator did not intend.
func checkPricingIdentity(ctx context.Context, store *evidence.Store, prov pricing.Provenance) error {
	if err := pricing.CheckProvenance(prov); err != nil {
		return fmt.Errorf("pricing: %w", err)
	}
	prior, at, err := store.PriorPricingForRevision(ctx, prov.Revision, prov.Digest)
	if err != nil {
		return fmt.Errorf("pricing: checking the revision history: %w", err)
	}
	if prior != nil {
		return fmt.Errorf("pricing: %w", &pricing.ErrRevisionConflict{
			Revision: prov.Revision, Digest: prov.Digest, PreviousDigest: prior.Digest,
			Where: "this installation activated at " + at.Format(time.RFC3339),
		})
	}
	return nil
}

// activatePricing checks the loaded pricing and records it as the signed
// pricing_activated installation event of this `talon serve` process.
func activatePricing(ctx context.Context, store *evidence.Store, prov pricing.Provenance, now time.Time) error {
	if err := checkPricingIdentity(ctx, store, prov); err != nil {
		return err
	}
	act := evidence.PricingActivation{
		Source: prov.Source, Path: prov.Path, Version: prov.Version, Revision: prov.Revision,
		Digest: prov.Digest, Currency: prov.Currency, FallbackReason: prov.FallbackReason,
	}
	if _, err := store.RecordPricingActivation(ctx, act, now); err != nil {
		return fmt.Errorf("pricing: %w", err)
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
