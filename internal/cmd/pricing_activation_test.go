package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

func pricingFile(t *testing.T, dir, revision, input string) pricing.Provenance {
	t.Helper()
	path := filepath.Join(dir, "models.yaml")
	body := "version: \"1\"\n"
	if revision != "" {
		body += "revision: \"" + revision + "\"\n"
	}
	body += "providers:\n  openai:\n    models:\n      gpt-4o-mini: {input_per_1m: " + input + ", output_per_1m: 0.6}\n"
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return pricing.LoadOrDefault(path).Provenance()
}

// TestActivatePricing_SameRevisionWithOtherPricesRefusesToStart (#583, D23):
// a restart with edited prices under the same revision is refused and leaves
// no activation; a new revision activates; a file without a revision
// activates, identified by its digest.
func TestActivatePricing_SameRevisionWithOtherPricesRefusesToStart(t *testing.T) {
	dir := t.TempDir()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "pricing-activation-test-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	first := pricingFile(t, dir, "acme-1", "0.15")
	require.NoError(t, activatePricing(ctx, store, first, evidence.PricingProcessServe, t0))

	edited := pricingFile(t, dir, "acme-1", "0.10")
	err = activatePricing(ctx, store, edited, evidence.PricingProcessServe, t0.Add(time.Hour))
	var conflict *pricing.ErrRevisionConflict
	require.True(t, errors.As(err, &conflict), "%v", err)
	assert.Equal(t, first.Digest, conflict.PreviousDigest)
	latest, _, _, err := store.LatestPricingActivation(ctx, evidence.PricingProcessServe)
	require.NoError(t, err)
	assert.Equal(t, first.Digest, latest.Digest, "a refused start records nothing")

	// Restarting on the original prices is the same revision, the same digest.
	require.NoError(t, activatePricing(ctx, store, first, evidence.PricingProcessServe, t0.Add(2*time.Hour)))

	renamed := pricingFile(t, dir, "acme-2", "0.10")
	require.NoError(t, activatePricing(ctx, store, renamed, evidence.PricingProcessServe, t0.Add(3*time.Hour)))
	latest, at, _, err := store.LatestPricingActivation(ctx, evidence.PricingProcessServe)
	require.NoError(t, err)
	assert.Equal(t, "acme-2", latest.Revision)
	assert.Equal(t, "file", latest.Source)
	assert.Equal(t, t0.Add(3*time.Hour), at)

	legacy := pricingFile(t, dir, "", "0.20")
	require.NoError(t, activatePricing(ctx, store, legacy, evidence.PricingProcessServe, t0.Add(4*time.Hour)), "a file without a revision still starts")
	latest, _, _, err = store.LatestPricingActivation(ctx, evidence.PricingProcessServe)
	require.NoError(t, err)
	assert.Empty(t, latest.Revision)
	assert.Equal(t, legacy.Digest, latest.Digest)

	malformed := pricingFile(t, dir, "two words", "0.20")
	assert.Error(t, activatePricing(ctx, store, malformed, evidence.PricingProcessServe, t0.Add(5*time.Hour)))
	assert.Error(t, activatePricing(ctx, store, edited, evidence.PricingProcessRun, t0.Add(6*time.Hour)), "`talon run` refuses the same conflict")
}

// TestPricingStatus_FileOnDiskIsNotAssumedLoaded (#583, D23): the file on
// disk and the pricing a start loaded are reported side by side; an edit
// after the start is reported as not yet in effect.
func TestPricingStatus_FileOnDiskIsNotAssumedLoaded(t *testing.T) {
	dir := t.TempDir()
	onDisk := pricingFile(t, dir, "acme-1", "0.15")
	at := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	st := pricingStatus(onDisk, nil, time.Time{}, false)
	assert.Equal(t, pricingNeverActivated, st.State)
	assert.Nil(t, st.LastActivation)

	loaded := &evidence.PricingActivation{Source: "file", Path: onDisk.Path, Revision: "acme-1", Digest: onDisk.Digest, Currency: "USD"}
	st = pricingStatus(onDisk, loaded, at, true)
	assert.Equal(t, pricingLoadedMatchesFile, st.State)
	require.NotNil(t, st.LastActivation)
	assert.Equal(t, at, st.LastActivation.ActivatedAt)

	edited := pricingFile(t, dir, "acme-2", "0.10")
	st = pricingStatus(edited, loaded, at, true)
	assert.Equal(t, pricingLoadedDiffers, st.State)
	assert.Equal(t, "acme-1", st.LastActivation.Revision)
	st = pricingStatus(onDisk, loaded, at, false)
	assert.Equal(t, pricingUnverified, st.State, "an unverifiable activation is never reported as loaded")
	assert.Equal(t, pricing.EmbeddedProvenance().Digest, st.Embedded.Digest)
}

// TestActivatePricing_RunAndServeShareOneRevisionIdentity (#583 review):
// `talon run` records the pricing it used, so a later `talon serve` that
// declares the same revision for other prices is refused, and the reverse;
// a run of already recorded pricing adds no record.
func TestActivatePricing_RunAndServeShareOneRevisionIdentity(t *testing.T) {
	dir := t.TempDir()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "pricing-activation-test-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	t0 := time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC)

	runPricing := pricingFile(t, dir, "shared-1", "0.15")
	require.NoError(t, activatePricing(ctx, store, runPricing, evidence.PricingProcessRun, t0))
	require.NoError(t, activatePricing(ctx, store, runPricing, evidence.PricingProcessRun, t0.Add(time.Minute)))
	act, _, verified, err := store.LatestPricingActivation(ctx, evidence.PricingProcessRun)
	require.NoError(t, err)
	require.NotNil(t, act)
	assert.True(t, verified)
	assert.Equal(t, "shared-1", act.Revision)

	servePricing := pricingFile(t, dir, "shared-1", "0.30")
	var conflict *pricing.ErrRevisionConflict
	err = activatePricing(ctx, store, servePricing, evidence.PricingProcessServe, t0.Add(time.Hour))
	require.True(t, errors.As(err, &conflict), "%v", err)
	assert.Equal(t, runPricing.Digest, conflict.PreviousDigest)
}

// TestActivatePricing_AccountingCurrencyCannotChange (#583 final review,
// D29): the installation's first activation establishes its accounting
// currency. A later revision may change rates, never the currency: a start
// in EUR is refused for serve and run, nothing is converted or recorded.
func TestActivatePricing_AccountingCurrencyCannotChange(t *testing.T) {
	dir := t.TempDir()
	store, err := evidence.NewStore(filepath.Join(dir, "evidence.db"), "pricing-activation-test-key-0001")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	now := time.Now().UTC()

	require.NoError(t, activatePricing(ctx, store, pricingFile(t, dir, "usd-1", "0.15"), evidence.PricingProcessServe, now))
	require.NoError(t, activatePricing(ctx, store, pricingFile(t, dir, "usd-2", "0.10"), evidence.PricingProcessServe, now.Add(time.Minute)),
		"a new revision changes the rates")
	eurPath := filepath.Join(dir, "eur.yaml")
	require.NoError(t, os.WriteFile(eurPath, []byte("version: \"1\"\nrevision: \"eur-1\"\ncurrency: EUR\nproviders:\n  openai:\n    models:\n      gpt-4o-mini: {input_per_1m: 0.14, output_per_1m: 0.55}\n"), 0o600))
	eurProv := pricing.LoadOrDefault(eurPath).Provenance()

	for _, process := range []string{evidence.PricingProcessServe, evidence.PricingProcessRun} {
		err = activatePricing(ctx, store, eurProv, process, now.AddDate(1, 0, 0))
		var change *pricing.ErrCurrencyChange
		require.True(t, errors.As(err, &change), "%s: %v", process, err)
		assert.Equal(t, "USD", change.Accounting)
		assert.Equal(t, "EUR", change.Currency)
		assert.Equal(t, now, change.EstablishedAt, "established by the first activation")
		assert.Contains(t, err.Error(), "never converts currencies")
	}
	latest, _, _, err := store.LatestPricingActivation(ctx, evidence.PricingProcessServe)
	require.NoError(t, err)
	assert.Equal(t, "usd-2", latest.Revision, "a refused start records nothing")
}
