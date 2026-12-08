package gateway

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// pricingRevisionTable writes and loads a one-model pricing table.
func pricingRevisionTable(t *testing.T, revision, input, output string) *pricing.PricingTable {
	t.Helper()
	return pricingRevisionTableIn(t, revision, "USD", input, output)
}

func pricingRevisionTableIn(t *testing.T, revision, currency, input, output string) *pricing.PricingTable {
	t.Helper()
	path := filepath.Join(t.TempDir(), "models.yaml")
	yaml := "version: \"1\"\nrevision: \"" + revision + "\"\ncurrency: " + currency + "\nproviders:\n  openai:\n    models:\n      gpt-4o-mini:\n        input_per_1m: " + input + "\n        output_per_1m: " + output + "\n"
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o600))
	tbl, err := pricing.Load(path)
	require.NoError(t, err)
	return tbl
}

func usePricing(gw *Gateway, tbl *pricing.PricingTable) {
	gw.costEstimate = PricingTableEstimator(tbl)
	gw.SetPricingCurrency(tbl.CurrencyCode())
	gw.SetPricingProvenance(tbl.Provenance())
}

// TestDelegatedSettlement_PinnedToTheAdmissionPricingAcrossARestart (#583,
// D24): a delegated request admitted under revision A and settled by a
// process restarted with revision B is priced with A's rates, and both of
// its records say A. A request admitted and settled under B is priced and
// stamped B. Historical amounts are never repriced.
func TestDelegatedSettlement_PinnedToTheAdmissionPricingAcrossARestart(t *testing.T) {
	tableA := pricingRevisionTable(t, "rev-a", "1.00", "2.00")
	tableB := pricingRevisionTable(t, "rev-b", "10.00", "20.00")
	require.NotEqual(t, tableA.Provenance().Digest, tableB.Provenance().Digest)
	body := `{"id":"c1","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`

	gw1, store := setupDelegatedGatewayWith(t, "warn", nil, responseGoverned)
	usePricing(gw1, tableA)
	require.True(t, gw1.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
	decisions := recordsOfType(t, store, "gateway")
	require.Len(t, decisions, 1)
	assert.Equal(t, "rev-a", decisions[0].Execution.PricingRevision)
	assert.Equal(t, tableA.Provenance().Digest, decisions[0].Execution.PricingDigest)

	gw2 := setupDelegatedGatewayOn(t, "warn", nil, responseGoverned, store)
	usePricing(gw2, tableB)
	st := gw2.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(body)})
	assert.False(t, st.Block, "%+v", st)
	wantA := (1000*1.00 + 500*2.00) / 1e6
	assert.InDelta(t, wantA, st.Cost, 1e-12, "priced with the admission's rates, not today's")
	settled := recordsOfType(t, store, InvocationTypeGatewayResponse)
	require.Len(t, settled, 1)
	ex := settled[0].Execution
	assert.Equal(t, "rev-a", ex.PricingRevision)
	assert.Equal(t, tableA.Provenance().Digest, ex.PricingDigest)
	require.NotNil(t, ex.PricingRates)
	assert.Equal(t, evidence.PricingRates{InputPer1M: 1, OutputPer1M: 2}, *ex.PricingRates)
	assert.InDelta(t, wantA, ex.Cost, 1e-12)
	assert.Equal(t, PricingBasisTable, ex.PricingBasis)

	// Admitted and settled under B.
	req := delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)
	req.RequestID = "req-b"
	require.True(t, gw2.EvaluateDelegated(context.Background(), req).Allowed)
	pf := preflightFor(200, "application/json")
	pf.RequestID = "req-b"
	st = gw2.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: pf, Mode: ResponseModeWholeBody, Body: []byte(body)})
	assert.InDelta(t, (1000*10.00+500*20.00)/1e6, st.Cost, 1e-12)
	settled = recordsOfType(t, store, InvocationTypeGatewayResponse)
	require.Len(t, settled, 2)
	var b *evidence.Evidence
	for i := range settled {
		if settled[i].Execution.PricingRevision == "rev-b" {
			b = &settled[i]
		}
	}
	require.NotNil(t, b, "the second settlement is stamped with revision B")
	assert.Equal(t, tableB.Provenance().Digest, b.Execution.PricingDigest)

	// The first settlement's signed amount is unchanged.
	again, err := store.Get(context.Background(), settled[0].ID)
	require.NoError(t, err)
	assert.True(t, store.VerifyRecord(again))
}

const usageBody = `{"id":"c1","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":1000,"completion_tokens":500}}`

// admitUnder admits one delegated request with table and returns the
// store; restartWith is the same installation restarted with other pricing.
func admitUnder(t *testing.T, table *pricing.PricingTable) *evidence.Store {
	t.Helper()
	gw, store := setupDelegatedGatewayWith(t, "warn", nil, responseGoverned)
	usePricing(gw, table)
	require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
	return store
}

func restartWith(t *testing.T, store *evidence.Store, table *pricing.PricingTable) *Gateway {
	t.Helper()
	gw := setupDelegatedGatewayOn(t, "warn", nil, responseGoverned, store)
	usePricing(gw, table)
	return gw
}

// TestDelegatedSettlement_CurrencyIsPinnedAcrossARestart (#583 review): a
// request admitted under USD pricing and settled after a restart with EUR
// pricing is priced with the USD rates and recorded in USD: the amount and
// its unit stay the admission's, never re-labelled or converted.
func TestDelegatedSettlement_CurrencyIsPinnedAcrossARestart(t *testing.T) {
	usdTable := pricingRevisionTableIn(t, "usd-1", "USD", "1.00", "2.00")
	eurTable := pricingRevisionTableIn(t, "eur-1", "EUR", "10.00", "20.00")
	store := admitUnder(t, usdTable)
	decision := recordsOfType(t, store, "gateway")[0]
	assert.Equal(t, "USD", decision.Execution.Currency)

	gw := restartWith(t, store, eurTable)
	st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(usageBody)})
	assert.InDelta(t, (1000*1.00+500*2.00)/1e6, st.Cost, 1e-12)
	settled := recordsOfType(t, store, InvocationTypeGatewayResponse)
	require.Len(t, settled, 1)
	ex := settled[0].Execution
	assert.Equal(t, "USD", ex.Currency, "the admission's unit, not today's")
	assert.Equal(t, "usd-1", ex.PricingRevision)
	assert.Equal(t, usdTable.Provenance().Digest, ex.PricingDigest)
}

// TestDelegatedSettlement_LateReconciliationKeepsTheAdmissionCurrency: the
// sweeper books the admission estimate after a restart with EUR pricing in
// USD, and the late response adds its increment in USD at the admission's
// rates, so the two amounts of one request share a unit.
func TestDelegatedSettlement_LateReconciliationKeepsTheAdmissionCurrency(t *testing.T) {
	usdTable := pricingRevisionTableIn(t, "usd-1", "USD", "1.00", "2.00")
	eurTable := pricingRevisionTableIn(t, "eur-1", "EUR", "10.00", "20.00")
	store := admitUnder(t, usdTable)
	gw := restartWith(t, store, eurTable)
	require.Equal(t, 1, gw.SweepDelegatedPending(context.Background(), time.Now().Add(31*time.Second)))
	unobserved := recordsOfType(t, store, InvocationTypeGatewayResponse)
	require.Len(t, unobserved, 1)
	assert.Equal(t, PricingBasisEstimateUnsettled, unobserved[0].Execution.PricingBasis)
	assert.Equal(t, "USD", unobserved[0].Execution.Currency)
	assert.Equal(t, "usd-1", unobserved[0].Execution.PricingRevision)
	estimate := unobserved[0].Execution.Cost

	big := `{"id":"c1","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":2000000,"completion_tokens":1000000}}`
	gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(big)})
	all := recordsOfType(t, store, InvocationTypeGatewayResponse)
	require.Len(t, all, 2)
	var late *evidence.Evidence
	for i := range all {
		if all[i].Execution.PricingBasis == PricingBasisLateReconciliation {
			late = &all[i]
		}
	}
	require.NotNil(t, late)
	assert.Equal(t, "USD", late.Execution.Currency)
	assert.Equal(t, "usd-1", late.Execution.PricingRevision)
	assert.InDelta(t, 2*1.00+1*2.00-estimate, late.Execution.Cost, 1e-9, "the increment at the admission's USD rates")
}

// TestDelegatedSettlement_UnrecoverableAdmissionPricingIsNeverRepriced: a
// ledger row with admission pricing whose rates or currency are corrupt or
// missing books its admission estimate under estimate_pricing_unrecoverable
// in the admission's identity; today's EUR rates are never applied.
func TestDelegatedSettlement_UnrecoverableAdmissionPricingIsNeverRepriced(t *testing.T) {
	for name, corrupt := range map[string]string{
		"corrupt rates":    `UPDATE delegated_settlements SET pricing_rates = '{not json'`,
		"truncated rates":  `UPDATE delegated_settlements SET pricing_rates = '{"InputPer1M":1,"OutputPer1M":2'`,
		"empty object":     `UPDATE delegated_settlements SET pricing_rates = '{}'`,
		"null":             `UPDATE delegated_settlements SET pricing_rates = 'null'`,
		"missing field":    `UPDATE delegated_settlements SET pricing_rates = '{"InputPer1M":1,"OutputPer1M":2,"CacheReadPer1M":0}'`,
		"null field":       `UPDATE delegated_settlements SET pricing_rates = '{"InputPer1M":1,"OutputPer1M":null,"CacheReadPer1M":0,"CacheWritePer1M":0}'`,
		"negative rates":   `UPDATE delegated_settlements SET pricing_rates = '{"InputPer1M":-1,"OutputPer1M":2,"CacheReadPer1M":0,"CacheWritePer1M":0}'`,
		"trailing data":    `UPDATE delegated_settlements SET pricing_rates = '{"InputPer1M":1,"OutputPer1M":2,"CacheReadPer1M":0,"CacheWritePer1M":0} {}'`,
		"missing rates":    `UPDATE delegated_settlements SET pricing_rates = ''`,
		"missing currency": `UPDATE delegated_settlements SET pricing_currency = ''`,
	} {
		t.Run(name, func(t *testing.T) {
			usdTable := pricingRevisionTableIn(t, "usd-1", "USD", "1.00", "2.00")
			eurTable := pricingRevisionTableIn(t, "eur-1", "EUR", "10.00", "20.00")
			store := admitUnder(t, usdTable)
			_, err := store.DB().ExecContext(context.Background(), corrupt)
			require.NoError(t, err)
			gw := restartWith(t, store, eurTable)
			st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(usageBody)})
			settled := recordsOfType(t, store, InvocationTypeGatewayResponse)
			require.Len(t, settled, 1)
			ex := settled[0].Execution
			assert.Equal(t, PricingBasisPricingUnrecovered, ex.PricingBasis)
			assert.False(t, ex.PricingKnown)
			assert.Nil(t, ex.PricingRates)
			assert.Equal(t, ex.EstimatedCost, ex.Cost, "the admission estimate stands")
			assert.Equal(t, st.Cost, ex.Cost)
			assert.NotEqual(t, "EUR", ex.Currency, "never today's currency")
			assert.Equal(t, "usd-1", ex.PricingRevision)
			assert.Greater(t, math.Abs((1000*10.00+500*20.00)/1e6-ex.Cost), 1e-12, "never today's rates")
			assert.Equal(t, 1000, ex.Tokens.Input, "the observed usage is still recorded")
		})
	}
}

// TestDelegatedSettlement_LegacyRowIsPricedAndStampedNow: a row written
// before pricing provenance (all provenance columns empty) is settled with
// the current pricing, and the record carries the current identity.
func TestDelegatedSettlement_LegacyRowIsPricedAndStampedNow(t *testing.T) {
	usdTable := pricingRevisionTableIn(t, "usd-1", "USD", "1.00", "2.00")
	eurTable := pricingRevisionTableIn(t, "eur-1", "EUR", "10.00", "20.00")
	store := admitUnder(t, usdTable)
	_, err := store.DB().ExecContext(context.Background(), `UPDATE delegated_settlements SET pricing_revision = '', pricing_digest = '', pricing_rates = '', pricing_currency = ''`)
	require.NoError(t, err)
	gw := restartWith(t, store, eurTable)
	st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(usageBody)})
	assert.InDelta(t, (1000*10.00+500*20.00)/1e6, st.Cost, 1e-12)
	ex := recordsOfType(t, store, InvocationTypeGatewayResponse)[0].Execution
	assert.Equal(t, "EUR", ex.Currency)
	assert.Equal(t, "eur-1", ex.PricingRevision)
}

// TestDelegatedSettlement_ExplicitlyFreePricingIsNotUnrecoverable (#583
// review): a provider the admission's pricing declared free (models: {})
// stores four explicit zero rates; after a restart with priced EUR rates it
// settles at zero as free inference, never at today's rates and never as
// unrecoverable.
func TestDelegatedSettlement_ExplicitlyFreePricingIsNotUnrecoverable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "models.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nrevision: \"free-1\"\ncurrency: USD\nproviders:\n  openai:\n    models: {}\n"), 0o600))
	freeTable, err := pricing.Load(path)
	require.NoError(t, err)
	eurTable := pricingRevisionTableIn(t, "eur-1", "EUR", "10.00", "20.00")
	store := admitUnder(t, freeTable)
	var stored string
	require.NoError(t, store.DB().QueryRowContext(context.Background(), `SELECT pricing_rates FROM delegated_settlements`).Scan(&stored))
	assert.JSONEq(t, `{"InputPer1M":0,"OutputPer1M":0,"CacheReadPer1M":0,"CacheWritePer1M":0}`, stored, "free is stored as four explicit zeros")

	gw := restartWith(t, store, eurTable)
	st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(usageBody)})
	assert.Zero(t, st.Cost)
	ex := recordsOfType(t, store, InvocationTypeGatewayResponse)[0].Execution
	assert.Equal(t, PricingBasisTable, ex.PricingBasis)
	assert.True(t, ex.PricingKnown)
	require.NotNil(t, ex.PricingRates)
	assert.Equal(t, evidence.PricingRates{}, *ex.PricingRates, "free inference: zero rates recorded")
	assert.Equal(t, "USD", ex.Currency)
	assert.Equal(t, "free-1", ex.PricingRevision)
}

// TestDelegatedSettlement_LateReconciliationKeepsUnrecoverableProvenance:
// a late response whose admission pricing is unrecoverable is not recorded
// as a priced late reconciliation; it keeps estimate_pricing_unrecoverable,
// adds nothing to the booked estimate and carries the late annotation.
func TestDelegatedSettlement_LateReconciliationKeepsUnrecoverableProvenance(t *testing.T) {
	usdTable := pricingRevisionTableIn(t, "usd-1", "USD", "1.00", "2.00")
	eurTable := pricingRevisionTableIn(t, "eur-1", "EUR", "10.00", "20.00")
	store := admitUnder(t, usdTable)
	_, err := store.DB().ExecContext(context.Background(), `UPDATE delegated_settlements SET pricing_rates = '{}'`)
	require.NoError(t, err)
	gw := restartWith(t, store, eurTable)
	require.Equal(t, 1, gw.SweepDelegatedPending(context.Background(), time.Now().Add(31*time.Second)))
	big := `{"id":"c1","model":"gpt-4o-mini","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":2000000,"completion_tokens":1000000}}`
	gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(big)})
	all := recordsOfType(t, store, InvocationTypeGatewayResponse)
	require.Len(t, all, 2)
	var late *evidence.Evidence
	for i := range all {
		for _, a := range all[i].GatewayAnnotations {
			if a == annotationResponseLate {
				late = &all[i]
			}
		}
	}
	require.NotNil(t, late)
	assert.Equal(t, PricingBasisPricingUnrecovered, late.Execution.PricingBasis, "never re-labelled a priced late reconciliation")
	assert.False(t, late.Execution.PricingKnown)
	assert.Nil(t, late.Execution.PricingRates)
	assert.Zero(t, late.Execution.Cost, "the booked estimate already counts; nothing priced at today's rates is added")
	assert.Equal(t, "USD", late.Execution.Currency)
}

// TestParseLedgerRates_OnlyACompleteSetOfPricesIsValid: the stored-rates
// parser accepts four finite, non-negative values and nothing else.
func TestParseLedgerRates_OnlyACompleteSetOfPricesIsValid(t *testing.T) {
	m, corrupt := parseLedgerRates(`{"InputPer1M":0,"OutputPer1M":0,"CacheReadPer1M":0,"CacheWritePer1M":0}`)
	require.False(t, corrupt)
	assert.Equal(t, pricing.ModelPricing{}, *m, "explicit zeros are free pricing")
	m, corrupt = parseLedgerRates(ratesJSON(&pricing.ModelPricing{InputPer1M: 2.5, OutputPer1M: 10, CacheReadPer1M: 1.25}))
	require.False(t, corrupt)
	assert.Equal(t, pricing.ModelPricing{InputPer1M: 2.5, OutputPer1M: 10, CacheReadPer1M: 1.25}, *m, "round trip")
	m, corrupt = parseLedgerRates("")
	assert.Nil(t, m)
	assert.False(t, corrupt, "no rates recorded is not corruption")
	for _, raw := range []string{
		`{}`, `null`, `[]`, `"x"`, `{"InputPer1M":1}`, `{"InputPer1M":1,"OutputPer1M":1,"CacheReadPer1M":1,"CacheWritePer1M":null}`,
		`{"InputPer1M":1,"OutputPer1M":1,"CacheReadPer1M":1,"CacheWritePer1M":1,"Extra":1}`, `{"InputPer1M":1,"OutputPer1M":1,"CacheReadPer1M":1,"CacheWritePer1M":-1}`,
		`{"InputPer1M":1,"OutputPer1M":1`, `{"InputPer1M":1,"OutputPer1M":1,"CacheReadPer1M":1,"CacheWritePer1M":1}x`,
	} {
		m, corrupt := parseLedgerRates(raw)
		assert.Nil(t, m, raw)
		assert.True(t, corrupt, raw)
	}
}
