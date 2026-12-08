package gateway

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// pricingRevisionTable writes and loads a one-model pricing table.
func pricingRevisionTable(t *testing.T, revision, input, output string) *pricing.PricingTable {
	t.Helper()
	path := filepath.Join(t.TempDir(), "models.yaml")
	yaml := "version: \"1\"\nrevision: \"" + revision + "\"\ncurrency: USD\nproviders:\n  openai:\n    models:\n      gpt-4o-mini:\n        input_per_1m: " + input + "\n        output_per_1m: " + output + "\n"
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
