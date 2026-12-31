package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// A request without usable usage books an estimate. After a fallback that is
// the estimate of the attempt that answered, not the one of the entry that was
// asked (#760): a dear backup would otherwise count against every cap at the
// price of a cheap primary, or a free primary would make a paid answer free.
//
// 500 input and 500 output tokens cost 0.001 at the primary (1/1 per million)
// and 0.005 at the backup (3/7). No model here has a cache-write surcharge.
const (
	primaryEstimate = 0.001
	backupEstimate  = 0.005

	paidPrimary = "{models: {gpt-4o-mini: {input_per_1m: 1, output_per_1m: 1}}}"
	paidBackup  = "{models: {gpt-4o-mini: {input_per_1m: 3, output_per_1m: 7}}}"
	free        = "{models: {}}"

	answerWithoutUsage = `{"id":"1","choices":[{"message":{"content":"hi"}}]}`
	answerInvalidUsage = `{"id":"1","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":-5,"completion_tokens":2}}`
	answerWithUsage    = `{"id":"1","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":1000,"completion_tokens":200}}`
)

// answeringUpstream counts its calls and answers each with body.
func answeringUpstream(t *testing.T, contentType, body string) *failoverUpstream {
	t.Helper()
	u := &failoverUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func fallbackPrices(t *testing.T, providers map[string]string) *pricing.PricingTable {
	t.Helper()
	text := "version: \"1\"\nrevision: fallback-estimate\ncurrency: USD\nproviders:\n"
	for _, name := range []string{"openai", "backup", "third"} {
		if p := providers[name]; p != "" {
			text += "  " + name + ": " + p + "\n"
		}
	}
	table, err := pricing.Parse([]byte(text))
	require.NoError(t, err)
	require.Empty(t, table.Problems())
	return table
}

func TestFallbackWithoutUsage_BooksTheEstimateOfTheAttemptThatAnswered(t *testing.T) {
	const down, dropped = http.StatusServiceUnavailable, 0
	for _, tc := range []struct {
		name            string
		primary, backup string // prices
		primaryFails    int
		answer          string

		attempt, cost, estimate float64
		basis                   string
		known                   bool
	}{
		{
			name: "cheap primary answers 503, dear backup sends no usage", primary: paidPrimary, backup: paidBackup, primaryFails: down, answer: answerWithoutUsage,
			cost: backupEstimate, estimate: backupEstimate, basis: PricingBasisEstimateNoUsage,
		},
		{
			name: "the backup's usage block is invalid", primary: paidPrimary, backup: paidBackup, primaryFails: down, answer: answerInvalidUsage,
			cost: backupEstimate, estimate: backupEstimate, basis: PricingBasisEstimateNoUsage,
		},
		{
			name: "the primary may have been billed: its own estimate, once", primary: paidPrimary, backup: paidBackup, primaryFails: dropped, answer: answerWithoutUsage,
			attempt: primaryEstimate, cost: backupEstimate, estimate: backupEstimate, basis: PricingBasisEstimateNoUsage,
		},
		{
			name: "dear primary, cheap backup", primary: paidBackup, backup: paidPrimary, primaryFails: dropped, answer: answerWithoutUsage,
			attempt: backupEstimate, cost: primaryEstimate, estimate: primaryEstimate, basis: PricingBasisEstimateNoUsage,
		},
		{
			name: "free primary, paid backup", primary: free, backup: paidBackup, primaryFails: dropped, answer: answerWithoutUsage,
			cost: backupEstimate, estimate: backupEstimate, basis: PricingBasisEstimateNoUsage,
		},
		{
			name: "paid primary, free backup", primary: paidPrimary, backup: free, primaryFails: dropped, answer: answerWithoutUsage,
			attempt: primaryEstimate, basis: PricingBasisTable, known: true,
		},
		{
			name: "a backup with real usage is priced by it", primary: paidPrimary, backup: paidBackup, primaryFails: dropped, answer: answerWithUsage,
			attempt: primaryEstimate, cost: (1000*3 + 200*7) / 1e6, estimate: backupEstimate, basis: PricingBasisTable, known: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary, backup := newFailoverUpstream(t, tc.primaryFails), answeringUpstream(t, "application/json", tc.answer)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
			failoverAgent(gw).Override.MaxSessionCost = 1
			table := fallbackPrices(t, map[string]string{"openai": tc.primary, "backup": tc.backup})
			usePricing(gw, table)

			s := settleOne(t, gw, store)
			require.Equal(t, http.StatusOK, s.code)
			assert.EqualValues(t, 1, primary.calls.Load())
			assert.EqualValues(t, 1, backup.calls.Load())

			require.Len(t, s.attempts, 1)
			a := s.attempts[0]
			assert.Equal(t, "openai", a.Failover.Provider)
			assert.InDelta(t, tc.attempt, a.Execution.Cost, 1e-12, "the failed attempt, at its own price")

			require.True(t, store.VerifyRecord(s.final))
			ex := s.final.Execution
			assert.Equal(t, "gpt-4o-mini", ex.ModelUsed)
			assert.Equal(t, "backup", s.final.Failover.Provider)
			assert.InDelta(t, tc.cost, ex.Cost, 1e-12, "the answer, at the price of who gave it")
			assert.InDelta(t, tc.estimate, ex.EstimatedCost, 1e-12, "the estimate it was admitted on")
			assert.Equal(t, tc.basis, ex.PricingBasis)
			assert.Equal(t, tc.known, ex.PricingKnown)
			assert.Equal(t, "USD", ex.Currency)
			assert.Equal(t, table.Provenance().Digest, ex.PricingDigest)

			s.assertConsistent(t)
			assert.InDelta(t, tc.attempt+tc.cost, s.session, 1e-12)
			assert.Zero(t, s.reserved, "no session reservation is left")
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))), "no agent claim is left")
		})
	}
}

// Candidates that never answered leave no trace in the booked amount: refused
// by policy after they were priced, admitted without a credential, or
// dispatched and failed.
func TestFallbackWithoutUsage_OtherCandidatesDoNotSetTheEstimate(t *testing.T) {
	third := extraBackup{name: "third", region: "EU"}
	const thirdPrice, thirdEstimate = "{models: {gpt-4o-mini: {input_per_1m: 1, output_per_1m: 3}}}", 0.002
	for _, tc := range []struct {
		name        string
		backupState int
		prepare     func(*Gateway)
		attempts    []float64
		backupCalls int64
	}{
		{
			name: "refused by the cap", backupState: http.StatusOK, attempts: []float64{primaryEstimate},
			prepare: func(gw *Gateway) { failoverAgent(gw).Override.MaxDailyCost = 0.004 },
		},
		{
			name: "admitted, but its credential is missing", backupState: http.StatusOK, attempts: []float64{primaryEstimate},
			prepare: func(gw *Gateway) {
				p := gw.config.Providers["backup"]
				p.SecretName = "no-such-secret"
				gw.config.Providers["backup"] = p
			},
		},
		{
			name: "dispatched, and dropped the connection", backupState: 0, backupCalls: 1, attempts: []float64{primaryEstimate, backupEstimate},
			prepare: func(*Gateway) {},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary, backup := newFailoverUpstream(t, 0), newFailoverUpstream(t, tc.backupState)
			third.up = answeringUpstream(t, "application/json", answerWithoutUsage)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "", third)
			usePricing(gw, fallbackPrices(t, map[string]string{"openai": paidPrimary, "backup": paidBackup, "third": thirdPrice}))
			failoverAgent(gw).Override.MaxSessionCost = 1
			tc.prepare(gw)

			s := settleOne(t, gw, store)
			require.Equal(t, http.StatusOK, s.code)
			assert.Equal(t, tc.backupCalls, backup.calls.Load())
			assert.EqualValues(t, 1, third.up.calls.Load())
			var attempts []float64
			for _, a := range s.attempts {
				attempts = append(attempts, a.Execution.Cost)
			}
			assert.InDeltaSlice(t, tc.attempts, attempts, 1e-12)
			assert.Equal(t, "third", s.final.Failover.Provider)
			assert.InDelta(t, thirdEstimate, s.final.Execution.Cost, 1e-12)
			assert.InDelta(t, thirdEstimate, s.final.Execution.EstimatedCost, 1e-12)
			assert.Equal(t, PricingBasisEstimateNoUsage, s.final.Execution.PricingBasis)
			s.assertConsistent(t)
			assert.Zero(t, s.reserved)
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
		})
	}
}

// The paths that never used the fallback's estimate keep theirs: a retry of
// the same provider, and a chain in which nobody answered.
func TestFallbackWithoutUsage_WithoutAnAnsweringFallback(t *testing.T) {
	t.Run("the primary answers on its retry", func(t *testing.T) {
		primary, backup := newFailoverUpstream(t, 0), newFailoverUpstream(t, http.StatusOK)
		flaky := answeringUpstream(t, "application/json", answerWithoutUsage)
		inner := flaky.server.Config.Handler
		flaky.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if flaky.calls.Load() == 0 {
				flaky.calls.Add(1)
				panic(http.ErrAbortHandler) // drops the connection
			}
			inner.ServeHTTP(w, r)
		})
		primary.server = flaky.server
		gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
		usePricing(gw, fallbackPrices(t, map[string]string{"openai": paidPrimary, "backup": paidBackup}))
		enableRetries(gw, 1)
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusOK, s.code)
		assert.Zero(t, backup.calls.Load())
		require.Len(t, s.attempts, 1)
		assert.InDelta(t, primaryEstimate, s.attempts[0].Execution.Cost, 1e-12)
		assert.InDelta(t, primaryEstimate, s.final.Execution.Cost, 1e-12)
		assert.InDelta(t, primaryEstimate, s.final.Execution.EstimatedCost, 1e-12)
		s.assertConsistent(t)
	})
	t.Run("every attempt fails", func(t *testing.T) {
		gw, store := setupFailoverGateway(t, "", "EU", "EU", newFailoverUpstream(t, 0), newFailoverUpstream(t, 0), "")
		usePricing(gw, fallbackPrices(t, map[string]string{"openai": paidPrimary, "backup": paidBackup}))
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusBadGateway, s.code)
		require.Len(t, s.attempts, 2)
		assert.InDelta(t, primaryEstimate, s.attempts[0].Execution.Cost, 1e-12)
		assert.InDelta(t, backupEstimate, s.attempts[1].Execution.Cost, 1e-12)
		assert.Zero(t, s.final.Execution.Cost)
		assert.InDelta(t, primaryEstimate, s.final.Execution.EstimatedCost, 1e-12, "the record is that of the entry that was asked")
		s.assertConsistent(t)
	})
}

// A stream that broke off after its first bytes is the answer the client got,
// so it is booked at the backup's estimate as well.
func TestFallbackWithoutUsage_StreamedAnswer(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := answeringUpstream(t, "text/event-stream", sseBody(
		`data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hi"}}]}`, `data: [DONE]`))
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	usePricing(gw, fallbackPrices(t, map[string]string{"openai": paidPrimary, "backup": paidBackup}))
	s := settleOne(t, gw, store)
	require.Equal(t, http.StatusOK, s.code)
	assert.InDelta(t, backupEstimate, s.final.Execution.Cost, 1e-12)
	assert.Equal(t, PricingBasisEstimateNoUsage, s.final.Execution.PricingBasis)
	assert.Equal(t, evidence.TokenUsage{}, s.final.Execution.Tokens)
	s.assertConsistent(t)
}
