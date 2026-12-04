package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/failover"
	"github.com/dativo-io/talon/internal/session"
)

// Cumulative admission across the attempts of ONE request (#580). Since
// #643 a failed attempt the provider may have processed carries its own
// estimate as spend. That charge is known the moment the attempt fails, so
// the next attempt of the same request (a same-provider retry or a fallback
// candidate) is admitted only when the charges already carried plus its own
// estimate fit the cap. Every case fixes the price of one attempt at 0.03
// and counts the dispatches at the fake providers: the proof is that the
// refused attempt never reached one.

const attemptPrice = 0.03

// flatAttemptPrice prices every estimate and every answer at attemptPrice,
// so an overshoot in these tests is never estimation error.
func flatAttemptPrice(_, _ string, _ Usage) CostResult {
	return CostResult{Amount: attemptPrice, PricingKnown: true, PricingBasis: PricingBasisTable}
}

func attemptChargeGateway(t *testing.T, primary, backup *failoverUpstream, override func(*PolicyOverride)) (gw *Gateway, store *evidence.Store, sessStore *session.Store) {
	t.Helper()
	gw, store = setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	sessStore, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	gw.SetSessionStore(sessStore)
	gw.costEstimate = flatAttemptPrice
	agent := failoverAgent(gw)
	if agent.Override == nil {
		agent.Override = &PolicyOverride{}
	}
	override(agent.Override)
	return gw, store, sessStore
}

func sendOnSession(gw *Gateway, sessionID string) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", strings.NewReader(failoverTestBody))
	req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set("X-Talon-Session-ID", sessionID)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w
}

// recordedSpend is the sum of every stored record's cost: the ledger the
// caps and the reports read.
func recordedSpend(t *testing.T, store *evidence.Store) float64 {
	t.Helper()
	recs, err := store.List(context.Background(), "", "", time.Time{}, time.Time{}, 100)
	require.NoError(t, err)
	var sum float64
	for i := range recs {
		sum += recs[i].Execution.Cost
	}
	return sum
}

func sessionSpend(t *testing.T, gw *Gateway, sessStore *session.Store, sessionID string) *session.Session {
	t.Helper()
	agent := failoverAgent(gw)
	sess, err := sessStore.GetByExternal(context.Background(), agent.TenantID, agent.Name, sessionID)
	require.NoError(t, err)
	return sess
}

func TestBudget_AttemptCharge_SessionCap(t *testing.T) {
	t.Run("a fallback is refused when the dropped primary's charge plus its estimate exceed the cap", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0) // reads the request, closes the connection
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.05 })

		w := sendOnSession(gw, "sess-fallback")
		assert.EqualValues(t, 1, primary.calls.Load())
		assert.EqualValues(t, 0, backup.calls.Load(), "0.03 already charged + 0.03 estimated > 0.05: the fallback must not be dispatched")
		assert.GreaterOrEqual(t, w.Code, 500, "the request failed: %s", w.Body.String())
		sess := sessionSpend(t, gw, sessStore, "sess-fallback")
		assert.InDelta(t, attemptPrice, sess.TotalCost, 1e-12, "the session settled the one attempt that may have been processed")
		assert.LessOrEqual(t, sess.TotalCost, 0.05)
		assert.InDelta(t, 0, sess.ReservedCost, 1e-12, "no reservation is left behind")
		assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "the records carry the same spend as the session")
	})

	t.Run("a same-provider retry is refused the same way", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		primary.recoverAfter.Store(2) // would answer on the third call
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.05 })
		enableRetries(gw, 3)

		w := sendOnSession(gw, "sess-retry")
		assert.EqualValues(t, 1, primary.calls.Load(), "the retry would bring the session to 0.06 > 0.05: it must not be dispatched")
		assert.EqualValues(t, 0, backup.calls.Load(), "nor the fallback, at the same price")
		assert.GreaterOrEqual(t, w.Code, 500, "the request failed: %s", w.Body.String())
		sess := sessionSpend(t, gw, sessStore, "sess-retry")
		assert.InDelta(t, attemptPrice, sess.TotalCost, 1e-12)
		assert.InDelta(t, 0, sess.ReservedCost, 1e-12)
		assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "one attempt, one charge")
	})

	t.Run("an attempt that fits is still admitted", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.06 })

		w := sendOnSession(gw, "sess-fits")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.EqualValues(t, 1, backup.calls.Load(), "0.03 + 0.03 = 0.06 does not exceed 0.06")
		sess := sessionSpend(t, gw, sessStore, "sess-fits")
		assert.InDelta(t, 2*attemptPrice, sess.TotalCost, 1e-12)
		assert.InDelta(t, 0, sess.ReservedCost, 1e-12)
		assert.InDelta(t, 2*attemptPrice, recordedSpend(t, store), 1e-12)
	})

	t.Run("a provider answer dearer than its estimate still overshoots: that is estimation error, not admission", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, _, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.06 })
		gw.costEstimate = func(_, _ string, u Usage) CostResult {
			if u.Input == 5 { // the usage the fake provider reports
				return CostResult{Amount: 0.05, PricingKnown: true, PricingBasis: PricingBasisTable}
			}
			return flatAttemptPrice("", "", u)
		}

		w := sendOnSession(gw, "sess-overshoot")
		require.Equal(t, http.StatusOK, w.Code, "admitted at 0.03 + 0.03: %s", w.Body.String())
		sess := sessionSpend(t, gw, sessStore, "sess-overshoot")
		assert.InDelta(t, 0.08, sess.TotalCost, 1e-12, "0.03 for the dropped attempt + 0.05 observed")

		before := backup.calls.Load()
		w = sendOnSession(gw, "sess-overshoot")
		assert.Equal(t, http.StatusForbidden, w.Code, "the next request on the session is denied")
		assert.Equal(t, before, backup.calls.Load())
		assert.EqualValues(t, 1, primary.calls.Load(), "denied before any provider")
	})

	t.Run("another request on the session is admitted against the charge and the reservation of the one in flight", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		release := make(chan struct{})
		reached := make(chan struct{}, 1)
		backup := newBlockingUpstream(t, reached, release)
		gw, _, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.08 })

		first := make(chan int, 1)
		go func() { first <- sendOnSession(gw, "sess-shared").Code }()
		<-reached // the first request: primary dropped (0.03 charged), fallback in flight (0.03 reserved)

		w := sendOnSession(gw, "sess-shared")
		assert.Equal(t, http.StatusForbidden, w.Code, "0.03 charged + 0.03 reserved + 0.03 estimated > 0.08: %s", w.Body.String())
		assert.EqualValues(t, 1, primary.calls.Load(), "the second request reached no provider")

		close(release)
		require.Equal(t, http.StatusOK, <-first)
		sess := sessionSpend(t, gw, sessStore, "sess-shared")
		assert.InDelta(t, 2*attemptPrice, sess.TotalCost, 1e-12)
		assert.InDelta(t, 0, sess.ReservedCost, 1e-12)
	})
}

// newBlockingUpstream answers 200 only after release is closed, and says on
// reached that a request arrived: a deterministic "in flight" state.
func newBlockingUpstream(t *testing.T, reached chan<- struct{}, release <-chan struct{}) *failoverUpstream {
	t.Helper()
	u := &failoverUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		u.calls.Add(1)
		reached <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
	}))
	t.Cleanup(u.server.Close)
	return u
}

func TestBudget_AttemptCharge_AgentCap(t *testing.T) {
	t.Run("a fallback is refused when the dropped primary's charge plus its estimate exceed the daily cap", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxDailyCost = 0.05 })

		w := sendOnSession(gw, "")
		assert.EqualValues(t, 1, primary.calls.Load())
		assert.EqualValues(t, 0, backup.calls.Load(), "0.03 recorded + 0.03 estimated > 0.05")
		assert.GreaterOrEqual(t, w.Code, 500, w.Body.String())
		assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12)
		assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
	})

	t.Run("a same-provider retry is refused the same way", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		primary.recoverAfter.Store(2)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxDailyCost = 0.05 })
		enableRetries(gw, 3)

		w := sendOnSession(gw, "")
		assert.EqualValues(t, 1, primary.calls.Load(), "the retry would bring the day to 0.06 > 0.05")
		assert.EqualValues(t, 0, backup.calls.Load())
		assert.GreaterOrEqual(t, w.Code, 500, w.Body.String())
		assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "one attempt, one charge")
		assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
	})

	t.Run("retries that fit are dispatched, and each dropped attempt is charged once", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		primary.recoverAfter.Store(2)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxDailyCost = 0.09 })
		enableRetries(gw, 3)

		w := sendOnSession(gw, "")
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.EqualValues(t, 3, primary.calls.Load(), "0.03 + 0.03 + 0.03 = 0.09 does not exceed 0.09")
		assert.InDelta(t, 3*attemptPrice, recordedSpend(t, store), 1e-12)
	})

	t.Run("while the evidence store refuses writes, the kept attempt's charge still counts", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxDailyCost = 0.05 })

		stopEvidenceWrites(t, store)
		w := sendOnSession(gw, "")
		assert.EqualValues(t, 1, primary.calls.Load())
		assert.EqualValues(t, 0, backup.calls.Load(), "the attempt's record was refused, its charge is still known")
		assert.GreaterOrEqual(t, w.Code, 500, w.Body.String())

		resumeEvidenceWrites(t, store)
		w = sendOnSession(gw, "") // writes the kept records, then is denied: 0.03 + 0.03 > 0.05
		assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
		assert.EqualValues(t, 1, primary.calls.Load())
		assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "the kept charge is recorded once")
	})
}

// Without a fallback chain a refused retry ends the request: the dropped
// attempt's record carries the one charge, the request record adds none and
// says why no retry was sent.
func TestBudget_AttemptCharge_RefusedRetryWithoutAChain(t *testing.T) {
	primary := newFailoverUpstream(t, 0)
	primary.recoverAfter.Store(2)
	gw, store, sessStore := attemptChargeGateway(t, primary, newFailoverUpstream(t, http.StatusOK), func(o *PolicyOverride) { o.MaxSessionCost = 0.05 })
	p := gw.config.Providers["openai"]
	p.Fallback = nil
	gw.config.Providers["openai"] = p
	enableRetries(gw, 3)

	w := sendOnSession(gw, "sess-chainless")
	require.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
	assert.EqualValues(t, 1, primary.calls.Load(), "the retry was not dispatched")

	recs, err := store.ListByCorrelationID(context.Background(), firstGatewayCorrelation(t, store))
	require.NoError(t, err)
	var final *evidence.Evidence
	attempts := 0
	for _, ev := range recs {
		switch ev.InvocationType {
		case "gateway_failover_attempt":
			attempts++
			assert.InDelta(t, attemptPrice, ev.Execution.Cost, 1e-12)
		case "gateway":
			final = ev
		}
	}
	require.NotNil(t, final)
	assert.Equal(t, 1, attempts, "one dispatch, one attempt record")
	assert.Zero(t, final.Execution.Cost, "the attempt's own record carries its charge")
	assert.Contains(t, final.Execution.Error, "retry not dispatched: session_budget_exceeded")
	assert.NotContains(t, w.Body.String(), "session_budget_exceeded", "the client gets the upstream failure, as for any failed attempt")
	sess := sessionSpend(t, gw, sessStore, "sess-chainless")
	assert.InDelta(t, attemptPrice, sess.TotalCost, 1e-12)
	assert.InDelta(t, 0, sess.ReservedCost, 1e-12)
}

// A request context that ends during the retry backoff leaves the loop right
// after an attempt was recorded. That attempt must not be recorded a second
// time (as "the final attempt" without a chain, as "the primary" with one):
// each record carries the attempt's charge, so a second one would charge one
// dispatch twice.
func TestRetry_ContextEndedDuringBackoff_RecordsTheAttemptOnce(t *testing.T) {
	for name, withChain := range map[string]bool{"without a chain": false, "with a chain": true} {
		t.Run(name, func(t *testing.T) {
			primary := newFailoverUpstream(t, 0)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, _ := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
			if !withChain {
				p := gw.config.Providers["openai"]
				p.Fallback = nil
				gw.config.Providers["openai"] = p
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			recorded := 0
			record := func(context.Context, failoverAttemptRecord) (string, float64) {
				recorded++
				cancel() // the client goes away once the attempt has its record
				return "ev_attempt", attemptPrice
			}
			route := RouteResult{Provider: "openai", Path: "/v1/chat/completions", UpstreamURL: primary.server.URL + "/v1/chat/completions"}
			params := ForwardParams{Context: ctx, Client: gw.client, UpstreamURL: route.UpstreamURL, Method: http.MethodPost, Body: []byte(failoverTestBody), Timeouts: gw.timeouts}
			out, err := gw.forwardWithFailover(ctx, httptest.NewRecorder(), params, route, failoverAgent(gw), "gpt-4o-mini", "",
				retrySettings{MaxAttempts: 3, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond}, record, nil)

			require.Error(t, err)
			assert.EqualValues(t, 1, primary.calls.Load())
			assert.EqualValues(t, 0, backup.calls.Load())
			assert.Equal(t, 1, recorded, "one dispatch, one attempt record")
			require.Len(t, out.FailedAttempts, 1)
			assert.True(t, out.FinalAttemptRecorded, "the request record must add no spend of its own")
		})
	}
}

// The monthly cap admits a further attempt the way the daily cap does.
func TestBudget_AttemptCharge_MonthlyCap(t *testing.T) {
	for name, retries := range map[string]int{"fallback": 0, "same-provider retry": 3} {
		t.Run(name, func(t *testing.T) {
			primary := newFailoverUpstream(t, 0)
			primary.recoverAfter.Store(2)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxMonthlyCost = 0.05 })
			if retries > 0 {
				enableRetries(gw, retries)
			}
			w := sendOnSession(gw, "")
			assert.EqualValues(t, 1, primary.calls.Load(), "0.03 recorded this month + 0.03 estimated > 0.05")
			assert.EqualValues(t, 0, backup.calls.Load())
			assert.GreaterOrEqual(t, w.Code, 500, w.Body.String())
			assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12)
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
		})
	}
}

// A fallback cheaper than the primary is admitted at its own estimate on top
// of what the request was already charged: it goes through when that sum
// fits and is refused when it does not, on the session cap and on the daily
// cap. The reservation never outlives the request.
func TestBudget_AttemptCharge_CheaperFallback(t *testing.T) {
	const cheap = 0.01
	cheaperBackup := func(provider, _ string, _ Usage) CostResult {
		if provider == "backup" {
			return CostResult{Amount: cheap, PricingKnown: true, PricingBasis: PricingBasisTable}
		}
		return flatAttemptPrice(provider, "", Usage{})
	}
	for _, tc := range []struct {
		name          string
		primaryStatus int
		override      func(*PolicyOverride)
		session       string
		wantBackup    int64
		wantSpend     float64
	}{
		{"session cap: 0.03 charged + 0.01 fits 0.05", 0, func(o *PolicyOverride) { o.MaxSessionCost = 0.05 }, "s-cheap-fits", 1, attemptPrice + cheap},
		{"session cap: 0.03 charged + 0.01 exceeds 0.035", 0, func(o *PolicyOverride) { o.MaxSessionCost = 0.035 }, "s-cheap-refused", 0, attemptPrice},
		{"daily cap: 0.03 charged + 0.01 fits 0.05", 0, func(o *PolicyOverride) { o.MaxDailyCost = 0.05 }, "", 1, attemptPrice + cheap},
		{"daily cap: 0.03 charged + 0.01 exceeds 0.035", 0, func(o *PolicyOverride) { o.MaxDailyCost = 0.035 }, "", 0, attemptPrice},
		// The primary answered 503: nothing was charged, the cheaper fallback
		// runs under the reservation the request already holds.
		{"session cap: an error answer charged nothing, the cheaper fallback fits 0.03", http.StatusServiceUnavailable, func(o *PolicyOverride) { o.MaxSessionCost = 0.03 }, "s-cheap-after-503", 1, cheap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, tc.primaryStatus)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store, sessStore := attemptChargeGateway(t, primary, backup, tc.override)
			gw.costEstimate = cheaperBackup

			sendOnSession(gw, tc.session)
			assert.EqualValues(t, 1, primary.calls.Load())
			assert.Equal(t, tc.wantBackup, backup.calls.Load())
			assert.InDelta(t, tc.wantSpend, recordedSpend(t, store), 1e-12, "each attempt contributes once")
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
			if tc.session != "" {
				sess := sessionSpend(t, gw, sessStore, tc.session)
				assert.InDelta(t, tc.wantSpend, sess.TotalCost, 1e-12, "the session settled what the records carry")
				assert.InDelta(t, 0, sess.ReservedCost, 1e-12, "the reservation was released in full")
			}
		})
	}
}

// Two requests of one use case with no session: the second is admitted
// against the first one's recorded attempt charge and its in-flight estimate.
func TestBudget_AttemptCharge_ConcurrentRequestsOnTheDailyCap(t *testing.T) {
	primary := newFailoverUpstream(t, 0)
	release := make(chan struct{})
	reached := make(chan struct{}, 1)
	backup := newBlockingUpstream(t, reached, release)
	gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxDailyCost = 0.08 })

	first := make(chan int, 1)
	go func() { first <- sendOnSession(gw, "").Code }()
	<-reached // primary dropped (0.03 recorded), fallback in flight (0.03 claimed)

	w := sendOnSession(gw, "")
	assert.Equal(t, http.StatusForbidden, w.Code, "0.03 recorded + 0.03 in flight + 0.03 estimated > 0.08: %s", w.Body.String())
	assert.EqualValues(t, 1, primary.calls.Load(), "the second request reached no provider")

	close(release)
	require.Equal(t, http.StatusOK, <-first)
	assert.InDelta(t, 2*attemptPrice, recordedSpend(t, store), 1e-12)
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
}

// While the evidence store refuses writes the attempt's record is kept, and
// its charge still counts for the session cap of the same request and of the
// next one.
func TestBudget_AttemptCharge_SessionCapDuringAnEvidenceOutage(t *testing.T) {
	primary := newFailoverUpstream(t, 0)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.05 })

	stopEvidenceWrites(t, store)
	w := sendOnSession(gw, "sess-outage")
	assert.EqualValues(t, 1, primary.calls.Load())
	assert.EqualValues(t, 0, backup.calls.Load(), "the attempt's record is kept, its charge is known: 0.03 + 0.03 > 0.05")
	assert.GreaterOrEqual(t, w.Code, 500, w.Body.String())
	sess := sessionSpend(t, gw, sessStore, "sess-outage")
	assert.InDelta(t, attemptPrice, sess.TotalCost, 1e-12, "the session is settled although no record could be written")
	assert.InDelta(t, 0, sess.ReservedCost, 1e-12)

	resumeEvidenceWrites(t, store)
	w = sendOnSession(gw, "sess-outage") // writes the kept records, then is denied
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	assert.EqualValues(t, 1, primary.calls.Load())
	assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "the kept attempt is recorded once")
}

// A refused retry in the operator's evidence: the request is one request
// that failed after one dispatch. It is not a denied request and not a
// spending-cap denial (those are requests refused before any dispatch), the
// attempt is one failed attempt, and the fallback chain's records verify.
func TestBudget_AttemptCharge_RefusedRetryInOperatorEvidence(t *testing.T) {
	primary := newFailoverUpstream(t, 0)
	primary.recoverAfter.Store(2)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store, _ := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 0.05 })
	enableRetries(gw, 3)
	ctx := context.Background()
	agent := failoverAgent(gw)

	w := sendOnSession(gw, "sess-evidence")
	require.GreaterOrEqual(t, w.Code, 500)
	require.EqualValues(t, 1, primary.calls.Load())
	require.EqualValues(t, 0, backup.calls.Load())

	correlation := firstGatewayCorrelation(t, store)
	recs, err := store.ListByCorrelationID(ctx, correlation)
	require.NoError(t, err)
	require.Len(t, recs, 2, "one attempt record and the request record: the refused retry and the refused fallback have none")
	var final *evidence.Evidence
	for _, ev := range recs {
		if ev.InvocationType == "gateway" {
			final = ev
		}
	}
	require.NotNil(t, final)
	assert.True(t, final.PolicyDecision.Allowed, "the request was admitted and dispatched; it failed upstream")
	require.NotNil(t, final.Failover)
	assert.Equal(t, evidence.FailoverRoleFailClosed, final.Failover.Role)
	require.Len(t, final.Failover.SkippedCandidates, 2)
	retry, fallback := final.Failover.SkippedCandidates[0], final.Failover.SkippedCandidates[1]
	assert.Equal(t, 0, retry.ChainPosition, "the retry on the routed provider")
	assert.Equal(t, "openai", retry.Provider)
	assert.Contains(t, retry.Reason, "session_budget_exceeded")
	assert.Equal(t, 1, fallback.ChainPosition)
	assert.Contains(t, fallback.Reason, "session_budget_exceeded")

	finding, err := store.VerifyFailoverChain(ctx, correlation)
	require.NoError(t, err)
	assert.True(t, finding.OK(), "the chain verifies: %+v", finding)

	now := time.Now().UTC()
	traffic, err := store.AgentTrafficStats(ctx, agent.TenantID, now.Add(-time.Hour), now.Add(time.Hour))
	require.NoError(t, err)
	assert.Equal(t, evidence.TrafficStats{Requests: 1, Denied: 0}, traffic[agent.Name], "one request, not denied; the attempt is not a request")
	denials, err := store.BudgetDenialsByUseCase(ctx, agent.TenantID, "", now.Add(-time.Hour), now.Add(time.Hour))
	require.NoError(t, err)
	assert.Empty(t, denials, "a spending-cap denial is a request refused before dispatch; this one was dispatched once")
	summary, err := store.SummarizeSession(ctx, "sess-evidence", agent.TenantID, agent.Name)
	require.NoError(t, err)
	assert.Equal(t, 1, summary.Requests)
	assert.Equal(t, 1, summary.FailedAttempts)
	assert.Zero(t, summary.Denied)
	assert.Empty(t, summary.DeniedByReason)
	assert.InDelta(t, attemptPrice, summary.TotalCost, 1e-12)
}

// The client goes away after the request reached the provider. The dispatch
// happened, so its charge is recorded once, the session settles the same
// amount, no further attempt is sent and nothing stays reserved.
func TestBudget_AttemptCharge_ClientGoneAfterDispatch(t *testing.T) {
	for name, retries := range map[string]int{"fallback chain": 0, "retries and a fallback chain": 3} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			primary := &failoverUpstream{}
			primary.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				primary.calls.Add(1)
				cancel() // the client disconnects while the provider holds the request
				hj, ok := w.(http.Hijacker)
				require.True(t, ok)
				conn, _, _ := hj.Hijack()
				_ = conn.Close()
			}))
			t.Cleanup(primary.server.Close)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 1 })
			if retries > 0 {
				enableRetries(gw, retries)
			}

			r := chi.NewRouter()
			r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", strings.NewReader(failoverTestBody))
			req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Talon-Session-ID", "sess-gone")
			r.ServeHTTP(httptest.NewRecorder(), req)

			assert.EqualValues(t, 1, primary.calls.Load())
			assert.EqualValues(t, 0, backup.calls.Load(), "nothing is sent for a client that is gone")
			assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "the one dispatch is recorded with its charge, once")
			sess := sessionSpend(t, gw, sessStore, "sess-gone")
			assert.InDelta(t, attemptPrice, sess.TotalCost, 1e-12, "the session settled the same amount")
			assert.InDelta(t, 0, sess.ReservedCost, 1e-12)
			assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
			daily, _, unavailable := gw.agentCostTotals(context.Background(), failoverAgent(gw))
			require.False(t, unavailable)
			assert.InDelta(t, attemptPrice, daily, 1e-12, "the caps count it once")
		})
	}
}

// An attempt's record does not depend on the client still being there. The
// request context was already cancelled when the attempt is recorded: the
// record is stored with its charge, the store does not read as failed, and
// the caps count the charge from the store, once (no in-process note beside
// it).
func TestFailoverAttemptRecord_WrittenAfterTheRequestContextEnded(t *testing.T) {
	gw, store := setupFailoverGateway(t, "", "EU", "EU", newFailoverUpstream(t, 0), newFailoverUpstream(t, http.StatusOK), "")
	agent := failoverAgent(gw)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	id := gw.recordFailoverAttemptEvidence(ctx, "corr_gone", agent, "", 0,
		failoverAttemptRecord{Provider: "openai", Model: "gpt-4o-mini", Class: failover.Classification{Class: failover.ClassConnection, Transient: true}, ErrMsg: "EOF", GroupID: "fog_gone"},
		nil, attemptPrice)

	require.NotEmpty(t, id, "the record was written")
	recs, err := store.ListByCorrelationID(context.Background(), "corr_gone")
	require.NoError(t, err)
	require.Len(t, recs, 1)
	assert.Equal(t, id, recs[0].ID)
	assert.InDelta(t, attemptPrice, recs[0].Execution.Cost, 1e-12)
	assert.False(t, gw.evidenceOutage.active.Load(), "a client that left is not an evidence outage")
	assert.Empty(t, gw.agentInflight.unrecorded, "the charge is in the store, not noted beside it")
	daily, _, unavailable := gw.agentCostTotals(context.Background(), agent)
	require.False(t, unavailable)
	assert.InDelta(t, attemptPrice, daily, 1e-12, "counted once")
}

// A context that has ended means no further attempt, also when the backoff
// timer fired at the same moment: the select over the two picks either, so
// the answer must not come from the timer branch alone.
func TestSleepRetry_NeverContinuesAfterTheContextEnded(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for i := 0; i < 2000; i++ {
		require.False(t, sleepRetry(ctx, time.Nanosecond), "iteration %d: a retry would start for a client that is gone", i)
	}
	assert.True(t, sleepRetry(context.Background(), time.Nanosecond))
}

// abandonBeforeConnect lets the first request through and, on the second,
// ends the client's context before any connection exists: a retry the client
// abandoned while it was still dialing.
type abandonBeforeConnect struct {
	next   http.RoundTripper
	calls  atomic.Int64
	cancel context.CancelFunc
}

func (a *abandonBeforeConnect) RoundTrip(r *http.Request) (*http.Response, error) {
	if a.calls.Add(1) == 2 {
		a.cancel()
		return nil, context.Canceled
	}
	return a.next.RoundTrip(r)
}

// The first attempt reached the provider and was dropped: its own record
// carries its charge. The client then leaves before the retry has a
// connection. That retry sent nothing and has no record of its own, so the
// request record, which stands for it, adds no spend: one dispatch, one
// charge, in the records, the session and the caps.
func TestBudget_AttemptCharge_RetryAbandonedBeforeItConnects(t *testing.T) {
	primary := newFailoverUpstream(t, 0)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 1 })
	p := gw.config.Providers["openai"]
	p.Fallback = nil
	gw.config.Providers["openai"] = p
	enableRetries(gw, 3)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	next := gw.client.Transport
	if next == nil {
		next = http.DefaultTransport
	}
	rt := &abandonBeforeConnect{next: next, cancel: cancel}
	gw.client = &http.Client{Transport: rt}

	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", strings.NewReader(failoverTestBody))
	req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Session-ID", "sess-abandoned")
	r.ServeHTTP(httptest.NewRecorder(), req)

	require.EqualValues(t, 2, rt.calls.Load(), "the retry was started and abandoned")
	assert.EqualValues(t, 1, primary.calls.Load(), "only the first attempt reached the provider")
	recs, err := store.ListByCorrelationID(context.Background(), firstGatewayCorrelation(t, store))
	require.NoError(t, err)
	var attempts int
	for _, ev := range recs {
		switch ev.InvocationType {
		case "gateway_failover_attempt":
			attempts++
			assert.InDelta(t, attemptPrice, ev.Execution.Cost, 1e-12, "the dropped attempt's own charge")
		case "gateway":
			assert.Zero(t, ev.Execution.Cost, "the abandoned retry sent nothing: the request record adds no spend")
			assert.NotContains(t, ev.GatewayAnnotations, evidence.GatewayAnnotationNotDispatched, "the request as a whole did reach a provider")
		}
	}
	assert.Equal(t, 1, attempts)
	assert.InDelta(t, attemptPrice, recordedSpend(t, store), 1e-12, "one dispatch, one charge")
	sess := sessionSpend(t, gw, sessStore, "sess-abandoned")
	assert.InDelta(t, attemptPrice, sess.TotalCost, 1e-12)
	assert.InDelta(t, 0, sess.ReservedCost, 1e-12)
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))))
}
