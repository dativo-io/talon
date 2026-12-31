package gateway

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/session"
)

// Settlement across attempts (#580). A provider that answered an error
// status was reached and billed nothing: the request record says the
// provider answered and carries no spend, the estimate stays an estimate.
// An attempt the provider may have processed (a failure after a connection,
// an empty success) carries its own estimate on its own attempt record;
// observed usage stays on the record of the attempt that answered. The
// session total and the agent's spend both equal the sum of the request's
// records: nothing dropped, nothing counted twice.

type settled struct {
	code     int
	final    *evidence.Evidence
	attempts []*evidence.Evidence
	session  float64
	reserved float64 // what the session still holds
	agent    float64
}

func settleOne(t *testing.T, gw *Gateway, store *evidence.Store) settled {
	t.Helper()
	sessStore, err := session.NewStore(filepath.Join(t.TempDir(), "sess.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	gw.SetSessionStore(sessStore)

	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions", strings.NewReader(failoverTestBody))
	req.Header.Set("Authorization", "Bearer "+failoverTestAgentKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Talon-Session-ID", "sess-settle")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	recs, err := store.ListByCorrelationID(context.Background(), firstGatewayCorrelation(t, store))
	require.NoError(t, err)
	out := settled{code: w.Code}
	for _, ev := range recs {
		switch ev.InvocationType {
		case "gateway_failover_attempt":
			out.attempts = append(out.attempts, ev)
		case "gateway":
			out.final = ev
		}
	}
	require.NotNil(t, out.final, "the request record")
	agent := failoverAgent(gw)
	sess, err := sessStore.GetByExternal(context.Background(), agent.TenantID, agent.Name, "sess-settle")
	require.NoError(t, err)
	out.session, out.reserved = sess.TotalCost, sess.ReservedCost
	byAgent, err := store.CostByAgent(context.Background(), agent.TenantID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	require.NoError(t, err)
	out.agent = byAgent[agent.Name]
	return out
}

// firstGatewayCorrelation is the correlation id of the one request sent.
func firstGatewayCorrelation(t *testing.T, store *evidence.Store) string {
	t.Helper()
	list, err := store.List(context.Background(), "", "", time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	for i := range list {
		if list[i].InvocationType == "gateway" {
			return list[i].CorrelationID
		}
	}
	t.Fatal("no request record")
	return ""
}

func (s settled) recordsSum() float64 {
	sum := s.final.Execution.Cost
	for _, a := range s.attempts {
		sum += a.Execution.Cost
	}
	return sum
}

func (s settled) assertConsistent(t *testing.T) {
	t.Helper()
	assert.InDelta(t, s.recordsSum(), s.session, 1e-12, "the session settled the sum of the request's records")
	assert.InDelta(t, s.recordsSum(), s.agent, 1e-12, "the agent's spend is the sum of the request's records")
}

func TestSettlement_ProviderErrorAnswerBillsNothing(t *testing.T) {
	t.Run("one provider answers 503, no fallback", func(t *testing.T) {
		primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
		gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, newFailoverUpstream(t, http.StatusOK), "")
		p := gw.config.Providers["openai"]
		p.Fallback = nil
		gw.config.Providers["openai"] = p

		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusServiceUnavailable, s.code, "the provider's answer is relayed")
		assert.Zero(t, s.final.Execution.Cost, "an error status bills nothing")
		assert.Positive(t, s.final.Execution.EstimatedCost, "the estimate stays an estimate")
		assert.Contains(t, s.final.GatewayAnnotations, "provider_error")
		o := evidence.OutcomeOf(s.final)
		assert.Equal(t, evidence.DispatchDispatched, o.Dispatch, o.Basis)
		assert.Equal(t, evidence.DownstreamFailed, o.Downstream)
		s.assertConsistent(t)
	})
	t.Run("primary 503, the only candidate refused by policy", func(t *testing.T) {
		gw, store := setupFailoverGateway(t, config.DataSovereigntyEUStrict, "EU", "US",
			newFailoverUpstream(t, http.StatusServiceUnavailable), newFailoverUpstream(t, http.StatusOK), "")
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusServiceUnavailable, s.code)
		require.NotNil(t, s.final.Failover)
		assert.Equal(t, http.StatusServiceUnavailable, s.final.Failover.UpstreamStatus, "the relayed answer's status is recorded")
		o := evidence.OutcomeOf(s.final)
		assert.Equal(t, evidence.DispatchDispatched, o.Dispatch, o.Basis)
		assert.Contains(t, o.Basis, "answered HTTP 503")
		assert.Zero(t, s.recordsSum(), "the only provider reached answered 503")
		s.assertConsistent(t)
	})
	t.Run("primary 503, backup 503", func(t *testing.T) {
		gw, store := setupFailoverGateway(t, "", "EU", "EU",
			newFailoverUpstream(t, http.StatusServiceUnavailable), newFailoverUpstream(t, http.StatusServiceUnavailable), "")
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusServiceUnavailable, s.code)
		require.Len(t, s.attempts, 2)
		assert.Equal(t, evidence.DispatchDispatched, evidence.OutcomeOf(s.final).Dispatch)
		assert.Zero(t, s.recordsSum(), "both providers answered 503")
		s.assertConsistent(t)
	})
}

func TestSettlement_AmbiguousAttemptCarriesItsEstimate(t *testing.T) {
	t.Run("primary drops the connection after the request, backup answers", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0) // reads the request, closes the connection
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusOK, s.code)
		require.Len(t, s.attempts, 1)
		a := s.attempts[0]
		assert.Positive(t, a.Execution.Cost, "the provider may have processed it")
		assert.Equal(t, a.Execution.EstimatedCost, a.Execution.Cost, "an estimate, kept as one")
		assert.Zero(t, a.Execution.Tokens.Input+a.Execution.Tokens.Output, "no usage is claimed for it")
		assert.Positive(t, s.final.Execution.Tokens.Input, "the answering attempt's observed usage")
		assert.Positive(t, s.final.Execution.Cost)
		assert.NotEqual(t, s.final.Execution.EstimatedCost, s.final.Execution.Cost, "observed, not the estimate")
		s.assertConsistent(t)
	})
	t.Run("same-provider retries: two dropped connections, then an answer", func(t *testing.T) {
		primary := newFailoverUpstream(t, 0)
		primary.recoverAfter.Store(2)
		gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, newFailoverUpstream(t, http.StatusOK), "")
		enableRetries(gw, 3)
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusOK, s.code, "the third attempt answers")
		require.Len(t, s.attempts, 2)
		for _, a := range s.attempts {
			assert.Positive(t, a.Execution.Cost)
			assert.Equal(t, a.Execution.EstimatedCost, a.Execution.Cost)
		}
		assert.Positive(t, s.final.Execution.Tokens.Input)
		s.assertConsistent(t)
	})
	t.Run("every candidate drops the connection: no double count", func(t *testing.T) {
		gw, store := setupFailoverGateway(t, "", "EU", "EU", newFailoverUpstream(t, 0), newFailoverUpstream(t, 0), "")
		s := settleOne(t, gw, store)
		require.Equal(t, http.StatusBadGateway, s.code)
		require.Len(t, s.attempts, 2)
		assert.Zero(t, s.final.Execution.Cost, "each attempt carries its own estimate; the request record adds nothing")
		for _, a := range s.attempts {
			assert.Positive(t, a.Execution.Cost)
		}
		assert.Equal(t, evidence.DispatchUnknown, evidence.OutcomeOf(s.final).Dispatch)
		s.assertConsistent(t)
	})
}

// An attempt the provider may have processed carries its estimate on its own
// record; when the evidence store refuses that record (#631), the charge
// still counts against the caps exactly once, during the outage and after
// the kept records are written.
func TestSettlement_AmbiguousAttemptChargeDuringAnOutageCountsOnce(t *testing.T) {
	primary := newFailoverUpstream(t, 0) // reads the request, closes the connection
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
	agent := failoverAgent(gw)
	ctx := context.Background()

	stopEvidenceWrites(t, store)
	w := makeFailoverRequest(gw, failoverTestBody)
	require.Equal(t, http.StatusOK, w.Code, "the fallback answers; its records are kept")
	duringDaily, _, unavailable := gw.agentCostTotals(ctx, agent)
	require.False(t, unavailable)
	assert.Positive(t, duringDaily)

	resumeEvidenceWrites(t, store)
	w = makeFailoverRequest(gw, failoverTestBody) // writes the kept records, then is served
	require.Equal(t, http.StatusOK, w.Code)
	recs, err := store.List(ctx, "", "", time.Time{}, time.Time{}, 50)
	require.NoError(t, err)
	var stored float64
	for i := range recs {
		stored += recs[i].Execution.Cost
	}
	afterDaily, _, unavailable := gw.agentCostTotals(ctx, agent)
	require.False(t, unavailable)
	assert.InDelta(t, stored, afterDaily, 1e-12, "after recovery the caps count exactly the stored records")
	assert.Greater(t, afterDaily, duringDaily, "the second request added its own spend")
	first := duringDaily
	assert.InDelta(t, 2*first, afterDaily, 1e-12, "each request counted once: the kept attempt's charge was not noted twice nor dropped")
}
