package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// An evidence store that stops accepting writes (#575). A request in flight
// completes, because its response cannot be recalled; from then on no model
// request is dispatched until the store accepts writes again, and the record
// of what completed meanwhile is written then. Every refusal is proven by
// the provider's call counter, never by the status code alone.

// stopEvidenceWrites makes every insert into the evidence table fail while
// reads keep working: the store of a full disk. resumeEvidenceWrites ends it.
func stopEvidenceWrites(t testing.TB, evStore *evidence.Store) {
	t.Helper()
	_, err := evStore.DB().ExecContext(context.Background(),
		`CREATE TRIGGER test_evidence_unwritable BEFORE INSERT ON evidence BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	require.NoError(t, err)
}

func resumeEvidenceWrites(t testing.TB, evStore *evidence.Store) {
	t.Helper()
	_, err := evStore.DB().ExecContext(context.Background(), `DROP TRIGGER test_evidence_unwritable`)
	require.NoError(t, err)
}

// gatewayLogs captures the gateway's structured log for one test.
type gatewayLogs struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *gatewayLogs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// entries returns the logged events with the given message.
func (l *gatewayLogs) entries(t testing.TB, msg string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(l.b.String(), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var e map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &e), line)
		if e["message"] == msg {
			out = append(out, e)
		}
	}
	return out
}

func captureGatewayLogs(t testing.TB) *gatewayLogs {
	t.Helper()
	l := &gatewayLogs{}
	prev := log.Logger
	log.Logger = zerolog.New(l)
	t.Cleanup(func() { log.Logger = prev })
	return l
}

// gatewayRecords is every evidence record of tenant-a, oldest first.
func gatewayRecords(t testing.TB, evStore *evidence.Store) []evidence.Evidence {
	t.Helper()
	list, err := evStore.List(context.Background(), "tenant-a", "", time.Time{}, time.Time{}, 100)
	require.NoError(t, err)
	for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
		if list[i].Timestamp.After(list[j].Timestamp) {
			list[i], list[j] = list[j], list[i]
		}
	}
	return list
}

func outageAnswer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"id":"cmpl_1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
}

// TestEvidenceOutage_NoDispatchUntilTheStoreAcceptsWritesAgain: the store
// stops accepting writes while a request is at the provider. That request
// completes and its lost record is logged with the amount; its spend counts
// at once. Every later request is refused 503 store_unavailable with zero
// provider calls. When the store accepts writes again the next request
// first writes the kept record (signed, verifiable, with its own time) and
// is then served; the spend is counted once.
func TestEvidenceOutage_NoDispatchUntilTheStoreAcceptsWritesAgain(t *testing.T) {
	gw, evStore, sessStore, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxSessionCost: 50}, sbEstimator)
	logs := captureGatewayLogs(t)
	ctx := context.Background()
	agent := testIdentity("coder-a", "tenant-a", "", nil)

	up.set(func(w http.ResponseWriter, _ *http.Request) {
		stopEvidenceWrites(t, evStore) // while this request is at the provider
		outageAnswer(w)
	})
	inFlight := sbDo(t, h, "openai", sbTenantKeyA, "sess-outage")
	require.Equal(t, http.StatusOK, inFlight.Code, "a request in flight completes: %s", inFlight.Body.String())
	require.Equal(t, int64(1), up.calls.Load())
	assert.Empty(t, gatewayRecords(t, evStore), "the store refused the record")
	lost := logs.entries(t, "gateway_settled_cost_unrecorded")
	require.Len(t, lost, 1, "the lost record is logged")
	assert.InDelta(t, sbActual, lost[0]["settled_cost"], 1e-9)
	assert.NotEmpty(t, logs.entries(t, "gateway_evidence_store_failed"))
	daily, monthly, unavailable := gw.agentCostTotals(ctx, agent)
	require.False(t, unavailable)
	assert.InDelta(t, sbActual, daily, 1e-9, "the unrecorded spend counts against the cap at once")
	assert.InDelta(t, sbActual, monthly, 1e-9)
	sess, err := sessStore.GetByExternal(ctx, "tenant-a", "coder-a", "sess-outage")
	require.NoError(t, err)
	assert.InDelta(t, sbActual, sess.TotalCost, 1e-9, "the session is settled regardless")

	up.set(func(w http.ResponseWriter, _ *http.Request) { outageAnswer(w) })
	for i := 0; i < 3; i++ {
		rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-outage")
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, "request %d during the outage: %s", i, rec.Body.String())
		assert.Equal(t, "store_unavailable", providerErrorType(t, rec))
		assert.Empty(t, rec.Header().Get("X-Talon-Evidence-ID"), "no receipt is claimed")
	}
	assert.Equal(t, int64(1), up.calls.Load(), "nothing is dispatched while the gateway knows it cannot record")
	assert.Empty(t, gatewayRecords(t, evStore))

	resumeEvidenceWrites(t, evStore)
	rec := sbDo(t, h, "openai", sbTenantKeyA, "sess-outage")
	require.Equal(t, http.StatusOK, rec.Code, "the store accepts writes again: %s", rec.Body.String())
	assert.Equal(t, int64(2), up.calls.Load())
	records := gatewayRecords(t, evStore)
	require.Len(t, records, 2, "the kept record and the new request's record")
	for i := range records {
		assert.True(t, evStore.VerifyRecord(&records[i]), "record %d carries a valid signature", i)
		assert.True(t, records[i].PolicyDecision.Allowed)
		assert.InDelta(t, sbActual, records[i].Execution.Cost, 1e-9)
	}
	assert.True(t, records[0].Timestamp.Before(records[1].Timestamp), "the kept record keeps the time of its request")
	daily, _, unavailable = gw.agentCostTotals(ctx, agent)
	require.False(t, unavailable)
	assert.InDelta(t, 2*sbActual, daily, 1e-9, "both requests count once: the kept record's spend is not counted twice")
	recovered := logs.entries(t, "gateway_evidence_store_recovered")
	require.Len(t, recovered, 1)
	assert.InDelta(t, 1, recovered[0]["records"], 1e-9)
}

// TestEvidenceOutage_StreamInFlightIsDeliveredAndRecordedLater: a stream the
// provider is sending when the store stops accepting writes reaches the
// client complete; its record is kept and written when the store returns.
func TestEvidenceOutage_StreamInFlightIsDeliveredAndRecordedLater(t *testing.T) {
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, sbEstimator)
	stream := `data: {"id":"c1","choices":[{"index":0,"delta":{"content":"Hello"},"finish_reason":null}]}` + "\n\n" +
		`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5}}` + "\n\n" + "data: [DONE]\n\n"
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(stream[:strings.Index(stream, "\n\n")+2]))
		w.(http.Flusher).Flush()
		stopEvidenceWrites(t, evStore) // mid-stream
		_, _ = w.Write([]byte(stream[strings.Index(stream, "\n\n")+2:]))
	})
	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/openai/v1/chat/completions",
			bytes.NewBufferString(`{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	rec := post()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, stream, rec.Body.String(), "the stream in flight is delivered complete")
	assert.Empty(t, gatewayRecords(t, evStore))

	rec = post()
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "store_unavailable", providerErrorType(t, rec))
	assert.Equal(t, int64(1), up.calls.Load(), "no new stream is started")

	resumeEvidenceWrites(t, evStore)
	up.set(func(w http.ResponseWriter, _ *http.Request) { outageAnswer(w) })
	require.Equal(t, http.StatusOK, sbDo(t, h, "openai", sbTenantKeyA, "").Code)
	records := gatewayRecords(t, evStore)
	require.Len(t, records, 2)
	assert.True(t, evStore.VerifyRecord(&records[0]))
	assert.Equal(t, 15, records[0].Execution.Tokens.Input+records[0].Execution.Tokens.Output, "the kept record carries the stream's usage")
}

// TestEvidenceOutage_FailoverInFlightKeepsEveryRecord: the store stops
// accepting writes while the primary provider fails; the fallback answers.
// Both facts of that request (the failed attempt and the fallback decision)
// are kept and written later, the decision naming the attempt's record.
func TestEvidenceOutage_FailoverInFlightKeepsEveryRecord(t *testing.T) {
	var store *evidence.Store
	var primaryCalls, backupCalls atomic.Int64
	var primaryHealthy atomic.Bool
	answer := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"content":"fallback says hi"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`))
	}
	primary := &failoverUpstream{server: httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		primaryCalls.Add(1)
		if primaryHealthy.Load() {
			answer(w)
			return
		}
		stopEvidenceWrites(t, store)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"upstream unavailable","type":"server_error"}}`))
	}))}
	t.Cleanup(primary.server.Close)
	backup := &failoverUpstream{server: httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		backupCalls.Add(1)
		answer(w)
	}))}
	t.Cleanup(backup.server.Close)
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")

	w := makeFailoverRequest(gw, failoverTestBody)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), "fallback says hi")
	correlationID := correlationIDFromResponse(t, w)
	attempts, final := failoverRecords(t, store, correlationID)
	assert.Empty(t, attempts)
	assert.Nil(t, final, "the store refused both records")

	refused := makeFailoverRequest(gw, failoverTestBody)
	require.Equal(t, http.StatusServiceUnavailable, refused.Code, refused.Body.String())
	assert.Equal(t, "store_unavailable", providerErrorType(t, refused))
	assert.Equal(t, int64(1), primaryCalls.Load(), "neither the provider nor its fallback is asked again")
	assert.Equal(t, int64(1), backupCalls.Load())

	resumeEvidenceWrites(t, store)
	primaryHealthy.Store(true)
	require.Equal(t, http.StatusOK, makeFailoverRequest(gw, failoverTestBody).Code)
	attempts, final = failoverRecords(t, store, correlationID)
	require.Len(t, attempts, 1, "the failed attempt is recorded after all")
	require.NotNil(t, final)
	assert.True(t, store.VerifyRecord(attempts[0]))
	assert.True(t, store.VerifyRecord(final))
	require.NotNil(t, final.Failover)
	assert.Equal(t, evidence.FailoverRoleFallbackDecision, final.Failover.Role)
	assert.Equal(t, []string{attempts[0].ID}, final.Failover.FailedAttemptIDs, "the decision names the attempt's record")
}

// TestEvidenceOutage_ARefusalThatCouldNotBeRecordedStopsDispatchToo: the
// first failed write is a denial's record. The denial was sent, so its
// record is kept; the gateway now knows it cannot record and dispatches
// nothing until the store returns, when the denial is recorded.
func TestEvidenceOutage_ARefusalThatCouldNotBeRecordedStopsDispatchToo(t *testing.T) {
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, AllowedModels: []string{"gpt-4o-mini"}}, sbEstimator)
	disallowed := func() *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/openai/v1/chat/completions",
			bytes.NewBufferString(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}]}`))
		req.Header.Set("Authorization", "Bearer "+sbTenantKeyA)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	stopEvidenceWrites(t, evStore)
	denied := disallowed()
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	assert.Equal(t, "model_not_allowed", providerErrorType(t, denied))

	rec := sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "store_unavailable", providerErrorType(t, rec))
	assert.Equal(t, int64(0), up.calls.Load(), "nothing is dispatched after a write failed")

	resumeEvidenceWrites(t, evStore)
	require.Equal(t, http.StatusOK, sbDo(t, h, "openai", sbTenantKeyA, "").Code)
	assert.Equal(t, int64(1), up.calls.Load())
	records := gatewayRecords(t, evStore)
	require.Len(t, records, 2)
	assert.False(t, records[0].PolicyDecision.Allowed, "the denial is recorded after all")
	assert.True(t, evStore.VerifyRecord(&records[0]))
	assert.True(t, records[1].PolicyDecision.Allowed)
}

// TestEvidenceOutage_DelegatedRequestsAreRefusedToo: the gate is part of the
// shared pre-dispatch decision, so a delegated (OpenShell) request is
// refused with the same code while a refused record is kept, without a
// record and without a body for the runtime to forward; once the kept
// record is written the delegated request is decided as before.
func TestEvidenceOutage_DelegatedRequestsAreRefusedToo(t *testing.T) {
	gw, store := setupDelegatedGateway(t, "warn", nil)
	ctx := context.Background()
	body := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}`

	stopEvidenceWrites(t, store)
	kept := &evidence.Evidence{
		ID: "gw_kept_delegated", CorrelationID: "corr_kept", Timestamp: time.Now(), TenantID: "acme", AgentID: "sandboxed-agent",
		InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"},
	}
	wasKept, err := gw.writeOrKeep(ctx, kept, "", nil)
	require.Error(t, err)
	require.True(t, wasKept)

	dec := gw.EvaluateDelegated(ctx, delegatedReq(delegatedPrincipal(delegatedSubject), body))
	require.False(t, dec.Allowed)
	require.Equal(t, CodeStoreUnavailable, dec.Code, dec.Message)
	require.Equal(t, http.StatusServiceUnavailable, dec.Status)
	require.Nil(t, dec.Body, "nothing for the runtime to forward")
	require.Empty(t, dec.EvidenceID)

	resumeEvidenceWrites(t, store)
	dec = gw.EvaluateDelegated(ctx, delegatedReq(delegatedPrincipal(delegatedSubject), body))
	require.True(t, dec.Allowed, "decision: %+v", dec)
	ids := map[string]bool{}
	for _, r := range listDelegated(t, store, "sandboxed-agent") {
		ids[r.ID] = true
	}
	require.True(t, ids["gw_kept_delegated"], "the kept record was written first")
	require.True(t, ids[dec.EvidenceID])
}

// TestEvidenceOutage_KeptRecordsAreBoundedAndNeverRetriedForever: at most
// maxKeptEvidence records are kept (a further one is dropped and logged,
// dispatch stays stopped), and a kept record whose id the store already
// holds (the refused write committed after all) is not retried forever:
// the next request writes the others and is served.
func TestEvidenceOutage_KeptRecordsAreBoundedAndNeverRetriedForever(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, sbEstimator)
	logs := captureGatewayLogs(t)
	ctx := context.Background()
	refused := errors.New("injected: database or disk is full")
	rec := func(i int) *evidence.Evidence {
		return &evidence.Evidence{
			ID: "gw_bound_" + strconv.Itoa(i), CorrelationID: "corr_bound", Timestamp: time.Now(), TenantID: "tenant-a", AgentID: "coder-a",
			InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: false, Action: "deny"},
		}
	}

	// The first record is already in the store; its write is reported refused.
	first := rec(0)
	require.NoError(t, evStore.Store(ctx, first))
	kept, err := gw.writeOrKeep(ctx, first, "", refused)
	require.ErrorIs(t, err, refused)
	require.True(t, kept)
	for i := 1; i < maxKeptEvidence; i++ {
		kept, _ = gw.writeOrKeep(ctx, rec(i), "", refused)
		require.True(t, kept)
	}
	kept, _ = gw.writeOrKeep(ctx, rec(maxKeptEvidence), "", refused)
	assert.False(t, kept, "the bound is reached: the record is dropped")
	assert.Len(t, logs.entries(t, "gateway_evidence_record_dropped"), 1)

	r := sbDo(t, h, "openai", sbTenantKeyA, "")
	require.Equal(t, http.StatusOK, r.Code, "the store accepts writes: the kept records are written and the request served: %s", r.Body.String())
	assert.Equal(t, int64(1), up.calls.Load())
	assert.Len(t, logs.entries(t, "gateway_kept_evidence_already_stored"), 1)
	recovered := logs.entries(t, "gateway_evidence_store_recovered")
	require.Len(t, recovered, 1)
	assert.InDelta(t, maxKeptEvidence, recovered[0]["records"], 1e-9)
	assert.InDelta(t, 1, recovered[0]["dropped"], 1e-9)
	var n int
	require.NoError(t, evStore.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence WHERE id LIKE 'gw_bound_%'`).Scan(&n))
	assert.Equal(t, maxKeptEvidence, n, "every kept record once, the dropped one never")
}

// TestEvidenceOutage_ConcurrentRequestsAcrossTheGap: a burst during the
// outage dispatches nothing; a burst after the store recovers writes the
// kept record exactly once and is served in full.
func TestEvidenceOutage_ConcurrentRequestsAcrossTheGap(t *testing.T) {
	_, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100}, sbEstimator)
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		stopEvidenceWrites(t, evStore)
		outageAnswer(w)
	})
	require.Equal(t, http.StatusOK, sbDo(t, h, "openai", sbTenantKeyA, "").Code)
	up.set(func(w http.ResponseWriter, _ *http.Request) { outageAnswer(w) })

	burst := func() []int {
		const n = 8
		codes := make([]int, n)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				codes[i] = sbDo(t, h, "openai", sbTenantKeyA, "").Code
			}(i)
		}
		close(start)
		wg.Wait()
		return codes
	}
	for _, c := range burst() {
		assert.Equal(t, http.StatusServiceUnavailable, c)
	}
	assert.Equal(t, int64(1), up.calls.Load(), "nothing dispatched during the outage")

	resumeEvidenceWrites(t, evStore)
	for _, c := range burst() {
		assert.Equal(t, http.StatusOK, c)
	}
	assert.Equal(t, int64(9), up.calls.Load())
	records := gatewayRecords(t, evStore)
	assert.Len(t, records, 9, "the kept record once, and one per request after the store recovered")
}

// TestEvidenceOutage_RestartWhileTheStoreStillRefusesWrites pins the restart
// boundary. What a process holds in memory (the kept records, the noted
// charges, the closed gate) is gone after a restart. A process that starts
// while the store still refuses writes knows nothing of the outage: its
// first model request is dispatched, its record is refused and kept, and the
// gate closes again; from then on nothing is dispatched until the store
// recovers. Recovery writes the records the running process kept; the
// records the stopped process kept are lost (each was logged).
func TestEvidenceOutage_RestartWhileTheStoreStillRefusesWrites(t *testing.T) {
	gw, evStore, _, h, up := newBudgetGateway(t, &PolicyOverride{PIIAction: "warn", MaxDailyCost: 100, MaxSessionCost: 50}, sbEstimator)
	logs := captureGatewayLogs(t)
	ctx := context.Background()
	agent := testIdentity("coder-a", "tenant-a", "", nil)

	// Process A: the store stops accepting writes while a request is at the
	// provider; the next request is refused.
	up.set(func(w http.ResponseWriter, _ *http.Request) {
		stopEvidenceWrites(t, evStore)
		outageAnswer(w)
	})
	require.Equal(t, http.StatusOK, sbDo(t, h, "openai", sbTenantKeyA, "sess-restart").Code)
	up.set(func(w http.ResponseWriter, _ *http.Request) { outageAnswer(w) })
	require.Equal(t, http.StatusServiceUnavailable, sbDo(t, h, "openai", sbTenantKeyA, "sess-restart").Code)
	require.Equal(t, int64(1), up.calls.Load())
	require.Len(t, logs.entries(t, "gateway_evidence_record_kept"), 1)

	// Restart: everything process A held in memory is gone; the store still
	// refuses writes.
	gw.evidenceOutage = evidenceOutage{}
	gw.agentInflight.mu.Lock()
	gw.agentInflight.m, gw.agentInflight.unrecorded = nil, nil
	gw.agentInflight.mu.Unlock()

	// Process B: the first request is dispatched before the gate closes
	// again; the next one is refused with nothing dispatched.
	first := sbDo(t, h, "openai", sbTenantKeyA, "sess-restart")
	require.Equal(t, http.StatusOK, first.Code, "a fresh process does not know the store refuses writes: %s", first.Body.String())
	assert.Equal(t, int64(2), up.calls.Load(), "the first request after the restart reaches the provider")
	refused := sbDo(t, h, "openai", sbTenantKeyA, "sess-restart")
	require.Equal(t, http.StatusServiceUnavailable, refused.Code, refused.Body.String())
	assert.Equal(t, "store_unavailable", providerErrorType(t, refused))
	assert.Equal(t, int64(2), up.calls.Load(), "after its own refused write the process dispatches nothing")
	assert.Empty(t, gatewayRecords(t, evStore))
	daily, _, unavailable := gw.agentCostTotals(ctx, agent)
	require.False(t, unavailable)
	assert.InDelta(t, sbActual, daily, 1e-9, "process B counts its own unrecorded charge, not process A's")

	// Recovery: process B writes the record it kept; process A's is lost.
	resumeEvidenceWrites(t, evStore)
	require.Equal(t, http.StatusOK, sbDo(t, h, "openai", sbTenantKeyA, "sess-restart").Code)
	assert.Equal(t, int64(3), up.calls.Load())
	records := gatewayRecords(t, evStore)
	require.Len(t, records, 2, "process B's kept record and the new request's; process A's kept record did not survive the restart")
	for i := range records {
		assert.True(t, evStore.VerifyRecord(&records[i]), "record %d verifies", i)
	}
	assert.Len(t, logs.entries(t, "gateway_settled_cost_unrecorded"), 2, "each lost-or-kept charge was logged with its amount, process A's included")
}
