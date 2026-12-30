package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/requestctx"
	"github.com/dativo-io/talon/internal/session"
)

// Consumer identity and session ownership at the gateway (#644).
//
// Fixture: tenant-a has two use cases. "fin" is consumed by alice (two
// credentials), bob and the service "batch", plus its shared key; "ops" by
// alice and its shared key. tenant-b has "ext" with carol.

const (
	okShared      = "talon-gw-own-fin-shared-0001"
	okAlice       = "talon-gw-own-fin-alice-00001"
	okAliceLaptop = "talon-gw-own-fin-alice-00002"
	okBob         = "talon-gw-own-fin-bob-0000001"
	okBatch       = "talon-gw-own-fin-batch-00001"
	okOpsShared   = "talon-gw-own-ops-shared-0001"
	okOpsAlice    = "talon-gw-own-ops-alice-00001"
	okExtCarol    = "talon-gw-own-ext-carol-00001"
	okExtShared   = "talon-gw-own-ext-shared-0001"
)

func consumerView(base *ResolvedIdentity, key, secret, principal, kind, department, team string) *ResolvedIdentity {
	v := *base
	v.key, v.keyDigest, v.keySecretName = []byte(key), sha256.Sum256([]byte(key)), secret
	v.Consumer = &requestctx.Consumer{PrincipalID: principal, PrincipalType: kind, Department: department, Team: team, CredentialRef: secret}
	return &v
}

// ownershipRegistry is the fixture generation. aliceDepartment lets a test
// activate a transfer; withPrincipals=false is the generation of an
// installation that configured no principal mapping.
func ownershipRegistry(withPrincipals bool, aliceDepartment string) *IdentityRegistry {
	fin := testIdentity("fin", "tenant-a", okShared, &PolicyOverride{PIIAction: "warn"})
	ops := testIdentity("ops", "tenant-a", okOpsShared, &PolicyOverride{PIIAction: "warn"})
	ext := testIdentity("ext", "tenant-b", okExtShared, &PolicyOverride{PIIAction: "warn"})
	reg := testRegistry(fin, ops, ext)
	if withPrincipals {
		reg.credentials = []*ResolvedIdentity{
			consumerView(fin, okAlice, "fin-alice", "p-alice", requestctx.ConsumerHuman, aliceDepartment, "ap"),
			consumerView(fin, okAliceLaptop, "fin-alice-laptop", "p-alice", requestctx.ConsumerHuman, aliceDepartment, "ap"),
			consumerView(fin, okBob, "fin-bob", "p-bob", requestctx.ConsumerHuman, "sales", ""),
			consumerView(fin, okBatch, "fin-batch", "svc-batch", requestctx.ConsumerService, "", ""),
			consumerView(ops, okOpsAlice, "ops-alice", "p-alice", requestctx.ConsumerHuman, aliceDepartment, "ap"),
			consumerView(ext, okExtCarol, "ext-carol", "p-carol", requestctx.ConsumerHuman, "", ""),
		}
	}
	return reg
}

type ownershipFixture struct {
	gw     *Gateway
	holder *RegistryHolder
	ev     *evidence.Store
	sess   *session.Store
	h      http.Handler
	calls  *sbUpstreamCalls
}

func newOwnershipFixture(t testing.TB, withPrincipals bool) *ownershipFixture {
	t.Helper()
	holder := NewRegistryHolder(ownershipRegistry(withPrincipals, "finance"))
	gw, ev, sess, h, calls := newSessionGatewayOn(t, holder, sbEstimator)
	return &ownershipFixture{gw: gw, holder: holder, ev: ev, sess: sess, h: h, calls: calls}
}

func (f *ownershipFixture) do(t testing.TB, key, sessionID string) *httptest.ResponseRecorder {
	t.Helper()
	return sbDo(t, f.h, "openai", key, sessionID)
}

// records returns the tenant's records, oldest first.
func (f *ownershipFixture) records(t testing.TB, tenant string) []evidence.Evidence {
	t.Helper()
	list, err := f.ev.List(context.Background(), tenant, "", time.Time{}, time.Time{}, 1000)
	require.NoError(t, err)
	out := append([]evidence.Evidence(nil), list...)
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Timestamp.Before(out[i].Timestamp) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func ownerOf(ev *evidence.Evidence) string { return ev.Consumer.OwnerID() }

// send is do with the caller's own orchestration headers.
func (f *ownershipFixture) send(t testing.TB, key string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/proxy/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

// restart replaces the gateway by a new one over the same stores, serving
// reg: what a process restart with another configuration leaves.
func (f *ownershipFixture) restart(t testing.TB, reg *IdentityRegistry) {
	t.Helper()
	f.holder = NewRegistryHolder(reg)
	gw, err := NewGateway(f.gw.config, f.holder, classifier.MustNewScanner(), f.ev, f.gw.secretsStore, f.gw.currentPolicy(), f.gw.costEstimate)
	require.NoError(t, err)
	gw.SetSessionStore(f.sess)
	gw.SetPricingCurrency("USD")
	r := chi.NewRouter()
	r.Route("/v1/proxy", func(r chi.Router) { r.Handle("/*", gw) })
	f.gw, f.h = gw, r
}

// purgeSessions removes every session row of the fin use case, as retention
// does: signed evidence is all that is left of them.
func (f *ownershipFixture) purgeSessions(t testing.TB) {
	t.Helper()
	n, err := f.sess.PurgeOlderThanForAgent(context.Background(), "tenant-a", "fin", time.Now().Add(time.Hour))
	require.NoError(t, err)
	require.Positive(t, n)
}

// spend is one consumer's share of a receipt.
type spend struct {
	allowed, refused int
	cost             float64
}

// consumed reads today's receipt of a use case (#583), optionally of one
// session, split by consumer: the canonical read of who consumed what.
func (f *ownershipFixture) consumed(t testing.TB, tenant, agent, sessionID string) map[string]spend {
	t.Helper()
	day := time.Now().UTC().Truncate(24 * time.Hour)
	groups, err := f.ev.CostReceiptGroups(context.Background(), evidence.ReceiptScope{
		TenantID: tenant, AgentID: agent, SessionID: sessionID, From: day.Add(-24 * time.Hour), To: day.Add(48 * time.Hour), ByConsumer: true,
	})
	require.NoError(t, err)
	out := map[string]spend{}
	for i := range groups {
		g, v := &groups[i], out[groups[i].Consumer.PrincipalID]
		if g.Allowed {
			v.allowed += g.Records
		} else {
			v.refused += g.Records
		}
		v.cost += g.Cost
		out[g.Consumer.PrincipalID] = v
	}
	return out
}

// TestSessionOwnership_Matrix is D67: who may continue a session that
// someone established. Every refusal happens before dispatch (the upstream
// call count does not move), leaves the session and its owner untouched,
// names no owner, and is recorded outside the session.
func TestSessionOwnership_Matrix(t *testing.T) {
	cases := []struct {
		name               string
		first, then        string
		wantOwner          string
		wantStatus         int
		thenOwner          string // the consumer on the second request's record
		separateSessionRow bool   // the second request is another (use case) session
	}{
		{name: "same principal, same credential", first: okAlice, then: okAlice, wantOwner: "p-alice", wantStatus: 200, thenOwner: "p-alice"},
		{name: "same principal, another credential of the use case", first: okAlice, then: okAliceLaptop, wantOwner: "p-alice", wantStatus: 200, thenOwner: "p-alice"},
		{name: "another principal", first: okAlice, then: okBob, wantOwner: "p-alice", wantStatus: 409, thenOwner: "p-bob"},
		{name: "a service on a human's session", first: okAlice, then: okBatch, wantOwner: "p-alice", wantStatus: 409, thenOwner: "svc-batch"},
		{name: "the shared key on a principal's session", first: okAlice, then: okShared, wantOwner: "p-alice", wantStatus: 409},
		{name: "a principal on an unknown-owner session", first: okShared, then: okAlice, wantStatus: 409, thenOwner: "p-alice"},
		{name: "the shared key on an unknown-owner session", first: okShared, then: okShared, wantStatus: 200},
		{name: "same id in another use case is another session", first: okAlice, then: okOpsShared, wantOwner: "p-alice", wantStatus: 200, separateSessionRow: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newOwnershipFixture(t, true)
			ctx := context.Background()
			const id = "sess-matrix"
			require.Equal(t, http.StatusOK, f.do(t, tc.first, id).Code)
			before, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
			require.NoError(t, err)
			require.Equal(t, tc.wantOwner, before.OwnerPrincipalID)
			callsBefore := f.calls.openai.Load()

			rec := f.do(t, tc.then, id)
			require.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
			after, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
			require.NoError(t, err)
			assert.Equal(t, tc.wantOwner, after.OwnerPrincipalID, "ownership never changes")
			last := lastGatewayEvidence(t, f.ev, "tenant-a")
			assert.Equal(t, tc.thenOwner, ownerOf(last), "every record names the consumer of its own credential")
			require.True(t, f.ev.VerifyRecord(last))

			if tc.wantStatus == http.StatusOK {
				assert.Equal(t, callsBefore+1, f.calls.openai.Load())
				assert.Equal(t, id, last.SessionID)
				if !tc.separateSessionRow {
					assert.Greater(t, after.TotalCost, before.TotalCost, "the request's usage joined the session")
				} else {
					assert.InDelta(t, before.TotalCost, after.TotalCost, 1e-9)
				}
				return
			}
			assert.Equal(t, CodeSessionOwnerConflict, providerErrorType(t, rec))
			assert.Equal(t, callsBefore, f.calls.openai.Load(), "a refused request never reaches the provider")
			assert.Zero(t, f.calls.anthropic.Load())
			assert.InDelta(t, before.TotalCost, after.TotalCost, 1e-9, "nothing was added to the session")
			assert.Zero(t, after.ReservedCost, "and nothing stays reserved on it")
			assert.Equal(t, before.UpdatedAt, after.UpdatedAt)
			if tc.wantOwner != "" {
				assert.NotContains(t, rec.Body.String(), tc.wantOwner, "the refusal does not disclose the owner")
			}
			assertEnforcedDenial(t, last)
			assert.True(t, strings.HasPrefix(last.SessionID, "sess_gw_"), "the refusal is recorded under the request's own synthetic id, got %q", last.SessionID)
			assert.Contains(t, strings.Join(last.PolicyDecision.Reasons, " "), id, "and names the refused session in its reason")
			if tc.wantOwner != "" {
				assert.NotContains(t, strings.Join(last.PolicyDecision.Reasons, " "), tc.wantOwner)
			}
			owner, found, err := f.ev.SessionOwner(ctx, "tenant-a", "fin", id)
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, tc.wantOwner, owner, "signed evidence still names one owner for the session")
		})
	}
}

// Concurrent first requests of different consumers for one new session id:
// exactly one consumer establishes it; only that consumer's requests are
// dispatched, every other is refused before dispatch, and every record under
// the session id belongs to the owner.
func TestSessionOwnership_ConcurrentFirstRequests(t *testing.T) {
	f := newOwnershipFixture(t, true)
	ctx := context.Background()
	keys := []string{okAlice, okBob, okShared, okBatch, okAliceLaptop, okBob, okShared, okAlice}
	principalOf := map[string]string{okAlice: "p-alice", okAliceLaptop: "p-alice", okBob: "p-bob", okBatch: "svc-batch", okShared: ""}

	for round := 0; round < 6; round++ {
		id := fmt.Sprintf("sess-first-%d", round)
		callsBefore := f.calls.openai.Load()
		codes := make([]int, len(keys))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, key := range keys {
			wg.Add(1)
			go func(i int, key string) {
				defer wg.Done()
				<-start
				codes[i] = f.do(t, key, id).Code
			}(i, key)
		}
		close(start)
		wg.Wait()

		row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
		require.NoError(t, err)
		owner := row.OwnerPrincipalID
		admitted := 0
		for i, key := range keys {
			if principalOf[key] == owner {
				require.Equal(t, http.StatusOK, codes[i], "round %d: the owner's own request must be admitted", round)
				admitted++
			} else {
				require.Equal(t, http.StatusConflict, codes[i], "round %d: %q must be refused on %q's session", round, principalOf[key], owner)
			}
		}
		require.Positive(t, admitted)
		require.Equal(t, callsBefore+int64(admitted), f.calls.openai.Load(), "round %d: only the owner's requests were dispatched", round)
		members := 0
		for _, ev := range f.records(t, "tenant-a") {
			if ev.SessionID == id {
				members++
				require.Equal(t, owner, ownerOf(&ev), "round %d: a record of another consumer sits under the session", round)
			}
		}
		require.Equal(t, admitted, members)
	}
}

// Check A — session retention and external id reuse. After retention removes
// a session row, the id still belongs to the consumer its signed records
// name: another consumer cannot take it over, so its activity is never
// grouped into the earlier session; the same consumer continues it.
func TestSessionOwnership_RetentionDoesNotReleaseASessionID(t *testing.T) {
	f := newOwnershipFixture(t, true)
	ctx := context.Background()

	require.Equal(t, http.StatusOK, f.do(t, okAlice, "sess-alice").Code)
	require.Equal(t, http.StatusOK, f.do(t, okAlice, "sess-alice").Code)
	require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-legacy").Code)
	f.purgeSessions(t)
	_, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", "sess-alice")
	require.ErrorIs(t, err, session.ErrSessionNotFound, "retention removed the row")
	callsBefore := f.calls.openai.Load()

	for _, tc := range []struct{ key, id, who string }{
		{okBob, "sess-alice", "p-bob"},
		{okShared, "sess-alice", ""},
		{okBatch, "sess-alice", "svc-batch"},
		{okAlice, "sess-legacy", "p-alice"},
	} {
		rec := f.do(t, tc.key, tc.id)
		require.Equal(t, http.StatusConflict, rec.Code, "%q on %s: %s", tc.who, tc.id, rec.Body.String())
		require.Equal(t, CodeSessionOwnerConflict, providerErrorType(t, rec))
		_, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", tc.id)
		require.ErrorIs(t, err, session.ErrSessionNotFound, "a refused request establishes nothing")
	}
	require.Equal(t, callsBefore, f.calls.openai.Load(), "none of the refused requests reached the provider")

	// The earlier consumers continue their own sessions.
	require.Equal(t, http.StatusOK, f.do(t, okAliceLaptop, "sess-alice").Code)
	require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-legacy").Code)
	row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", "sess-alice")
	require.NoError(t, err)
	assert.Equal(t, "p-alice", row.OwnerPrincipalID)
	row, err = f.sess.GetByExternal(ctx, "tenant-a", "fin", "sess-legacy")
	require.NoError(t, err)
	assert.Empty(t, row.OwnerPrincipalID, "an unknown-owner session stays unknown")

	// Historical attribution and spend are intact, and nothing of another
	// consumer is a member of either session.
	var aliceCost float64
	members := map[string][]string{}
	for _, ev := range f.records(t, "tenant-a") {
		require.True(t, f.ev.VerifyRecord(&ev))
		if !strings.HasPrefix(ev.SessionID, "sess_gw_") {
			members[ev.SessionID] = append(members[ev.SessionID], ownerOf(&ev))
		}
		if ev.SessionID == "sess-alice" {
			aliceCost += ev.Execution.Cost
		}
	}
	assert.Equal(t, []string{"p-alice", "p-alice", "p-alice"}, members["sess-alice"])
	assert.Equal(t, []string{"", ""}, members["sess-legacy"])
	assert.InDelta(t, 3*sbActual, aliceCost, 1e-9, "the session's recorded spend is preserved")

	// The receipt agrees: each session holds its owner's requests only, and
	// the refused requests are request-level denials of their own consumers.
	assert.Equal(t, map[string]spend{"p-alice": {allowed: 3, cost: 3 * sbActual}}, f.consumed(t, "tenant-a", "fin", "sess-alice"))
	assert.Equal(t, map[string]spend{"": {allowed: 2, cost: 2 * sbActual}}, f.consumed(t, "tenant-a", "fin", "sess-legacy"))
	assert.Equal(t, map[string]spend{
		"p-alice":   {allowed: 3, refused: 1, cost: 3 * sbActual},
		"":          {allowed: 2, refused: 1, cost: 2 * sbActual},
		"p-bob":     {refused: 1},
		"svc-batch": {refused: 1},
	}, f.consumed(t, "tenant-a", "fin", ""))
}

// P0-1. A session keeps its owner when the principal mapping is removed:
// ownership is a fact of the session and of its signed records, not of the
// configuration that is active now. Alice establishes a session; the mapping
// is removed by an activation; retention removes the row; the process is
// restarted without a mapping; the mapping comes back. At no point can
// another consumer state continue the session, and nothing is dispatched or
// grouped into it.
func TestSessionOwnership_SurvivesRemovalOfThePrincipalMapping(t *testing.T) {
	f := newOwnershipFixture(t, true)
	ctx := context.Background()
	const id = "sess-hist"
	require.Equal(t, http.StatusOK, f.do(t, okAlice, id).Code)
	require.Equal(t, http.StatusOK, f.do(t, okAlice, id).Code)
	dispatched := f.calls.openai.Load()
	refuseShared := func(t *testing.T, stage string) {
		t.Helper()
		rec := f.do(t, okShared, id)
		require.Equal(t, http.StatusConflict, rec.Code, "%s: %s", stage, rec.Body.String())
		require.Equal(t, CodeSessionOwnerConflict, providerErrorType(t, rec))
		require.Equal(t, dispatched, f.calls.openai.Load(), "%s: the refused request reached the provider", stage)
		assert.True(t, strings.HasPrefix(lastGatewayEvidence(t, f.ev, "tenant-a").SessionID, "sess_gw_"), stage)
	}

	f.holder.Swap(ownershipRegistry(false, ""))
	refuseShared(t, "mapping removed, row present")

	f.purgeSessions(t)
	refuseShared(t, "mapping removed, row purged")
	_, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
	require.ErrorIs(t, err, session.ErrSessionNotFound, "a refused request establishes nothing")

	f.restart(t, ownershipRegistry(false, ""))
	refuseShared(t, "restarted without a mapping")

	// A history that cannot be read is not read as "no owner".
	broken := newOwnershipFixture(t, false)
	require.Equal(t, http.StatusOK, broken.do(t, okShared, "sess-known").Code)
	broken.purgeSessions(t)
	require.NoError(t, broken.ev.Close())
	rec := broken.do(t, okShared, "sess-known")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	require.Equal(t, CodeStoreUnavailable, providerErrorType(t, rec))
	require.Equal(t, int64(1), broken.calls.openai.Load())

	// The shared key still has its own sessions, across retention too.
	require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-shared").Code)
	f.purgeSessions(t)
	require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-shared").Code)
	dispatched = f.calls.openai.Load()

	// The mapping is configured again: alice continues, bob does not.
	f.restart(t, ownershipRegistry(true, "treasury"))
	rec = f.do(t, okBob, id)
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	require.Equal(t, dispatched, f.calls.openai.Load())
	require.Equal(t, http.StatusOK, f.do(t, okAliceLaptop, id).Code)
	row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
	require.NoError(t, err)
	assert.Equal(t, "p-alice", row.OwnerPrincipalID)

	// Historical grouping: the session holds alice's three requests and
	// nothing else, with the attribution each was signed with.
	assert.Equal(t, map[string]spend{"p-alice": {allowed: 3, cost: 3 * sbActual}}, f.consumed(t, "tenant-a", "fin", id))
	var departments []string
	for _, ev := range f.records(t, "tenant-a") {
		require.True(t, f.ev.VerifyRecord(&ev))
		if ev.SessionID == id {
			departments = append(departments, ev.Consumer.Department)
		}
	}
	assert.Equal(t, []string{"finance", "finance", "treasury"}, departments)
}

// P0-2. Whether a request names an identified session is decided by where
// its session id came from, never by comparing ids: the request-only id is
// derived from a correlation id the client may choose. A request-only
// request uses no session, whatever its id looks like; an asserted id is
// verified, whatever correlation id comes with it.
func TestSessionAdmission_DependsOnProvenance(t *testing.T) {
	const generic, vendor = "X-Talon-Session-ID", "X-Claude-Code-Session-Id"
	for _, tc := range []struct{ name, hdr, source string }{
		{"client asserted", generic, session.SourceClientAsserted},
		{"vendor asserted", vendor, session.SourceVendorAsserted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOwnershipFixture(t, true)
			ctx := context.Background()
			const id = "sess_abc" // shaped like a request-only id on purpose
			require.Equal(t, http.StatusOK, f.send(t, okAlice, map[string]string{tc.hdr: id}).Code)
			before, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
			require.NoError(t, err)
			require.Equal(t, "p-alice", before.OwnerPrincipalID)
			require.Equal(t, tc.source, before.Source)
			untouched := func(t *testing.T) {
				t.Helper()
				after, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
				require.NoError(t, err)
				assert.Equal(t, before.OwnerPrincipalID, after.OwnerPrincipalID)
				assert.InDelta(t, before.TotalCost, after.TotalCost, 1e-9, "nothing was accounted to the session")
				assert.Zero(t, after.ReservedCost)
				assert.Equal(t, before.UpdatedAt, after.UpdatedAt)
				owner, found, err := f.ev.SessionOwner(ctx, "tenant-a", "fin", id)
				require.NoError(t, err)
				assert.True(t, found)
				assert.Equal(t, "p-alice", owner, "signed evidence names one owner")
			}

			// Another principal asserts the session: refused before dispatch,
			// with or without a correlation id of its own.
			for _, headers := range []map[string]string{{tc.hdr: id}, {tc.hdr: id, "X-Correlation-ID": "other"}} {
				calls := f.calls.openai.Load()
				rec := f.send(t, okBob, headers)
				require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
				require.Equal(t, CodeSessionOwnerConflict, providerErrorType(t, rec))
				require.Equal(t, calls, f.calls.openai.Load())
				untouched(t)
			}

			// A correlation id chosen so that the request-only id equals the
			// session id: a request-only request of bob. It is served, uses no
			// session and is no member.
			calls := f.calls.openai.Load()
			require.Equal(t, http.StatusOK, f.send(t, okBob, map[string]string{"X-Correlation-ID": "abc"}).Code)
			require.Equal(t, calls+1, f.calls.openai.Load())
			last := lastGatewayEvidence(t, f.ev, "tenant-a")
			assert.Equal(t, "p-bob", ownerOf(last))
			assert.Equal(t, "abc", last.CorrelationID)
			assert.Equal(t, id, last.SessionID, "the request-only id of this correlation id")
			untouched(t)
			// It counts in the use case and not in the session.
			assert.Equal(t, map[string]spend{"p-alice": {allowed: 1, cost: sbActual}}, f.consumed(t, "tenant-a", "fin", id))
			assert.Equal(t, spend{allowed: 1, refused: 2, cost: sbActual}, f.consumed(t, "tenant-a", "fin", "")["p-bob"])

			// The same id asserted as the session: an explicitly named session
			// is never downgraded to request-only activity. The request is
			// refused, for the owner too, before anything is recorded.
			records := len(f.records(t, "tenant-a"))
			for _, key := range []string{okBob, okAlice, okShared} {
				rec := f.send(t, key, map[string]string{"X-Correlation-ID": "abc", tc.hdr: id})
				require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				assert.Contains(t, rec.Body.String(), "request-only id")
			}
			require.Equal(t, calls+1, f.calls.openai.Load(), "a refused request never reaches the provider")
			require.Len(t, f.records(t, "tenant-a"), records)
			untouched(t)

			// The owner continues the session, whatever correlation id she sends.
			require.Equal(t, http.StatusOK, f.send(t, okAliceLaptop, map[string]string{tc.hdr: id, "X-Correlation-ID": "other-2"}).Code)
			after, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
			require.NoError(t, err)
			assert.Greater(t, after.TotalCost, before.TotalCost)
		})
	}

	// A genuine request-only request: no session exists for it, before or after.
	t.Run("request only", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		for _, headers := range []map[string]string{nil, {"X-Correlation-ID": "run-7"}} {
			require.Equal(t, http.StatusOK, f.send(t, okAlice, headers).Code)
		}
		recs := f.records(t, "tenant-a")
		require.Len(t, recs, 2)
		assert.True(t, strings.HasPrefix(recs[0].SessionID, "sess_gw_"))
		assert.Equal(t, "sess_run-7", recs[1].SessionID)
		for _, ev := range recs {
			_, err := f.sess.GetByExternal(context.Background(), "tenant-a", "fin", ev.SessionID)
			require.ErrorIs(t, err, session.ErrSessionNotFound)
			_, found, err := f.ev.SessionOwner(context.Background(), "tenant-a", "fin", ev.SessionID)
			require.NoError(t, err)
			assert.False(t, found, "a request-only id is not a session")
		}
		assert.Equal(t, int64(2), f.calls.openai.Load())
	})
}

// P0-3. Reservation and settlement use the session the request was admitted
// to, or none: when the row disappears and the id is established by another
// consumer while a request is in flight, nothing of that request is reserved
// on, or added to, the other consumer's session. A generation that activates
// meanwhile changes nothing for the request: it keeps the consumer it
// authenticated as.
func TestSessionOwnership_InFlightRequestKeepsItsSession(t *testing.T) {
	ctx := context.Background()
	identity := func(f *ownershipFixture, key string) *ResolvedIdentity {
		agent, ok := f.holder.Current().ResolveKey(key)
		require.True(t, ok)
		return agent
	}
	const id, src = "sess-flight", orchSourceClientAsserted
	// taken hands the session id to bob while alice's request is in flight.
	taken := func(t *testing.T, f *ownershipFixture) *session.Session {
		t.Helper()
		f.purgeSessions(t)
		require.Nil(t, f.gw.admitSession(ctx, identity(f, okBob), id, src, true), "no signed record names an owner yet")
		row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
		require.NoError(t, err)
		require.Equal(t, "p-bob", row.OwnerPrincipalID)
		return row
	}
	untouched := func(t *testing.T, f *ownershipFixture, bob *session.Session) {
		t.Helper()
		row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
		require.NoError(t, err)
		assert.Equal(t, bob.ID, row.ID)
		assert.Equal(t, "p-bob", row.OwnerPrincipalID)
		assert.Zero(t, row.TotalCost)
		assert.Zero(t, row.ReservedCost)
		assert.Zero(t, row.TotalTokens)
	}

	t.Run("row replaced between admission and reservation", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		alice := identity(f, okAlice)
		require.Nil(t, f.gw.admitSession(ctx, alice, id, src, true))
		bob := taken(t, f)
		view, res := f.gw.reserveSessionBudget(ctx, alice, id, src, 1)
		require.Nil(t, res, "nothing is reserved on another consumer's session")
		require.True(t, view.conflict, "a known ownership conflict, not an unavailable budget state")
		require.ErrorIs(t, f.gw.settleSessionUsage(ctx, res, id, src, alice, 1, 10), errSessionOwnerConflict)
		untouched(t, f, bob)
	})
	t.Run("row replaced between reservation and settlement", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		alice := identity(f, okAlice)
		require.Nil(t, f.gw.admitSession(ctx, alice, id, src, true))
		_, res := f.gw.reserveSessionBudget(ctx, alice, id, src, 1)
		require.NotNil(t, res)
		bob := taken(t, f)
		require.NotEqual(t, bob.ID, res.rowID)
		require.NoError(t, f.gw.settleSessionUsage(ctx, res, id, src, alice, 1, 10), "settling the removed row changes no row")
		untouched(t, f, bob)
	})
	t.Run("generation activated between admission and settlement", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		alice := identity(f, okAlice)
		require.Nil(t, f.gw.admitSession(ctx, alice, id, src, true))
		_, res := f.gw.reserveSessionBudget(ctx, alice, id, src, 1)
		require.NotNil(t, res)
		f.holder.Swap(ownershipRegistry(false, ""))
		require.NoError(t, f.gw.settleSessionUsage(ctx, res, id, src, alice, 2, 10))
		row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
		require.NoError(t, err)
		assert.Equal(t, "p-alice", row.OwnerPrincipalID)
		assert.InDelta(t, 2.0, row.TotalCost, 1e-9)
		assert.Zero(t, row.ReservedCost)
		// The generation that no longer knows alice still refuses her session
		// to the shared key.
		require.Equal(t, http.StatusConflict, f.do(t, okShared, id).Code)
	})
	// The whole request: the row is replaced after admission and before the
	// reservation. No session cap is configured; the request is refused all
	// the same, before the provider, and recorded outside the session.
	t.Run("conflict detected before dispatch refuses the request", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		var bob *session.Session
		f.gw.classifier = &hookScanner{Facade: f.gw.classifier, once: func() {
			f.purgeSessions(t)
			require.Nil(t, f.gw.admitSession(ctx, identity(f, okBob), id, src, true))
			var err error
			bob, err = f.sess.GetByExternal(ctx, "tenant-a", "fin", id)
			require.NoError(t, err)
		}}
		rec := f.do(t, okAlice, id)
		require.NotNil(t, bob, "the row was replaced while the request was being decided")
		require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		require.Equal(t, CodeSessionOwnerConflict, providerErrorType(t, rec))
		require.Zero(t, f.calls.openai.Load(), "nothing was dispatched")
		require.Zero(t, f.calls.anthropic.Load())
		untouched(t, f, bob)
		last := lastGatewayEvidence(t, f.ev, "tenant-a")
		assertEnforcedDenial(t, last)
		assert.Equal(t, "p-alice", ownerOf(last), "the refusal names its own consumer")
		assert.True(t, strings.HasPrefix(last.SessionID, "sess_gw_"), "and sits under the request's own id, got %q", last.SessionID)
		_, found, err := f.ev.SessionOwner(ctx, "tenant-a", "fin", id)
		require.NoError(t, err)
		assert.False(t, found, "no record of alice is a member of bob's session")
	})
	// The row is replaced while the provider works: the answer is delivered
	// and recorded with its cost and its consumer, under the request's own
	// id, and the other consumer's session receives nothing.
	t.Run("conflict detected after dispatch keeps the record out of the session", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		var bob *session.Session
		estimate := f.gw.costEstimate
		f.gw.costEstimate = func(provider, model string, u Usage) CostResult {
			if bob == nil && f.calls.openai.Load() == 1 { // pricing the provider's answer
				bob = taken(t, f)
			}
			return estimate(provider, model, u)
		}
		rec := f.do(t, okAlice, id)
		require.NotNil(t, bob)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Equal(t, int64(1), f.calls.openai.Load())
		untouched(t, f, bob)
		last := lastGatewayEvidence(t, f.ev, "tenant-a")
		assert.Equal(t, "p-alice", ownerOf(last))
		assert.InDelta(t, sbActual, last.Execution.Cost, 1e-9, "the actual cost stays recorded")
		assert.Equal(t, "sess_"+last.CorrelationID, last.SessionID)
		require.True(t, f.ev.VerifyRecord(last))
		_, found, err := f.ev.SessionOwner(ctx, "tenant-a", "fin", id)
		require.NoError(t, err)
		assert.False(t, found, "no record of alice is a member of bob's session")
		assert.Equal(t, spend{allowed: 1, cost: sbActual}, f.consumed(t, "tenant-a", "fin", "")["p-alice"], "the use case's spend holds it")
		assert.Empty(t, f.consumed(t, "tenant-a", "fin", id))
	})
	// After the pre-dispatch check the request holds its row: retention
	// removes rows by age (a whole number of days), and the row was just
	// marked as in use, with or without a cost estimate. So a row cannot be
	// removed, and taken by another consumer, while its request is served.
	for name, estimate := range map[string]float64{"a reserved request holds its row": 1, "a request without an estimate holds its row": 0} {
		t.Run(name, func(t *testing.T) {
			f := newOwnershipFixture(t, true)
			alice := identity(f, okAlice)
			require.Nil(t, f.gw.admitSession(ctx, alice, id, src, true))
			before := time.Now().UTC() // any retention cutoff of a sweep during the request is earlier than this
			view, _ := f.gw.reserveSessionBudget(ctx, alice, id, src, estimate)
			require.True(t, view.ok)
			n, err := f.sess.PurgeOlderThanForAgent(ctx, "tenant-a", "fin", before)
			require.NoError(t, err)
			require.Zero(t, n, "the row in use is not older than any cutoff in the past")
			deny := f.gw.admitSession(ctx, identity(f, okBob), id, src, true)
			require.NotNil(t, deny)
			assert.Equal(t, CodeSessionOwnerConflict, deny.ErrorCode)
		})
	}
	// A delegated decision establishes no consumer. Its settlement can
	// arrive much later and without a reservation: it is applied to an
	// unknown-owner session only.
	t.Run("delayed delegated settlement", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		bob := taken(t, func() *ownershipFixture {
			require.Nil(t, f.gw.admitSession(ctx, identity(f, okShared), id, src, true))
			return f
		}())
		require.ErrorIs(t, f.gw.applySessionUsageOnce(ctx, "settlement-1", nil, id, src, "tenant-a", "fin", 3, 30), errSessionOwnerConflict)
		untouched(t, f, bob)
		require.NoError(t, f.gw.applySessionUsageOnce(ctx, "settlement-2", nil, "sess-delegated", src, "tenant-a", "fin", 3, 30))
		row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", "sess-delegated")
		require.NoError(t, err)
		assert.Empty(t, row.OwnerPrincipalID)
		assert.InDelta(t, 3.0, row.TotalCost, 1e-9)
	})
}

// hookScanner runs once, at the first request scan: after admission and
// before the session reservation.
type hookScanner struct {
	classifier.Facade
	once func()
}

func (h *hookScanner) Analyze(ctx context.Context, text string) (*classifier.Classification, error) {
	if h.once != nil {
		run := h.once
		h.once = nil
		run()
	}
	return h.Facade.Analyze(ctx, text)
}

// An installation without a principal mapping (#644 compatibility). What is
// the same: the shared key's sessions, their spend and their caps, and
// request-only activity. What changed: the session row exists as soon as
// the request is admitted, before anything is priced or decided.
func TestSessionOwnership_WithoutAMapping(t *testing.T) {
	f := newOwnershipFixture(t, false)
	ctx := context.Background()
	shared, ok := f.holder.Current().ResolveKey(okShared)
	require.True(t, ok)

	require.Nil(t, f.gw.admitSession(ctx, shared, "sess-early", orchSourceClientAsserted, false))
	row, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", "sess-early")
	require.NoError(t, err, "the row is established at admission")
	assert.Empty(t, row.OwnerPrincipalID)
	assert.Zero(t, row.TotalCost)

	for i := 1; i <= 2; i++ {
		require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-legacy").Code)
		row, err = f.sess.GetByExternal(ctx, "tenant-a", "fin", "sess-legacy")
		require.NoError(t, err)
		assert.Empty(t, row.OwnerPrincipalID)
		assert.InDelta(t, float64(i)*sbActual, row.TotalCost, 1e-9, "session spend accumulates as before")
		assert.Zero(t, row.ReservedCost)
	}
	require.Equal(t, http.StatusOK, f.do(t, okShared, "").Code)
	recs := f.records(t, "tenant-a")
	require.Len(t, recs, 3)
	for _, ev := range recs {
		assert.Nil(t, ev.Consumer, "no consumer block without a mapping")
		require.True(t, f.ev.VerifyRecord(&ev))
	}
	_, err = f.sess.GetByExternal(ctx, "tenant-a", "fin", recs[2].SessionID)
	assert.ErrorIs(t, err, session.ErrSessionNotFound, "request-only activity creates no session")
	assert.Equal(t, int64(3), f.calls.openai.Load())
}

// D69. When the ownership of a named session cannot be read and a principal
// could own it, the request is refused before dispatch with the retriable
// store_unavailable; a request that names no session needs no lookup; and an
// installation without principal credentials behaves as before.
func TestSessionOwnership_StoreUnavailable(t *testing.T) {
	t.Run("principal credential", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		require.NoError(t, f.sess.Close())
		rec := f.do(t, okAlice, "sess-down")
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, CodeStoreUnavailable, providerErrorType(t, rec))
		assert.Zero(t, f.calls.openai.Load())
		last := lastGatewayEvidence(t, f.ev, "tenant-a")
		assertEnforcedDenial(t, last)
		assert.Equal(t, "p-alice", ownerOf(last))
		assert.True(t, strings.HasPrefix(last.SessionID, "sess_gw_"))
	})
	t.Run("shared key while principals are configured", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		require.NoError(t, f.sess.Close())
		rec := f.do(t, okShared, "sess-down")
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, CodeStoreUnavailable, providerErrorType(t, rec))
		assert.Zero(t, f.calls.openai.Load(), "the session may belong to a principal: a conflict cannot be excluded")
	})
	t.Run("no session named: no ownership lookup", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		require.NoError(t, f.sess.Close())
		for _, key := range []string{okAlice, okShared} {
			require.Equal(t, http.StatusOK, f.do(t, key, "").Code)
		}
		assert.Equal(t, int64(2), f.calls.openai.Load())
	})
	t.Run("no principal credentials configured: unchanged behaviour", func(t *testing.T) {
		f := newOwnershipFixture(t, false)
		require.NoError(t, f.sess.Close())
		require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-down").Code)
		assert.Equal(t, int64(1), f.calls.openai.Load())
	})
	// One rule for every credential: without a row, the signed history is
	// what says whose the id is, also when no principal is configured now. A
	// history that cannot be read is not read as "no owner".
	t.Run("no principal credentials configured: unreadable history", func(t *testing.T) {
		f := newOwnershipFixture(t, false)
		require.NoError(t, f.ev.Close())
		rec := f.do(t, okShared, "sess-legacy")
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, CodeStoreUnavailable, providerErrorType(t, rec))
		assert.Zero(t, f.calls.openai.Load())
		_, err := f.sess.GetByExternal(context.Background(), "tenant-a", "fin", "sess-legacy")
		assert.ErrorIs(t, err, session.ErrSessionNotFound)
	})
	t.Run("evidence unreadable for a session without a row", func(t *testing.T) {
		f := newOwnershipFixture(t, true)
		require.NoError(t, f.ev.Close())
		rec := f.do(t, okAlice, "sess-new")
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, CodeStoreUnavailable, providerErrorType(t, rec))
		assert.Zero(t, f.calls.openai.Load())
		_, err := f.sess.GetByExternal(context.Background(), "tenant-a", "fin", "sess-new")
		assert.ErrorIs(t, err, session.ErrSessionNotFound, "no session was established on an unverified history")
	})
}

// A request without a session id is attributed to its consumer and nothing
// else: no session row, no lookup, a synthetic per-request id.
func TestConsumerAttribution_RequestWithoutSession(t *testing.T) {
	f := newOwnershipFixture(t, true)
	require.Equal(t, http.StatusOK, f.do(t, okAlice, "").Code)
	require.Equal(t, http.StatusOK, f.do(t, okShared, "").Code)
	recs := f.records(t, "tenant-a")
	require.Len(t, recs, 2)

	require.NotNil(t, recs[0].Consumer)
	assert.Equal(t, requestctx.Consumer{PrincipalID: "p-alice", PrincipalType: "human", Department: "finance", Team: "ap", CredentialRef: "fin-alice"}, *recs[0].Consumer)
	assert.True(t, strings.HasPrefix(recs[0].SessionID, "sess_gw_"))
	require.True(t, f.ev.VerifyRecord(&recs[0]))
	tampered := recs[0]
	c := *tampered.Consumer
	c.PrincipalID = "p-bob"
	tampered.Consumer = &c
	assert.False(t, f.ev.VerifyRecord(&tampered), "the consumer is inside the signature")

	// A shared-key record is written exactly as before the field existed.
	assert.Nil(t, recs[1].Consumer)
	raw, err := json.Marshal(&recs[1])
	require.NoError(t, err)
	assert.NotContains(t, string(raw), `"consumer"`)
	require.True(t, f.ev.VerifyRecord(&recs[1]))
	// Neither record carries key material.
	for _, ev := range recs {
		raw, err := json.Marshal(&ev)
		require.NoError(t, err)
		for _, secret := range []string{okAlice, okShared} {
			assert.NotContains(t, string(raw), secret)
		}
	}
	rows, err := f.sess.ListByTenant(context.Background(), "tenant-a", "", "")
	require.NoError(t, err)
	assert.Empty(t, rows)
}

// Acceptance: two humans and a service across two use cases, a shared key
// beside them, and another tenant. Each record names its own consumer and
// use case; the canonical consumer facts (the read #645 builds on) group
// them without merging the unknown consumer into anyone.
func TestConsumerAttribution_TwoHumansOneServiceTwoUseCases(t *testing.T) {
	f := newOwnershipFixture(t, true)
	ctx := context.Background()
	for _, r := range []struct{ key, sess string }{
		{okAlice, "s-alice"},
		{okAlice, "s-alice"},
		{okAliceLaptop, ""},
		{okBob, "s-bob"},
		{okBatch, ""},
		{okShared, ""},
		{okOpsAlice, "s-alice"},
		{okOpsShared, ""},
		{okExtCarol, ""},
	} {
		require.Equal(t, http.StatusOK, f.do(t, r.key, r.sess).Code)
	}
	// One refused request: bob tries alice's session.
	require.Equal(t, http.StatusConflict, f.do(t, okBob, "s-alice").Code)

	assert.Equal(t, map[string]spend{
		"":          {allowed: 1, cost: sbActual},
		"p-alice":   {allowed: 3, cost: 3 * sbActual},
		"p-bob":     {allowed: 1, refused: 1, cost: sbActual},
		"svc-batch": {allowed: 1, cost: sbActual},
	}, f.consumed(t, "tenant-a", "fin", ""))
	assert.Equal(t, map[string]spend{"": {allowed: 1, cost: sbActual}, "p-alice": {allowed: 1, cost: sbActual}}, f.consumed(t, "tenant-a", "ops", ""))
	assert.Equal(t, map[string]spend{"p-alice": {allowed: 2, cost: 2 * sbActual}}, f.consumed(t, "tenant-a", "fin", "s-alice"), "the refused request is not in the session")
	// Tenant isolation: tenant-b sees only carol.
	assert.Equal(t, map[string]spend{"p-carol": {allowed: 1, cost: sbActual}}, f.consumed(t, "tenant-b", "ext", ""))

	// A credential authenticates its own use case only: alice's fin key is
	// the fin use case whatever route it is presented on, and her session in
	// ops is a different session from the one in fin.
	finRow, err := f.sess.GetByExternal(ctx, "tenant-a", "fin", "s-alice")
	require.NoError(t, err)
	opsRow, err := f.sess.GetByExternal(ctx, "tenant-a", "ops", "s-alice")
	require.NoError(t, err)
	assert.NotEqual(t, finRow.ID, opsRow.ID)
}

// A department transfer and a credential change activate as new generations:
// later records carry the new attribution, earlier ones keep theirs, the
// principal keeps its session, and a credential the new generation does not
// bind stops authenticating instead of falling back to the shared key.
func TestConsumerAttribution_TransferAndRevocationAcrossGenerations(t *testing.T) {
	f := newOwnershipFixture(t, true)
	require.Equal(t, http.StatusOK, f.do(t, okAlice, "s-move").Code)

	f.holder.Swap(ownershipRegistry(true, "treasury"))
	require.Equal(t, http.StatusOK, f.do(t, okAliceLaptop, "s-move").Code, "the same principal continues its session after a transfer")
	recs := f.records(t, "tenant-a")
	require.Len(t, recs, 2)
	assert.Equal(t, "finance", recs[0].Consumer.Department, "the earlier record keeps the department it was written with")
	assert.Equal(t, "treasury", recs[1].Consumer.Department)
	assert.Equal(t, recs[0].Consumer.PrincipalID, recs[1].Consumer.PrincipalID)
	require.True(t, f.ev.VerifyRecord(&recs[0]))

	// The mapping is removed entirely: principal credentials are unknown keys.
	f.holder.Swap(ownershipRegistry(false, ""))
	callsBefore := f.calls.openai.Load()
	for _, sessionID := range []string{"", "s-move"} {
		rec := f.do(t, okAlice, sessionID)
		require.Equal(t, http.StatusUnauthorized, rec.Code, "a revoked credential is not served as the shared key")
	}
	assert.Equal(t, callsBefore, f.calls.openai.Load())
	// The shared key still cannot continue the principal's session.
	rec := f.do(t, okShared, "s-move")
	require.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, callsBefore, f.calls.openai.Load())
	require.Equal(t, http.StatusOK, f.do(t, okShared, "s-fresh").Code)
}

// Every record of one request carries the consumer captured when it
// authenticated: the failed provider attempt and the final record alike.
func TestConsumerAttribution_FailoverAttemptsCarryTheConsumer(t *testing.T) {
	primary, backup := newFailoverUpstream(t, http.StatusInternalServerError), newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, "global", "", "", primary, backup, "")
	reg := gw.registry.Current()
	const key = "talon-gw-failover-alice-0001"
	reg.credentials = []*ResolvedIdentity{consumerView(reg.identities[0], key, "failover-alice", "p-alice", requestctx.ConsumerHuman, "finance", "")}

	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://test/v1/proxy/openai/v1/chat/completions",
		strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	gw.ServeHTTP(w, req)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
	require.NotEmpty(t, attempts)
	require.NotNil(t, final)
	for _, ev := range append(attempts, final) {
		require.NotNil(t, ev.Consumer, ev.InvocationType)
		assert.Equal(t, "p-alice", ev.Consumer.PrincipalID, ev.InvocationType)
		assert.Equal(t, "failover-alice", ev.Consumer.CredentialRef)
		assert.True(t, store.VerifyRecord(ev))
	}
}

// The delegated (external runtime) path establishes no consumer: it may use
// an unknown-owner session and is refused on a principal's, with the same
// machine code and before any allow is returned to the runtime.
func TestSessionOwnership_DelegatedPathIsUnknownConsumer(t *testing.T) {
	gw, store := setupDelegatedGateway(t, "warn", nil)
	sessStore, err := session.NewStore(t.TempDir() + "/sess.db")
	require.NoError(t, err)
	t.Cleanup(func() { _ = sessStore.Close() })
	gw.SetSessionStore(sessStore)
	ctx := context.Background()
	_, err = sessStore.EstablishExternal(ctx, "acme", "sandboxed-agent", "sess-of-alice", session.SourceClientAsserted, "p-alice")
	require.NoError(t, err)
	body := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`

	req := delegatedReq(delegatedPrincipal(delegatedSubject), body)
	req.SessionID = "sess-of-alice"
	dec := gw.EvaluateDelegated(ctx, req)
	require.False(t, dec.Allowed)
	require.Equal(t, CodeSessionOwnerConflict, dec.Code, dec.Message)
	require.Equal(t, http.StatusConflict, dec.Status)
	require.Nil(t, dec.Body)
	require.NotContains(t, dec.Message, "p-alice")

	req.SessionID = "sess-of-sandbox"
	dec = gw.EvaluateDelegated(ctx, req)
	require.True(t, dec.Allowed, dec.Message)

	recs := listDelegated(t, store, "sandboxed-agent")
	require.Len(t, recs, 2)
	for _, ev := range recs {
		require.True(t, store.VerifyRecord(&ev))
		assert.Nil(t, ev.Consumer, "the delegated path stays explicitly unknown")
		if ev.PolicyDecision.Allowed {
			assert.Equal(t, "sess-of-sandbox", ev.SessionID)
		} else {
			assert.NotEqual(t, "sess-of-alice", ev.SessionID, "the refusal is not a member of the principal's session")
		}
	}
	row, err := sessStore.GetByExternal(ctx, "acme", "sandboxed-agent", "sess-of-sandbox")
	require.NoError(t, err)
	assert.Empty(t, row.OwnerPrincipalID)
}
