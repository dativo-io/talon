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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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

func newOwnershipFixture(t *testing.T, withPrincipals bool) *ownershipFixture {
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
	purge := func(t *testing.T) {
		t.Helper()
		n, err := f.sess.PurgeOlderThanForAgent(ctx, "tenant-a", "fin", time.Now().Add(time.Hour))
		require.NoError(t, err)
		require.Positive(t, n)
	}

	require.Equal(t, http.StatusOK, f.do(t, okAlice, "sess-alice").Code)
	require.Equal(t, http.StatusOK, f.do(t, okAlice, "sess-alice").Code)
	require.Equal(t, http.StatusOK, f.do(t, okShared, "sess-legacy").Code)
	purge(t)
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

	// The typed consumer facts agree: the refused requests are request-level
	// denials of their own consumers, never session members.
	day := time.Now().UTC().Truncate(24 * time.Hour)
	groups, err := f.ev.ConsumerActivity(ctx, evidence.ConsumerActivityScope{TenantID: "tenant-a", AgentID: "fin", From: day, To: day.Add(24 * time.Hour)})
	require.NoError(t, err)
	type key struct{ principal, outcome string }
	got := map[key][2]int{}
	for _, g := range groups {
		got[key{g.PrincipalID, g.Outcome}] = [2]int{g.Records, g.SessionRecords}
	}
	assert.Equal(t, map[key][2]int{
		{"p-alice", "allowed"}:  {3, 3},
		{"p-alice", "denied"}:   {1, 0},
		{"", "allowed"}:         {2, 2},
		{"", "denied"}:          {1, 0},
		{"p-bob", "denied"}:     {1, 0},
		{"svc-batch", "denied"}: {1, 0},
	}, got)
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
	// Without any principal credential, admission is not a new dependency
	// and not a new write: it establishes no row (the budget path creates
	// it, as before) and reads no evidence, also with evidence unreadable.
	t.Run("no principal credentials configured: admission establishes nothing", func(t *testing.T) {
		f := newOwnershipFixture(t, false)
		agent, ok := f.holder.Current().ResolveKey(okShared)
		require.True(t, ok)
		require.NoError(t, f.ev.Close())
		require.Nil(t, f.gw.admitSession(context.Background(), agent, "sess-legacy", orchSourceClientAsserted, false))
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

	day := time.Now().UTC().Truncate(24 * time.Hour)
	scope := evidence.ConsumerActivityScope{TenantID: "tenant-a", From: day, To: day.Add(24 * time.Hour)}
	groups, err := f.ev.ConsumerActivity(ctx, scope)
	require.NoError(t, err)
	type row struct {
		agent, principal, kind, dept, outcome string
		records, session                      int
		cost                                  float64
	}
	var got []row
	for _, g := range groups {
		assert.Equal(t, evidence.ConsumerActivityRequest, g.Kind)
		assert.Equal(t, "USD", g.Currency)
		got = append(got, row{g.AgentID, g.PrincipalID, g.PrincipalType, g.Department, g.Outcome, g.Records, g.SessionRecords, g.Cost})
	}
	assert.Equal(t, []row{
		{"fin", "", "", "", "allowed", 1, 0, sbActual},
		{"fin", "p-alice", "human", "finance", "allowed", 3, 2, 3 * sbActual},
		{"fin", "p-bob", "human", "sales", "allowed", 1, 1, sbActual},
		{"fin", "p-bob", "human", "sales", "denied", 1, 0, 0},
		{"fin", "svc-batch", "service", "", "allowed", 1, 0, sbActual},
		{"ops", "", "", "", "allowed", 1, 0, sbActual},
		{"ops", "p-alice", "human", "finance", "allowed", 1, 1, sbActual},
	}, got)

	// Tenant isolation: tenant-b sees only carol; a use-case scope only its own.
	other, err := f.ev.ConsumerActivity(ctx, evidence.ConsumerActivityScope{TenantID: "tenant-b", From: day, To: day.Add(24 * time.Hour)})
	require.NoError(t, err)
	require.Len(t, other, 1)
	assert.Equal(t, "p-carol", other[0].PrincipalID)
	onlyOps, err := f.ev.ConsumerActivity(ctx, evidence.ConsumerActivityScope{TenantID: "tenant-a", AgentID: "ops", From: day, To: day.Add(24 * time.Hour)})
	require.NoError(t, err)
	require.Len(t, onlyOps, 2)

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
