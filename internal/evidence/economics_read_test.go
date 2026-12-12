package evidence

import (
	"context"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/requestctx"
)

// econRecord is one stored fixture record of the economics reads.
type econRecord struct {
	id, tenant, agent, kind, session, corr, team string
	at                                           time.Time
	consumer                                     *requestctx.Consumer
	denied                                       bool
	cost                                         float64
	currency, basis                              string
	lifecycle                                    *ActionLifecycle
	rates                                        *PricingRates
}

func storeEconRecords(t *testing.T, store *Store, recs ...econRecord) {
	t.Helper()
	for i := range recs {
		r := &recs[i]
		corr := r.corr
		if corr == "" {
			corr = "corr_" + r.id
		}
		cur := r.currency
		if cur == "" {
			cur = "USD"
		}
		if cur == "none" {
			cur = ""
		}
		ev := &Evidence{
			ID: r.id, CorrelationID: corr, TenantID: r.tenant, AgentID: r.agent, InvocationType: r.kind, Team: r.team,
			SessionID: r.session, Timestamp: r.at, Consumer: r.consumer, ActionLifecycle: r.lifecycle,
			PolicyDecision: PolicyDecision{Allowed: !r.denied, Action: "allow"},
			Execution:      Execution{Cost: r.cost, Currency: cur, PricingBasis: r.basis, ModelUsed: "m", PricingRates: r.rates},
		}
		if r.session == "synthetic" {
			ev.SessionID = "sess_" + corr
		}
		require.NoError(t, store.Store(context.Background(), ev))
	}
}

func readEconomics(t *testing.T, store *Store, read func(r *EconomicsRead)) {
	t.Helper()
	require.NoError(t, store.ReadEconomics(context.Background(), func(r *EconomicsRead) error {
		read(r)
		return nil
	}))
}

func groupTotals(groups []EconomicsGroup) (records int, cost float64) {
	for i := range groups {
		records += groups[i].Records
		cost += groups[i].Cost
	}
	return records, cost
}

// TestEconomicsGroups_KeysPartitionTheRecords (#645): every key is a
// partition of the same records. Whatever keys a read asks for, its groups
// add up to the unkeyed read and to CostTotal of the scope, for one use
// case, one tenant and the installation.
func TestEconomicsGroups_KeysPartitionTheRecords(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day1 := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	day2 := day1.Add(24 * time.Hour)
	alice := consumerOf("p-alice", "human", "finance", "ap")
	storeEconRecords(t, store,
		econRecord{id: "r1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", team: "platform", at: day1.Add(9 * time.Hour), consumer: alice, cost: 1.5},
		econRecord{id: "r2", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", team: "platform", at: day1.Add(10*time.Hour + 30*time.Minute), consumer: alice, cost: 0.5},
		econRecord{id: "r3", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", team: "platform", at: day1.Add(10 * time.Hour), denied: true},
		econRecord{id: "r4", tenant: "acme", agent: "uc", kind: "gateway_failover_attempt", session: "s1", team: "platform", at: day1.Add(12 * time.Hour), consumer: alice, cost: 0.1},
		// An MCP record names a session id it was never admitted to; a
		// governed action was verified against s1.
		econRecord{id: "m1", tenant: "acme", agent: "uc", kind: "mcp", session: "s1", team: "platform", at: day1.Add(13 * time.Hour), cost: 0.2},
		econRecord{
			id: "x1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, session: "s1", team: "platform", at: day1.Add(14 * time.Hour), consumer: alice, cost: 0.3,
			lifecycle: &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1, SessionAssociation: SessionAssociationValidated},
		},
		econRecord{
			id: "d1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", team: "platform", at: day2.Add(9 * time.Hour), consumer: alice, cost: 4,
			rates: &PricingRates{InputPer1M: 2.5, OutputPer1M: 10, CacheReadPer1M: 1.25},
		},
		econRecord{id: "d2", tenant: "acme", agent: "uc-2", kind: "gateway", session: "synthetic", at: day2.Add(9 * time.Hour), cost: 5, currency: "EUR"},
		econRecord{id: "d3", tenant: "globex", agent: "uc", kind: "gateway", session: "s1", team: "sales", at: day2.Add(9 * time.Hour), cost: 6},
		// Not spend and without a cost: in no read.
		econRecord{id: "n1", tenant: InstallationTenantID, agent: "talon-serve", kind: "config_reload", at: day1.Add(18 * time.Hour)},
		// Exactly at the end of the window: excluded.
		econRecord{id: "e1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day2.Add(24 * time.Hour), cost: 100},
	)
	from, to := day1, day2.Add(24*time.Hour)
	scopes := map[string]EconomicsScope{
		"use case":     {TenantID: "acme", AgentID: "uc", From: from, To: to},
		"tenant":       {TenantID: "acme", From: from, To: to},
		"installation": {From: from, To: to},
	}
	wantRecords := map[string]int{"use case": 7, "tenant": 8, "installation": 9}
	keySets := map[string]EconomicsKeys{
		"none":             {},
		"use case":         {UseCase: true},
		"day":              {Bucket: 24 * time.Hour},
		"hour":             {Bucket: time.Hour},
		"consumer":         {Consumer: true},
		"application team": {ApplicationTeam: true},
		"session group":    {SessionGroup: true},
		"consumer type":    {ConsumerType: true},
		"department":       {ConsumerType: true, ConsumerDepartment: true},
		"consumer team":    {ConsumerType: true, ConsumerTeam: true},
		"rates":            {Rates: true},
		"all":              {UseCase: true, Bucket: time.Hour, Consumer: true, ApplicationTeam: true, SessionGroup: true, Rates: true},
	}
	readEconomics(t, store, func(r *EconomicsRead) {
		for scopeName, scope := range scopes {
			total, err := store.CostTotal(ctx, scope.TenantID, scope.AgentID, scope.From, scope.To)
			require.NoError(t, err)
			for keyName, keys := range keySets {
				groups, err := r.Groups(ctx, scope, keys)
				require.NoError(t, err, "%s by %s", scopeName, keyName)
				records, cost := groupTotals(groups)
				assert.Equal(t, wantRecords[scopeName], records, "%s by %s", scopeName, keyName)
				assert.InDelta(t, total, cost, 1e-9, "%s by %s", scopeName, keyName)
			}
		}

		// One use case, no key: the receipt's own groups.
		uc := scopes["use case"]
		plain, err := r.Groups(ctx, uc, EconomicsKeys{})
		require.NoError(t, err)
		receipt, err := store.CostReceiptGroups(ctx, ReceiptScope{TenantID: uc.TenantID, AgentID: uc.AgentID, From: uc.From, To: uc.To})
		require.NoError(t, err)
		require.Len(t, plain, len(receipt))
		for i := range plain {
			assert.Equal(t, receipt[i], plain[i].ReceiptGroup)
			assert.Equal(t, EconomicsGroup{ReceiptGroup: receipt[i]}, plain[i], "a key that is off has its zero value")
		}

		// Each key carries the recorded value.
		sum := func(scope EconomicsScope, keys EconomicsKeys, key func(*EconomicsGroup) string) map[string]float64 {
			groups, err := r.Groups(ctx, scope, keys)
			require.NoError(t, err)
			out := map[string]float64{}
			for i := range groups {
				out[key(&groups[i])] = math.Round((out[key(&groups[i])]+groups[i].Cost)*1e6) / 1e6
			}
			return out
		}
		all := scopes["installation"]
		assert.Equal(t, map[string]float64{"acme/uc": 6.6, "acme/uc-2": 5, "globex/uc": 6},
			sum(all, EconomicsKeys{UseCase: true}, func(g *EconomicsGroup) string { return g.TenantID + "/" + g.AgentID }))
		assert.Equal(t, map[string]float64{"2026-12-09": 2.6, "2026-12-10": 15},
			sum(all, EconomicsKeys{Bucket: 24 * time.Hour}, func(g *EconomicsGroup) string { return g.Bucket.Format("2006-01-02") }))
		assert.Equal(t, map[string]float64{"09:00": 1.5, "10:00": 0.5, "12:00": 0.1, "13:00": 0.2, "14:00": 0.3},
			sum(EconomicsScope{TenantID: "acme", AgentID: "uc", From: day1, To: day2}, EconomicsKeys{Bucket: time.Hour}, func(g *EconomicsGroup) string { return g.Bucket.Format("15:04") }))
		assert.Equal(t, map[string]float64{"platform": 6.6, "": 5, "sales": 6},
			sum(all, EconomicsKeys{ApplicationTeam: true}, func(g *EconomicsGroup) string { return g.ApplicationTeam }))
		assert.Equal(t, map[string]float64{"p-alice/finance": 6.4, "/": 11.2},
			sum(all, EconomicsKeys{Consumer: true}, func(g *EconomicsGroup) string { return g.Consumer.PrincipalID + "/" + g.Consumer.Department }))
		assert.Equal(t, map[string]float64{"human": 6.4, "": 11.2},
			sum(all, EconomicsKeys{ConsumerType: true}, func(g *EconomicsGroup) string {
				assert.Empty(t, g.Consumer.PrincipalID, "a type read names no principal")
				return g.Consumer.PrincipalType
			}))
		// Rates are read as recorded; a record without them has none, not zero prices.
		rated, err := r.Groups(ctx, uc, EconomicsKeys{Rates: true})
		require.NoError(t, err)
		for i := range rated {
			if rated[i].Rates == economics.RatesNonZero {
				assert.Equal(t, PricingRates{InputPer1M: 2.5, OutputPer1M: 10, CacheReadPer1M: 1.25}, rated[i].AppliedRates)
				assert.InDelta(t, 4, rated[i].Cost, 1e-9)
			} else {
				assert.Zero(t, rated[i].AppliedRates)
			}
		}
		// The MCP record that names s1 is correlation, not membership; the
		// request-only records are neither.
		assert.Equal(t, map[string]float64{string(SessionIdentified): 5.9, string(SessionExternalCorrelation): 0.2, string(SessionRequestOnly): 0.5},
			sum(uc, EconomicsKeys{SessionGroup: true}, func(g *EconomicsGroup) string { return string(g.Session) }))

		_, err = r.Groups(ctx, EconomicsScope{AgentID: "uc", From: from, To: to}, EconomicsKeys{})
		assert.Error(t, err, "a use case without its tenant")
		_, err = r.Groups(ctx, EconomicsScope{TenantID: "acme", From: to, To: from}, EconomicsKeys{})
		assert.Error(t, err, "an empty window")
		_, err = r.Groups(ctx, uc, EconomicsKeys{Bucket: time.Minute})
		assert.Error(t, err, "an unsupported bucket")
	})
}

// A tenant-wide or installation-wide read is bounded by its window on the
// timestamp index, never a scan of the table or of the tenant's history.
func TestEconomicsGroups_WindowBoundsTheScan(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	from, to := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	keys := groupKeys{consumerPrincipal: true, consumerType: true, consumerDepartment: true, consumerTeam: true, useCase: true, bucketSecs: 3600, applicationTeam: true, sessionGroup: true, rates: true}
	for _, tenant := range []string{"", "default"} {
		query, args := groupedCostQuery(tenant, "", from, to, "", keys, MaxEconomicsGroups)
		lines, err := store.ExplainQueryPlan(ctx, query, args...)
		require.NoError(t, err)
		plan := strings.Join(lines, " | ")
		assert.Contains(t, plan, "idx_evidence_timestamp", "tenant %q: %s", tenant, plan)
		assert.NotRegexp(t, `SCAN evidence($| )`, plan, plan)
	}
}

// TestActiveConsumers (#645, D56–D65): a person is one stable principal of a
// tenant, whatever credential, use case or session the activity came
// through, and only their own governed requests make them active.
func TestActiveConsumers(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day1 := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	day2, day3 := day1.Add(24*time.Hour), day1.Add(48*time.Hour)
	alice := consumerOf("p-alice", "human", "finance", "ap")
	aliceOtherKey := consumerOf("p-alice", "human", "finance", "ap")
	aliceOtherKey.CredentialRef = "cred-rotated"
	aliceMoved := consumerOf("p-alice", "human", "treasury", "")
	bob := consumerOf("p-bob", "human", "finance", "ar")
	batch := consumerOf("svc-batch", "service", "", "")
	carol := consumerOf("p-carol", "human", "", "")
	storeEconRecords(t, store,
		// Alice: two credentials, two use cases, two sessions, one of them denied. One person.
		econRecord{id: "a1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", team: "platform", at: day1.Add(9 * time.Hour), consumer: alice, cost: 1},
		econRecord{id: "a2", tenant: "acme", agent: "uc-2", kind: "gateway", session: "s2", team: "ops", at: day1.Add(10 * time.Hour), consumer: aliceOtherKey, cost: 1},
		econRecord{id: "a3", tenant: "acme", agent: "uc", kind: "proxy_tool_blocked", session: "synthetic", team: "platform", at: day1.Add(11 * time.Hour), consumer: alice, denied: true},
		// Bob only ever gets denied: still observed activity.
		econRecord{id: "b1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", team: "platform", at: day1.Add(12 * time.Hour), consumer: bob, denied: true},
		econRecord{id: "s1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", team: "platform", at: day1.Add(13 * time.Hour), consumer: batch, cost: 1},
		econRecord{id: "u1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", team: "platform", at: day1.Add(14 * time.Hour), cost: 1}, // shared key
		// Day 2: nothing here is Alice's or Bob's own request. A settlement
		// record, a provider sub-attempt and an approval decision carry the
		// originating consumer; a reviewer deciding does not make Bob active.
		econRecord{id: "t1", tenant: "acme", agent: "uc", kind: InvocationTypeSettlement, corr: "corr_a1", team: "platform", at: day2.Add(time.Hour), consumer: alice, cost: 0.5},
		econRecord{id: "t2", tenant: "acme", agent: "uc", kind: "gateway_failover_attempt", team: "platform", at: day2.Add(2 * time.Hour), consumer: alice, cost: 0.1},
		econRecord{
			id: "t3", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, team: "platform", at: day2.Add(3 * time.Hour), consumer: bob,
			lifecycle: &ActionLifecycle{Event: ActionEventApprovalDecided, Sequence: 3},
		},
		// Day 3: Bob establishes a governed action (his request, denied by
		// policy); Alice was transferred; Carol is another tenant's person
		// and that tenant has its own p-alice.
		econRecord{
			id: "c1", tenant: "acme", agent: "uc", kind: InvocationTypeActionLifecycle, team: "platform", at: day3.Add(time.Hour), consumer: bob, denied: true,
			lifecycle: &ActionLifecycle{Event: ActionEventOperationEstablished, Sequence: 1},
		},
		econRecord{id: "c2", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", team: "platform", at: day3.Add(2 * time.Hour), consumer: aliceMoved, cost: 1},
		econRecord{id: "c3", tenant: "globex", agent: "uc", kind: "gateway", session: "synthetic", at: day3.Add(3 * time.Hour), consumer: carol, cost: 1},
		econRecord{id: "c4", tenant: "globex", agent: "uc", kind: "gateway", session: "synthetic", at: day3.Add(4 * time.Hour), consumer: consumerOf("p-alice", "human", "", ""), cost: 1},
	)
	end := day3.Add(24 * time.Hour)
	readEconomics(t, store, func(r *EconomicsRead) {
		windows := []TimeWindow{{day1, day2}, {day2, day3}, {day3, end}, {day1, end}}
		got, err := r.ActiveConsumers(ctx, "acme", "", windows...)
		require.NoError(t, err)
		// Requests are the governed requests the count of people is made
		// from; u1, through a shared key, is the one that identifies nobody.
		assert.Equal(t, []ActiveConsumers{
			{Humans: 2, Services: 1, Requests: 6, Unidentified: 1}, {}, {Humans: 2, Requests: 2}, {Humans: 2, Services: 1, Requests: 8, Unidentified: 1},
		}, got, "day 1 Alice and Bob; day 2 nobody's own request; day 3 both again; the days do not add up to the window")

		got, err = r.ActiveConsumers(ctx, "acme", "uc-2", TimeWindow{day1, end})
		require.NoError(t, err)
		assert.Equal(t, []ActiveConsumers{{Humans: 1, Requests: 1}}, got)

		// Principal ids are tenant-scoped: over every tenant the two
		// p-alice entries are two (tenant, principal) pairs.
		got, err = r.ActiveConsumers(ctx, "", "", TimeWindow{day1, end})
		require.NoError(t, err)
		assert.Equal(t, []ActiveConsumers{{Humans: 4, Services: 1, Requests: 10, Unidentified: 1}}, got)

		acme := EconomicsScope{TenantID: "acme", From: day1, To: end}
		by := func(key ConsumerActivityKey) map[string]ActiveConsumers {
			out, err := r.ActiveConsumersBy(ctx, acme, key)
			require.NoError(t, err)
			return out
		}
		// The transferred person is in both departments: 2 + 1 is not 2 people.
		// Each count comes with the governed requests it was measured over;
		// the shared-key request is in the keys it was recorded under.
		assert.Equal(t, map[string]ActiveConsumers{
			"finance": {Humans: 2, Requests: 5}, "treasury": {Humans: 1, Requests: 1}, "": {Services: 1, Requests: 2, Unidentified: 1},
		}, by(ActivityByDepartment))
		assert.Equal(t, map[string]ActiveConsumers{
			"ap": {Humans: 1, Requests: 3}, "ar": {Humans: 1, Requests: 2}, "": {Humans: 1, Services: 1, Requests: 3, Unidentified: 1},
		}, by(ActivityByTeam))
		assert.Equal(t, map[string]ActiveConsumers{
			UseCaseActivityKey("acme", "uc"): {Humans: 2, Services: 1, Requests: 7, Unidentified: 1}, UseCaseActivityKey("acme", "uc-2"): {Humans: 1, Requests: 1},
		}, by(ActivityByUseCase))
		assert.Equal(t, map[string]ActiveConsumers{
			"platform": {Humans: 2, Services: 1, Requests: 7, Unidentified: 1}, "ops": {Humans: 1, Requests: 1},
		}, by(ActivityByApplicationTeam))

		days, err := r.ActiveConsumersByBucket(ctx, acme, 24*time.Hour)
		require.NoError(t, err)
		assert.Equal(t, map[time.Time]ActiveConsumers{
			day1: {Humans: 2, Services: 1, Requests: 6, Unidentified: 1}, day3: {Humans: 2, Requests: 2},
		}, days, "a day without a governed request is absent")
		assert.False(t, days[day1].Unmeasured(), "one unknown consumer beside identified ones: a count, and a floor")
		assert.True(t, ActiveConsumers{Requests: 2, Unidentified: 2}.Unmeasured(), "requests, and nobody identified: no count")
		assert.False(t, ActiveConsumers{}.Unmeasured(), "no request: a measured zero")

		_, err = r.ActiveConsumers(ctx, "", "uc", TimeWindow{day1, end})
		assert.Error(t, err, "a use case without its tenant")
		_, err = r.ActiveConsumersBy(ctx, acme, "principal")
		assert.Error(t, err, "an unknown key")
		none, err := r.ActiveConsumers(ctx, "acme", "")
		require.NoError(t, err)
		assert.Empty(t, none)
	})
}

// TestIdentifiedSessions (#645, D43–D54, D63, D68): a session is an
// identifier records were admitted to. A request-only id and an external
// correlation are not sessions, the same id under another use case is
// another session, and an identifier with two owners is neither counted
// nor divided.
func TestIdentifiedSessions(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	alice, bob := consumerOf("p-alice", "human", "", ""), consumerOf("p-bob", "human", "", "")
	storeEconRecords(t, store,
		econRecord{id: "r1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day.Add(time.Hour), consumer: alice, cost: 1},
		econRecord{id: "r2", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day.Add(2 * time.Hour), consumer: alice, cost: 1},
		econRecord{id: "r3", tenant: "acme", agent: "uc", kind: "gateway", session: "s2", at: day.Add(3 * time.Hour), cost: 1}, // unknown owner: one owner state
		econRecord{id: "r4", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day.Add(4 * time.Hour), consumer: alice, cost: 1},
		econRecord{id: "r5", tenant: "acme", agent: "uc", kind: "mcp", session: "s9", at: day.Add(5 * time.Hour), cost: 1},
		econRecord{id: "r6", tenant: "acme", agent: "uc-2", kind: "gateway", session: "s1", at: day.Add(6 * time.Hour), consumer: bob, cost: 1},
		econRecord{id: "r7", tenant: "globex", agent: "uc", kind: "gateway", session: "s1", at: day.Add(7 * time.Hour), cost: 1},
	)
	end := day.Add(24 * time.Hour)
	readEconomics(t, store, func(r *EconomicsRead) {
		count := func(scope EconomicsScope) IdentifiedSessions {
			out, err := r.IdentifiedSessions(ctx, scope)
			require.NoError(t, err)
			return out
		}
		assert.Equal(t, IdentifiedSessions{Sessions: 2}, count(EconomicsScope{TenantID: "acme", AgentID: "uc", From: day, To: end}))
		assert.Equal(t, IdentifiedSessions{Sessions: 3}, count(EconomicsScope{TenantID: "acme", From: day, To: end}))
		assert.Equal(t, IdentifiedSessions{Sessions: 4}, count(EconomicsScope{From: day, To: end}))
		assert.Equal(t, IdentifiedSessions{}, count(EconomicsScope{TenantID: "acme", AgentID: "uc", From: day.Add(4 * time.Hour), To: end}),
			"only request-only and correlation records are left in the window")
	})

	// Records of one identifier that name two owners cannot be written by a
	// current gateway (admission refuses the second). Where history holds
	// them, the identifier is not a session and not two.
	storeEconRecords(t, store,
		econRecord{id: "h1", tenant: "acme", agent: "uc", kind: "gateway", session: "s3", at: day.Add(8 * time.Hour), consumer: alice, cost: 2},
		econRecord{id: "h2", tenant: "acme", agent: "uc", kind: "gateway", session: "s3", at: day.Add(9 * time.Hour), consumer: bob, cost: 3, currency: "EUR"},
		econRecord{id: "h3", tenant: "acme", agent: "uc", kind: "gateway", session: "s3", at: day.Add(10 * time.Hour), consumer: bob, cost: 0.5, currency: "none"},
	)
	readEconomics(t, store, func(r *EconomicsRead) {
		out, err := r.IdentifiedSessions(ctx, EconomicsScope{TenantID: "acme", AgentID: "uc", From: day, To: end})
		require.NoError(t, err)
		assert.Equal(t, IdentifiedSessions{Sessions: 2, Ambiguous: 1, AmbiguousAmounts: map[string]CurrencyAmount{"USD": {1, 2}, "EUR": {1, 3}, "": {1, 0.5}}}, out)
	})
}

// TestPeriodSessions (#645): the sessions IdentifiedSessions counts, each
// with its figures of the window only, its owner as the records name it, and
// whether it began before the window.
func TestPeriodSessions(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	alice, bob := consumerOf("p-alice", "human", "", ""), consumerOf("p-bob", "service", "", "")
	storeEconRecords(t, store,
		// s1: began the day before; in the window two requests, one denied, in two currencies.
		econRecord{id: "a0", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day.Add(-time.Hour), consumer: alice, cost: 9},
		econRecord{id: "a1", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day.Add(time.Hour), consumer: alice, cost: 1},
		econRecord{id: "a2", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day.Add(2 * time.Hour), consumer: alice, denied: true},
		econRecord{id: "a3", tenant: "acme", agent: "uc", kind: "gateway", session: "s1", at: day.Add(3 * time.Hour), consumer: alice, cost: 2, currency: "EUR"},
		// s2: unknown owner, most recent.
		econRecord{id: "b1", tenant: "acme", agent: "uc", kind: "gateway", session: "s2", at: day.Add(5 * time.Hour), cost: 0.5},
		// The same id under another use case is another session, owned by a service.
		econRecord{id: "c1", tenant: "acme", agent: "uc-2", kind: "gateway", session: "s1", at: day.Add(4 * time.Hour), consumer: bob, cost: 4},
		// Not sessions: a request-only id, a correlation on an MCP record, two owners under one id.
		econRecord{id: "n1", tenant: "acme", agent: "uc", kind: "gateway", session: "synthetic", at: day.Add(6 * time.Hour), cost: 1},
		econRecord{id: "n2", tenant: "acme", agent: "uc", kind: "mcp", session: "s9", at: day.Add(6 * time.Hour), cost: 1},
		econRecord{id: "n3", tenant: "acme", agent: "uc", kind: "gateway", session: "s3", at: day.Add(7 * time.Hour), consumer: alice, cost: 1},
		econRecord{id: "n4", tenant: "acme", agent: "uc", kind: "gateway", session: "s3", at: day.Add(8 * time.Hour), consumer: bob, cost: 1},
		// Another tenant.
		econRecord{id: "g1", tenant: "globex", agent: "uc", kind: "gateway", session: "s1", at: day.Add(9 * time.Hour), cost: 7},
	)
	end := day.Add(24 * time.Hour)
	readEconomics(t, store, func(r *EconomicsRead) {
		got, total, err := r.PeriodSessions(ctx, EconomicsScope{TenantID: "acme", From: day, To: end}, 10)
		require.NoError(t, err)
		counted, err := r.IdentifiedSessions(ctx, EconomicsScope{TenantID: "acme", From: day, To: end})
		require.NoError(t, err)
		assert.Equal(t, counted.Sessions, total, "the list is the sessions the count counts")
		require.Len(t, got, 3)
		assert.Equal(t, PeriodSession{
			TenantID: "acme", AgentID: "uc", SessionID: "s2", Records: 1, Requests: 1,
			Amounts: map[string]CurrencyAmount{"USD": {1, 0.5}}, FirstSeen: day.Add(5 * time.Hour), LastSeen: day.Add(5 * time.Hour),
		}, got[0], "most recently active first; no consumer block is the unknown owner")
		assert.Equal(t, PeriodSession{
			TenantID: "acme", AgentID: "uc-2", SessionID: "s1", OwnerPrincipalID: "p-bob", OwnerType: "service", Records: 1, Requests: 1,
			Amounts: map[string]CurrencyAmount{"USD": {1, 4}}, FirstSeen: day.Add(4 * time.Hour), LastSeen: day.Add(4 * time.Hour),
		}, got[1])
		assert.Equal(t, PeriodSession{
			TenantID: "acme", AgentID: "uc", SessionID: "s1", OwnerPrincipalID: "p-alice", OwnerType: "human", Records: 3, Requests: 3, Denied: 1,
			Amounts:   map[string]CurrencyAmount{"USD": {2, 1}, "EUR": {1, 2}},
			FirstSeen: day.Add(time.Hour), LastSeen: day.Add(3 * time.Hour), BeganEarlier: true,
		}, got[2], "figures of the window only; the record of the day before marks it")

		// A bound cuts the list, not the count.
		got, total, err = r.PeriodSessions(ctx, EconomicsScope{TenantID: "acme", From: day, To: end}, 1)
		require.NoError(t, err)
		assert.Equal(t, 3, total)
		require.Len(t, got, 1)
		assert.Equal(t, "s2", got[0].SessionID)

		// One use case; every tenant (the same id in two tenants is two sessions).
		got, _, err = r.PeriodSessions(ctx, EconomicsScope{TenantID: "acme", AgentID: "uc-2", From: day, To: end}, 10)
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.False(t, got[0].BeganEarlier, "the earlier record belongs to the session of another use case")
		_, total, err = r.PeriodSessions(ctx, EconomicsScope{From: day, To: end}, 10)
		require.NoError(t, err)
		assert.Equal(t, 4, total)

		_, _, err = r.PeriodSessions(ctx, EconomicsScope{TenantID: "acme", From: day, To: end}, MaxPeriodSessions+1)
		require.Error(t, err)
	})
}

// TestSettlementBoundary (#645): amounts stay in the window of the record
// that carries them, and the read says how many records that separates
// from their request at each end of the window.
func TestSettlementBoundary(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	day := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	before := day.Add(-time.Hour)
	storeEconRecords(t, store,
		// Decided before the window, settled inside it: carried in.
		econRecord{id: "d1", tenant: "acme", agent: "uc", kind: "gateway", corr: "c1", at: before, basis: economics.BasisAwaitingSettlement},
		econRecord{id: "s1", tenant: "acme", agent: "uc", kind: InvocationTypeSettlement, corr: "c1", at: day.Add(time.Hour), cost: 2},
		// Decided and settled inside it: neither.
		econRecord{id: "d2", tenant: "acme", agent: "uc", kind: "gateway", corr: "c2", at: day.Add(2 * time.Hour), basis: economics.BasisAwaitingSettlement},
		econRecord{id: "s2", tenant: "acme", agent: "uc", kind: InvocationTypeSettlement, corr: "c2", at: day.Add(3 * time.Hour), cost: 1},
		// Decided inside it, not settled before its end: pending.
		econRecord{id: "d3", tenant: "acme", agent: "uc", kind: "gateway", corr: "c3", at: day.Add(4 * time.Hour), basis: economics.BasisAwaitingSettlement},
		econRecord{id: "d4", tenant: "acme", agent: "uc", kind: "gateway", corr: "c4", at: day.Add(5 * time.Hour), basis: economics.BasisAwaitingSettlement},
		econRecord{id: "s4", tenant: "acme", agent: "uc", kind: InvocationTypeSettlement, corr: "c4", at: day.Add(25 * time.Hour), cost: 1},
		// Another use case and another tenant, which reuses a correlation id.
		econRecord{id: "o1", tenant: "acme", agent: "uc-2", kind: "gateway", corr: "c5", at: before, basis: economics.BasisAwaitingSettlement},
		econRecord{id: "o2", tenant: "acme", agent: "uc-2", kind: InvocationTypeSettlement, corr: "c5", at: day.Add(time.Hour), cost: 4, currency: "EUR"},
		econRecord{id: "g1", tenant: "globex", agent: "uc", kind: InvocationTypeSettlement, corr: "c1", at: day.Add(time.Hour), cost: 8},
		// Another application of the same tenant settles under the correlation
		// id of uc's pending d3: it resolves nothing of uc's.
		econRecord{id: "x3", tenant: "acme", agent: "uc-3", kind: "gateway", corr: "c3", at: day.Add(4 * time.Hour), basis: economics.BasisAwaitingSettlement},
		econRecord{id: "y3", tenant: "acme", agent: "uc-3", kind: InvocationTypeSettlement, corr: "c3", at: day.Add(5 * time.Hour), cost: 16},
		// uc-3 settles inside the window a request it decided inside it, under
		// the correlation id of an earlier record of uc: not carried in.
		econRecord{id: "e6", tenant: "acme", agent: "uc", kind: "gateway", corr: "c6", at: before},
		econRecord{id: "x6", tenant: "acme", agent: "uc-3", kind: "gateway", corr: "c6", at: day.Add(6 * time.Hour), basis: economics.BasisAwaitingSettlement},
		econRecord{id: "y6", tenant: "acme", agent: "uc-3", kind: InvocationTypeSettlement, corr: "c6", at: day.Add(7 * time.Hour), cost: 32},
	)
	end := day.Add(24 * time.Hour)
	readEconomics(t, store, func(r *EconomicsRead) {
		read := func(scope EconomicsScope) SettlementBoundary {
			out, err := r.SettlementBoundary(ctx, scope)
			require.NoError(t, err)
			return out
		}
		assert.Equal(t, SettlementBoundary{Pending: 2, CarriedIn: map[string]CurrencyAmount{"USD": {1, 2}}},
			read(EconomicsScope{TenantID: "acme", AgentID: "uc", From: day, To: end}))
		assert.Equal(t, SettlementBoundary{Pending: 2, CarriedIn: map[string]CurrencyAmount{"USD": {1, 2}, "EUR": {1, 4}}},
			read(EconomicsScope{TenantID: "acme", From: day, To: end}))
		assert.Equal(t, SettlementBoundary{Pending: 2, CarriedIn: map[string]CurrencyAmount{"USD": {1, 2}, "EUR": {1, 4}}},
			read(EconomicsScope{From: day, To: end}), "globex's settlement has no decision of its own tenant before the window")
		assert.Equal(t, SettlementBoundary{CarriedIn: map[string]CurrencyAmount{"USD": {1, 1}}},
			read(EconomicsScope{TenantID: "acme", AgentID: "uc", From: end, To: end.Add(24 * time.Hour)}), "the next day: s4 is carried in; d3 is still pending, in its own day")
		assert.Equal(t, SettlementBoundary{CarriedIn: map[string]CurrencyAmount{}},
			read(EconomicsScope{TenantID: "acme", AgentID: "uc-3", From: day, To: end}), "uc-3 decided and settled both of its requests inside the window")
	})
}
