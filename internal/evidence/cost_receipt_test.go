package evidence

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/economics"
)

// TestCostReceiptGroups_ScanIsBoundedByTheUseCase (#583): a receipt reads one
// use case's (tenant, agent) index range, with or without a session, never
// the whole table or every record of the tenant.
func TestCostReceiptGroups_ScanIsBoundedByTheUseCase(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	from, to := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	for _, session := range []string{"", "run-1"} {
		query, args := costReceiptQuery(ReceiptScope{TenantID: "default", AgentID: "a", SessionID: session, From: from, To: to})
		lines, err := store.ExplainQueryPlan(ctx, query, args...)
		require.NoError(t, err)
		plan := strings.Join(lines, " | ")
		assert.Regexp(t, `\(tenant_id=\? AND (agent_id|session_id)=\?`, plan, "session %q: %s", session, plan)
		assert.NotContains(t, plan, "idx_evidence_tenant ", plan)
		assert.NotRegexp(t, `SCAN evidence($| )`, plan, plan)
	}
}

func TestCostReceiptGroups_RefusesAnUnscopedRead(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	from, to := time.Date(2026, 3, 15, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 16, 0, 0, 0, 0, time.UTC)
	for name, scope := range map[string]ReceiptScope{
		"no tenant":   {AgentID: "a", From: from, To: to},
		"no use case": {TenantID: "default", From: from, To: to},
		"no window":   {TenantID: "default", AgentID: "a"},
		"reversed":    {TenantID: "default", AgentID: "a", From: to, To: from},
	} {
		_, err := store.CostReceiptGroups(ctx, scope)
		assert.Error(t, err, name)
	}
}

// TestCostReceiptGroups_TooManyGroupsIsRefusedNotTruncated: model names come
// from requests; a scope with more distinct groups than the bound is an
// error, never a silently partial receipt.
func TestCostReceiptGroups_TooManyGroupsIsRefusedNotTruncated(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 8, 0, 0, 0, time.UTC)
	for i := 0; i <= MaxReceiptGroups; i++ {
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: fmt.Sprintf("r%05d", i), CorrelationID: fmt.Sprintf("c%05d", i), TenantID: "default", AgentID: "a",
			Timestamp: ts, InvocationType: "gateway", PolicyDecision: PolicyDecision{Allowed: true},
			Execution: Execution{ModelUsed: fmt.Sprintf("model-%05d", i), Cost: 0.001, Currency: "USD", PricingKnown: true},
		}))
	}
	scope := ReceiptScope{TenantID: "default", AgentID: "a", From: ts, To: ts.Add(time.Hour)}
	_, err := store.CostReceiptGroups(ctx, scope)
	require.ErrorIs(t, err, ErrReceiptTooManyGroups)

	// One fewer distinct group is read in full.
	scope.To = ts.Add(time.Nanosecond)
	_, err = store.db.ExecContext(ctx, `DELETE FROM evidence WHERE id = 'r00000'`)
	require.NoError(t, err)
	groups, err := store.CostReceiptGroups(ctx, scope)
	require.NoError(t, err)
	assert.Len(t, groups, MaxReceiptGroups)
}

// TestReceiptGroupFacts_AreTheRecordFacts (#583): the receipt classifies
// grouped rows read through SQL; each group must carry the facts of its
// records exactly, or the receipt and a per-record classification would
// disagree. One record per session makes every group one record.
func TestReceiptGroupFacts_AreTheRecordFacts(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	want := map[string]economics.Facts{}
	n := 0
	for _, typ := range []string{"gateway", "gateway_response", "gateway_failover_attempt", "proxy_tool_call"} {
		for _, basis := range []string{"", economics.BasisTable, economics.BasisDefaultEstimate, economics.BasisAwaitingSettlement, economics.BasisEstimateUnsettled, economics.BasisLateReconciliation} {
			for _, status := range []string{"", StatusFailed, StatusUnknown, StatusDenied} {
				for bits := 0; bits < 128; bits += 5 { // a spread of the flag combinations
					n++
					id := fmt.Sprintf("s%05d", n)
					ev := &Evidence{
						ID: id, CorrelationID: id, SessionID: id, TenantID: "default", AgentID: "a", Timestamp: ts,
						InvocationType: typ, Status: status,
						PolicyDecision: PolicyDecision{Allowed: bits&1 != 0}, CacheHit: bits&2 != 0,
						Execution: Execution{PricingBasis: basis, PricingKnown: bits&4 != 0, Currency: "USD"},
					}
					if bits&8 != 0 {
						ev.Execution.Tokens = TokenUsage{CacheWrite: 5}
					}
					if bits&16 != 0 {
						ev.Execution.Cost = 0.0002
					}
					if bits&32 != 0 {
						ev.Execution.ModelUsed = "m"
					}
					if bits&64 != 0 {
						ev.RetryAttempt = "2"
					}
					switch n % 3 {
					case 1:
						ev.Execution.PricingRates = &PricingRates{}
					case 2:
						ev.Execution.PricingRates = &PricingRates{CacheWritePer1M: 3.75}
					}
					// Only charged or spend-class records are read by a receipt.
					if RecordClassOf(typ) == ClassProviderAttempt && ev.Execution.Cost == 0 {
						continue
					}
					require.NoError(t, store.Store(ctx, ev))
					want[id] = EconomicFactsOf(ev)
				}
			}
		}
	}
	for id, f := range want {
		groups, err := store.CostReceiptGroups(ctx, ReceiptScope{TenantID: "default", AgentID: "a", SessionID: id, From: ts, To: ts.Add(time.Second)})
		require.NoError(t, err)
		require.Len(t, groups, 1, id)
		assert.Equal(t, f, groups[0].Facts(), id)
	}
}

// TestCostReceiptGroups_RepresentativeScale (#583, D32): the receipt's
// bounds, measured. One use case with 100,000 records over the maximum
// 31-day window (a request every ~27 s), five models on three providers,
// retries, refusals, failed attempts and delegated settlements, beside
// 100,000 records of other use cases, reads in well under the limit below,
// and its distinct groups stay far below MaxReceiptGroups: the group bound
// is a guard against request-chosen model names, not a limit a workload
// reaches. Inserted raw: the write path's signing is not what is measured.
func TestCostReceiptGroups_RepresentativeScale(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	store := pageStore(t)
	ctx := context.Background()
	raw, err := sql.Open("sqlite3", store.dbPathForTest())
	require.NoError(t, err)
	defer raw.Close()
	tx, err := raw.BeginTx(ctx, nil)
	require.NoError(t, err)
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO evidence (id, correlation_id, timestamp, tenant_id, agent_id, invocation_type, evidence_json, signature, session_id) VALUES (?, ?, ?, 'default', ?, ?, ?, 'sig', ?)`)
	require.NoError(t, err)
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(31 * 24 * time.Hour)
	models := [][2]string{{"openai", "gpt-4o-mini"}, {"openai", "gpt-4o"}, {"anthropic", "claude-sonnet-4-5"}, {"anthropic", "claude-haiku-4-5"}, {"mistral", "mistral-large"}}
	const perAgent = 100000
	step := to.Sub(from) / perAgent
	for i := 0; i < 2*perAgent; i++ {
		agent, typ := "bench", "gateway"
		if i%2 == 1 {
			agent = fmt.Sprintf("other-%02d", i%17)
		}
		m := models[i%len(models)]
		exec := fmt.Sprintf(`"execution":{"model_used":%q,"cost":0.000%d,"currency":"USD","tokens":{"input":%d,"output":%d,"cache_read":%d},"pricing_basis":"table","pricing_known":true,"pricing_revision":"2026-12-08.1","pricing_digest":"sha256:d","duration_ms":%d}`,
			m[1], 1+i%9, 900+i%300, 100+i%50, (i%3)*200, 300+i%900)
		extra := ""
		switch i % 41 {
		case 3:
			extra = `,"retry_attempt":"1"`
		case 5:
			typ = "gateway_failover_attempt"
			exec = `"execution":{"model_used":"gpt-4o","cost":0.0004,"currency":"USD"},"status":"failed"`
		case 7:
			typ = "gateway_response"
			exec = `"execution":{"model_used":"gpt-4o-mini","cost":0.0003,"currency":"USD","pricing_basis":"estimate_unsettled"},"status":"unknown"`
		}
		allowed := "true"
		if i%53 == 11 {
			allowed = "false"
		}
		ts := from.Add(time.Duration(i/2) * step)
		id := fmt.Sprintf("s%07d", i)
		// 1,000 consumer principals in 40 departments (#644).
		extra += fmt.Sprintf(`,"consumer":{"principal_id":"p-%04d","principal_type":"human","department":"dept-%02d"}`, (i/2)%1000, (i/2)%40)
		body := fmt.Sprintf(`{"id":%q,"policy_decision":{"allowed":%s},"routing_decision":{"selected_provider":%q},%s%s}`, id, allowed, m[0], exec, extra)
		_, err := stmt.ExecContext(ctx, id, "c", ts, agent, typ, body, fmt.Sprintf("run-%04d", i%3000))
		require.NoError(t, err)
	}
	require.NoError(t, stmt.Close())
	require.NoError(t, tx.Commit())

	started := time.Now()
	groups, err := store.CostReceiptGroups(ctx, ReceiptScope{TenantID: "default", AgentID: "bench", From: from, To: to})
	elapsed := time.Since(started)
	require.NoError(t, err)
	records := 0
	for i := range groups {
		records += groups[i].Records
	}
	assert.Equal(t, perAgent, records, "every record of the use case in the window, none of the others")
	t.Logf("receipt over %d records in a 31-day window: %d groups in %s", records, len(groups), elapsed)
	assert.Less(t, len(groups), MaxReceiptGroups/4, "a realistic workload stays far below the group bound")
	assert.Less(t, elapsed, 10*time.Second, "a maximal receipt must stay predictable on a 2-vCPU host")

	started = time.Now()
	_, err = store.CostReceiptGroups(ctx, ReceiptScope{TenantID: "default", AgentID: "bench", SessionID: "run-0042", From: from, To: to})
	require.NoError(t, err)
	assert.Less(t, time.Since(started), 2*time.Second, "a session receipt reads the session index range")

	// The same receipt split by consumer (#644): the same records, more
	// groups, still bounded and predictable.
	started = time.Now()
	split, err := store.CostReceiptGroups(ctx, ReceiptScope{TenantID: "default", AgentID: "bench", From: from, To: to, ByConsumer: true})
	elapsed = time.Since(started)
	require.NoError(t, err)
	principals, splitRecords := map[string]bool{}, 0
	for i := range split {
		principals[split[i].Consumer.PrincipalID] = true
		splitRecords += split[i].Records
	}
	assert.Equal(t, perAgent, splitRecords)
	assert.Len(t, principals, 1000)
	t.Logf("the receipt split by %d consumers: %d groups in %s", len(principals), len(split), elapsed)
	assert.Less(t, len(split), maxConsumerReceiptGroups)
	assert.Less(t, elapsed, 10*time.Second)

	started = time.Now()
	_, found, err := store.SessionOwner(ctx, "default", "bench", "run-0042")
	require.NoError(t, err)
	assert.True(t, found)
	t.Logf("the owner of one session among %d records: %s", 2*perAgent, time.Since(started))
	assert.Less(t, time.Since(started), time.Second, "an ownership read is one session index range")
}

// TestUnresolvedSettlements_ScopedAndIndexed (#583 review): only decisions
// of the use case awaiting settlement without a settlement record before
// the end of the window count; the lookup probes the correlation index.
func TestUnresolvedSettlements_ScopedAndIndexed(t *testing.T) {
	store := pageStore(t)
	ctx := context.Background()
	ts := time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC)
	put := func(id, corr, tenant, agent, typ, basis string, at time.Time) {
		require.NoError(t, store.Store(ctx, &Evidence{
			ID: id, CorrelationID: corr, TenantID: tenant, AgentID: agent, Timestamp: at, InvocationType: typ,
			PolicyDecision: PolicyDecision{Allowed: true}, Execution: Execution{ModelUsed: "m", Currency: "USD", PricingBasis: basis},
		}))
	}
	put("d1", "c1", "default", "a", "gateway", economics.BasisAwaitingSettlement, ts)
	put("s1", "c1", "default", "a", InvocationTypeSettlement, economics.BasisTable, ts.Add(time.Minute))
	put("d2", "c2", "default", "a", "gateway", economics.BasisAwaitingSettlement, ts)
	put("d3", "c3", "default", "b", "gateway", economics.BasisAwaitingSettlement, ts)                    // another use case
	put("d4", "c4", "acme", "a", "gateway", economics.BasisAwaitingSettlement, ts)                       // another tenant
	put("s4", "c4", "default", "a", InvocationTypeSettlement, economics.BasisTable, ts.Add(time.Minute)) // other tenant's correlation id reused
	put("s2", "c2", "default", "b", InvocationTypeSettlement, economics.BasisTable, ts.Add(time.Minute)) // another use case settles under d2's correlation id

	scope := ReceiptScope{TenantID: "default", AgentID: "a", From: ts, To: ts.Add(time.Hour)}
	n, err := store.UnresolvedSettlements(ctx, scope)
	require.NoError(t, err)
	assert.Equal(t, 1, n, "d2 only")
	scope.To = ts.Add(30 * time.Second)
	n, err = store.UnresolvedSettlements(ctx, scope)
	require.NoError(t, err)
	assert.Equal(t, 2, n, "s1 is after the window")
	_, err = store.UnresolvedSettlements(ctx, ReceiptScope{TenantID: "default", From: ts, To: ts.Add(time.Hour)})
	assert.Error(t, err, "unscoped")

	lines, err := store.ExplainQueryPlan(ctx, `SELECT 1 FROM evidence AS r WHERE r.correlation_id = ? AND r.tenant_id = ? AND r.agent_id = ? AND r.invocation_type = ? AND r.timestamp < ?`, "c1", "default", "a", InvocationTypeSettlement, ts)
	require.NoError(t, err)
	assert.Contains(t, strings.Join(lines, " | "), "INDEX", lines)
}
