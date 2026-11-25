package evidence

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Read queries behind the shared cost report's usage facts (#580): token
// categories, amounts per recorded currency, denials by machine reason code
// and spend per (tenant, AI use case). Like the cost aggregates in store.go
// they are bounded by the window and return sums, never record bodies.

// Grouping keys shared by the cost and token breakdowns, so a model or
// provider row of the money map and of the token map is the same key.
const (
	modelKeySQL    = `COALESCE(json_extract(evidence_json, '$.execution.model_used'), 'unknown')`
	providerKeySQL = `COALESCE(NULLIF(json_extract(evidence_json, '$.routing_decision.selected_provider'), ''), 'unknown')`
	costValueSQL   = `COALESCE(json_extract(evidence_json, '$.execution.cost'), json_extract(evidence_json, '$.execution.cost_eur'))`
)

// TokenTotals is the token usage recorded on request-class evidence in one
// scope and window. The four categories are what the provider reported, as
// the gateway normalizes it: Input is fresh input and excludes cache tokens
// (an OpenAI cached_tokens count is moved out of the prompt count into
// CacheRead), so the categories add up without counting a cache read twice.
// Provider sub-attempts (failover attempts, count_tokens results, which are
// a count and not consumption) are not request-class and are not summed.
type TokenTotals struct {
	Input      int64 `json:"input"`
	Output     int64 `json:"output"`
	CacheRead  int64 `json:"cache_read"`
	CacheWrite int64 `json:"cache_write"`
	// RecordsWithUsage counts the records that carry a provider-reported
	// token count (any category above zero).
	RecordsWithUsage int `json:"records_with_usage"`
	// RecordsWithoutCacheCount counts, of those, the records with no
	// cache-token count. The provider either reported zero cache tokens or
	// reported no cache telemetry; the record does not say which, so their
	// cache figures are unknown, not zero.
	RecordsWithoutCacheCount int `json:"records_without_cache_count"`
	// RecordsCostWithoutUsage counts records that carry a recorded cost but
	// no provider-reported token count: the provider's answer had no usage
	// (or no answer was observed), and the gateway booked the pre-request
	// admission estimate as the cost. Their amount is an estimate, not a
	// price of reported tokens.
	RecordsCostWithoutUsage int `json:"records_cost_without_usage"`
}

// tokenColumnsSQL aggregates the inner query's t (the execution.tokens
// object) and c (the recorded cost) columns; tokenWhere scopes the inner
// query. The tokens object is extracted once per record, so the categories
// are read from a small JSON value, not the signed blob.
const tokenColumnsSQL = `COALESCE(SUM(COALESCE(json_extract(t, '$.input'), 0)), 0),
	COALESCE(SUM(COALESCE(json_extract(t, '$.output'), 0)), 0),
	COALESCE(SUM(COALESCE(json_extract(t, '$.cache_read'), 0)), 0),
	COALESCE(SUM(COALESCE(json_extract(t, '$.cache_write'), 0)), 0),
	COALESCE(SUM(CASE WHEN ` + usageSQL + ` THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN ` + usageSQL + ` AND COALESCE(json_extract(t, '$.cache_read'), 0) = 0 AND COALESCE(json_extract(t, '$.cache_write'), 0) = 0 THEN 1 ELSE 0 END), 0),
	COALESCE(SUM(CASE WHEN NOT ` + usageSQL + ` AND c <> 0 THEN 1 ELSE 0 END), 0)`

const usageSQL = `(COALESCE(json_extract(t, '$.input'), 0) > 0 OR COALESCE(json_extract(t, '$.output'), 0) > 0 OR COALESCE(json_extract(t, '$.cache_read'), 0) > 0 OR COALESCE(json_extract(t, '$.cache_write'), 0) > 0)`

// scopeSQL appends the tenant ("" = every tenant), agent and [from, to)
// filters shared by the queries of this file.
func scopeSQL(query string, args []interface{}, tenantID, agentID string, from, to time.Time) (scoped string, scopedArgs []interface{}) {
	if tenantID != "" {
		query += ` AND tenant_id = ?`
		args = append(args, tenantID)
	}
	if agentID != "" {
		query += ` AND agent_id = ?`
		args = append(args, agentID)
	}
	if !from.IsZero() {
		query += ` AND timestamp >= ?`
		args = append(args, from.UTC())
	}
	if !to.IsZero() {
		query += ` AND timestamp < ?`
		args = append(args, to.UTC())
	}
	return query, args
}

// TokenTotals sums the recorded token usage of request-class records in
// scope and [from, to). tenantID "" spans every tenant.
func (s *Store) TokenTotals(ctx context.Context, tenantID, agentID string, from, to time.Time) (TokenTotals, error) {
	//nolint:gosec // G202: the predicate and column SQL are internal constants
	inner := `SELECT json_extract(evidence_json, '$.execution.tokens') AS t, COALESCE(` + costValueSQL + `, 0) AS c FROM evidence WHERE ` + RequestClassSQLPredicate("invocation_type")
	inner, args := scopeSQL(inner, nil, tenantID, agentID, from, to)
	var out TokenTotals
	//nolint:gosec // G202: inner is built from internal constants; values are bound
	err := s.db.QueryRowContext(ctx, `SELECT `+tokenColumnsSQL+` FROM (`+inner+`)`, args...).Scan(
		&out.Input, &out.Output, &out.CacheRead, &out.CacheWrite,
		&out.RecordsWithUsage, &out.RecordsWithoutCacheCount, &out.RecordsCostWithoutUsage)
	if err != nil {
		return TokenTotals{}, fmt.Errorf("querying token totals: %w", err)
	}
	return out, nil
}

// TokenDimension selects the grouping of TokenTotalsBy.
type TokenDimension string

const (
	// TokensByModel groups by execution.model_used, the key of CostByModel.
	TokensByModel TokenDimension = "model"
	// TokensByProvider groups by the selected provider, the key of CostByProvider.
	TokensByProvider TokenDimension = "provider"
)

// TokenTotalsBy is TokenTotals per model or per provider, keyed exactly as
// CostByModel and CostByProvider key their amounts.
func (s *Store) TokenTotalsBy(ctx context.Context, dim TokenDimension, tenantID, agentID string, from, to time.Time) (map[string]TokenTotals, error) {
	var key string
	switch dim {
	case TokensByModel:
		key = modelKeySQL
	case TokensByProvider:
		key = providerKeySQL
	default:
		return nil, fmt.Errorf("token totals: unknown dimension %q", dim)
	}
	//nolint:gosec // G202: the key, predicate and column SQL are internal constants
	inner := `SELECT ` + key + ` AS k, json_extract(evidence_json, '$.execution.tokens') AS t, COALESCE(` + costValueSQL + `, 0) AS c FROM evidence WHERE ` + RequestClassSQLPredicate("invocation_type")
	inner, args := scopeSQL(inner, nil, tenantID, agentID, from, to)
	//nolint:gosec // G202: inner is built from internal constants; values are bound
	rows, err := s.db.QueryContext(ctx, `SELECT k, `+tokenColumnsSQL+` FROM (`+inner+`) GROUP BY k`, args...)
	if err != nil {
		return nil, fmt.Errorf("querying token totals by %s: %w", dim, err)
	}
	defer rows.Close()
	out := map[string]TokenTotals{}
	for rows.Next() {
		var k string
		var tt TokenTotals
		if err := rows.Scan(&k, &tt.Input, &tt.Output, &tt.CacheRead, &tt.CacheWrite,
			&tt.RecordsWithUsage, &tt.RecordsWithoutCacheCount, &tt.RecordsCostWithoutUsage); err != nil {
			return nil, fmt.Errorf("scanning token totals by %s: %w", dim, err)
		}
		if k == "" {
			k = "unknown"
		}
		out[k] = tt
	}
	return out, rows.Err()
}

// CurrencyAmount is the priced records of one stamped currency in a scope
// and window: how many, and the sum of their recorded cost in that unit.
type CurrencyAmount struct {
	Records int     `json:"records"`
	Amount  float64 `json:"amount"`
}

// CurrencyAmountsInRange is CurrenciesInRange with the amount per stamped
// currency ("" for records written before the currency field): the sums a
// window holds in each unit, never added across units.
func (s *Store) CurrencyAmountsInRange(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]CurrencyAmount, error) {
	query := `SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*), COALESCE(SUM(` + costValueSQL + `), 0) FROM evidence
		WHERE COALESCE(` + costValueSQL + `, 0) <> 0`
	query, args := scopeSQL(query, nil, tenantID, agentID, from, to)
	query += ` GROUP BY 1`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying cost currencies: %w", err)
	}
	defer rows.Close()
	out := map[string]CurrencyAmount{}
	for rows.Next() {
		var cur string
		var a CurrencyAmount
		if err := rows.Scan(&cur, &a.Records, &a.Amount); err != nil {
			return nil, fmt.Errorf("scanning cost currency: %w", err)
		}
		out[cur] = a
	}
	return out, rows.Err()
}

// DenialCount is the denied request-class records of one machine reason
// code: how many, and the newest of them.
type DenialCount struct {
	Count    int
	NewestID string
	NewestAt time.Time
}

// DenialsByCode counts the denied request-class records in scope and
// [from, to) by machine reason code (DenyReasonCode over the first reason,
// the classifier the session summary and the metrics snapshot use) and
// names the newest record of each code (latest timestamp, then greatest
// id). tenantID "" spans every tenant.
func (s *Store) DenialsByCode(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]DenialCount, error) {
	// MAX over "timestamp<TAB>id" picks the newest record of each group in
	// one pass: the timestamp column is UTC text whose order is
	// chronological, and the id breaks ties deterministically.
	//nolint:gosec // G202: RequestClassSQLPredicate is built from internal constants only
	query := `SELECT json_extract(evidence_json, '$.policy_decision.reasons[0]'), COUNT(*), MAX(CAST(timestamp AS TEXT) || char(9) || id) FROM evidence
		WHERE ` + RequestClassSQLPredicate("invocation_type") + `
		AND (json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0)`
	query, args := scopeSQL(query, nil, tenantID, agentID, from, to)
	query += ` GROUP BY 1`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying denials by reason: %w", err)
	}
	defer rows.Close()
	type acc struct {
		count  int
		newest string
	}
	byCode := map[string]*acc{}
	for rows.Next() {
		var first sql.NullString
		var n int
		var newest string
		if err := rows.Scan(&first, &n, &newest); err != nil {
			return nil, fmt.Errorf("scanning denials by reason: %w", err)
		}
		var reasons []string
		if first.Valid {
			reasons = []string{first.String}
		}
		code := DenyReasonCode(reasons)
		a := byCode[code]
		if a == nil {
			a = &acc{}
			byCode[code] = a
		}
		a.count += n
		if newest > a.newest {
			a.newest = newest
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterating denials by reason: %w", err)
	}
	out := make(map[string]DenialCount, len(byCode))
	for code, a := range byCode {
		ts, id, _ := strings.Cut(a.newest, "\t")
		at, err := parseStoredTime(ts)
		if err != nil {
			return nil, err
		}
		out[code] = DenialCount{Count: a.count, NewestID: id, NewestAt: at}
	}
	return out, nil
}

// TenantAgentCost is the recorded cost of one (tenant, agent) pair in one
// window, per stamped currency of its priced records ("" also holds the
// pair's zero-cost records, so every pair with a record is present).
type TenantAgentCost struct {
	TenantID   string
	AgentID    string
	ByCurrency map[string]float64
}

// CostByTenantAgent returns the recorded cost per tenant and agent over
// every tenant in [from, to), per stamped currency: the instance-wide
// attribution, keyed by the pair because one use-case name can exist in
// several tenants. Every agent with a record in the window appears, whether
// or not it is configured today. Installation events (#593) belong to no
// tenant and are left out. Ordered by tenant, then agent.
func (s *Store) CostByTenantAgent(ctx context.Context, from, to time.Time) ([]TenantAgentCost, error) {
	pred, args := installationEventSQL()
	//nolint:gosec // G202: installationEventSQL and costValueSQL are internal constants
	query := `SELECT tenant_id, agent_id,
		CASE WHEN COALESCE(` + costValueSQL + `, 0) <> 0 THEN COALESCE(json_extract(evidence_json, '$.execution.currency'), '') ELSE '' END,
		COALESCE(SUM(` + costValueSQL + `), 0) FROM evidence WHERE NOT ` + pred
	query, args = scopeSQL(query, args, "", "", from, to)
	query += ` GROUP BY 1, 2, 3 ORDER BY 1, 2`
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying cost by tenant and agent: %w", err)
	}
	defer rows.Close()
	var out []TenantAgentCost
	for rows.Next() {
		var tenant, agent, cur string
		var amount float64
		if err := rows.Scan(&tenant, &agent, &cur, &amount); err != nil {
			return nil, fmt.Errorf("scanning cost by tenant and agent: %w", err)
		}
		if n := len(out); n == 0 || out[n-1].TenantID != tenant || out[n-1].AgentID != agent {
			out = append(out, TenantAgentCost{TenantID: tenant, AgentID: agent, ByCurrency: map[string]float64{}})
		}
		out[len(out)-1].ByCurrency[cur] += amount
	}
	return out, rows.Err()
}
