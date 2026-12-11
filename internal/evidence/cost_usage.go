package evidence

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/govcode"
)

// Read queries behind the shared cost report's usage facts (#580): token
// categories, amounts per recorded currency, spending-cap denials and spend
// per (tenant, AI use case). They return aggregates, never record bodies.
// For a tenant or every tenant they range over the window on
// idx_evidence_timestamp; for one use case over its (tenant, agent) range of
// idx_evidence_tenant_agent_type_ts (scopeSQL, TestCostUsage_WindowBoundsTheScan).

// Grouping keys shared by the cost and token breakdowns, so a model or
// provider row of the money map and of the token map is the same key.
const (
	modelKeySQL    = `COALESCE(json_extract(evidence_json, '$.execution.model_used'), 'unknown')`
	providerKeySQL = `COALESCE(NULLIF(json_extract(evidence_json, '$.routing_decision.selected_provider'), ''), 'unknown')`
	costValueSQL   = `COALESCE(json_extract(evidence_json, '$.execution.cost'), json_extract(evidence_json, '$.execution.cost_eur'))`
)

// TokenTotals is the token usage recorded on request-class evidence in one
// scope and window: the four categories the provider reported. The gateway
// records Input as fresh input, without cache tokens (an OpenAI cached_tokens
// count is moved out of the prompt count into CacheRead); a native `talon
// run` record carries the provider's prompt count, which for OpenAI includes
// cached tokens, and no cache count.
// Provider sub-attempts are not request-class and report no tokens; one that
// carries a charge (its estimate, #643) is included so that it counts in
// RecordsCostWithoutUsage. count_tokens results are a count, not consumption,
// and are not summed.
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

// usageRowSQL reads each record's token categories and recorded cost once;
// usageColumnsSQL aggregates those columns. The rows are a MATERIALIZED
// common table expression: without it SQLite flattens the subquery and
// re-evaluates json_extract for every reference to a column, which more
// than doubled the query's cost at 100,000 records.
const usageRowSQL = `COALESCE(json_extract(evidence_json, '$.execution.tokens.input'), 0) AS i,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.output'), 0) AS o,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_read'), 0) AS cr,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_write'), 0) AS cw,
	COALESCE(` + costValueSQL + `, 0) AS c`

const usageColumnsSQL = `COALESCE(SUM(i), 0), COALESCE(SUM(o), 0), COALESCE(SUM(cr), 0), COALESCE(SUM(cw), 0),
	COALESCE(SUM(i > 0 OR o > 0 OR cr > 0 OR cw > 0), 0),
	COALESCE(SUM((i > 0 OR o > 0 OR cr > 0 OR cw > 0) AND cr = 0 AND cw = 0), 0),
	COALESCE(SUM(NOT (i > 0 OR o > 0 OR cr > 0 OR cw > 0) AND c <> 0), 0)`

// scopeSQL appends the tenant ("" = every tenant), agent and [from, to)
// filters shared by the queries of this file. Without a use case the tenant
// term is written +tenant_id, which keeps SQLite off the tenant indexes: the
// window's range on idx_evidence_timestamp then bounds the scan, instead of
// every record the tenant ever wrote.
func scopeSQL(query string, args []interface{}, tenantID, agentID string, from, to time.Time) (scoped string, scopedArgs []interface{}) {
	switch {
	case tenantID != "" && agentID == "" && !from.IsZero():
		query += ` AND +tenant_id = ?`
		args = append(args, tenantID)
	case tenantID != "":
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

// tokensQuery sums the token columns per key; an empty string literal as
// keySQL gives one total.
func tokensQuery(keySQL, tenantID, agentID string, from, to time.Time) (query string, args []interface{}) {
	//nolint:gosec // G202: the key, predicate and column SQL are internal constants
	rows := `SELECT ` + keySQL + ` AS k, ` + usageRowSQL + ` FROM evidence WHERE ` + SpendSQLPredicate("invocation_type", costValueSQL)
	rows, args = scopeSQL(rows, nil, tenantID, agentID, from, to)
	return `WITH u AS MATERIALIZED (` + rows + `) SELECT k, ` + usageColumnsSQL + ` FROM u GROUP BY k`, args
}

func (s *Store) tokenTotals(ctx context.Context, keySQL, tenantID, agentID string, from, to time.Time) (map[string]TokenTotals, error) {
	query, args := tokensQuery(keySQL, tenantID, agentID, from, to)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying token totals: %w", err)
	}
	defer rows.Close()
	out := map[string]TokenTotals{}
	for rows.Next() {
		var k string
		var tt TokenTotals
		if err := rows.Scan(&k, &tt.Input, &tt.Output, &tt.CacheRead, &tt.CacheWrite,
			&tt.RecordsWithUsage, &tt.RecordsWithoutCacheCount, &tt.RecordsCostWithoutUsage); err != nil {
			return nil, fmt.Errorf("scanning token totals: %w", err)
		}
		out[k] = tt
	}
	return out, rows.Err()
}

// TokenTotals sums the recorded token usage of request-class records in
// scope and [from, to). tenantID "" spans every tenant.
func (s *Store) TokenTotals(ctx context.Context, tenantID, agentID string, from, to time.Time) (TokenTotals, error) {
	m, err := s.tokenTotals(ctx, `''`, tenantID, agentID, from, to)
	return m[""], err
}

// TokenTotalsByModel is TokenTotals per model, keyed as CostByModel.
func (s *Store) TokenTotalsByModel(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]TokenTotals, error) {
	return s.tokenTotals(ctx, modelKeySQL, tenantID, agentID, from, to)
}

// TokenTotalsByProvider is TokenTotals per provider, keyed as CostByProvider.
func (s *Store) TokenTotalsByProvider(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]TokenTotals, error) {
	return s.tokenTotals(ctx, providerKeySQL, tenantID, agentID, from, to)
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
	m, err := s.currencyAmounts(ctx, `''`, tenantID, agentID, from, to)
	if err != nil {
		return nil, err
	}
	if m[""] == nil {
		return map[string]CurrencyAmount{}, nil
	}
	return m[""], nil
}

// utcDayKeySQL is a record's UTC calendar day, "2006-01-02".
const utcDayKeySQL = `strftime('%Y-%m-%d', timestamp)`

// CurrencyAmountsByDay is CurrencyAmountsInRange per UTC calendar day
// ("2006-01-02"): the same records and the same sums, grouped by the day
// they were recorded, so the days of a window add up to that window's
// amounts in every currency. A day without a priced record is absent.
func (s *Store) CurrencyAmountsByDay(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[string]map[string]CurrencyAmount, error) {
	return s.currencyAmounts(ctx, utcDayKeySQL, tenantID, agentID, from, to)
}

// currencyAmounts reads the priced records of a scope and window per key
// (keySQL; an empty string literal gives one group) and stamped currency.
func (s *Store) currencyAmounts(ctx context.Context, keySQL, tenantID, agentID string, from, to time.Time) (map[string]map[string]CurrencyAmount, error) {
	query, args := currencyAmountsQuery(keySQL, tenantID, agentID, from, to)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying cost currencies: %w", err)
	}
	defer rows.Close()
	out := map[string]map[string]CurrencyAmount{}
	for rows.Next() {
		var key, cur string
		var a CurrencyAmount
		if err := rows.Scan(&key, &cur, &a.Records, &a.Amount); err != nil {
			return nil, fmt.Errorf("scanning cost currency: %w", err)
		}
		if out[key] == nil {
			out[key] = map[string]CurrencyAmount{}
		}
		out[key][cur] = a
	}
	return out, rows.Err()
}

// currencyAmountsQuery is the one statement behind the amounts of a window
// and of its days: every record that carries a cost, whatever its class
// (the records CostTotal sums).
func currencyAmountsQuery(keySQL, tenantID, agentID string, from, to time.Time) (query string, args []interface{}) {
	//nolint:gosec // G202: the key and cost SQL are internal constants
	query = `SELECT ` + keySQL + `, COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*), COALESCE(SUM(` + costValueSQL + `), 0) FROM evidence
		WHERE COALESCE(` + costValueSQL + `, 0) <> 0`
	query, args = scopeSQL(query, nil, tenantID, agentID, from, to)
	return query + ` GROUP BY 1, 2`, args
}

// UseCaseKey names one AI use case: an agent in its tenant.
type UseCaseKey struct {
	TenantID string
	AgentID  string
}

// DenialCount is the denied records of one use case and code: how many, and
// the newest of them (latest timestamp, then greatest id).
type DenialCount struct {
	Count    int
	NewestID string
	NewestAt time.Time
}

// budgetDenialsQuery selects each denied request-class record with the code
// govcode.CostDenialCode gives its reasons: the first reason "<code>: ..."
// whose code is a spending-cap code, at any position. MAX over
// "timestamp<TAB>id" picks the newest record per group in one pass (the
// timestamp column is UTC text in chronological order).
func budgetDenialsQuery(tenantID, agentID string, from, to time.Time) (query string, args []interface{}) {
	codes := make([]string, 0, len(govcode.CostDenialCodes()))
	for _, c := range govcode.CostDenialCodes() {
		codes = append(codes, `SELECT ? AS code`)
		args = append(args, c)
	}
	//nolint:gosec // G202: the code list and the predicate are built from internal constants; values are bound
	denied := `SELECT tenant_id, agent_id, timestamp, id,
		(SELECT c.code FROM json_each(evidence_json, '$.policy_decision.reasons') AS r
			JOIN (` + strings.Join(codes, ` UNION ALL `) + `) AS c ON substr(r.value, 1, length(c.code) + 1) = c.code || ':'
			ORDER BY r.key LIMIT 1) AS code
		FROM evidence WHERE ` + RequestClassSQLPredicate("invocation_type") + `
		AND (json_extract(evidence_json, '$.policy_decision.allowed') = 0 OR json_extract(evidence_json, '$.policy_decision.allowed') = 0.0)`
	denied, args = scopeSQL(denied, args, tenantID, agentID, from, to)
	return `WITH d AS MATERIALIZED (` + denied + `) SELECT tenant_id, agent_id, code, COUNT(*), MAX(CAST(timestamp AS TEXT) || char(9) || id) FROM d WHERE code IS NOT NULL GROUP BY 1, 2, 3`, args
}

// BudgetDenialsByUseCase counts the requests a spending cap denied before
// dispatch in scope and [from, to): denied request-class records whose
// reasons carry a govcode.CostDenialCodes code, keyed by use case, then code
// (govcode.CostDenialCode, the rule the gateway's cost webhook applies).
// budget_unavailable and pricing_unavailable are other conditions; a native
// `talon run` cost denial records a prose reason and is not counted.
// tenantID "" spans every tenant; agentID narrows to one use case.
func (s *Store) BudgetDenialsByUseCase(ctx context.Context, tenantID, agentID string, from, to time.Time) (map[UseCaseKey]map[string]DenialCount, error) {
	return budgetDenialsByUseCase(ctx, s.db, tenantID, agentID, from, to)
}

func budgetDenialsByUseCase(ctx context.Context, q querier, tenantID, agentID string, from, to time.Time) (map[UseCaseKey]map[string]DenialCount, error) {
	query, args := budgetDenialsQuery(tenantID, agentID, from, to)
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("querying budget denials: %w", err)
	}
	defer rows.Close()
	out := map[UseCaseKey]map[string]DenialCount{}
	for rows.Next() {
		var k UseCaseKey
		var code, newest string
		var n int
		if err := rows.Scan(&k.TenantID, &k.AgentID, &code, &n, &newest); err != nil {
			return nil, fmt.Errorf("scanning budget denials: %w", err)
		}
		ts, id, _ := strings.Cut(newest, "\t")
		at, err := parseStoredTime(ts)
		if err != nil {
			return nil, err
		}
		if out[k] == nil {
			out[k] = map[string]DenialCount{}
		}
		out[k][code] = DenialCount{Count: n, NewestID: id, NewestAt: at}
	}
	return out, rows.Err()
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
	query, args := costByTenantAgentQuery(from, to)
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

func costByTenantAgentQuery(from, to time.Time) (query string, args []interface{}) {
	pred, args := installationEventSQL()
	//nolint:gosec // G202: installationEventSQL and costValueSQL are internal constants
	query = `SELECT tenant_id, agent_id,
		CASE WHEN COALESCE(` + costValueSQL + `, 0) <> 0 THEN COALESCE(json_extract(evidence_json, '$.execution.currency'), '') ELSE '' END,
		COALESCE(SUM(` + costValueSQL + `), 0) FROM evidence WHERE NOT ` + pred
	query, args = scopeSQL(query, args, "", "", from, to)
	return query + ` GROUP BY 1, 2, 3 ORDER BY 1, 2`, args
}
