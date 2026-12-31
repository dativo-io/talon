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
	// CacheWriteExtended is the part of CacheWrite recorded in the
	// provider's extended retention class (#584).
	CacheWriteExtended int64 `json:"cache_write_extended"`
	// RecordsWithUsage counts the records that carry a provider-reported
	// token count (any category above zero).
	RecordsWithUsage int `json:"records_with_usage"`
	// RecordsWithoutCacheCount counts, of those, the records whose cache
	// figures are not known in full (#584): no cache-token count and no
	// cache_reported fact (the provider reported zero or reported nothing;
	// the record does not say which), or counts marked cache_incomplete.
	// Their cache figures are unknown, not zero. A record with
	// cache_reported is a complete report and not counted.
	RecordsWithoutCacheCount int `json:"records_without_cache_count"`
	// RecordsCostWithoutUsage counts records that carry a recorded cost but
	// no provider-reported token count: the provider's answer had no usage
	// (or no answer was observed), and the gateway booked the pre-request
	// admission estimate as the cost. Their amount is an estimate, not a
	// price of reported tokens.
	RecordsCostWithoutUsage int `json:"records_cost_without_usage"`
}

// usageRowSQL reads each record's token categories and recorded cost once.
// The receipt query keeps the rows in a MATERIALIZED common table
// expression: without it SQLite flattens the subquery and re-evaluates
// json_extract for every reference to a column, which more than doubled the
// query's cost at 100,000 records.
const usageRowSQL = `COALESCE(json_extract(evidence_json, '$.execution.tokens.input'), 0) AS i,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.output'), 0) AS o,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_read'), 0) AS cr,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_write'), 0) AS cw,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_write_extended'), 0) AS cwe,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_reported'), 0) AS rep,
	COALESCE(json_extract(evidence_json, '$.execution.tokens.cache_incomplete'), 0) AS inc,
	COALESCE(` + costValueSQL + `, 0) AS c`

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

// CurrencyAmount is the priced records of one stamped currency in a scope
// and window: how many, and the sum of their recorded cost in that unit.
type CurrencyAmount struct {
	Records int     `json:"records"`
	Amount  float64 `json:"amount"`
}

// CurrencyTally keeps the recorded costs of a group of records apart by the
// currency each one carries ("" for none). The zero value is empty.
type CurrencyTally struct {
	charges map[string]CurrencyAmount
	stamped map[string]bool // currencies on any record, one without a charge included
}

// Add counts one record.
func (t *CurrencyTally) Add(currency string, cost float64) {
	if currency != "" {
		if t.stamped == nil {
			t.stamped = map[string]bool{}
		}
		t.stamped[currency] = true
	}
	if cost == 0 {
		return
	}
	if t.charges == nil {
		t.charges = map[string]CurrencyAmount{}
	}
	a := t.charges[currency]
	t.charges[currency] = CurrencyAmount{Records: a.Records + 1, Amount: a.Amount + cost}
}

// Charges are the amounts per currency; nil without a charge.
func (t *CurrencyTally) Charges() map[string]CurrencyAmount { return t.charges }

// Single is the currency of the group's total: the one that every charge
// carries or, where nothing was charged, that every record with a currency
// carries. It is empty for a group that has none or several, whatever the
// order of its records: a charge without a currency is in an unknown one.
func (t *CurrencyTally) Single() string {
	if len(t.charges) > 0 {
		return onlyKey(t.charges)
	}
	return onlyKey(t.stamped)
}

func onlyKey[V any](m map[string]V) string {
	if len(m) != 1 {
		return ""
	}
	for k := range m {
		return k
	}
	return ""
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

// CacheSavingsByCurrency is the answers served from Talon's cache in [from, to)
// per currency of their records ("" for none): how many, one that saved
// nothing included, and what they saved in that unit. Sums of two units are
// never added.
func (s *Store) CacheSavingsByCurrency(ctx context.Context, tenantID string, from, to time.Time) (map[string]CurrencyAmount, error) {
	query, args := scopeSQL(`SELECT COALESCE(json_extract(evidence_json, '$.execution.currency'), ''), COUNT(*),
		COALESCE(SUM(CAST(json_extract(evidence_json, '$.cost_saved') AS REAL)), 0) FROM evidence
		WHERE json_extract(evidence_json, '$.cache_hit') = 1`, nil, tenantID, "", from, to)
	rows, err := s.db.QueryContext(ctx, query+` GROUP BY 1`, args...)
	if err != nil {
		return nil, fmt.Errorf("querying cache savings: %w", err)
	}
	defer rows.Close()
	out := map[string]CurrencyAmount{}
	for rows.Next() {
		var currency string
		var a CurrencyAmount
		if err := rows.Scan(&currency, &a.Records, &a.Amount); err != nil {
			return nil, fmt.Errorf("scanning cache savings: %w", err)
		}
		out[currency] = a
	}
	return out, rows.Err()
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
