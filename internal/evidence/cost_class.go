package evidence

import (
	"sort"
	"strings"

	"github.com/dativo-io/talon/internal/economics"
)

// RecordKindOf maps an invocation type to its accounting kind in the
// financial vocabulary (#583). It reads the same registries as RecordClassOf
// and IsToolActionType, so a new invocation type is classified in one place.
func RecordKindOf(invocationType string) economics.RecordKind {
	switch class := RecordClassOf(invocationType); {
	case class == ClassProviderAttempt:
		return economics.KindProviderAttempt
	case class != ClassRequest:
		return economics.KindOther
	case IsToolActionType(invocationType):
		return economics.KindToolCall
	default:
		return economics.KindModelRequest
	}
}

// EconomicFactsOf reads the facts economics.Classify needs from one record.
func EconomicFactsOf(ev *Evidence) economics.Facts {
	t := ev.Execution.Tokens
	return economics.Facts{
		Kind:          RecordKindOf(ev.InvocationType),
		HasModel:      ev.Execution.ModelUsed != "",
		Allowed:       ev.PolicyDecision.Allowed,
		CacheHit:      ev.CacheHit,
		DeclaredRetry: ev.RetryAttempt != "",
		Status:        classifiedStatus(ev.Status),
		PricingBasis:  ev.Execution.PricingBasis,
		PricingKnown:  ev.Execution.PricingKnown,
		HasUsage:      t.Input > 0 || t.Output > 0 || t.CacheRead > 0 || t.CacheWrite > 0,
		Charged:       ev.Execution.Cost != 0,
	}
}

// Facts reads the facts economics.Classify needs from a receipt group.
func (g *ReceiptGroup) Facts() economics.Facts {
	return economics.Facts{
		Kind:          RecordKindOf(g.InvocationType),
		HasModel:      g.HasModel,
		Allowed:       g.Allowed,
		CacheHit:      g.CacheHit,
		DeclaredRetry: g.Retry,
		Status:        g.Status,
		PricingBasis:  g.PricingBasis,
		PricingKnown:  g.PricingKnown,
		HasUsage:      g.HasUsage,
		Charged:       g.Cost != 0,
	}
}

// classifiedStatus keeps the statuses the classifier reads and folds the
// rest to "": grouping by every status would split receipts for nothing.
func classifiedStatus(s string) string {
	if s == StatusFailed || s == StatusUnknown {
		return s
	}
	return ""
}

// classifiedStatusSQL is classifiedStatus in SQL.
const classifiedStatusSQL = `CASE COALESCE(json_extract(evidence_json, '$.status'), '')
	WHEN '` + StatusFailed + `' THEN '` + StatusFailed + `' WHEN '` + StatusUnknown + `' THEN '` + StatusUnknown + `' ELSE '' END`

// Column expressions of the facts, shared by the receipt query and the
// unpriced predicate.
const (
	cacheHitSQL     = `(json_extract(evidence_json, '$.cache_hit') = 1)`
	allowedSQL      = `(json_extract(evidence_json, '$.policy_decision.allowed') = 1)`
	pricingBasisSQL = `COALESCE(json_extract(evidence_json, '$.execution.pricing_basis'), '')`
	pricingKnownSQL = `(json_extract(evidence_json, '$.execution.pricing_known') = 1)`
	hasModelSQL     = `(COALESCE(json_extract(evidence_json, '$.execution.model_used'), '') <> '')`
)

// unpricedModelCallSQL is economics.IsUnpricedModelCall as a SQL predicate
// over the evidence table: an allowed model request with a model whose
// pricing state is unpriced. It is derived from the vocabulary's constants
// and TestUnpricedModelCallSQL_AgreesWithTheClassifier proves it equal to
// the Go classifier over every combination of the facts it reads.
func unpricedModelCallSQL() string {
	q := func(vs ...string) string {
		out := make([]string, len(vs))
		for i, v := range vs {
			out[i] = "'" + strings.ReplaceAll(v, "'", "''") + "'"
		}
		return strings.Join(out, ", ")
	}
	tools := make([]string, 0, len(toolActionType))
	for t := range toolActionType {
		tools = append(tools, t)
	}
	sort.Strings(tools)
	b := pricingBasisSQL
	return `(` + RequestClassSQLPredicate("invocation_type") + `
		AND COALESCE(invocation_type, '') NOT IN (` + q(tools...) + `)
		AND ` + allowedSQL + ` AND ` + hasModelSQL + `
		AND NOT COALESCE(` + cacheHitSQL + `, 0)
		AND ` + b + ` <> '` + economics.BasisAwaitingSettlement + `'
		AND (` + b + ` = '` + economics.BasisDefaultEstimate + `'
			OR (NOT COALESCE(` + pricingKnownSQL + `, 0)
				AND ` + b + ` NOT IN (` + q(economics.BasisCacheFallback, economics.BasisEstimateNoUsage, economics.BasisEstimateUnsettled) + `))))`
}
