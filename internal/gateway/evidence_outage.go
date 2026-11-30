package gateway

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/evidence"
)

// maxKeptEvidence bounds the records kept while the evidence store refuses
// writes. Once a write has failed no new request is dispatched, so only
// requests that were already past the gate add records (one per request,
// plus one per failed failover attempt); the bound is a safety net, not a
// working size.
const maxKeptEvidence = 1000

// evidenceOutage is what the gateway knows about evidence writes (#575).
// From the first record the store refuses until every kept record has been
// written, no model request is dispatched: decidePreDispatch refuses it with
// store_unavailable before any provider call. The refused records belong to
// requests that were already past that gate (their answers were delivered
// and cannot be recalled); they are kept here, bounded and in memory, and
// written by the first request that arrives once the store accepts writes
// again. That write is also how recovery is detected: there is no
// background worker, so nothing is written while no request arrives, and a
// process that stops before then loses the kept records (each was logged).
type evidenceOutage struct {
	active  atomic.Bool
	mu      sync.Mutex
	kept    []keptRecord
	dropped int
}

// keptRecord is one refused record and, when it carries a settled cost,
// the unrecorded charge noted for it (agentInflight.noteUnrecorded), which
// is withdrawn once the record is written: the spend then counts from the
// store, never twice.
type keptRecord struct {
	ev        *evidence.Evidence
	chargeKey string
	charge    float64
	chargeAt  time.Time
}

// writeOrKeep stores one gateway record (injected is the test-only
// evidenceWriteHook's verdict, nil in production). A settled cost on a
// record that is not stored is noted as unrecorded for the agent chargeKey
// names. When the database refused the write the record is also kept for a
// later write (unless the bound is reached) and the gate closes; a record
// that could not be prepared, or a closed store, is not retried and does not
// stop dispatch (the record is lost, as before). It reports whether the
// record was kept.
func (g *Gateway) writeOrKeep(ctx context.Context, ev *evidence.Evidence, chargeKey string, injected error) (kept bool, err error) {
	err = injected
	if err == nil {
		err = g.evidenceStore.Store(ctx, ev)
	}
	if err == nil {
		return false, nil
	}
	k := keptRecord{ev: ev}
	if cost := ev.Execution.Cost; cost > 0 && chargeKey != "" {
		k.chargeKey, k.charge, k.chargeAt = chargeKey, cost, time.Now().UTC()
		g.agentInflight.noteUnrecorded(chargeKey, cost, k.chargeAt)
	}
	if injected == nil && !evidence.IsWriteRefused(err) {
		return false, err
	}
	o := &g.evidenceOutage
	o.mu.Lock()
	defer o.mu.Unlock()
	o.active.Store(true)
	if len(o.kept) >= maxKeptEvidence {
		o.dropped++
		log.Error().Str("evidence_id", ev.ID).Str("correlation_id", ev.CorrelationID).Int("kept", len(o.kept)).
			Msg("gateway_evidence_record_dropped")
		return false, err
	}
	o.kept = append(o.kept, k)
	log.Warn().Str("evidence_id", ev.ID).Str("correlation_id", ev.CorrelationID).Int("kept", len(o.kept)).
		Msg("gateway_evidence_record_kept")
	return true, err
}

// evidenceWritable reports whether a model request may proceed: true when
// no write has failed, or when every kept record has now been written. It
// writes the kept records in their original order (each keeps its own id,
// time and content and is signed now) and stops at the first refusal.
func (g *Gateway) evidenceWritable(ctx context.Context) bool {
	o := &g.evidenceOutage
	if !o.active.Load() {
		return true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.active.Load() {
		return true
	}
	// A client that disconnects must not make a healthy store look failed.
	ctx = context.WithoutCancel(ctx)
	written := 0
	for len(o.kept) > 0 {
		k := o.kept[0]
		k.ev.Signature = "" // the refused attempt signed it; sign the record afresh
		if err := g.evidenceStore.Store(ctx, k.ev); err != nil {
			if existing, gerr := g.evidenceStore.Get(ctx, k.ev.ID); gerr != nil || existing == nil {
				g.handleEvidenceWriteFailure(ctx, err)
				return false
			}
			// A record with this id is already stored (the refused write
			// committed after all): never retry it forever.
			log.Warn().Str("evidence_id", k.ev.ID).Msg("gateway_kept_evidence_already_stored")
		}
		if k.charge > 0 {
			g.agentInflight.withdrawUnrecorded(k.chargeKey, k.charge, k.chargeAt)
		}
		o.kept[0] = keptRecord{}
		o.kept = o.kept[1:]
		written++
	}
	o.kept = nil
	log.Warn().Int("records", written).Int("dropped", o.dropped).Msg("gateway_evidence_store_recovered")
	o.dropped = 0
	o.active.Store(false)
	return true
}

// storeUnavailableDeny refuses a model request while the gateway knows the
// evidence store cannot record it. Nothing is evaluated or dispatched, and
// no record is attempted: the refusal is logged instead.
func storeUnavailableDeny(agent *ResolvedIdentity, correlationID string) *decisionDeny {
	log.Warn().Str("agent", agent.Name).Str("correlation_id", correlationID).Msg("gateway_refused_evidence_store_unavailable")
	return &decisionDeny{
		Status: http.StatusServiceUnavailable, ErrorCode: CodeStoreUnavailable, MetricsError: true, SkipEvidence: true,
		Message: CodeStoreUnavailable + ": the evidence store is not accepting writes; the request is not forwarded until Talon can record it (fail-closed)",
	}
}
