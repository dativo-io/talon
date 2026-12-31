package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/failover"
)

// failoverWriter defers committing the response to the destination writer
// until the upstream outcome is known. Headers and status are buffered; a
// success status (<400) commits on the FIRST BODY WRITE — not on the header
// write — so an upstream that returns 200 headers and then dies before any
// body byte is read can still fail over. SSE streams pass through unbuffered
// from their first event; error responses stay fully buffered so the gateway
// can retry against a fallback candidate and only flush the buffered upstream
// error when no candidate remains. Once committed (first body byte of a
// success response), failover is no longer possible for this request. An
// attempt that failed before committing anything is never flushed: the
// give-up path answers it with an explicit gateway error (failedBeforeCommit).
type failoverWriter struct {
	dst       http.ResponseWriter
	header    http.Header
	status    int
	committed bool
	buf       bytes.Buffer
}

func newFailoverWriter(dst http.ResponseWriter) *failoverWriter {
	return &failoverWriter{dst: dst, header: make(http.Header)}
}

func (f *failoverWriter) Header() http.Header {
	if f.committed {
		return f.dst.Header()
	}
	return f.header
}

func (f *failoverWriter) WriteHeader(code int) {
	if f.committed {
		return
	}
	f.status = code
}

func (f *failoverWriter) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil // delivers nothing, so it must not commit an empty answer
	}
	if !f.committed && f.status != 0 && f.status < 400 {
		f.commit()
	}
	if f.committed {
		return f.dst.Write(b)
	}
	return f.buf.Write(b)
}

func (f *failoverWriter) Flush() {
	if !f.committed {
		return
	}
	if fl, ok := f.dst.(http.Flusher); ok {
		fl.Flush()
	}
}

// suppressTerminalEvent: before commit a terminal event would commit a 200
// and disable failover (#217); the give-up path reports the failure instead.
func (f *failoverWriter) suppressTerminalEvent() bool {
	return !f.committed
}

// failedBeforeCommit reports whether a failed attempt left the client
// nothing: no byte was committed and no body is buffered — the provider sent
// no response, a malformed one, a body that broke off, or a stream that died
// before its first event. Flushing such an attempt would send the buffered
// upstream status (or, with none, net/http's implicit 200) over an empty
// body: a failed invocation that reads as successful inference.
func (f *failoverWriter) failedBeforeCommit(err error) bool {
	return err != nil && !f.committed && f.buf.Len() == 0
}

// errEmptyAnswer: a request naming a model got a success status with no body
// at all. That is no answer, and a provider dying before its first byte
// looks the same, so the attempt fails like a dropped connection.
var errEmptyAnswer = errors.New("upstream returned a success status with an empty body")

// attemptErr is the outcome of one Forward: err, or errEmptyAnswer.
func (f *failoverWriter) attemptErr(err error, model string) error {
	if err == nil && model != "" && f.status/100 == 2 && !f.committed {
		return fmt.Errorf("%w (HTTP %d)", errEmptyAnswer, f.status)
	}
	return err
}

func (f *failoverWriter) commit() {
	for k, vs := range f.header {
		for _, v := range vs {
			f.dst.Header().Set(k, v)
		}
	}
	if f.status != 0 {
		f.dst.WriteHeader(f.status)
	}
	f.committed = true
}

// flushTo commits the buffered response (headers, status and body) to the
// destination. No-op for the already-committed portion.
func (f *failoverWriter) flushTo() {
	if !f.committed {
		f.commit()
	}
	if f.buf.Len() > 0 {
		//nolint:gosec // G705: buffered upstream API response (JSON), gateway passthrough
		_, _ = f.dst.Write(f.buf.Bytes())
	}
}

// writeUpstreamFailure answers an attempt that failed before any byte reached
// the client: 504 after a timeout, else 502, with no machine code and never
// the upstream error text (it names the provider URL).
func writeUpstreamFailure(w http.ResponseWriter, apiFamily string, err error) {
	if failover.ClassifyHTTP(err, 0).Class == failover.ClassTimeout {
		WriteProviderError(w, apiFamily, http.StatusGatewayTimeout,
			"upstream provider timed out before returning a complete response; the provider may still have processed the request")
		return
	}
	WriteProviderError(w, apiFamily, http.StatusBadGateway,
		"upstream provider failed before returning a complete response; the provider may still have processed the request")
}

// failoverAttemptRecord describes one failed runtime attempt against a provider.
type failoverAttemptRecord struct {
	Provider       string
	Model          string
	Class          failover.Classification
	UpstreamStatus int
	ErrMsg         string
	ChainPosition  int
	RuleID         string
	GroupID        string
	DurationMS     int64
	EvidenceID     string
	// Retry is the same-provider retry ordinal (#139): 0 = first attempt.
	Retry int
	// StoreOverridden is ForwardParams.StoreOverridden of the attempt's body.
	StoreOverridden bool
	// NotDispatched: the attempt failed before the transport had a
	// connection (#628): nothing reached the provider.
	NotDispatched bool
	// Charge is what the attempt's own record carries as spend: its
	// pre-request estimate when the provider may have processed it (a
	// failure after a connection, an empty success), zero when the provider
	// answered an error status or nothing was sent (#580).
	Charge float64
}

// mayHaveBeenBilled reports whether a failed attempt may have been
// processed and billed by its provider: it reached the provider and no
// error status came back (a transport failure after a connection, or a
// success status without an answer). An error status is the provider's own
// refusal, which bills nothing; an attempt that never connected sent
// nothing (#580).
func (r failoverAttemptRecord) mayHaveBeenBilled() bool {
	return !r.NotDispatched && r.UpstreamStatus < http.StatusBadRequest
}

// retrySettings is the effective same-provider retry policy for one request
// (#139), resolved from EffectivePolicy before dispatch.
type retrySettings struct {
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

// retryBackoff computes one retry sleep: full jitter over an exponential
// window seeded by InitialBackoff, floored by a Retry-After header when the
// provider sent one, and capped at MaxBackoff either way.
func retryBackoff(attempt int, s retrySettings, retryAfter time.Duration) time.Duration {
	window := s.InitialBackoff
	for i := 0; i < attempt && window < s.MaxBackoff; i++ {
		window *= 2
	}
	if window > s.MaxBackoff {
		window = s.MaxBackoff
	}
	d := time.Duration(0)
	if window > 0 {
		d = time.Duration(rand.Int64N(int64(window) + 1))
	}
	if retryAfter > d {
		d = retryAfter
	}
	if d > s.MaxBackoff {
		d = s.MaxBackoff
	}
	return d
}

// retryAfterHint parses a numeric Retry-After header from a buffered
// (uncommitted) attempt response. HTTP-date forms are ignored — the backoff
// cap bounds the sleep regardless.
func retryAfterHint(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	secs, err := strconv.Atoi(v)
	if err != nil || secs < 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// sleepRetry waits d respecting request-context cancellation; false when the
// context ended first (no further attempt should be made).
func sleepRetry(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		// When the timer and the context are both ready the select picks
		// either: a context that has ended still means no further attempt.
		return ctx.Err() == nil
	}
}

// failoverOutcome summarizes the fallback chain execution for evidence,
// metrics, and OTel span attributes.
type failoverOutcome struct {
	SelectedProvider string
	SelectedModel    string
	ChainPosition    int
	RuleID           string
	// StoreOverridden is ForwardParams.StoreOverridden of the attempt the
	// request's record stands for: the entry that answered, or the entry
	// that was asked when none did.
	StoreOverridden bool
	// Estimate is ForwardParams.Estimate of that same attempt. A candidate
	// that was refused, skipped or failed never sets it.
	Estimate float64
	// GroupID identifies this failover engagement in evidence (one gateway
	// request = one group).
	GroupID        string
	FailedAttempts []failoverAttemptRecord
	Skipped        []evidence.SkippedCandidate
	// FailClosed is true when the failover machinery was engaged and the
	// agent received an error: either no policy-valid candidate existed
	// (no fallback dispatch at all) or every valid candidate failed. Under
	// eu_strict, refusing to route outside EU/LOCAL is a successful
	// governance outcome even though the request failed.
	FailClosed bool
	// Engaged is true when the primary attempt failed transiently and a
	// fallback chain was configured (i.e. failover logic actually ran).
	Engaged bool
	// Undispatched: every attempt failed before a connection existed, so no
	// provider received the request (#575 R7).
	Undispatched bool
	// LastAttemptUndispatched: the last attempt failed before a connection
	// existed. When it has no attempt record of its own (a retry the client
	// abandoned before it connected), the request record stands for it and
	// adds no spend: the attempts before it carry their own (#580).
	LastAttemptUndispatched bool
	// FinalAttemptRecorded: the request failed and its last attempt has its
	// own attempt record, which carries that attempt's spend; the request
	// record then adds none, so nothing is counted twice (#580).
	FinalAttemptRecorded bool
	// RetryRefused is the reason a same-provider retry was not dispatched:
	// the attempts before it carry a charge, and that charge plus the
	// retry's estimate no longer passed admission (#580). Empty otherwise.
	RetryRefused string
	// UpstreamStatus and UpstreamClass describe the attempt whose response
	// the agent received (the primary when no failover engaged, otherwise
	// the final attempt). A status >= 400 means the provider refused the
	// request: the terminal evidence record must say so even though no
	// transport error occurred and no failover chain exists.
	UpstreamStatus int
	UpstreamClass  failover.Classification
}

// failedAttemptIDs returns the evidence IDs of all recorded failed attempts.
func (o *failoverOutcome) failedAttemptIDs() []string {
	if len(o.FailedAttempts) == 0 {
		return nil
	}
	ids := make([]string, 0, len(o.FailedAttempts))
	for i := range o.FailedAttempts {
		if id := o.FailedAttempts[i].EvidenceID; id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// recordAttemptFn persists a signed failed-attempt evidence record and
// returns its evidence ID ("" when persistence failed; the request continues
// — evidence write failures are logged, never silently drop traffic).
// recordAttemptFn writes one failed attempt's record and returns its id and
// the spend that record carries (failoverAttemptRecord.Charge).
type recordAttemptFn func(ctx context.Context, rec failoverAttemptRecord) (id string, charge float64)

// checkCandidateFn re-runs agent/provider authorization and gateway policy
// for a fallback candidate (provider, model). Failover dispatch is a
// Talon-initiated action: it must pass the same gates the agent's own
// request passed for the primary (allowed_providers, agent model lists,
// egress rules, budgets) or the chain becomes a policy bypass.
// checkCandidateFn gates a fallback candidate and says what body it is sent
// and on which estimate it was admitted.
type checkCandidateFn func(ctx context.Context, provider, model string) (failover.FilterResult, candidateBody)

// candidateBody is what one admitted fallback candidate is dispatched with.
// Its body is made from the
// governed request for THIS candidate; nil Bytes forwards the body of the
// entry that was asked as it is. When the target's tool policy is `filter`
// (not block), the tools it forbids are removed and the candidate proceeds,
// instead of being skipped: the primary path's filter semantics (#266 review
// round 4). On the Responses API the target's own responses_store_mode is
// applied, to a body that holds no other entry's store field (#766).
type candidateBody struct {
	Bytes []byte
	// StoreOverridden as ForwardParams.StoreOverridden, for Bytes.
	StoreOverridden bool
	// Estimate is what the candidate was admitted on.
	Estimate float64
}

// classifyAttempt classifies a Forward outcome from its transport error
// and/or buffered upstream status.
func classifyAttempt(err error, status int) failover.Classification {
	if err != nil {
		return failover.ClassifyHTTP(err, 0)
	}
	return failover.ClassifyHTTP(nil, status)
}

// rewriteModelInBody replaces the top-level "model" field of a JSON request
// body. On any parse error the original body is returned unchanged (the
// upstream will reject it with a provider-native error).
func rewriteModelInBody(body []byte, model string) []byte {
	var m map[string]interface{}
	if err := json.Unmarshal(body, &m); err != nil {
		return body
	}
	m["model"] = model
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// fallbackAuthHeaders clones the primary attempt's upstream headers and
// replaces credentials with the fallback target's own. Secret-mode targets
// read from the tenant-scoped secret store; client_bearer targets keep the
// agent's bearer token. Model discovery calls it with no base headers to get
// the routed provider's credential headers alone.
func (g *Gateway) fallbackAuthHeaders(ctx context.Context, agent *ResolvedIdentity, providerName string, prov ProviderConfig, originalAuthorization string, base map[string]string) (map[string]string, error) {
	headers := make(map[string]string, len(base))
	for k, v := range base {
		switch strings.ToLower(k) {
		case "authorization", "x-api-key":
			continue
		}
		headers[k] = v
	}
	authMode := strings.TrimSpace(prov.UpstreamAuthMode)
	if authMode == "" {
		authMode = DefaultUpstreamAuthMode
	}
	if authMode == "client_bearer" {
		clientKey := strings.TrimSpace(strings.TrimPrefix(originalAuthorization, "Bearer "))
		if clientKey == "" {
			return nil, fmt.Errorf("fallback provider %s: no client bearer credential", providerName)
		}
		headers["Authorization"] = "Bearer " + clientKey
		return headers, nil
	}
	anthropicFamily := g.config.providerAPIFamily(providerName) == "anthropic"
	if prov.SecretName != "" {
		secret, err := g.secretsStore.Get(ctx, prov.SecretName, agent.TenantID, agent.Name)
		if err != nil {
			return nil, fmt.Errorf("fallback provider %s: secret retrieval: %w", providerName, err)
		}
		if anthropicFamily {
			headers["x-api-key"] = string(secret.Value)
		} else {
			headers["Authorization"] = "Bearer " + string(secret.Value)
		}
	}
	if anthropicFamily && !headerPresent(headers, "anthropic-version") {
		headers["anthropic-version"] = "2023-06-01"
	}
	return headers, nil
}

// headerPresent reports whether a header key exists in the map, ignoring case.
func headerPresent(headers map[string]string, key string) bool {
	for k := range headers {
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// modelAllowedForProvider checks a fallback target's model against the target
// provider's allow/block lists (prevents a fallback rewrite from bypassing a
// per-provider model policy).
func modelAllowedForProvider(prov ProviderConfig, model string) bool {
	for _, m := range prov.BlockedModels {
		if m == model {
			return false
		}
	}
	if len(prov.AllowedModels) == 0 {
		return true
	}
	for _, m := range prov.AllowedModels {
		if m == model {
			return true
		}
	}
	return false
}

// forwardWithFailover forwards the request to the routed provider and, on a
// transient upstream failure (timeout / connection error / 429 / 5xx), walks
// the provider's ordered fallback chain. A request that must stay on the
// entry that was asked (fallbackPortability: embeddings, any other operation
// than the chat and text ones, state the entry holds) skips the whole chain.
// Every candidate passes the filter pipeline first (sovereignty under
// eu_strict; issue #189 model policy facts plug in here) — refused candidates
// are recorded as skipped, never dispatched. Failed runtime attempts are
// persisted as separate signed evidence records via recordAttempt. When no
// candidate succeeds the request fails closed: the buffered upstream error
// (or a gateway 502 when the last attempt left no response to relay) is
// returned to the agent and the outcome marks the governance result for the
// final evidence record. Without a chain an attempt that failed before
// committing anything gets writeUpstreamFailure.
//
//nolint:gocyclo // sequential chain walk with per-candidate filtering and error classification
func (g *Gateway) forwardWithFailover(
	ctx context.Context,
	dst http.ResponseWriter,
	p ForwardParams,
	route RouteResult,
	agent *ResolvedIdentity,
	clientModel string,
	originalAuthorization string,
	retry retrySettings,
	recordAttempt recordAttemptFn,
	checkCandidate checkCandidateFn,
) (*failoverOutcome, error) {
	out := &failoverOutcome{SelectedProvider: route.Provider, SelectedModel: clientModel, StoreOverridden: p.StoreOverridden, Estimate: p.Estimate}
	undispatched, lastUndispatched := true, false
	defer func() { out.Undispatched, out.LastAttemptUndispatched = undispatched, lastUndispatched }()
	attempt := func(fw *failoverWriter, p ForwardParams, model string) error {
		err := fw.attemptErr(Forward(fw, p), model)
		lastUndispatched = errors.As(err, new(notDispatchedError))
		undispatched = undispatched && lastUndispatched
		return err
	}

	prov, _ := g.config.Provider(route.Provider)
	chain := prov.Fallback

	fw := newFailoverWriter(dst)
	primaryStart := time.Now()
	err := attempt(fw, p, clientModel)
	class := classifyAttempt(err, fw.status)

	// Same-provider retries (#139): a TRANSIENT, uncommitted primary failure
	// retries per the effective policy BEFORE any fallback is considered —
	// the documented sequence is retry budget first, then the policy-valid
	// chain. Every failed attempt becomes a signed evidence record carrying
	// its retry ordinal; a response with committed bytes is never retried
	// (the same pre-commit rule failover enforces). Backoff is exponential
	// with full jitter, floors at a numeric Retry-After, caps at max_backoff,
	// and aborts when the request context ends.
	retries := 0
	// recorded: the attempt fw holds already has its attempt record. The loop
	// can end right after recording one (a refused retry, a request context
	// that ended during the backoff); recording it again would charge one
	// dispatch twice.
	recorded := false
	for class.Transient && !fw.committed && retries < retry.MaxAttempts && ctx.Err() == nil {
		if out.GroupID == "" {
			out.GroupID = newFailoverGroupID()
		}
		rec := failoverAttemptRecord{
			Provider:       route.Provider,
			Model:          clientModel,
			Class:          class,
			UpstreamStatus: fw.status,
			ChainPosition:  0,
			RuleID:         fmt.Sprintf("gateway.providers.%s", route.Provider),
			GroupID:        out.GroupID,
			DurationMS:     time.Since(primaryStart).Milliseconds(),
			Retry:          retries,

			StoreOverridden: p.StoreOverridden,
		}
		if err != nil {
			rec.ErrMsg = err.Error()
		}
		rec.NotDispatched = errors.As(err, new(notDispatchedError))
		rec.EvidenceID, rec.Charge = recordAttempt(ctx, rec)
		out.FailedAttempts = append(out.FailedAttempts, rec)
		recorded = true
		if !sleepRetry(ctx, retryBackoff(retries, retry, retryAfterHint(fw.Header()))) {
			break
		}
		// An attempt that carries a charge changed what this request has
		// spent, so the retry is admitted the way a fallback candidate is:
		// the charges so far plus its own estimate must fit every cap. A
		// retry after an attempt without a charge (an error status, nothing
		// sent) runs under the request's first admission, which still holds.
		if rec.Charge > 0 && checkCandidate != nil {
			if res, _ := checkCandidate(ctx, route.Provider, clientModel); !res.Allowed {
				out.RetryRefused = res.Reason
				out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
					Provider: route.Provider, Model: clientModel, ChainPosition: 0,
					Filter: res.Filter, Reason: res.Reason,
				})
				log.Warn().Str("provider", route.Provider).Str("filter", res.Filter).Str("reason", res.Reason).Msg("gateway_retry_not_admitted")
				break
			}
		}
		retries++
		fw = newFailoverWriter(dst)
		recorded = false
		primaryStart = time.Now()
		err = attempt(fw, p, clientModel)
		class = classifyAttempt(err, fw.status)
	}

	if !class.Transient || fw.committed || len(chain) == 0 {
		// Success, permanent upstream error, mid-stream failure after first
		// byte, or no chain configured: identical behavior to a chainless
		// gateway — except that a retried-and-still-transient final attempt
		// records itself, so the evidence sequence of a retry-exhausted
		// request is complete. (A final PERMANENT failure keeps today's
		// shape: the terminal request record captures it.)
		if retries > 0 && class.Transient && !fw.committed && !recorded {
			rec := failoverAttemptRecord{
				Provider:       route.Provider,
				Model:          clientModel,
				Class:          class,
				UpstreamStatus: fw.status,
				ChainPosition:  0,
				RuleID:         fmt.Sprintf("gateway.providers.%s", route.Provider),
				GroupID:        out.GroupID,
				DurationMS:     time.Since(primaryStart).Milliseconds(),
				Retry:          retries,

				StoreOverridden: p.StoreOverridden,
			}
			if err != nil {
				rec.ErrMsg = err.Error()
			}
			rec.NotDispatched = errors.As(err, new(notDispatchedError))
			rec.EvidenceID, rec.Charge = recordAttempt(ctx, rec)
			out.FailedAttempts = append(out.FailedAttempts, rec)
			recorded = true
		}
		if recorded {
			out.FinalAttemptRecorded = true
		}
		out.UpstreamStatus, out.UpstreamClass = fw.status, class
		if fw.failedBeforeCommit(err) {
			writeUpstreamFailure(dst, g.config.providerAPIFamily(route.Provider), err)
		} else {
			fw.flushTo()
		}
		return out, err
	}

	out.Engaged = true
	if out.GroupID == "" {
		out.GroupID = newFailoverGroupID()
	}
	primaryRec := failoverAttemptRecord{
		Provider:       route.Provider,
		Model:          clientModel,
		Class:          class,
		UpstreamStatus: fw.status,
		ChainPosition:  0,
		RuleID:         fmt.Sprintf("gateway.providers.%s", route.Provider),
		GroupID:        out.GroupID,
		DurationMS:     time.Since(primaryStart).Milliseconds(),
		Retry:          retries,

		StoreOverridden: p.StoreOverridden,
	}
	if err != nil {
		primaryRec.ErrMsg = err.Error()
	}
	primaryRec.NotDispatched = errors.As(err, new(notDispatchedError))
	if !recorded {
		primaryRec.EvidenceID, primaryRec.Charge = recordAttempt(ctx, primaryRec)
		out.FailedAttempts = append(out.FailedAttempts, primaryRec)
	}

	mode := g.config.EffectiveSovereigntyMode
	filters := failover.Pipeline{failover.NewSovereigntyFilter(mode)}
	lastBuffered := fw

	// Whether the request may leave this entry at all is decided once, here:
	// after the entry's own retries, before any candidate is admitted, given
	// a credential or a rewritten body (#778). The request is the one every
	// candidate would be sent, so the answer is the same for each of them.
	pinned := ""
	if ctx.Err() == nil {
		pinned = fallbackPortability(p.Method, g.config.providerAPIFamily(route.Provider), route.Path, p.Body)
	}

	for i, target := range chain {
		if ctx.Err() != nil {
			break
		}
		ruleID := fmt.Sprintf("gateway.providers.%s.fallback[%d]", route.Provider, i)
		model := target.Model
		if model == "" {
			model = clientModel
		}
		if pinned != "" {
			out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
				Provider: target.Provider, Model: model, ChainPosition: i + 1,
				Filter: portabilityFilter, Reason: pinned,
			})
			log.Warn().Str("provider", target.Provider).Str("filter", portabilityFilter).Str("reason", pinned).Msg("gateway_failover_candidate_skipped")
			continue
		}
		cand := failover.Candidate{
			Provider:      target.Provider,
			Model:         model,
			Region:        g.providerRegion(target.Provider, model),
			ChainPosition: i + 1,
			RuleID:        ruleID,
		}
		if res := filters.Evaluate(ctx, cand); !res.Allowed {
			out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
				Provider: target.Provider, Model: model, ChainPosition: i + 1,
				Filter: res.Filter, Reason: res.Reason,
			})
			if res.Filter == "sovereignty" {
				RecordSovereigntyProviderDenied(ctx, target.Provider)
			}
			log.Warn().Str("provider", target.Provider).Str("filter", res.Filter).Str("reason", res.Reason).Msg("gateway_failover_candidate_skipped")
			continue
		}
		tprov, ok := g.config.Provider(target.Provider)
		if !ok || !tprov.Enabled {
			out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
				Provider: target.Provider, Model: model, ChainPosition: i + 1,
				Filter: "config", Reason: "provider not enabled",
			})
			continue
		}
		if !modelAllowedForProvider(tprov, model) {
			out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
				Provider: target.Provider, Model: model, ChainPosition: i + 1,
				Filter: "model_allowlist", Reason: fmt.Sprintf("model %q not allowed for provider %s", model, target.Provider),
			})
			continue
		}
		var candBody candidateBody
		if checkCandidate != nil {
			res, body := checkCandidate(ctx, target.Provider, model)
			if !res.Allowed {
				out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
					Provider: target.Provider, Model: model, ChainPosition: i + 1,
					Filter: res.Filter, Reason: res.Reason,
				})
				log.Warn().Str("provider", target.Provider).Str("filter", res.Filter).Str("reason", res.Reason).Msg("gateway_failover_candidate_skipped")
				continue
			}
			candBody = body
		}

		headers, hdrErr := g.fallbackAuthHeaders(ctx, agent, target.Provider, tprov, originalAuthorization, p.Headers)
		if hdrErr != nil {
			out.Skipped = append(out.Skipped, evidence.SkippedCandidate{
				Provider: target.Provider, Model: model, ChainPosition: i + 1,
				Filter: "credentials", Reason: "upstream credential unavailable",
			})
			log.Warn().Err(hdrErr).Str("provider", target.Provider).Msg("gateway_failover_credentials_unavailable")
			continue
		}

		ap := p
		ap.UpstreamURL = strings.TrimSuffix(tprov.BaseURL, "/") + route.Path
		ap.Headers = headers
		ap.OpenAICacheWrites = interpretsOpenAICacheWrites(target.Provider)
		// The candidate's own body when it has one (candidateBody), with what
		// is recorded about it; otherwise the body of the entry that was asked.
		if candBody.Bytes != nil {
			ap.Body, ap.StoreOverridden = candBody.Bytes, candBody.StoreOverridden
		}
		ap.Estimate = candBody.Estimate
		if target.Model != "" {
			ap.Body = rewriteModelInBody(ap.Body, target.Model)
		}

		log.Info().
			Str("from_provider", route.Provider).
			Str("to_provider", target.Provider).
			Str("error_class", class.Class).
			Int("chain_position", i+1).
			Msg("gateway_failover_attempt")

		fw = newFailoverWriter(dst)
		attemptStart := time.Now()
		err = attempt(fw, ap, model)
		class = classifyAttempt(err, fw.status)

		success := err == nil && class.Class == failover.ClassNone
		if success || fw.committed {
			// Success — or a mid-stream failure after bytes already reached
			// the client, which makes this candidate the provider actually
			// used whether we like it or not. Only these outcomes may become
			// the fallback decision: once failover is engaged, a fallback
			// candidate that fails for ANY reason (transient or permanent,
			// e.g. a misconfigured secret returning 401) is a failed attempt,
			// never "the provider actually used".
			out.SelectedProvider = target.Provider
			out.SelectedModel = model
			out.ChainPosition = i + 1
			out.RuleID = ruleID
			out.UpstreamStatus, out.UpstreamClass = fw.status, class
			out.StoreOverridden, out.Estimate = ap.StoreOverridden, ap.Estimate
			fw.flushTo()
			return out, err
		}

		rec := failoverAttemptRecord{
			Provider:       target.Provider,
			Model:          model,
			Class:          class,
			UpstreamStatus: fw.status,
			ChainPosition:  i + 1,
			RuleID:         ruleID,
			GroupID:        out.GroupID,
			DurationMS:     time.Since(attemptStart).Milliseconds(),

			StoreOverridden: ap.StoreOverridden,
		}
		if err != nil {
			rec.ErrMsg = err.Error()
		}
		rec.NotDispatched = errors.As(err, new(notDispatchedError))
		rec.EvidenceID, rec.Charge = recordAttempt(ctx, rec)
		out.FailedAttempts = append(out.FailedAttempts, rec)
		lastBuffered = fw
	}

	// Chain exhausted: fail closed. Return the last buffered upstream error
	// when the last attempt left one; otherwise (it failed before committing
	// anything) a gateway error naming the governance outcome. err belongs to
	// lastBuffered: refused candidates dispatch nothing and leave both alone.
	out.FailClosed = true
	out.FinalAttemptRecorded = true
	out.SelectedProvider = ""
	out.SelectedModel = ""
	if lastBuffered.failedBeforeCommit(err) {
		WriteProviderError(dst, g.config.providerAPIFamily(route.Provider), http.StatusBadGateway,
			"upstream provider failed and no policy-valid fallback candidate succeeded (fail-closed)")
	} else {
		// The client gets the last provider answer: its status is recorded,
		// so the request record says the provider answered (#580).
		out.UpstreamStatus = lastBuffered.status
		lastBuffered.flushTo()
	}
	if err == nil {
		err = fmt.Errorf("provider %s failed (%s) and no fallback candidate succeeded: %w", route.Provider, primaryRec.Class.Class, ErrNoFallbackCandidate)
	}
	return out, err
}

// ErrNoFallbackCandidate is returned when a transient upstream failure could
// not be recovered because no policy-valid fallback candidate succeeded.
var ErrNoFallbackCandidate = errors.New("no policy-valid fallback candidate available")

// newFailoverGroupID mints the identifier tying one failover engagement's
// evidence records together.
func newFailoverGroupID() string {
	return "fog_" + uuid.New().String()[:12]
}

// recordFailoverAttemptEvidence persists a signed evidence record for one
// failed provider attempt (evidence-by-default: the failed attempt is a fact
// of its own, linked to the request by correlation ID). Returns the evidence
// ID, or "" when the write failed.
func (g *Gateway) recordFailoverAttemptEvidence(ctx context.Context, correlationID string, agent *ResolvedIdentity, mode string, tier int, rec failoverAttemptRecord, dataFlow *evidence.DataFlow, charge float64) string {
	// The attempt happened: its record, and the spend it carries, must not
	// be dropped because the client went away while the provider held the
	// request. A cancelled request context refused this write, which left
	// the charge in this process only (noteUnrecorded) and in no report.
	// Values (trace span, session id) are kept; only the cancellation is
	// detached, as for the request record.
	ctx = context.WithoutCancel(ctx)
	errMsg := rec.ErrMsg
	if errMsg == "" && rec.UpstreamStatus != 0 {
		errMsg = fmt.Sprintf("upstream status %d", rec.UpstreamStatus)
	}
	failureReason := evidence.FailureReasonProviderTransient
	if !rec.Class.Transient {
		failureReason = evidence.FailureReasonProviderPermanent
	}
	// What this attempt's body carried in place of the client's own "store"
	// is this attempt's fact, not the request's (#766).
	var annotations []string
	if rec.StoreOverridden {
		annotations = append(annotations, annotationResponsesStoreOverridden)
	}
	ev := buildGatewayEvidence(RecordGatewayEvidenceParams{
		CorrelationID: correlationID,
		SessionID:     sessionIDFromContext(ctx),
		TenantID:      agent.TenantID,
		AgentName:     agent.Name,
		Team:          agent.Team,
		Consumer:      agent.Consumer.Clone(),
		Provider:      rec.Provider,
		Model:         rec.Model,
		PolicyAllowed: true,
		// A failed attempt is a first-class evidence record and must carry the
		// same signed policy-digest matrix as any other decision, keyed to the
		// attempt's own provider so its effective policy is verifiable (#266 r5).
		PolicyVersion:   agent.PolicyDigest,
		PolicyDigests:   g.policyDigests(agent, rec.Provider),
		Currency:        g.pricingCurrency,
		PricingRevision: g.pricingRevision,
		PricingDigest:   g.pricingDigest,
		InputTier:       tier,
		DurationMS:      rec.DurationMS,
		Error:           errMsg,
		InvocationType:  "gateway_failover_attempt",
		// The attempt's own spend (#580): its pre-request estimate when the
		// provider may have processed it, else zero. It stays an estimate:
		// estimated_cost equals cost and no tokens are reported.
		Cost:          charge,
		EstimatedCost: charge,
		Status:        "failed",
		FailureReason: failureReason,
		DataFlow:      dataFlow,

		GatewayAnnotations: annotations,
		Failover: &evidence.FailoverContext{
			Role:            evidence.FailoverRoleFailedAttempt,
			FailoverGroupID: rec.GroupID,
			Provider:        rec.Provider,
			Region:          g.providerRegion(rec.Provider, rec.Model),
			Model:           rec.Model,
			ErrorClass:      rec.Class.Class,
			UpstreamStatus:  rec.UpstreamStatus,
			ChainPosition:   rec.ChainPosition,
			FallbackRuleID:  rec.RuleID,
			SovereigntyMode: mode,
			Retry:           rec.Retry,
		},
	})
	// With the agent's key, a refused write notes the attempt's charge in
	// this process and the later write withdraws it (evidenceOutage, #631),
	// as for a request record.
	if kept, err := g.writeOrKeep(ctx, ev, agentInflightKey(agent), nil); err != nil {
		g.handleEvidenceWriteFailure(ctx, err)
		if !kept {
			return ""
		}
		// Kept for a later write (evidenceOutage): the decision record may
		// name it, and does, once both are written.
	}
	return ev.ID
}

// buildFailoverDecisionContext assembles the FailoverContext for the
// request's final evidence record after the failover machinery was engaged.
func (g *Gateway) buildFailoverDecisionContext(out *failoverOutcome, mode string) *evidence.FailoverContext {
	if out == nil || !out.Engaged {
		return nil
	}
	fc := &evidence.FailoverContext{
		Role:              evidence.FailoverRoleFallbackDecision,
		FailoverGroupID:   out.GroupID,
		Provider:          out.SelectedProvider,
		Model:             out.SelectedModel,
		ChainPosition:     out.ChainPosition,
		FallbackRuleID:    out.RuleID,
		SovereigntyMode:   mode,
		FailedAttemptIDs:  out.failedAttemptIDs(),
		SkippedCandidates: out.Skipped,
	}
	if out.FailClosed {
		fc.Role = evidence.FailoverRoleFailClosed
		if n := len(out.FailedAttempts); n > 0 {
			fc.ErrorClass = out.FailedAttempts[n-1].Class.Class
		}
		// The status of the provider answer the client received, when one
		// was relayed (#580): the outcome then reads dispatched, failed.
		fc.UpstreamStatus = out.UpstreamStatus
		return fc
	}
	fc.Region = g.providerRegion(out.SelectedProvider, out.SelectedModel)
	if mode == config.DataSovereigntyEUStrict {
		fc.SovereigntyCheck = "allowed"
	} else {
		fc.SovereigntyCheck = "not_evaluated"
	}
	return fc
}
