package gateway

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/failover"
)

// A request that must stay on the entry that was asked (#778). The proof of
// each case is what the providers received: the entry that was asked got the
// route that was sent, and no other entry got anything.

type pinnedRequest struct {
	name string
	// path is the operation under the provider entry.
	path, body string
	reason     string
}

const (
	pinnedEmbeddingsBody = `{"model":"text-embedding-3-small","input":"synthetic fixture sentence for the index"}`
	pinnedPreviousBody   = `{"model":"gpt-4o-mini","previous_response_id":"resp_synthetic_0001","input":"And the next step?"}`
	pinnedFileBody       = `{"model":"gpt-4o-mini","input":[{"role":"user","content":[{"type":"input_text","text":"Summarize the attached report."},{"type":"input_file","file_id":"file-synthetic-0001"}]}]}`
	// An image of an earlier answer, named by its id and its type alone.
	pinnedImageBody = `{"model":"gpt-4o-mini","input":[{"role":"user","content":[{"type":"input_text","text":"Now make it look realistic"}]},{"type":"image_generation_call","id":"ig_synthetic_1"}],"tools":[{"type":"image_generation"}]}`
)

var pinnedRequests = []pinnedRequest{
	{"embeddings", "/v1/embeddings", pinnedEmbeddingsBody, skipOperation},
	{"responses that continue a previous response", "/v1/responses", pinnedPreviousBody, heldPreviousResponse.reason()},
	{"responses with a nested uploaded file", "/v1/responses", pinnedFileBody, heldFile.reason()},
	{"responses with an image named by its id", "/v1/responses", pinnedImageBody, heldItem.reason()},
}

// backupSecretReads is how often the fallback entries' credential was read.
func backupSecretReads(t *testing.T, gw *Gateway) int {
	t.Helper()
	log, err := gw.secretsStore.AuditLog(context.Background(), "test-tenant", "backup-api-key", 100)
	require.NoError(t, err)
	return len(log)
}

// assertStayedOnPrimary holds every account of a pinned request to one
// dispatch, on the entry that was asked: the signed records, the spend, the
// claims on the caps and the verifier. skipped are the entries of the chain
// in order, each with the model it would have been sent.
func assertStayedOnPrimary(t *testing.T, gw *Gateway, store *evidence.Store, correlationID, reason string, skipped ...evidence.SkippedCandidate) (attempts []*evidence.Evidence, final *evidence.Evidence) {
	t.Helper()
	attempts, final = failoverRecords(t, store, correlationID)
	require.NotNil(t, final, "the request has a record")
	require.NotNil(t, final.Failover, "the record says why no other entry was asked")
	assert.Equal(t, evidence.FailoverRoleFailClosed, final.Failover.Role)
	assert.Equal(t, evidence.StatusFailed, final.Status)
	assert.Equal(t, evidence.FailureReasonNoValidFallbackCandidate, final.FailureReason)
	assert.Empty(t, final.Failover.Provider, "no entry was selected")
	for i := range skipped {
		skipped[i].Filter, skipped[i].Reason = portabilityFilter, reason
	}
	assert.Equal(t, skipped, final.Failover.SkippedCandidates, "every entry of the chain, with its provider, model and position")

	for _, att := range attempts {
		assert.Equal(t, "openai", att.Failover.Provider, "the only attempts are those on the entry that was asked")
		assert.Zero(t, att.Failover.ChainPosition)
		assert.True(t, store.VerifyRecord(att))
	}
	require.NotEmpty(t, attempts)
	assert.Len(t, final.Failover.FailedAttemptIDs, len(attempts))
	for _, c := range skipped {
		assert.NotEqual(t, c.Provider, final.RoutingDecision.SelectedProvider, "a skipped entry is never the one used")
	}
	assert.True(t, store.VerifyRecord(final), "the fail-closed record is signed")

	// One settlement: the request record adds nothing to what the attempts
	// on the entry that was asked carry, and no claim outlives the request.
	assert.Zero(t, final.Execution.Cost)
	assert.Zero(t, gw.agentInflight.pending(agentInflightKey(failoverAgent(gw))), "no claim on the agent caps is left")

	finding, err := store.VerifyFailoverChain(context.Background(), correlationID)
	require.NoError(t, err)
	require.NotNil(t, finding)
	assert.Equal(t, evidence.FailoverVerdictValidFailClosed, finding.Verdict, "details: %v", finding.Details)
	return attempts, final
}

// 429, 503 and a connection that breaks off, with and without a model
// override, over a chain of two entries: nothing reaches either of them, no
// candidate is admitted, no credential is read, and the client gets the
// answer of the entry it asked. The chat request that follows on the same
// gateway under the same fault reaches the first of them, so it is the rule
// that kept the others away and not a price, a key or a dead endpoint.
func TestGatewayFailover_PinnedRequest_StaysOnTheEntryThatWasAsked(t *testing.T) {
	faults := []struct {
		name   string
		status int // 0 closes the connection
	}{{"429", http.StatusTooManyRequests}, {"503", http.StatusServiceUnavailable}, {"connection closed", 0}}
	for _, fault := range faults {
		for _, override := range []string{"", "backup-model"} {
			for _, req := range pinnedRequests {
				name := fmt.Sprintf("%s/%s/override=%q", fault.name, req.name, override)
				t.Run(name, func(t *testing.T) {
					primary := newFailoverUpstream(t, fault.status)
					backup := newFailoverUpstream(t, http.StatusOK)
					second := newFailoverUpstream(t, http.StatusOK)
					gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, override,
						extraBackup{name: "second", region: "EU", up: second})

					w := sendFailoverRequest(gw, "/v1/proxy/openai"+req.path, req.body)

					require.EqualValues(t, 1, primary.calls.Load())
					assert.Equal(t, req.path, primary.lastURI.Load(), "the entry that was asked got the route that was sent")
					assert.Zero(t, backup.calls.Load(), "nothing reaches the first fallback entry")
					assert.Zero(t, second.calls.Load(), "nothing reaches the second fallback entry")
					assert.Zero(t, backupSecretReads(t, gw), "no credential of a fallback entry is read")

					if fault.status == 0 {
						assert.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
						assert.Contains(t, w.Body.String(), "no policy-valid fallback candidate succeeded (fail-closed)")
					} else {
						assert.Equal(t, fault.status, w.Code)
						assert.Equal(t, primary.statusBody, w.Body.String(), "the client gets the answer of the entry it asked")
					}

					clientModel, _ := ExtractModel([]byte(req.body))
					firstModel := clientModel
					if override != "" {
						firstModel = override
					}
					attempts, _ := assertStayedOnPrimary(t, gw, store, correlationIDFromResponse(t, w), req.reason,
						evidence.SkippedCandidate{Provider: "backup", Model: firstModel, ChainPosition: 1},
						evidence.SkippedCandidate{Provider: "second", Model: clientModel, ChainPosition: 2})
					require.Len(t, attempts, 1, "one dispatch, one attempt record")
					if fault.status == 0 {
						// The provider may have processed it: that charge stays,
						// once, on the attempt's own record.
						assert.Positive(t, attempts[0].Execution.Cost)
						assert.InDelta(t, attempts[0].Execution.EstimatedCost, attempts[0].Execution.Cost, 1e-12)
					} else {
						assert.Zero(t, attempts[0].Execution.Cost, "an error status bills nothing")
					}
					assert.InDelta(t, attempts[0].Execution.Cost, recordedSpend(t, store), 1e-12, "nothing is booked for an entry that was not asked")

					// The control: the same chain, the same fault, a request
					// that carries everything it needs.
					control := makeFailoverRequest(gw, failoverTestBody)
					require.Equal(t, http.StatusOK, control.Code, control.Body.String())
					assert.EqualValues(t, 2, primary.calls.Load())
					assert.EqualValues(t, 1, backup.calls.Load(), "the same fallback entry takes an eligible request")
					assert.Equal(t, "/v1/chat/completions", backup.lastURI.Load())
					wantModel := "gpt-4o-mini"
					if override != "" {
						wantModel = override
					}
					assert.Equal(t, wantModel, backup.lastModel.Load())
					assert.Equal(t, 1, backupSecretReads(t, gw), "its credential is read for the request that moves")
					_, moved := failoverRecords(t, store, correlationIDFromResponse(t, control))
					require.NotNil(t, moved.Failover)
					assert.Equal(t, evidence.FailoverRoleFallbackDecision, moved.Failover.Role)
					assert.Equal(t, "backup", moved.RoutingDecision.SelectedProvider)
				})
			}
		}
	}
}

// A fallback entry that would answer 404 is never asked, so its answer
// cannot take the place of the 429 of the entry that was asked. For a request
// that may move, the last answer is still the one the client gets.
func TestGatewayFailover_PinnedRequest_BackupErrorCannotReplaceThePrimaryAnswer(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusTooManyRequests)
	primary.statusBody = `{"error":{"message":"rate limit reached","type":"rate_limit_error"}}`
	backup := newFailoverUpstream(t, http.StatusNotFound)
	backup.statusBody = `{"error":{"message":"model not found","type":"invalid_request_error"}}`
	gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "llama3.2")

	for _, req := range pinnedRequests {
		w := sendFailoverRequest(gw, "/v1/proxy/openai"+req.path, req.body)
		assert.Equal(t, http.StatusTooManyRequests, w.Code, req.name)
		assert.Equal(t, primary.statusBody, w.Body.String(), req.name)
		assert.Zero(t, backup.calls.Load(), req.name)
		assertStayedOnPrimary(t, gw, store, correlationIDFromResponse(t, w), req.reason, evidence.SkippedCandidate{Provider: "backup", Model: "llama3.2", ChainPosition: 1})
	}

	w := makeFailoverRequest(gw, failoverTestBody)
	assert.Equal(t, http.StatusNotFound, w.Code, "a chat request moved, and the fallback entry's answer is the last one")
	assert.EqualValues(t, 1, backup.calls.Load())
}

// The portability rule comes first: a candidate that sovereignty, the
// provider list, the price table and the vault would each refuse is recorded
// as skipped because the request stays, and none of those checks runs.
func TestGatewayFailover_PinnedRequest_DecidedBeforeEveryCandidateCheck(t *testing.T) {
	primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
	backup := newFailoverUpstream(t, http.StatusOK)
	gw, store := setupFailoverGateway(t, config.DataSovereigntyEUStrict, "EU", "US", primary, backup, "")
	failoverAgent(gw).Override.AllowedProviders = []string{"openai"}
	require.NoError(t, gw.secretsStore.Delete(context.Background(), "backup-api-key"))

	w := sendFailoverRequest(gw, "/v1/proxy/openai/v1/embeddings", pinnedEmbeddingsBody)

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	assert.Zero(t, backup.calls.Load())
	assertStayedOnPrimary(t, gw, store, correlationIDFromResponse(t, w), skipOperation, evidence.SkippedCandidate{Provider: "backup", Model: "text-embedding-3-small", ChainPosition: 1})
}

// The candidate check also admits a charged retry on the entry that was
// asked. That stays: a pinned request is retried there under the same
// admission, and only the entries of the chain are never admitted.
func TestForwardWithFailover_PinnedRequest_AdmitsNoCandidate(t *testing.T) {
	cases := []struct {
		name, path, body string
		// admitted are the checkCandidate calls, in order.
		admitted []string
		backup   int64
	}{
		{"embeddings", "/v1/embeddings", pinnedEmbeddingsBody, []string{"openai"}, 0},
		{"responses that continue a previous response", "/v1/responses", pinnedPreviousBody, []string{"openai"}, 0},
		{"chat", "/v1/chat/completions", failoverTestBody, []string{"openai", "backup"}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, 0) // every attempt may have been processed
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, _ := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
			var admitted []string
			check := func(_ context.Context, provider, _ string) (failover.FilterResult, candidateBody) {
				admitted = append(admitted, provider)
				return failover.FilterResult{Allowed: true}, candidateBody{}
			}
			var recorded []string
			record := func(_ context.Context, rec failoverAttemptRecord) (string, float64) {
				recorded = append(recorded, rec.Provider)
				return fmt.Sprintf("ev_attempt_%d", len(recorded)), attemptPrice
			}
			model, _ := ExtractModel([]byte(c.body))
			ctx := context.Background()
			route := RouteResult{Provider: "openai", Path: c.path, UpstreamURL: primary.server.URL + c.path}
			params := ForwardParams{Context: ctx, Client: gw.client, UpstreamURL: route.UpstreamURL, Method: http.MethodPost, Body: []byte(c.body), Timeouts: gw.timeouts}

			out, _ := gw.forwardWithFailover(ctx, httptest.NewRecorder(), params, route, failoverAgent(gw), model, "",
				retrySettings{MaxAttempts: 1, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond}, record, check)

			assert.EqualValues(t, 2, primary.calls.Load(), "the attempt and its one retry")
			assert.Equal(t, c.backup, backup.calls.Load())
			assert.Equal(t, c.admitted, admitted)
			assert.Equal(t, []string{"openai", "openai"}, recorded, "no attempt is recorded for an entry that was not asked")
			if c.backup == 0 {
				assert.True(t, out.FailClosed)
				assert.Empty(t, out.SelectedProvider)
				require.Len(t, out.Skipped, 1)
				assert.Equal(t, portabilityFilter, out.Skipped[0].Filter)
			} else {
				assert.Equal(t, "backup", out.SelectedProvider)
				assert.Empty(t, out.Skipped)
			}
		})
	}
}

// The entry's own retries come first and are not touched: an embeddings
// request that the entry answers on a retry never reaches the chain, and one
// it keeps refusing ends there.
func TestGatewayFailover_PinnedRequest_RetriesOnTheEntryThatWasAsked(t *testing.T) {
	t.Run("a retry that succeeds", func(t *testing.T) {
		primary := newFailoverUpstream(t, http.StatusTooManyRequests)
		primary.recoverAfter.Store(1)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "nomic-embed-text")
		enableRetries(gw, 2)

		w := sendFailoverRequest(gw, "/v1/proxy/openai/v1/embeddings", pinnedEmbeddingsBody)

		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.EqualValues(t, 2, primary.calls.Load())
		assert.Zero(t, backup.calls.Load())
		assert.Equal(t, "text-embedding-3-small", primary.lastModel.Load())
		attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
		require.Len(t, attempts, 1)
		require.NotNil(t, final)
		assert.Nil(t, final.Failover, "the chain was never reached")
		assert.Equal(t, "openai", final.RoutingDecision.SelectedProvider)
	})

	t.Run("retries that are used up", func(t *testing.T) {
		primary := newFailoverUpstream(t, http.StatusTooManyRequests)
		backup := newFailoverUpstream(t, http.StatusOK)
		gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "nomic-embed-text")
		enableRetries(gw, 2)

		w := sendFailoverRequest(gw, "/v1/proxy/openai/v1/embeddings", pinnedEmbeddingsBody)

		assert.Equal(t, http.StatusTooManyRequests, w.Code)
		assert.EqualValues(t, 3, primary.calls.Load(), "the attempt and both retries")
		assert.Zero(t, backup.calls.Load())
		attempts, _ := assertStayedOnPrimary(t, gw, store, correlationIDFromResponse(t, w), skipOperation, evidence.SkippedCandidate{Provider: "backup", Model: "nomic-embed-text", ChainPosition: 1})
		require.Len(t, attempts, 3)
		retries := map[int]bool{}
		for _, att := range attempts {
			retries[att.Failover.Retry] = true
		}
		assert.Equal(t, map[int]bool{0: true, 1: true, 2: true}, retries, "each attempt has its own record")
	})
}

// A permanent answer of the entry that was asked never engaged the chain,
// and still does not: the request is not read for portability at all.
func TestGatewayFailover_PinnedRequest_PermanentErrorPassesThrough(t *testing.T) {
	for _, req := range pinnedRequests {
		t.Run(req.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, http.StatusBadRequest)
			primary.statusBody = `{"error":{"message":"bad input","type":"invalid_request_error"}}`
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")

			w := sendFailoverRequest(gw, "/v1/proxy/openai"+req.path, req.body)

			assert.Equal(t, http.StatusBadRequest, w.Code)
			assert.Equal(t, primary.statusBody, w.Body.String())
			assert.Zero(t, backup.calls.Load())
			attempts, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
			assert.Empty(t, attempts)
			require.NotNil(t, final)
			assert.Nil(t, final.Failover, "no failover context when the chain was not reached")
		})
	}
}

// The reservation on a session cap follows the same rule: the charge of an
// attempt that may have been processed is settled once, and nothing is held
// for an entry that was never asked.
func TestGatewayFailover_PinnedRequest_SettlesTheSessionOnce(t *testing.T) {
	cases := []struct {
		name   string
		status int
		spend  float64
	}{
		{"an error status bills nothing", http.StatusTooManyRequests, 0},
		{"a connection that broke off keeps its charge", 0, attemptPrice},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, c.status)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store, sessStore := attemptChargeGateway(t, primary, backup, func(o *PolicyOverride) { o.MaxSessionCost = 1 })

			w := sendFailoverRequest(gw, "/v1/proxy/openai/v1/embeddings", pinnedEmbeddingsBody,
				"X-Talon-Session-ID", "sess-pinned", "X-Correlation-ID", "gw_pinned_session")

			assert.GreaterOrEqual(t, w.Code, 400, "the request failed: %s", w.Body.String())
			assert.EqualValues(t, 1, primary.calls.Load())
			assert.Zero(t, backup.calls.Load())
			assertStayedOnPrimary(t, gw, store, "gw_pinned_session", skipOperation, evidence.SkippedCandidate{Provider: "backup", Model: "text-embedding-3-small", ChainPosition: 1})
			sess := sessionSpend(t, gw, sessStore, "sess-pinned")
			assert.InDelta(t, c.spend, sess.TotalCost, 1e-12, "the session settled what the one attempt carries")
			assert.InDelta(t, 0, sess.ReservedCost, 1e-12, "no reservation is left behind")
			assert.InDelta(t, c.spend, recordedSpend(t, store), 1e-12, "the records carry the same spend as the session")
		})
	}
}

// The route decides, as it was resolved: the query string is no part of it
// and is sent to no entry, a path that only a server would resolve to a chat
// operation is not one, and a stored object below an operation stays.
func TestGatewayFailover_Portability_FollowsTheResolvedRoute(t *testing.T) {
	cases := []struct {
		name   string
		target string // below the provider entry, as the client writes it
		body   string
		// received is what the entry that was asked gets.
		received string
		moves    bool
	}{
		{"chat with a query string", "/v1/chat/completions?also=/v1/embeddings", failoverTestBody, "/v1/chat/completions", true},
		{"chat with an escaped slash", "/v1/chat%2Fcompletions", failoverTestBody, "/v1/chat/completions", true},
		{"embeddings with a query string that names chat", "/v1/embeddings?also=/v1/chat/completions", pinnedEmbeddingsBody, "/v1/embeddings", false},
		{"chat with a trailing slash", "/v1/chat/completions/", failoverTestBody, "/v1/chat/completions/", false},
		{"a path that resolves to chat", "/v1/embeddings/../chat/completions", failoverTestBody, "/v1/embeddings/../chat/completions", false},
		{"cancel of a stored response", "/v1/responses/resp_synthetic_0001/cancel", `{"model":"gpt-4o-mini"}`, "/v1/responses/resp_synthetic_0001/cancel", false},
		{"moderation", "/v1/moderations", `{"model":"omni-moderation-latest","input":"synthetic text"}`, "/v1/moderations", false},
		{"speech", "/v1/audio/speech", `{"model":"gpt-4o-mini-tts","input":"synthetic text","voice":"alloy"}`, "/v1/audio/speech", false},
		{"image generation", "/v1/images/generations", `{"model":"gpt-image-1","prompt":"a synthetic square"}`, "/v1/images/generations", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")

			w := sendFailoverRequest(gw, "/v1/proxy/openai"+c.target, c.body)

			require.EqualValues(t, 1, primary.calls.Load(), w.Body.String())
			assert.Equal(t, c.received, primary.lastURI.Load())
			if c.moves {
				assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.EqualValues(t, 1, backup.calls.Load())
				assert.Equal(t, c.received, backup.lastURI.Load(), "the fallback entry gets the same route, without the query string")
				return
			}
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
			assert.Zero(t, backup.calls.Load())
			model, _ := ExtractModel([]byte(c.body))
			assertStayedOnPrimary(t, gw, store, correlationIDFromResponse(t, w), skipOperation, evidence.SkippedCandidate{Provider: "backup", Model: model, ChainPosition: 1})
		})
	}
}

// An entry of another name with the Anthropic format is held to the same
// list: a message moves to an entry of that format with the model rewritten
// and the entry's own credential, a token count and a message that names a
// container or an uploaded file stay.
func TestGatewayFailover_Portability_AnthropicFamilyAliases(t *testing.T) {
	const message = `{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"Summarize our public roadmap"}]}`
	cases := []struct {
		name, path, body string
		reason           string // "" = the request moves
	}{
		{"a message", "/v1/messages", message, ""},
		{"a tool exchange", "/v1/messages", `{"model":"claude-sonnet-4-6","max_tokens":64,"tools":[{"name":"read_file","input_schema":{"type":"object","properties":{"file_id":{"type":"string"}}}}],"messages":[{"role":"user","content":"read it"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"read_file","input":{"file_id":"file-abc123"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"done"}]}]}`, ""},
		{"a token count", "/v1/messages/count_tokens", message, skipOperation},
		{"a message in a container", "/v1/messages", `{"model":"claude-sonnet-4-6","max_tokens":64,"container":"container_synthetic_0001","messages":[{"role":"user","content":"continue"}]}`, heldContainer.reason()},
		{"a message with an uploaded file", "/v1/messages", `{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_synthetic_0001"}},{"type":"text","text":"Summarize."}]}]}`, heldFile.reason()},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, http.StatusServiceUnavailable)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "")
			gw.config.Providers["claude-main"] = ProviderConfig{
				Enabled: true, BaseURL: primary.server.URL, SecretName: "openai-api-key", Region: "EU", APIFamily: "anthropic",
				Fallback: []FallbackTarget{{Provider: "claude-eu", Model: "claude-haiku-4-5"}},
			}
			gw.config.Providers["claude-eu"] = ProviderConfig{Enabled: true, BaseURL: backup.server.URL, SecretName: "backup-api-key", Region: "EU", APIFamily: "anthropic"}
			require.NoError(t, gw.config.Validate())

			w := sendFailoverRequest(gw, "/v1/proxy/claude-main"+c.path, c.body)

			require.EqualValues(t, 1, primary.calls.Load(), w.Body.String())
			assert.Equal(t, c.path, primary.lastURI.Load())
			if c.reason == "" {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.EqualValues(t, 1, backup.calls.Load())
				assert.Equal(t, "/v1/messages", backup.lastURI.Load())
				assert.Equal(t, "claude-haiku-4-5", backup.lastModel.Load())
				hdrs, _ := backup.lastHeaders.Load().(http.Header)
				assert.Equal(t, "sk-backup-key-1234567890", hdrs.Get("x-api-key"))
				return
			}
			assert.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
			assert.Zero(t, backup.calls.Load())
			// A token count has a record type of its own.
			records, err := store.ListByCorrelationID(context.Background(), correlationIDFromResponse(t, w))
			require.NoError(t, err)
			var final *evidence.Evidence
			for _, ev := range records {
				if ev.InvocationType != "gateway_failover_attempt" {
					final = ev
				}
			}
			require.NotNil(t, final)
			require.NotNil(t, final.Failover)
			assert.Equal(t, evidence.FailoverRoleFailClosed, final.Failover.Role)
			assert.Equal(t, []evidence.SkippedCandidate{{Provider: "claude-eu", Model: "claude-haiku-4-5", ChainPosition: 1, Filter: portabilityFilter, Reason: c.reason}}, final.Failover.SkippedCandidates)
		})
	}
}

// Completions and a Responses request that names nothing stored move like a
// chat request, with the model of the chain entry.
func TestGatewayFailover_Portability_TextOperationsMove(t *testing.T) {
	cases := []struct{ name, path, body string }{
		{"completions", "/v1/completions", `{"model":"gpt-3.5-turbo-instruct","prompt":"Once upon a time"}`},
		{"responses", "/v1/responses", `{"model":"gpt-4o-mini","input":"Summarize our public roadmap","store":false}`},
		{"responses with a tool exchange", "/v1/responses", `{"model":"gpt-4o-mini","input":[{"role":"user","content":"read it"},{"type":"function_call","call_id":"call_1","name":"read_file","arguments":"{\"file_id\":\"file-abc123\"}"},{"type":"function_call_output","call_id":"call_1","output":"done"}],"tools":[{"type":"function","name":"read_file","parameters":{"type":"object","properties":{"file_id":{"type":"string"}}}}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			primary := newFailoverUpstream(t, http.StatusTooManyRequests)
			backup := newFailoverUpstream(t, http.StatusOK)
			gw, store := setupFailoverGateway(t, "", "EU", "EU", primary, backup, "gpt-4o-mini-eu")

			w := sendFailoverRequest(gw, "/v1/proxy/openai"+c.path, c.body)

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.EqualValues(t, 1, backup.calls.Load())
			assert.Equal(t, c.path, backup.lastURI.Load())
			assert.Equal(t, "gpt-4o-mini-eu", backup.lastModel.Load())
			finding, err := store.VerifyFailoverChain(context.Background(), correlationIDFromResponse(t, w))
			require.NoError(t, err)
			require.NotNil(t, finding)
			assert.Equal(t, evidence.FailoverVerdictValidFallback, finding.Verdict, "details: %v", finding.Details)
		})
	}
}

// Streaming keeps its rules. Before the first event an attempt can still
// fail over, so a pinned stream fails closed there and a chat stream moves;
// once a byte reached the client nothing is rerouted, pinned or not.
func TestGatewayFailover_PinnedRequest_Streaming(t *testing.T) {
	const pinnedStream = `{"model":"gpt-4o-mini","stream":true,"previous_response_id":"resp_synthetic_0001","input":"And the next step?"}`
	closedBeforeFirstEvent := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		sseHeaders(w)
		hijackAndClose(w, r, "")
	}
	setup := func(t *testing.T, handler http.HandlerFunc) (gw *Gateway, store *evidence.Store, calls *atomic.Int64, backup *failoverUpstream) {
		t.Helper()
		calls = new(atomic.Int64)
		streaming := httptest.NewServer(countingHandler(calls, handler))
		t.Cleanup(streaming.Close)
		backup = newFailoverUpstream(t, http.StatusOK)
		gw, store = setupFailoverGateway(t, "", "EU", "EU", newFailoverUpstream(t, http.StatusOK), backup, "")
		p := gw.config.Providers["openai"]
		p.BaseURL = streaming.URL
		gw.config.Providers["openai"] = p
		return gw, store, calls, backup
	}

	t.Run("a pinned stream that breaks off before its first event", func(t *testing.T) {
		gw, store, calls, backup := setup(t, closedBeforeFirstEvent)

		w := sendFailoverRequest(gw, "/v1/proxy/openai/v1/responses", pinnedStream)

		assert.Equal(t, http.StatusBadGateway, w.Code, w.Body.String())
		assert.Contains(t, w.Body.String(), "no policy-valid fallback candidate succeeded (fail-closed)")
		assert.EqualValues(t, 1, calls.Load())
		assert.Zero(t, backup.calls.Load())
		assertStayedOnPrimary(t, gw, store, correlationIDFromResponse(t, w), heldPreviousResponse.reason(), evidence.SkippedCandidate{Provider: "backup", Model: "gpt-4o-mini", ChainPosition: 1})
	})

	t.Run("a pinned stream that breaks off after its first event", func(t *testing.T) {
		first := responsesDelta("Hel")
		gw, store, calls, backup := setup(t, dieMidStreamHandler(first))

		w := sendFailoverRequest(gw, "/v1/proxy/openai/v1/responses", pinnedStream)

		assert.Equal(t, http.StatusOK, w.Code, "the status was sent with the first event")
		assert.Contains(t, w.Body.String(), first, "delivered bytes stay delivered")
		assert.EqualValues(t, 1, calls.Load())
		assert.Zero(t, backup.calls.Load())
		_, final := failoverRecords(t, store, correlationIDFromResponse(t, w))
		require.NotNil(t, final)
		assert.Nil(t, final.Failover, "nothing is rerouted, or judged for it, after the answer began")
	})

	t.Run("a chat stream that breaks off before its first event", func(t *testing.T) {
		gw, _, calls, backup := setup(t, closedBeforeFirstEvent)

		w := makeFailoverRequest(gw, chatStreamBody)

		assert.Equal(t, http.StatusOK, w.Code, w.Body.String())
		assert.EqualValues(t, 1, calls.Load())
		assert.EqualValues(t, 1, backup.calls.Load(), "a self-contained chat stream still recovers on the fallback entry")
	})
}
