package gateway

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// A stream the response PII action holds (redact, block) is rebuilt before
// the client sees a byte. When the provider ended it without its completion
// event (a clean end of the body after some deltas), Talon must not announce
// a completion the provider never sent: no `[DONE]`, no `response.completed`
// on a 200. The held stream is an upstream failure, as a broken-off one is
// (#627): 502 (a PII block found in what arrived keeps its 451), and the
// record carries the failure. A stream that did complete is unaffected,
// whether it ends with `[DONE]`, only a finish_reason, `response.completed`
// or `message_stop`.

func sseHandler(events ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, e := range events {
			_, _ = w.Write([]byte(e + "\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	}
}

const (
	completionEmail = "jan.kowalski@example.com"
	chatDeltaA      = `data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"role":"assistant","content":"Contact "}}]}`
	chatDeltaB      = `data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{"content":"` + completionEmail + ` today"}}]}`
	chatFinish      = `data: {"id":"c1","object":"chat.completion.chunk","model":"gpt-4o-mini","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	respDelta       = `event: response.output_text.delta` + "\n" + `data: {"type":"response.output_text.delta","delta":"Contact ` + completionEmail + ` today"}`
	respCompleted   = `event: response.completed` + "\n" + `data: {"type":"response.completed","response":{"id":"r1","object":"response","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"Contact ` + completionEmail + ` today"}]}],"usage":{"input_tokens":5,"output_tokens":4}}}`
	msgStart        = `event: message_start` + "\n" + `data: {"type":"message_start","message":{"id":"m1","type":"message","role":"assistant","content":[],"usage":{"input_tokens":5,"output_tokens":0}}}`
	msgDelta        = `event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Contact ` + completionEmail + ` today"}}`
	msgStop         = `event: message_stop` + "\n" + `data: {"type":"message_stop"}`
)

func TestHeldStream_EndedWithoutCompletion_IsAnUpstreamFailure(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		events           []string
	}{
		{"chat completions, deltas then a clean end", chatPath, chatStreamBody, []string{chatDeltaA, chatDeltaB}},
		{"responses, deltas then a clean end", responsesPath, responsesStreamBody, []string{respDelta}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, evStore := setupStreamGateway(t, "redact", sseHandler(tc.events...), nil)
			w := makeGatewayRequestToPath(gw, tc.path, tc.body)

			body := w.Body.String()
			require.Equal(t, http.StatusBadGateway, w.Code, "body: %s", body)
			assert.NotContains(t, body, "[DONE]", "no completion the provider never sent")
			assert.NotContains(t, body, "response.completed")
			assert.NotContains(t, body, completionEmail, "nothing of the held stream is released")
			ev := latestEvidence(t, evStore)
			assert.NotEmpty(t, ev.Execution.Error, "the record carries the failure")
			assert.Equal(t, evidence.DispatchUnknown, evidence.OutcomeOf(ev).Dispatch)
		})
	}
}

func TestHeldStream_CompletedStreamIsServed(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		events           []string
		wantEnd          string
	}{
		{"chat completions ending with [DONE]", chatPath, chatStreamBody, []string{chatDeltaA, chatDeltaB, chatFinish, "data: [DONE]"}, "[DONE]"},
		{"chat completions ending with a finish_reason only", chatPath, chatStreamBody, []string{chatDeltaA, chatDeltaB, chatFinish}, ""},
		{"responses ending with response.completed", responsesPath, responsesStreamBody, []string{respDelta, respCompleted}, "response.completed"},
		{"anthropic messages ending with message_stop", messagesPath, messagesStreamBody, []string{msgStart, msgDelta, msgStop}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, evStore := setupStreamGateway(t, "redact", sseHandler(tc.events...), nil)
			w := makeGatewayRequestToPath(gw, tc.path, tc.body)

			body := w.Body.String()
			require.Equal(t, http.StatusOK, w.Code, "body: %s", body)
			assert.NotContains(t, body, completionEmail, "the personal data is redacted")
			if tc.wantEnd != "" {
				assert.True(t, strings.Contains(body, tc.wantEnd), "the provider's completion is kept: %s", body)
			}
			assert.Empty(t, latestEvidence(t, evStore).Execution.Error)
		})
	}
}

// A chat stream that ended with only a finish_reason keeps that ending: the
// rebuilt stream does not add a `[DONE]` the provider did not send.
func TestHeldStream_RedactionAddsNoDoneTheProviderDidNotSend(t *testing.T) {
	gw, _ := setupStreamGateway(t, "redact", sseHandler(chatDeltaA, chatDeltaB, chatFinish), nil)
	w := makeGatewayRequestToPath(gw, chatPath, chatStreamBody)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), "[DONE]")
}
