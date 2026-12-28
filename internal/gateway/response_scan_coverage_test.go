package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
)

// #575: response content the gateway forwarded without scanning
// although the response action is preventive: a 2xx body no field
// extractor reads, and model-generated tool-call arguments.

const coveragePII = "jan.kowalski@gmail.com"

type coverageCase struct {
	name     string
	path     string
	request  string
	ctype    string
	upstream string
	// rawText: no extractor reads the body; it is scanned whole.
	rawText bool
	// redacted: under redact the content is redacted in place; otherwise the
	// response is refused (a shape Talon cannot rewrite safely).
	redacted bool
}

var (
	chatRequest      = `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"who is the contact?"}]}`
	responsesRequest = `{"model":"gpt-4o-mini","input":"who is the contact?"}`
	messagesRequest  = `{"model":"gpt-4o-mini","max_tokens":64,"messages":[{"role":"user","content":"who is the contact?"}]}`

	// Tool arguments carry the address and a 10-digit number the built-in
	// scanner would take for a national id if numbers were scanned.
	chatToolBody = `{"id":"c1","object":"chat.completion","created":1772057232,"choices":[{"index":0,"message":{"role":"assistant","content":null,` +
		`"tool_calls":[{"id":"call_1","type":"function","function":{"name":"send_email","arguments":"{\"to\":\"` + coveragePII + `\",\"ref\":1772057232}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":5,"completion_tokens":5}}`
	responsesToolBody = `{"id":"resp_1","object":"response","created_at":1772057232,"status":"completed","output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":"send_email",` +
		`"arguments":"{\"to\":\"` + coveragePII + `\",\"ref\":1772057232}","status":"completed"}],"usage":{"input_tokens":5,"output_tokens":5}}`
	messagesToolBody = `{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"send_email","input":{"to":"` + coveragePII + `","ref":1772057232}}],` +
		`"stop_reason":"tool_use","usage":{"input_tokens":5,"output_tokens":5}}`

	chatToolStream = `data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"send_email","arguments":""}}]}}]}` + "\n\n" +
		`data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"to\":"}}]}}]}` + "\n\n" +
		`data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"` + coveragePII + `\"}"}}]}}]}` + "\n\n" +
		`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":5,"completion_tokens":5}}` + "\n\n" +
		"data: [DONE]\n\n"
	responsesToolStream = "event: response.output_item.added\n" + `data: {"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","id":"fc_1","call_id":"call_1","name":"send_email","arguments":""}}` + "\n\n" +
		"event: response.function_call_arguments.delta\n" + `data: {"type":"response.function_call_arguments.delta","item_id":"fc_1","output_index":0,"delta":"{\"to\":\"` + coveragePII + `\"}"}` + "\n\n" +
		"event: response.completed\n" + `data: {"type":"response.completed","response":{"id":"resp_1","output":[{"type":"function_call","id":"fc_1","call_id":"call_1","name":"send_email","arguments":"{\"to\":\"` + coveragePII + `\"}"}],"usage":{"input_tokens":5,"output_tokens":5}}}` + "\n\n"
	messagesToolStream = "event: message_start\n" + `data: {"type":"message_start","message":{"id":"msg_1","role":"assistant","usage":{"input_tokens":5,"output_tokens":1}}}` + "\n\n" +
		"event: content_block_start\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"send_email","input":{}}}` + "\n\n" +
		"event: content_block_delta\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"to\":"}}` + "\n\n" +
		"event: content_block_delta\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\"` + coveragePII + `\"}"}}` + "\n\n" +
		anthropicTail
)

func coverageCases() []coverageCase {
	return []coverageCase{
		// A 2xx body no field extractor reads.
		{name: "plain-text body", path: chatPath, request: chatRequest, ctype: "text/plain", upstream: "Contact " + coveragePII + " about the refund.", rawText: true, redacted: true},
		{name: "JSON body of an unknown shape", path: chatPath, request: chatRequest, ctype: "application/json", upstream: `{"result":{"message":"Contact ` + coveragePII + `","ts":1772057232}}`, rawText: true, redacted: true},
		{name: "stream with no event Talon reads", path: chatPath, request: chatStreamBody, ctype: "text/event-stream", upstream: "data: Contact " + coveragePII + "\n\n", rawText: true},
		// Model-generated tool-call arguments.
		{name: "Chat Completions tool_calls arguments", path: chatPath, request: chatRequest, ctype: "application/json", upstream: chatToolBody, redacted: true},
		{name: "Responses function_call arguments", path: responsesPath, request: responsesRequest, ctype: "application/json", upstream: responsesToolBody, redacted: true},
		{name: "Anthropic tool_use input", path: messagesPath, request: messagesRequest, ctype: "application/json", upstream: messagesToolBody, redacted: true},
		{name: "Chat Completions streamed tool_calls arguments", path: chatPath, request: chatStreamBody, ctype: "text/event-stream", upstream: chatToolStream},
		{name: "Responses streamed function_call arguments", path: responsesPath, request: responsesStreamBody, ctype: "text/event-stream", upstream: responsesToolStream, redacted: true},
		{name: "Anthropic streamed tool_use input", path: messagesPath, request: messagesStreamBody, ctype: "text/event-stream", upstream: messagesToolStream},
	}
}

func upstreamAnswering(ctype, body string, calls *int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		*calls++
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(body))
	}
}

func postCoverage(gw *Gateway, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer talon-gw-openclaw-001")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	gw.ServeHTTP(rec, req)
	return rec
}

// TestResponseScanCoverage: under block the response is refused; under
// redact the personal data is redacted where the shape can be rewritten
// safely and the response is refused where it cannot. Either way the
// client never receives the address, and the record says the scan was
// complete, found it and what was done. warn delivers and records tool
// arguments; allow and warn deliver an unreadable body as before.
func TestResponseScanCoverage(t *testing.T) {
	for _, tc := range coverageCases() {
		for _, action := range []string{"block", "redact", "warn", "allow"} {
			t.Run(tc.name+"/"+action, func(t *testing.T) {
				calls := 0
				gw, evStore := setupStreamGateway(t, action, upstreamAnswering(tc.ctype, tc.upstream, &calls), nil)
				rec := postCoverage(gw, tc.path, tc.request)
				require.Equal(t, 1, calls)
				ev := lastGatewayEvidence(t, evStore, "test-tenant")
				delivered := rec.Body.String()

				if action == "allow" || (action == "warn" && tc.rawText) {
					assert.Equal(t, http.StatusOK, rec.Code)
					assert.Contains(t, delivered, coveragePII, "delivered unchanged")
					return
				}
				if action == "warn" {
					assert.Equal(t, http.StatusOK, rec.Code)
					assert.Contains(t, delivered, coveragePII, "warn never changes bytes")
					assert.True(t, ev.Classification.OutputPIIDetected, "warn records the tool arguments it observed")
					return
				}

				assert.NotContains(t, delivered, coveragePII, "the client never receives the address")
				require.NotNil(t, ev.Classification.ResponseScan)
				assert.Equal(t, evidence.ResponseScanStatusComplete, ev.Classification.ResponseScan.Status, "the scan covered the content")
				assert.True(t, ev.Classification.OutputPIIDetected)
				if tc.rawText {
					assert.Contains(t, ev.GatewayAnnotations, annotationRawTextScanned, "the record says the body was scanned as raw text")
				}
				if action == "redact" && tc.redacted {
					require.Equal(t, http.StatusOK, rec.Code, delivered)
					assert.True(t, ev.PolicyDecision.Allowed)
					assertRedactedStillValid(t, tc, delivered)
					return
				}
				require.Equal(t, http.StatusUnavailableForLegalReasons, rec.Code, delivered)
				assert.Equal(t, "pii_policy_violation", providerErrorType(t, rec))
				assert.False(t, ev.PolicyDecision.Allowed)
				want := "output_pii_blocked"
				if action == "redact" {
					want = "output_residual_pii_after_redaction"
				}
				assert.Contains(t, ev.PolicyDecision.Reasons, want)
			})
		}
	}
}

// assertRedactedStillValid: a redacted response keeps its shape; tool
// arguments stay JSON and keep their non-text values.
func assertRedactedStillValid(t *testing.T, tc coverageCase, delivered string) {
	t.Helper()
	switch {
	case tc.ctype == "text/plain":
		assert.Contains(t, delivered, "about the refund")
	case strings.HasPrefix(delivered, "{"):
		var doc map[string]interface{}
		require.NoError(t, json.Unmarshal([]byte(delivered), &doc), delivered)
		args := toolArguments(doc)
		if tc.rawText {
			assert.EqualValues(t, 1772057232, doc["result"].(map[string]interface{})["ts"], "numbers are not text")
			return
		}
		require.NotNil(t, args, delivered)
		assert.EqualValues(t, 1772057232, args["ref"], "the arguments stay JSON and keep their numbers")
		assert.NotEmpty(t, args["to"])
	default:
		assert.Contains(t, delivered, `"arguments":"{\"to\":`, "the redacted stream keeps the arguments JSON")
	}
}

// toolArguments returns the decoded arguments of the first tool call of a
// Chat Completions, Responses or Anthropic response.
func toolArguments(doc map[string]interface{}) map[string]interface{} {
	decode := func(s interface{}) map[string]interface{} {
		var out map[string]interface{}
		if str, ok := s.(string); ok && json.Unmarshal([]byte(str), &out) == nil {
			return out
		}
		return nil
	}
	if choices, ok := doc["choices"].([]interface{}); ok {
		call := choices[0].(map[string]interface{})["message"].(map[string]interface{})["tool_calls"].([]interface{})[0]
		return decode(call.(map[string]interface{})["function"].(map[string]interface{})["arguments"])
	}
	if output, ok := doc["output"].([]interface{}); ok {
		return decode(output[0].(map[string]interface{})["arguments"])
	}
	if content, ok := doc["content"].([]interface{}); ok {
		input, _ := content[0].(map[string]interface{})["input"].(map[string]interface{})
		return input
	}
	return nil
}

// TestResponseScanCoverage_Neighbours pins the edges of the fix.
func TestResponseScanCoverage_Neighbours(t *testing.T) {
	type neighbour struct {
		name, action, path, request, ctype, upstream string
		status                                       int
		delivered                                    bool // the upstream body reaches the client unchanged
	}
	chatArgs := func(args string) string {
		b, _ := json.Marshal(args)
		return `{"id":"c1","choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":` + string(b) + `}}]}}],"usage":{}}`
	}
	cases := []neighbour{
		{
			name: "clean JSON of an unknown shape with a timestamp is not a false positive", action: "block", path: chatPath, request: chatRequest, ctype: "application/json",
			upstream: `{"result":{"status":"ok","ts":1772057232}}`, status: http.StatusOK, delivered: true,
		},
		{
			name: "a provider error body still passes through", action: "block", path: chatPath, request: chatRequest, ctype: "application/json",
			upstream: `{"error":{"message":"invalid value for jan.kowalski@gmail.com"}}`, status: http.StatusBadRequest, delivered: true,
		},
		{name: "empty tool arguments", action: "redact", path: chatPath, request: chatRequest, ctype: "application/json", upstream: chatArgs(""), status: http.StatusOK, delivered: true},
		{name: "non-JSON tool arguments without personal data", action: "redact", path: chatPath, request: chatRequest, ctype: "application/json", upstream: chatArgs("not json"), status: http.StatusOK, delivered: true},
		{
			name: "non-JSON tool arguments with personal data are refused under redact", action: "redact", path: chatPath, request: chatRequest, ctype: "application/json",
			upstream: chatArgs("send to " + coveragePII), status: http.StatusUnavailableForLegalReasons,
		},
		{
			name: "non-JSON tool arguments with personal data are refused under block", action: "block", path: chatPath, request: chatRequest, ctype: "application/json",
			upstream: chatArgs("send to " + coveragePII), status: http.StatusUnavailableForLegalReasons,
		},
		{
			// Before #575 the text was redacted into a synthetic answer and
			// the tool call dropped; a stream that cannot be rebuilt whole is
			// refused instead.
			name: "a Chat stream with a clean tool call and personal data in its text is refused under redact", action: "redact", path: chatPath, request: chatStreamBody,
			ctype: "text/event-stream", upstream: `data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","content":"Contact ` + coveragePII + `"}}]}` + "\n\n" +
				`data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"f","arguments":"{}"}}]}}]}` + "\n\n" +
				`data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}` + "\n\n" + "data: [DONE]\n\n",
			status: http.StatusUnavailableForLegalReasons,
		},
		{
			name: "a large plain-text body is scanned whole", action: "block", path: chatPath, request: chatRequest, ctype: "text/plain",
			upstream: strings.Repeat("lorem ipsum dolor sit amet ", 40000) + coveragePII, status: http.StatusUnavailableForLegalReasons,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status := tc.status
			if status != http.StatusBadRequest {
				status = http.StatusOK
			}
			gw, _ := setupStreamGateway(t, tc.action, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.ctype)
				w.WriteHeader(status)
				_, _ = w.Write([]byte(tc.upstream))
			}, nil)
			rec := postCoverage(gw, tc.path, tc.request)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			if tc.delivered {
				assert.Equal(t, tc.upstream, rec.Body.String())
			} else {
				assert.NotContains(t, rec.Body.String(), coveragePII)
			}
		})
	}

	t.Run("a body with no string values records no_text_content, not a raw scan", func(t *testing.T) {
		const counted = `{"input_tokens":42}`
		gw, evStore := setupStreamGateway(t, "block", upstreamAnswering("application/json", counted, new(int)), nil)
		rec := postCoverage(gw, messagesPath+"/count_tokens", messagesRequest)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, counted, rec.Body.String())
		ev := lastGatewayEvidence(t, evStore, "test-tenant")
		require.NotNil(t, ev.Classification.ResponseScan)
		assert.Equal(t, evidence.ResponseScanIncompleteNoTextContent, ev.Classification.ResponseScan.IncompleteReason)
		assert.NotContains(t, ev.GatewayAnnotations, annotationRawTextScanned)
	})

	t.Run("the scanner failing on an unreadable body fails closed", func(t *testing.T) {
		const marker = "SCAN-FAILS-HERE"
		gw, evStore := setupStreamGateway(t, "block", upstreamAnswering("text/plain", "Contact "+coveragePII+" "+marker, new(int)), failOnMarkerScanner(t, marker))
		rec := postCoverage(gw, chatPath, chatRequest)
		require.Equal(t, http.StatusBadGateway, rec.Code, rec.Body.String())
		assert.Equal(t, "scanner_unavailable", providerErrorType(t, rec))
		assert.NotContains(t, rec.Body.String(), coveragePII)
		ev := lastGatewayEvidence(t, evStore, "test-tenant")
		require.NotNil(t, ev.Classification.ResponseScan)
		assert.Equal(t, evidence.ResponseScanIncompleteScannerUnavailable, ev.Classification.ResponseScan.IncompleteReason)
	})
}

// TestExtractResponsesToolOutputs_ContentParts (#575): a Responses
// function_call_output sent as an array of content parts is read like the
// string form: its text parts reach the tool-content observation.
func TestExtractResponsesToolOutputs_ContentParts(t *testing.T) {
	toolText := func(output string) string {
		req, err := ExtractOpenAI([]byte(`{"model":"m","input":[{"type":"function_call_output","call_id":"c1","output":` + output + `}]}`))
		require.NoError(t, err)
		assert.Empty(t, req.Text, "it is recorded, not enforced")
		return req.ToolText
	}
	got := toolText(`[{"type":"input_text","text":"customer ` + coveragePII + `"},{"type":"input_image","image_url":"https://x"}]`)
	assert.Contains(t, got, coveragePII)
	assert.Equal(t, toolText(`"customer `+coveragePII+`"`), got,
		"the array form is read exactly like the string form")
}

// The OpenShell delegated path runs the same scan over a held body: a JSON
// body of an unknown shape and a held stream with no event Talon reads are
// scanned whole under redact/block (text/* bodies already were), and the
// record says so.
func TestResponseScanCoverage_Delegated(t *testing.T) {
	unknownJSON := `{"result":{"message":"Contact ` + coveragePII + `","ts":1772057232}}`
	unreadableStream := "data: Contact " + coveragePII + "\n\n"
	for _, tc := range []struct {
		name, action, ctype, body string
		block                     bool
		code                      string
	}{
		{"unknown JSON block", "block", "application/json", unknownJSON, true, "output_pii_blocked"},
		{"unknown JSON redact", "redact", "application/json", unknownJSON, false, ""},
		{"unreadable stream block", "block", "text/event-stream", unreadableStream, true, "output_pii_blocked"},
		{"unreadable stream redact", "redact", "text/event-stream", unreadableStream, true, "output_residual_pii_after_redaction"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gw, store := setupDelegatedGatewayWith(t, tc.action, nil, responseGoverned)
			require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
			st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, tc.ctype), Mode: ResponseModeWholeBody, Body: []byte(tc.body)})
			assert.Equal(t, tc.block, st.Block, "%+v", st)
			assert.Equal(t, tc.code, st.Code)
			if !tc.block {
				require.True(t, st.BodyChanged)
				assert.NotContains(t, string(st.Body), coveragePII)
				assert.True(t, json.Valid(st.Body), "the redacted body stays JSON: %s", st.Body)
				assert.Contains(t, string(st.Body), "1772057232", "numbers are not text and are kept")
			}
			recs := recordsOfType(t, store, InvocationTypeGatewayResponse)
			require.Len(t, recs, 1)
			r := recs[0]
			assert.True(t, r.Classification.OutputPIIDetected)
			require.NotNil(t, r.Classification.ResponseScan)
			assert.Equal(t, evidence.ResponseScanStatusComplete, r.Classification.ResponseScan.Status)
			assert.Contains(t, r.GatewayAnnotations, annotationRawTextScanned)
			assert.NotContains(t, mustJSON(t, r), coveragePII)
		})
	}

	t.Run("warn delivers an unknown JSON body unchanged and records no_text_content", func(t *testing.T) {
		gw, store := setupDelegatedGatewayWith(t, "warn", nil, responseGoverned)
		require.True(t, gw.EvaluateDelegated(context.Background(), delegatedReq(delegatedPrincipal(delegatedSubject), chatBody)).Allowed)
		st := gw.SettleDelegatedResponse(context.Background(), DelegatedResponseBody{Preflight: preflightFor(200, "application/json"), Mode: ResponseModeWholeBody, Body: []byte(unknownJSON)})
		assert.False(t, st.Block)
		assert.False(t, st.BodyChanged)
		recs := recordsOfType(t, store, InvocationTypeGatewayResponse)
		require.Len(t, recs, 1)
		require.NotNil(t, recs[0].Classification.ResponseScan)
		assert.Equal(t, evidence.ResponseScanIncompleteNoTextContent, recs[0].Classification.ResponseScan.IncompleteReason)
		assert.NotContains(t, recs[0].GatewayAnnotations, annotationRawTextScanned)
	})
}
