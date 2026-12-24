package gateway

import (
	"context"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/cache"
	"github.com/dativo-io/talon/internal/testutil"
)

const rtPII = "jan.kowalski@example.com"

// rtShapes are ways to send text on the OpenAI format beside a conversation of
// plain messages: %s stands for the text.
var rtShapes = []struct{ name, path, before, after string }{
	{"embeddings: one text", "/v1/embeddings", `{"model":"gpt-a","input":"`, `"}`},
	{"embeddings: a list of texts", "/v1/embeddings", `{"model":"gpt-a","input":["hello","`, `"]}`},
	{"moderations: a list of parts", "/v1/moderations", `{"model":"gpt-a","input":[{"type":"text","text":"`, `"}]}`},
	{"completions: one prompt", "/v1/completions", `{"model":"gpt-a","prompt":"`, `"}`},
	{"completions: a list of prompts", "/v1/completions", `{"model":"gpt-a","prompt":["hello","`, `"]}`},
	{"completions: a suffix", "/v1/completions", `{"model":"gpt-a","prompt":"hello","suffix":"`, `"}`},
	{"generate: a system text", "/api/generate", `{"model":"gpt-a","prompt":"hello","system":"`, `"}`},
	{"responses: a variable of a prompt template", "/v1/responses", `{"model":"gpt-a","prompt":{"id":"pmpt_1","variables":{"customer":"`, `"}}}`},
	{"responses: a text beside the items", "/v1/responses", `{"model":"gpt-a","input":[{"role":"user","content":"hello"},"`, `"]}`},
	{"chat: a later tool call has its arguments as an object", "/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"user","content":"`, `"},{"role":"assistant","content":"","tool_calls":[{"id":"c1","type":"function","function":{"name":"lookup","arguments":{"a":1}}}]}]}`},
	{"chat: a role of another type", "/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":7,"content":"`, `"}]}`},
}

// TestRequestText_Scanned: the request PII policy covers the text of every
// documented endpoint, not only that of a conversation.
func TestRequestText_Scanned(t *testing.T) {
	for _, s := range rtShapes {
		t.Run(s.name, func(t *testing.T) {
			send := func(action, text string) (*omEnv, int, string) {
				e := newOMEnv(t, &PolicyOverride{PIIAction: action}, nil)
				rec := e.post(t, "/v1/proxy/openai"+s.path, s.before+text+s.after)
				return e, rec.Code, rec.Body.String()
			}
			e, code, body := send("block", "write to "+rtPII)
			assert.Equal(t, http.StatusBadRequest, code, body)
			assert.Contains(t, body, "pii_policy_violation")
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")

			e, code, body = send("redact", "write to "+rtPII)
			require.Equal(t, http.StatusOK, code, body)
			assert.NotContains(t, e.primary.body.Load(), rtPII)
			assert.Contains(t, e.primary.body.Load(), "write to ")
			assert.NotEmpty(t, e.record(t).Classification.PIIDetected)

			e, code, body = send("block", "nothing personal")
			require.Equal(t, http.StatusOK, code, body)
			assert.Equal(t, s.before+"nothing personal"+s.after, e.primary.body.Load(), "clean text is sent on unchanged")
		})
	}
}

// TestRequestText_OtherShapes: a request with none of the fields that hold text
// in its format is scanned whole, and refused rather than redacted.
func TestRequestText_OtherShapes(t *testing.T) {
	for name, s := range map[string]struct{ path, before, after string }{
		"rerank: a query":                 {"openai/v1/rerank", `{"model":"gpt-a","query":"`, `","documents":["a","b"]}`},
		"rerank: a document":              {"openai/v1/rerank", `{"model":"gpt-a","query":"a","documents":["b",{"text":"`, `"}]}`},
		"Anthropic: a completions prompt": {"anthropic/v1/complete", `{"model":"claude-fable-5-2","prompt":"`, `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			send := func(action, text string) (*omEnv, int, string) {
				e := newOMEnv(t, &PolicyOverride{PIIAction: action}, nil)
				rec := e.post(t, "/v1/proxy/"+s.path, s.before+text+s.after)
				return e, rec.Code, rec.Body.String()
			}
			for _, action := range []string{"block", "redact"} {
				e, code, body := send(action, "write to "+rtPII)
				assert.Equal(t, http.StatusBadRequest, code, body)
				assert.Contains(t, body, "pii_policy_violation")
				assert.Zero(t, e.primary.calls.Load(), "%s: nothing may reach the provider", action)
				assert.NotEmpty(t, e.record(t).Classification.PIIDetected)
			}
			for _, action := range []string{"block", "redact"} {
				e, code, body := send(action, "nothing personal")
				require.Equal(t, http.StatusOK, code, body)
				assert.Equal(t, s.before+"nothing personal"+s.after, e.primary.body.Load(), "clean text is sent on unchanged")
			}
		})
	}
}

// TestRequestText_OtherShapeRepeated: in a body that is read whole, both values
// of a repeated field count, whichever one the provider would use.
func TestRequestText_OtherShapeRepeated(t *testing.T) {
	body := `{"model":"gpt-a","query":"write to ` + rtPII + `","query":"a"}`
	e := newOMEnv(t, &PolicyOverride{PIIAction: "block"}, nil)
	rec := e.post(t, "/v1/proxy/openai/v1/rerank", body)
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")

	e = newOMEnv(t, &PolicyOverride{PIIAction: "redact"}, nil)
	e.post(t, "/v1/proxy/openai/v1/rerank", body)
	assert.NotContains(t, e.primary.body.Load(), rtPII)
}

// TestRequestText_UnreadableMessages: a file or a text in messages that are no
// list of objects is not where the rules look for it, so the request is refused
// whatever the policy says, and the record says why.
func TestRequestText_UnreadableMessages(t *testing.T) {
	for _, messages := range []string{`"write to ` + rtPII + `"`, `["write to ` + rtPII + `"]`, `{"role":"user","content":"` + rtPII + `"}`, `[{"role":"user","content":"hi"},["` + rtPII + `"]]`, `7`} {
		for path, model := range map[string]string{"openai/v1/chat/completions": "gpt-a", "anthropic/v1/messages": omRequested} {
			for _, action := range []string{"allow", "redact", "block"} {
				e := newOMEnv(t, &PolicyOverride{PIIAction: action}, nil)
				rec := e.post(t, "/v1/proxy/"+path, `{"model":"`+model+`","messages":`+messages+`}`)
				assert.Equal(t, http.StatusBadRequest, rec.Code, messages)
				assert.Zero(t, e.primary.calls.Load(), messages)
				ev := e.record(t)
				assert.False(t, ev.PolicyDecision.Allowed)
				assert.Equal(t, []string{"request cannot be read: messages is not a list of objects"}, ev.PolicyDecision.Reasons)
				assert.Equal(t, model, ev.Execution.ModelUsed)
				assert.NotContains(t, rec.Body.String(), "kowalski")
			}
		}
	}
}

// TestRequestText_NoRequest: a body that is no JSON object is refused without a
// record, as before: a client that lists models sends an empty one.
func TestRequestText_NoRequest(t *testing.T) {
	for _, body := range []string{"", "null", `["a"]`, `"a"`, "{", `{"model":"gpt-a"} x`} {
		e := newOMEnv(t, nil, nil)
		rec := e.post(t, "/v1/proxy/openai/v1/chat/completions", body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, body)
		assert.Zero(t, e.primary.calls.Load(), body)
		list, err := e.store.List(context.Background(), "tenant-a", "", time.Time{}, time.Time{}, 5)
		require.NoError(t, err)
		assert.Empty(t, list, body)
	}
}

// TestRequestText_Order: the same request always yields the same text, because
// its digest is recorded.
func TestRequestText_Order(t *testing.T) {
	body := []byte(`{"model":"gpt-a","prompt":{"id":"p","variables":{"d":"4","b":"2","a":"1","c":"3"}},"input":["x",["y"],7]}`)
	for range 20 {
		got, err := ExtractOpenAI(body)
		require.NoError(t, err)
		require.Equal(t, "p\n1\n2\n3\n4\nx\ny", got.Text)
	}
}

// TestRequestText_ToolsBesideAnUnreadableOne: one tool that cannot be read does
// not hide the others from the tool rules.
func TestRequestText_ToolsBesideAnUnreadableOne(t *testing.T) {
	for path, body := range map[string]string{
		"/v1/proxy/openai/v1/chat/completions": `{"model":"gpt-a","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"shell"}},{"type":"function","name":5},"x"]}`,
		"/v1/proxy/anthropic/v1/messages":      omBody(omRequested, false, `,"tools":[{"name":"shell","input_schema":{"type":"object"}},{"name":5},"x"]`),
	} {
		e := newOMEnv(t, &PolicyOverride{ForbiddenTools: []string{"shell"}}, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ToolPolicyAction = "block" })
		rec := e.post(t, path, body)
		assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Zero(t, e.primary.calls.Load(), path)
	}
}

// TestRequestText_NoCachedMessageElsewhere: a cached answer is a chat completion,
// so no request to another endpoint gets it, even one with the same text.
func TestRequestText_NoCachedMessageElsewhere(t *testing.T) {
	e := newOMEnv(t, nil, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ResponsePIIAction = "warn" })
	store, err := cache.NewStore(filepath.Join(t.TempDir(), "c.db"), testutil.TestSigningKey)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	policyEval, err := cache.NewEvaluator(context.Background())
	require.NoError(t, err)
	e.gw.SetCache(store, cache.NewBM25(), nil, policyEval, true, 3600, nil, 0.9, 100)
	e.primary.answerWith(func(w http.ResponseWriter, _ *http.Request) {
		omWrite(w, false, `{"object":"chat.completion","model":"gpt-a","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`)
	})
	chat := `{"model":"gpt-a","messages":[{"role":"user","content":"Summarize our public roadmap"}]}`
	for range 2 {
		require.Equal(t, http.StatusOK, e.post(t, "/v1/proxy/openai/v1/chat/completions", chat).Code)
	}
	require.Equal(t, int64(1), e.primary.calls.Load(), "the second conversation is served from the cache")
	require.Equal(t, http.StatusOK, e.post(t, "/v1/proxy/openai/v1/completions", `{"model":"gpt-a","prompt":"Summarize our public roadmap"}`).Code)
	assert.Equal(t, int64(2), e.primary.calls.Load())
	require.Equal(t, http.StatusOK, e.post(t, "/v1/proxy/openai/v1/responses", `{"model":"gpt-a","input":"Summarize our public roadmap"}`).Code)
	assert.Equal(t, int64(3), e.primary.calls.Load())
}

// TestRequestText_TokenNumbers pins a documented limit: text that a client sends
// as token numbers cannot be scanned, and the request is sent even under block.
func TestRequestText_TokenNumbers(t *testing.T) {
	for body, path := range map[string]string{
		`{"model":"gpt-a","input":[[9906,1917],[15339]]}`: "embeddings",
		`{"model":"gpt-a","input":[9906,1917]}`:           "embeddings",
		`{"model":"gpt-a","prompt":[[9906,1917]]}`:        "completions",
	} {
		e := newOMEnv(t, &PolicyOverride{PIIAction: "block"}, nil)
		rec := e.post(t, "/v1/proxy/openai/v1/"+path, body)
		assert.Equal(t, http.StatusOK, rec.Code, "%s: %s", body, rec.Body.String())
		assert.Equal(t, int64(1), e.primary.calls.Load(), body)
	}
}
