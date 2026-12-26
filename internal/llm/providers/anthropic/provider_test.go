package anthropic

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/pricing"
)

func newAnthropicTestServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *AnthropicProvider) {
	t.Helper()
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	prov := &AnthropicProvider{
		apiKey:     "test-anthropic-key",
		httpClient: ts.Client(),
		baseURL:    ts.URL,
	}
	return ts, prov
}

func TestAnthropicGenerate_Success(t *testing.T) {
	_, provider := newAnthropicTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "test-anthropic-key", r.Header.Get("x-api-key"))
		var reqBody anthropicRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&reqBody))
		assert.Equal(t, "claude-sonnet-4-20250514", reqBody.Model)

		resp := anthropicResponse{
			ID: "msg_test123",
			Content: []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			}{{Type: "text", Text: "Hello from Claude!"}},
			StopReason: "end_turn",
			Usage: struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			}{15, 5},
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp)
	})

	resp, err := provider.Generate(context.Background(), &llm.Request{
		Model: "claude-sonnet-4-20250514", Messages: []llm.Message{{Role: "user", Content: "Hello Claude"}},
		Temperature: 0.7, MaxTokens: 100,
	})
	require.NoError(t, err)
	assert.Equal(t, "Hello from Claude!", resp.Content)
	assert.Equal(t, "end_turn", resp.FinishReason)
	assert.Equal(t, 15, resp.InputTokens)
	assert.Equal(t, 5, resp.OutputTokens)
}

func TestAnthropicGenerate_AuthError(t *testing.T) {
	_, provider := newAnthropicTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})

	_, err := provider.Generate(context.Background(), &llm.Request{
		Model: "claude-3", Messages: []llm.Message{{Role: "user", Content: "Hi"}}, MaxTokens: 10,
	})
	require.Error(t, err)
	var pe *llm.ProviderError
	assert.ErrorAs(t, err, &pe)
	assert.Equal(t, "auth_failed", pe.Code)
}

// From 4.7 on, Claude refuses a temperature. From 5 on it thinks before it
// answers, and the output limit covers that too.
func TestAnthropicGenerate_LimitsByModel(t *testing.T) {
	for model, thinks := range map[string]bool{
		"claude-haiku-4-5": false, "claude-sonnet-4-6": false,
		"claude-opus-4-8": true, "claude-haiku-5-5": true, "claude-sonnet-5-6": true,
	} {
		t.Run(model, func(t *testing.T) {
			var body map[string]any
			var allowed time.Duration
			_, provider := newAnthropicTestServer(t, func(w http.ResponseWriter, r *http.Request) {
				assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				_, _ = w.Write([]byte(`{"content":[{"type":"thinking","thinking":"","signature":"s"},{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":3,"output_tokens":40}}`))
			})
			provider.httpClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				deadline, _ := r.Context().Deadline()
				allowed = time.Until(deadline)
				return http.DefaultTransport.RoundTrip(r)
			})}
			resp, err := provider.Generate(t.Context(), &llm.Request{
				Model: model, Messages: []llm.Message{{Role: "user", Content: "Hi"}}, Temperature: 0.5, MaxTokens: 50,
			})
			require.NoError(t, err)
			assert.Equal(t, "ok", resp.Content, "the answer is the text after the thinking")
			if thinks {
				assert.NotContains(t, body, "temperature")
				assert.EqualValues(t, 50+llm.ThinkingTokens, body["max_tokens"])
				assert.InDelta(t, llm.TimeoutThinkingCall.Seconds(), allowed.Seconds(), 5)
				return
			}
			assert.EqualValues(t, 0.5, body["temperature"])
			assert.EqualValues(t, 50, body["max_tokens"])
			assert.InDelta(t, llm.TimeoutLLMCall.Seconds(), allowed.Seconds(), 5)
		})
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A run moves on to its fallback_chain only for a failure that another
// provider may not have. 529 is Anthropic's "overloaded".
func TestAnthropicGenerate_StatusDecidesFailover(t *testing.T) {
	for status, want := range map[int]struct {
		code      string
		transient bool
	}{
		429: {"rate_limit", true}, 500: {"server_error", true}, 504: {"server_error", true}, 529: {"server_error", true},
		400: {"invalid_request", false}, 401: {"auth_failed", false}, 403: {"auth_failed", false}, 404: {"model_not_found", false},
	} {
		for body, message := range map[string]string{
			`{"type":"error","error":{"type":"some_error","message":"What went wrong"}}`: "What went wrong",
			`<html>upstream</html>`: "no error message",
		} {
			_, provider := newAnthropicTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				_, _ = w.Write([]byte(body))
			})
			_, err := provider.Generate(t.Context(), &llm.Request{Model: "claude-haiku-5-5", Messages: []llm.Message{{Role: "user", Content: "Hi"}}, MaxTokens: 10})
			var pe *llm.ProviderError
			if assert.ErrorAs(t, err, &pe, "HTTP %d", status) {
				assert.Equal(t, want.code, pe.Code, "HTTP %d", status)
				assert.Equal(t, fmt.Sprintf("HTTP %d: %s", status, message), pe.Message)
			}
			assert.Equal(t, want.transient, llm.ClassifyGenerateError(err).Transient, "HTTP %d", status)
		}
	}
}

func TestAnthropicMetadata(t *testing.T) {
	prov := &AnthropicProvider{apiKey: "x", baseURL: "https://api.anthropic.com"}
	meta := prov.Metadata()
	assert.Equal(t, "anthropic", meta.ID)
	assert.Equal(t, "US", meta.Jurisdiction)
	assert.Equal(t, 20, meta.Wizard.Order)
}

func TestAnthropicValidateConfig(t *testing.T) {
	p1 := &AnthropicProvider{apiKey: ""}
	require.Error(t, p1.ValidateConfig())
	p2 := &AnthropicProvider{apiKey: "sk-ant-x"}
	require.NoError(t, p2.ValidateConfig())
}

func TestAnthropicWithHTTPClient(t *testing.T) {
	prov := &AnthropicProvider{apiKey: "x", httpClient: &http.Client{}}
	p2 := prov.WithHTTPClient(&http.Client{})
	assert.NotNil(t, p2)
}

func TestAnthropicCostEstimation(t *testing.T) {
	pt, err := pricing.Load("../../../../pricing/models.yaml")
	if err != nil {
		t.Skipf("pricing file not found: %v", err)
	}
	prov := &AnthropicProvider{pricing: pt}
	cost := prov.EstimateCost("claude-sonnet-4-20250514", 1000, 500)
	assert.Greater(t, cost, 0.0)
}
