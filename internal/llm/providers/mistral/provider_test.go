package mistral

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func TestMistralMetadata(t *testing.T) {
	p := &MistralProvider{}
	meta := p.Metadata()
	assert.Equal(t, "mistral", meta.ID)
	assert.Equal(t, "EU", meta.Jurisdiction)
	assert.Equal(t, 50, meta.Wizard.Order)
}

func TestMistralGenerate_Success(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "Bearer key", r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"content": "Hi"}, "finish_reason": "stop"},
			},
			"usage": map[string]int{"prompt_tokens": 5, "completion_tokens": 2},
		})
	}))
	defer ts.Close()
	p := &MistralProvider{apiKey: "key", baseURL: ts.URL, httpClient: ts.Client()}
	resp, err := p.Generate(context.Background(), &llm.Request{
		Model: "mistral-small", Messages: []llm.Message{{Role: "user", Content: "Hi"}}, MaxTokens: 10,
	})
	require.NoError(t, err)
	assert.Equal(t, "Hi", resp.Content)
}

func TestMistralGenerate_InvalidBaseURL(t *testing.T) {
	// Invalid URL causes NewRequestWithContext to fail; we must return error, not panic.
	p := &MistralProvider{apiKey: "key", baseURL: "://invalid-scheme", httpClient: &http.Client{}}
	_, err := p.Generate(context.Background(), &llm.Request{
		Model: "m", Messages: []llm.Message{{Role: "user", Content: "x"}}, MaxTokens: 1,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mistral:")
}

func TestMistralGenerate_AddressAndErrors(t *testing.T) {
	for configYAML, want := range map[string]string{
		"api_key: k": "https://api.mistral.ai/v1/chat/completions",
		"{api_key: k, base_url: 'https://mistral.internal/v1'}": "https://mistral.internal/v1/chat/completions",
	} {
		p, err := llm.NewProvider("mistral", []byte(configYAML))
		require.NoError(t, err)
		sent := &testutil.Recorder{Status: http.StatusTooManyRequests, Answer: `{"message":"slow down"}`}
		_, err = p.WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("mistral-small-latest"))
		assert.Equal(t, want, sent.Request.URL.String())
		// The failover goes on to the next model only for a transient error.
		assert.True(t, llm.ClassifyGenerateError(err).Transient, "%v", err)
	}
}

// The forms of docs.mistral.ai/resources/error-glossary. A 422 repeats the
// request beside the message, which must not get into the error.
func TestMistralGenerate_ErrorText(t *testing.T) {
	for _, tt := range []struct {
		status       int
		answer, want string
	}{
		{http.StatusUnauthorized, `{"detail":"Invalid API Key"}`, "mistral: auth_failed: HTTP 401: Invalid API Key"},
		{http.StatusTooManyRequests, `{"object":"error","message":"Rate limit exceeded","type":"rate_limited","param":null,"code":"1300","raw_status_code":429}`, "mistral: rate_limit: HTTP 429: Rate limit exceeded"},
		{http.StatusNotFound, `{"error":{"message":"no such model","type":"invalid_model","code":"1500"}}`, "mistral: model_not_found: HTTP 404: no such model"},
		{
			http.StatusUnprocessableEntity, `{"detail":[{"type":"missing","loc":["body","model"],"msg":"Field required","input":{"messages":"my prompt"}},{"loc":["body","messages",0],"msg":"Bad role","input":"my prompt"}]}`,
			"mistral: invalid_request: HTTP 422: body.model: Field required; body.messages.0: Bad role",
		},
		{http.StatusInternalServerError, `{"detail":{"reason":"?"}}`, "mistral: server_error: HTTP 500: no error message"},
		{http.StatusBadGateway, `<html>`, "mistral: server_error: HTTP 502: no error message"},
	} {
		p, err := llm.NewProvider("mistral", []byte("api_key: k"))
		require.NoError(t, err)
		sent := &testutil.Recorder{Status: tt.status, Answer: tt.answer}
		_, err = p.WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("mistral-small-latest"))
		require.EqualError(t, err, tt.want)
	}
}

func TestMistralGenerate_WithoutKeySendsNothing(t *testing.T) {
	p, err := llm.NewProvider("mistral", nil)
	require.NoError(t, err)
	sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
	_, err = p.WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("mistral-small-latest"))
	require.ErrorIs(t, err, llm.ErrNoAPIKey)
	assert.ErrorContains(t, err, "talon secrets set mistral-api-key")
	assert.Nil(t, sent.Request)
}
