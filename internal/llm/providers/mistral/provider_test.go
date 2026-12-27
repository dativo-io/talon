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

func TestMistralGenerate_WithoutKeySendsNothing(t *testing.T) {
	p, err := llm.NewProvider("mistral", nil)
	require.NoError(t, err)
	sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
	_, err = p.WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("mistral-small-latest"))
	require.ErrorIs(t, err, llm.ErrNoAPIKey)
	assert.ErrorContains(t, err, "talon secrets set mistral-api-key")
	assert.Nil(t, sent.Request)
}
