package cohere

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func TestCohereMetadata(t *testing.T) {
	p := &CohereProvider{}
	meta := p.Metadata()
	assert.Equal(t, "cohere", meta.ID)
	assert.Equal(t, "CA", meta.Jurisdiction)
	assert.Equal(t, 90, meta.Wizard.Order)
}

func configured(t *testing.T, configYAML string) llm.Provider {
	t.Helper()
	p, err := llm.NewProvider("cohere", []byte(configYAML))
	require.NoError(t, err)
	return p
}

func TestCohereGenerate(t *testing.T) {
	sent := &testutil.Recorder{Answer: `{"id":"x","finish_reason":"COMPLETE",
		"message":{"role":"assistant","content":[{"type":"thinking","thinking":"hm"},{"type":"text","text":"hel"},{"type":"text","text":"lo"}]},
		"usage":{"billed_units":{"input_tokens":5,"output_tokens":2.0},"tokens":{"input_tokens":71,"output_tokens":2}}}`}
	req := testutil.Prompt("command-a-03-2025")
	req.Messages = append([]llm.Message{{Role: "system", Content: "be brief"}}, req.Messages...)
	resp, err := configured(t, "api_key: k").WithHTTPClient(sent.Client()).Generate(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, &llm.Response{Content: "hello", FinishReason: "COMPLETE", InputTokens: 5, OutputTokens: 2, Model: "command-a-03-2025"}, resp, "billed units, not the counts with Cohere's own prompt")
	assert.Equal(t, "https://api.cohere.com/v2/chat", sent.Request.URL.String())
	assert.Equal(t, "Bearer k", sent.Request.Header.Get("Authorization"))
	assert.JSONEq(t, `{"model":"command-a-03-2025","messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}],"max_tokens":50,"temperature":0.7,"stream":false}`, sent.Body)
}

func TestCohereGenerate_ReasoningModel(t *testing.T) {
	sent := &testutil.Recorder{Answer: `{"finish_reason":"MAX_TOKENS","message":{"content":[{"type":"thinking","thinking":"hm"}]}}`}
	resp, err := configured(t, "api_key: k").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("command-a-reasoning-08-2025"))
	require.NoError(t, err)
	assert.Equal(t, llm.FinishLength, resp.Finish())
	assert.Contains(t, sent.Body, `"max_tokens":6050`)
}

// The counts come from outside. One that no answer can have must reach the
// runner as invalid, which books its own estimate (#584).
func TestCohereGenerate_Usage(t *testing.T) {
	for usage, want := range map[string][]int{
		`{"tokens":{"input_tokens":7,"output_tokens":3}}`:           {7, 3},
		`{"billed_units":{"input_tokens":1e30,"output_tokens":-4}}`: {-1, -1},
		`{}`: {0, 0},
	} {
		sent := &testutil.Recorder{Answer: `{"finish_reason":"COMPLETE","message":{"content":[{"type":"text","text":"x"}]},"usage":` + usage + `}`}
		resp, err := configured(t, "api_key: k").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("command-r"))
		require.NoError(t, err)
		assert.Equal(t, want, []int{resp.InputTokens, resp.OutputTokens}, usage)
	}
}

func TestCohereGenerate_Errors(t *testing.T) {
	for _, tt := range []struct {
		status    int
		answer    string
		want      string
		transient bool
	}{
		{http.StatusUnauthorized, `{"message":"invalid api token"}`, "cohere: auth_failed: HTTP 401: invalid api token", false},
		{http.StatusTooManyRequests, `{"message":"slow down"}`, "cohere: rate_limit: HTTP 429: slow down", true},
		{http.StatusBadGateway, `<html>`, "cohere: server_error: HTTP 502: no error message", true},
		{http.StatusOK, `{"finish_reason":"ERROR","message":{"content":[]}}`, "cohere: server_error: the answer ended with ERROR", true},
		{http.StatusOK, `not json`, "cohere: decoding the answer", false},
	} {
		sent := &testutil.Recorder{Status: tt.status, Answer: tt.answer}
		_, err := configured(t, "api_key: k").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("command-r"))
		require.ErrorContains(t, err, tt.want)
		assert.Equal(t, tt.transient, llm.ClassifyGenerateError(err).Transient, tt.want)
	}
}

func TestCohereGenerate_WithoutKeySendsNothing(t *testing.T) {
	sent := &testutil.Recorder{}
	_, err := configured(t, "").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("command-r"))
	require.ErrorIs(t, err, llm.ErrNoAPIKey)
	assert.Nil(t, sent.Request)
}
