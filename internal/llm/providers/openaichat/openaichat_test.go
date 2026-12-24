package openaichat

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func TestUnder(t *testing.T) {
	for _, tt := range []struct{ address, path, want string }{
		{"https://llm.example", "/v1", "https://llm.example/v1"},
		{"https://llm.example/", "/v1", "https://llm.example/v1"},
		{"https://llm.example/v1/", "/v1", "https://llm.example/v1"},
		{"https://llm.example/team-a", "/v1", "https://llm.example/team-a/v1"},
		{"https://llm.example/openai", "/openai/v1", "https://llm.example/openai/v1"},
		{"https://llm.example/openai/v1", "/openai/v1", "https://llm.example/openai/v1"},
		{"https://llm.example/myopenai", "/openai/v1", "https://llm.example/myopenai/openai/v1"},
	} {
		assert.Equal(t, tt.want, Under(tt.address, tt.path))
	}
}

// OpenAI's reasoning models refuse max_tokens and temperature; every other
// model may know nothing else.
func TestGenerate_ReasoningModels(t *testing.T) {
	const reasoning, other = `"max_completion_tokens":6050`, `"max_tokens":50,"temperature":0.7`
	for model, want := range map[string]string{
		"gpt-4o": other, "gpt-4.1-mini": other, "gpt-35-turbo": other, "my-model": other, "o-ring": other,
		"gpt-5-mini": reasoning, "gpt-5.5": reasoning, "gpt-6": reasoning, "gpt-10": reasoning, "o3": reasoning, "o4-mini": reasoning,
	} {
		sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
		resp, err := Endpoint{Provider: "p", BaseURL: "https://llm.example/v1", APIKey: "k", Client: sent.Client()}.Generate(t.Context(), testutil.Prompt(model))
		require.NoError(t, err, model)
		assert.Equal(t, "hello", resp.Content)
		assert.JSONEq(t, `{"model":"`+model+`","messages":[{"role":"user","content":"hi"}],`+want+`}`, sent.Body)
	}
}

func TestGenerate_NoChoices(t *testing.T) {
	sent := &testutil.Recorder{Answer: `{"choices":[]}`}
	_, err := Endpoint{Provider: "p", BaseURL: "https://llm.example/v1", Client: sent.Client()}.Generate(t.Context(), testutil.Prompt("m"))
	require.EqualError(t, err, "p: no choices")
	assert.False(t, llm.ClassifyGenerateError(err).Transient)
}
