package openaichat

import (
	"fmt"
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

// Models of Mistral and Qwen that think take the same fields as the others, and
// Mistral's answer with a list of parts.
func TestGenerate_OtherThinkingModels(t *testing.T) {
	for model, want := range map[string]int{
		"mistral-large-latest": 6050, "mistral-large-4-0": 6050, "magistral-medium-latest": 6050, "qwen4-max": 6050, "qwen3.8-plus": 6050,
		"mistral-large-2512": 50, "mistral-small-latest": 50, "mistral-5-flash": 50, "qwen-plus": 50, "qwen3-max": 50,
	} {
		sent := &testutil.Recorder{Answer: `{"choices":[{"message":{"role":"assistant","content":[
			{"type":"thinking","thinking":[{"type":"text","text":"hm"}]},{"type":"text","text":"hel"},{"type":"text","text":"lo"}]},"finish_reason":"stop"}]}`}
		resp, err := Endpoint{Provider: "p", BaseURL: "https://llm.example/v1", Client: sent.Client()}.Generate(t.Context(), testutil.Prompt(model))
		require.NoError(t, err, model)
		assert.Equal(t, "hello", resp.Content)
		assert.JSONEq(t, fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}],"max_tokens":%d,"temperature":0.7}`, model, want), sent.Body)
	}
}

// Mistral ends a generation that failed with "error" and status 200.
func TestGenerate_AnswerEndsWithAnError(t *testing.T) {
	generate := func(content string) (*llm.Response, error) {
		sent := &testutil.Recorder{Answer: `{"choices":[{"message":{"role":"assistant","content":` + content + `},"finish_reason":"error"}]}`}
		return Endpoint{Provider: "p", BaseURL: "https://llm.example/v1", Client: sent.Client()}.Generate(t.Context(), testutil.Prompt("m"))
	}
	_, err := generate(`""`)
	require.EqualError(t, err, "p: server_error: the answer ended with an error")
	assert.True(t, llm.ClassifyGenerateError(err).Transient, "the run moves on to the next model")

	resp, err := generate(`"half an"`)
	require.NoError(t, err)
	assert.Equal(t, llm.FinishLength, resp.Finish())
}

func TestGenerate_NoChoices(t *testing.T) {
	sent := &testutil.Recorder{Answer: `{"choices":[]}`}
	_, err := Endpoint{Provider: "p", BaseURL: "https://llm.example/v1", Client: sent.Client()}.Generate(t.Context(), testutil.Prompt("m"))
	require.EqualError(t, err, "p: no choices")
	assert.False(t, llm.ClassifyGenerateError(err).Transient)
}
