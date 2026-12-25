package llm

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestClaudeThinks(t *testing.T) {
	for model, want := range map[string]bool{
		"claude-instant-1.2": false, "claude-3-5-haiku-latest": false, "claude-3-7-sonnet-20250219": false,
		"claude-opus-4-20250514": false, "claude-opus-4-1-20250805": false, "claude-sonnet-4-5-20250929": false,
		"claude-haiku-4-5": false, "claude-opus-4-6": false, "claude-sonnet-4-6": false,
		"eu.anthropic.claude-sonnet-4-5-20250929-v1:0": false, "global.anthropic.claude-opus-4-6-v1": false,

		"claude-opus-4-7": true, "claude-opus-4-8": true, "claude-sonnet-5": true, "claude-haiku-5-5": true,
		"claude-sonnet-5-6": true, "claude-opus-5-6": true, "claude-fable-5-2": true, "claude-mythos-preview": true,
		"eu.anthropic.claude-haiku-5-5": true, "anthropic.claude-opus-4-7": true,

		"amazon.titan-text-express-v1": false, "eu.meta.llama3-2-3b-instruct-v1:0": false,
	} {
		assert.Equal(t, want, ClaudeThinks(model), model)
	}
}

func TestRequest_Limits(t *testing.T) {
	tokens, timeout := (&Request{MaxTokens: 2000}).Limits(false)
	assert.Equal(t, 2000, tokens)
	assert.Equal(t, time.Minute, timeout)

	tokens, timeout = (&Request{MaxTokens: 2000}).Limits(true)
	assert.Equal(t, 8000, tokens)
	assert.Equal(t, 3*time.Minute, timeout)
}

// The words are those of OpenAI, Mistral, Anthropic, Cohere, Google and Bedrock.
func TestResponse_Finish(t *testing.T) {
	for reason, want := range map[string]string{
		"stop": FinishStop, "end_turn": FinishStop, "COMPLETE": FinishStop, "": FinishStop,
		"length": FinishLength, "model_length": FinishLength, "max_tokens": FinishLength, "MAX_TOKENS": FinishLength,
		"model_context_window_exceeded": FinishLength, "error": FinishLength, "TIMEOUT": FinishLength, "OTHER": FinishLength,
		"content_filter": FinishWithheld, "refusal": FinishWithheld, "guardrail_intervened": FinishWithheld,
		"SAFETY": FinishWithheld, "RECITATION": FinishWithheld, "PROHIBITED_CONTENT": FinishWithheld,
	} {
		assert.Equal(t, want, (&Response{FinishReason: reason}).Finish(), reason)
	}
}
