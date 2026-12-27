package qwen

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func TestQwenMetadata(t *testing.T) {
	p := &QwenProvider{}
	meta := p.Metadata()
	assert.Equal(t, "qwen", meta.ID)
	assert.Equal(t, "CN", meta.Jurisdiction)
	assert.Equal(t, 80, meta.Wizard.Order)
}

func TestQwenGenerate(t *testing.T) {
	const intl = "https://dashscope-intl.aliyuncs.com"
	for configYAML, want := range map[string]string{
		"":                  "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions",
		"base_url: " + intl: intl + "/compatible-mode/v1/chat/completions",
		"base_url: " + intl + "/compatible-mode/v1":    intl + "/compatible-mode/v1/chat/completions",
		"base_url: " + intl + "/compatible-mode/v1///": intl + "/compatible-mode/v1/chat/completions",
	} {
		p, err := llm.NewProvider("qwen", []byte(configYAML))
		require.NoError(t, err)
		sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
		p = p.WithHTTPClient(sent.Client())

		_, err = p.Generate(t.Context(), testutil.Prompt("qwen-plus"))
		require.ErrorIs(t, err, llm.ErrNoAPIKey)
		assert.Nil(t, sent.Request, "nothing is sent without a key")

		resp, err := p.(llm.KeyedProvider).WithAPIKey("k").Generate(t.Context(), testutil.Prompt("qwen-plus"))
		require.NoError(t, err)
		assert.Equal(t, "hello", resp.Content)
		assert.Equal(t, want, sent.Request.URL.String())
		assert.Equal(t, "Bearer k", sent.Request.Header.Get("Authorization"))
		assert.JSONEq(t, `{"model":"qwen-plus","messages":[{"role":"user","content":"hi"}],"max_tokens":50,"temperature":0.7}`, sent.Body)
	}
}
