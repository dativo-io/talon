package generic_openai

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func configured(t *testing.T, configYAML string) llm.Provider {
	t.Helper()
	p, err := llm.NewProvider("generic-openai", []byte(configYAML))
	require.NoError(t, err)
	return p
}

func TestGenericOpenAIMetadata(t *testing.T) {
	p := &GenericOpenAIProvider{jurisdiction: "EU"}
	meta := p.Metadata()
	assert.Equal(t, "generic-openai", meta.ID)
	assert.Equal(t, "EU", meta.Jurisdiction)
	assert.Equal(t, 100, meta.Wizard.Order)
}

func TestGenericOpenAIMetadata_DefaultJurisdiction(t *testing.T) {
	p := &GenericOpenAIProvider{}
	meta := p.Metadata()
	assert.Equal(t, "US", meta.Jurisdiction)
	assert.Equal(t, "US", configured(t, "").Metadata().Jurisdiction)
	assert.Equal(t, "LOCAL", configured(t, "jurisdiction: local").Metadata().Jurisdiction)
}

func TestGenericOpenAIGenerate(t *testing.T) {
	for _, tt := range []struct{ configYAML, url, auth string }{
		{"{base_url: 'https://llm.example/', api_key: k}", "https://llm.example/v1/chat/completions", "Bearer k"},
		// A self-hosted endpoint may take no key.
		{"base_url: http://127.0.0.1:8000/v1", "http://127.0.0.1:8000/v1/chat/completions", ""},
	} {
		sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
		resp, err := configured(t, tt.configYAML).WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("my-model"))
		require.NoError(t, err)
		assert.Equal(t, "hello", resp.Content)
		assert.Equal(t, tt.url, sent.Request.URL.String())
		assert.Equal(t, tt.auth, sent.Request.Header.Get("Authorization"))
	}
}

func TestGenericOpenAIGenerate_WithoutAddressSendsNothing(t *testing.T) {
	sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
	_, err := configured(t, "api_key: k").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("my-model"))
	var missing *llm.MissingSettingError
	require.ErrorAs(t, err, &missing)
	assert.Equal(t, "base_url", missing.Setting)
	assert.Nil(t, sent.Request)
}

func TestGenericOpenAIWithHTTPClient(t *testing.T) {
	p := configured(t, "base_url: https://example.com")
	p2 := p.WithHTTPClient(&http.Client{})
	assert.Equal(t, "generic-openai", p2.Name())
	assert.NotSame(t, p, p2)
}
