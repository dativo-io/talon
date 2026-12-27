package azure_openai

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func configured(t *testing.T, configYAML string) llm.Provider {
	t.Helper()
	p, err := llm.NewProvider("azure-openai", []byte(configYAML))
	require.NoError(t, err)
	return p
}

func TestAzureOpenAIMetadata(t *testing.T) {
	p := &AzureOpenAIProvider{}
	meta := p.Metadata()
	assert.Equal(t, "azure-openai", meta.ID)
	assert.Equal(t, "EU", meta.Jurisdiction)
	assert.True(t, meta.Wizard.SuggestEUStrict)
	assert.Len(t, meta.EURegions, 4)
	assert.Len(t, meta.Wizard.AvailableRegions, 5)
}

// A resource is in the EU only when the configuration says so: this ends up in
// signed evidence.
func TestAzureOpenAIMetadata_JurisdictionFollowsTheRegion(t *testing.T) {
	for region, want := range map[string]string{"westeurope": "EU", "WestEurope": "EU", "eastus": "US", "": "US"} {
		p := configured(t, "{resource_name: res, region: '"+region+"'}")
		assert.Equal(t, want, p.Metadata().Jurisdiction, "region %q", region)
	}
}

func TestAzureOpenAIValidateConfig(t *testing.T) {
	var missing *llm.MissingSettingError
	require.ErrorAs(t, configured(t, "").ValidateConfig(), &missing)
	assert.Equal(t, "resource_name", missing.Setting)
	require.ErrorContains(t, configured(t, "{resource_name: 'https://res.openai.azure.com', api_key: k}").ValidateConfig(), "is not a resource name")
	require.ErrorIs(t, configured(t, "resource_name: res").ValidateConfig(), llm.ErrNoAPIKey)
	require.NoError(t, configured(t, "{resource_name: res, api_key: k}").ValidateConfig())
	require.NoError(t, configured(t, "{base_url: 'https://llm.example', api_key: k}").ValidateConfig())
}

func TestAzureOpenAIGenerate_Address(t *testing.T) {
	for configYAML, want := range map[string]string{
		"resource_name: my-res":                                       "https://my-res.openai.azure.com/openai/v1/chat/completions",
		"base_url: https://my-res.openai.azure.com/":                  "https://my-res.openai.azure.com/openai/v1/chat/completions",
		"base_url: https://my-res.services.ai.azure.com/openai/v1":    "https://my-res.services.ai.azure.com/openai/v1/chat/completions",
		"{resource_name: my-res, base_url: 'https://azure.internal'}": "https://azure.internal/openai/v1/chat/completions",
	} {
		sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
		p := configured(t, configYAML).(llm.KeyedProvider).WithAPIKey("k").WithHTTPClient(sent.Client())
		resp, err := p.Generate(t.Context(), testutil.Prompt("gpt-4o"))
		require.NoError(t, err)
		assert.Equal(t, "hello", resp.Content)
		assert.Equal(t, []int{5, 2}, []int{resp.InputTokens, resp.OutputTokens})
		assert.Equal(t, want, sent.Request.URL.String())
		assert.Equal(t, "k", sent.Request.Header.Get("api-key"))
		assert.Empty(t, sent.Request.Header.Get("Authorization"))
	}
}

func TestAzureOpenAIGenerate_Body(t *testing.T) {
	for _, tt := range []struct{ configYAML, model, want string }{
		{
			"{resource_name: res, api_key: k}", "gpt-4.1",
			`{"model":"gpt-4.1","messages":[{"role":"user","content":"hi"}],"max_tokens":50,"temperature":0.7}`,
		},
		{ // reasoning models refuse max_tokens and temperature
			"{resource_name: res, api_key: k}", "gpt-5-mini",
			`{"model":"gpt-5-mini","messages":[{"role":"user","content":"hi"}],"max_completion_tokens":6050}`,
		},
		{
			"{resource_name: res, api_key: k, deployment_name: prod}", "gpt-4o",
			`{"model":"prod","messages":[{"role":"user","content":"hi"}],"max_tokens":50,"temperature":0.7}`,
		},
	} {
		sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
		_, err := configured(t, tt.configYAML).WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt(tt.model))
		require.NoError(t, err)
		assert.JSONEq(t, tt.want, sent.Body)
	}
}

// Nothing is sent before the configuration is complete.
func TestAzureOpenAIGenerate_IncompleteConfigSendsNothing(t *testing.T) {
	for _, configYAML := range []string{"", "api_key: k", "resource_name: res"} {
		sent := &testutil.Recorder{Answer: testutil.ChatAnswer}
		_, err := configured(t, configYAML).WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("gpt-4o"))
		require.Error(t, err)
		assert.Nil(t, sent.Request)
	}
}

func TestAzureOpenAIGenerate_Errors(t *testing.T) {
	for status, code := range map[int]string{401: "auth_failed", 403: "auth_failed", 404: "model_not_found", 429: "rate_limit", 500: "server_error", 400: "invalid_request"} {
		for _, body := range []string{`{"error":{"code":"x","message":"told you so"}}`, `<html>`} {
			sent := &testutil.Recorder{Status: status, Answer: body}
			_, err := configured(t, "{resource_name: res, api_key: k}").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("gpt-4o"))
			var pe *llm.ProviderError
			require.True(t, errors.As(err, &pe), "%d: %v", status, err)
			assert.Equal(t, code, pe.Code, "status %d", status)
			assert.Equal(t, "azure-openai", pe.Provider)
		}
	}
}

func TestAzureOpenAIWithHTTPClient(t *testing.T) {
	p := configured(t, "resource_name: res")
	assert.NotSame(t, p, p.WithHTTPClient(&http.Client{}))
}
