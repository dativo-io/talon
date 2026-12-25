package agent

import (
	"cmp"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	_ "github.com/dativo-io/talon/internal/llm/providers"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/secrets"
	"github.com/dativo-io/talon/internal/testutil"
)

// sentRequest is the request a provider would send. No connection is made.
type sentRequest struct{ req *http.Request }

func (s *sentRequest) RoundTrip(r *http.Request) (*http.Response, error) {
	s.req = r
	return nil, http.ErrServerClosed
}

// A key from the vault replaces the key of the configured provider and nothing
// else. The endpoint in particular stays: the request must not go to the
// provider's public API when the installation names another address (#762).
func TestProviderKeyFromVault_KeepsTheConfiguredProvider(t *testing.T) {
	prices := pricing.LoadOrDefault("")
	for _, tt := range []struct {
		provider, config, secret, model string
		url, header, value              string
		unpriced                        bool // the built-in list has no price for it
	}{
		{
			provider: "openai", config: "base_url: https://llm.internal.example/v1", secret: "openai-api-key", model: "gpt-4o",
			url: "https://llm.internal.example/v1/chat/completions", header: "Authorization", value: "Bearer vault-key",
		},
		{
			provider: "azure-openai", config: "{resource_name: res, region: westeurope}", secret: "azure-openai-key", model: "gpt-4o",
			url: "https://res.openai.azure.com/openai/v1/chat/completions", header: "Api-Key", value: "vault-key",
		},
		{
			provider: "mistral", config: "base_url: https://llm.internal.example", secret: "mistral-api-key", model: "mistral-small-latest",
			url: "https://llm.internal.example/v1/chat/completions", header: "Authorization", value: "Bearer vault-key",
		},
		{
			provider: "cohere", config: "base_url: https://llm.internal.example", secret: "cohere-api-key", model: "command-r",
			url: "https://llm.internal.example/v2/chat", header: "Authorization", value: "Bearer vault-key",
		},
		{
			provider: "qwen", config: "base_url: https://dashscope-intl.aliyuncs.com", secret: "dashscope-api-key", model: "qwen-plus",
			url: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1/chat/completions", header: "Authorization", value: "Bearer vault-key",
		},
		{
			provider: "generic-openai", config: "base_url: https://llm.internal.example", secret: "generic-openai-key", model: "my-model", unpriced: true,
			url: "https://llm.internal.example/v1/chat/completions", header: "Authorization", value: "Bearer vault-key",
		},
		{
			provider: "anthropic", config: "base_url: https://llm.internal.example", secret: "anthropic-api-key", model: "claude-sonnet-4-6",
			url: "https://llm.internal.example/v1/messages", header: "X-Api-Key", value: "vault-key",
		},
	} {
		t.Run(tt.provider, func(t *testing.T) {
			t.Setenv("OPENAI_API_KEY", "")
			t.Setenv("ANTHROPIC_API_KEY", "")
			vault, err := secrets.NewSecretStore(filepath.Join(t.TempDir(), "secrets.db"), testutil.TestEncryptionKey)
			require.NoError(t, err)
			t.Cleanup(func() { vault.Close() })
			require.NoError(t, vault.Set(t.Context(), tt.secret, []byte("vault-key"), secrets.ACL{}))
			configured, err := llm.NewProvider(tt.provider, []byte(tt.config))
			require.NoError(t, err)
			configured.(llm.PricingAware).SetPricing(prices)

			r := &Runner{secrets: vault}
			resolved, accessed := r.applyProviderKeyFromVaultOrEnv(t.Context(), &RunRequest{TenantID: "default", AgentName: "support"}, configured)

			assert.Equal(t, []string{tt.secret}, accessed)
			if !tt.unpriced {
				assert.Positive(t, resolved.EstimateCost(tt.model, 1000, 1000), "the prices stay")
			}
			sent := &sentRequest{}
			_, err = resolved.WithHTTPClient(&http.Client{Transport: sent}).Generate(t.Context(), &llm.Request{Model: tt.model, MaxTokens: 10})
			require.Error(t, err)
			require.NotNil(t, sent.req)
			assert.Equal(t, tt.url, sent.req.URL.String())
			assert.Equal(t, tt.value, sent.req.Header.Get(tt.header))
			assert.NotSame(t, configured, resolved, "the configured provider serves other tenants too")
		})
	}
}

// Which key a run uses when the environment and the vault both have one.
func TestProviderKey_EnvironmentOrVault(t *testing.T) {
	for _, tt := range []struct {
		name, provider, configured string // the key the provider was built with
		vault                      map[string]string
		want                       string
		accessed                   []string
	}{
		{name: "the environment comes first", provider: "azure-openai", configured: "env-key", vault: map[string]string{"azure-openai-key": "vault-key"}, want: "env-key"},
		{name: "the name of the variable works in the vault", provider: "mistral", vault: map[string]string{"MISTRAL_API_KEY": "vault-key"}, want: "vault-key", accessed: []string{"MISTRAL_API_KEY"}},
		// init writes key_env: OPENAI_API_KEY, which may be OpenAI's own key.
		{name: "an endpoint's own key comes before OPENAI_API_KEY", provider: "generic-openai", configured: "env-key", vault: map[string]string{"generic-openai-key": "vault-key"}, want: "vault-key", accessed: []string{"generic-openai-key"}},
		{name: "openai's key in the vault is not for another endpoint", provider: "generic-openai", vault: map[string]string{"OPENAI_API_KEY": "openai-key", "openai-api-key": "openai-key"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OPENAI_API_KEY", "openai-key")
			vault, err := secrets.NewSecretStore(filepath.Join(t.TempDir(), "secrets.db"), testutil.TestEncryptionKey)
			require.NoError(t, err)
			t.Cleanup(func() { vault.Close() })
			for name, value := range tt.vault {
				require.NoError(t, vault.Set(t.Context(), name, []byte(value), secrets.ACL{}))
			}
			configured, err := llm.NewProvider(tt.provider, []byte("{base_url: 'https://llm.internal.example', api_key: '"+tt.configured+"'}"))
			require.NoError(t, err)

			r := &Runner{secrets: vault}
			resolved, accessed := r.applyProviderKeyFromVaultOrEnv(t.Context(), &RunRequest{TenantID: "default", AgentName: "support"}, configured)
			assert.Equal(t, tt.accessed, accessed)
			sent := &sentRequest{}
			_, err = resolved.WithHTTPClient(&http.Client{Transport: sent}).Generate(t.Context(), &llm.Request{Model: "m", MaxTokens: 10})
			require.Error(t, err)
			require.NotNil(t, sent.req)
			assert.Equal(t, tt.want, cmp.Or(sent.req.Header.Get("Api-Key"), strings.TrimPrefix(sent.req.Header.Get("Authorization"), "Bearer ")))
		})
	}
}
