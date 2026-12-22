package agent

import (
	"net/http"
	"path/filepath"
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
	}{
		{
			provider: "openai", config: "base_url: https://llm.internal.example/v1", secret: "openai-api-key", model: "gpt-4o",
			url: "https://llm.internal.example/v1/chat/completions", header: "Authorization", value: "Bearer vault-key",
		},
		{
			provider: "anthropic", config: "base_url: https://llm.internal.example", secret: "anthropic-api-key", model: "claude-sonnet-4-20250514",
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
			assert.Positive(t, resolved.EstimateCost(tt.model, 1000, 1000), "the prices stay")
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
