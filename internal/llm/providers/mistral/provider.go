package mistral

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/providers/openaichat"
	"github.com/dativo-io/talon/internal/pricing"
)

// MistralProvider implements llm.Provider for Mistral AI (OpenAI-compatible API).
//
//nolint:revive // type name matches package for clarity at call sites
type MistralProvider struct {
	apiKey     string
	baseURL    string
	httpClient *http.Client
	pricing    *pricing.PricingTable
}

type mistralConfig struct {
	APIKey  string `yaml:"api_key"` // #nosec G117 -- config unmarshaling from operator/vault, not a hardcoded secret
	BaseURL string `yaml:"base_url"`
}

func init() {
	llm.Register("mistral", func(configYAML []byte) (llm.Provider, error) {
		baseURL := "https://api.mistral.ai"
		apiKey := ""
		if len(configYAML) > 0 {
			var cfg mistralConfig
			if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
				return nil, fmt.Errorf("mistral config: %w", err)
			}
			apiKey = cfg.APIKey
			if cfg.BaseURL != "" {
				baseURL = strings.TrimRight(cfg.BaseURL, "/")
			}
		}
		return &MistralProvider{apiKey: apiKey, baseURL: baseURL, httpClient: &http.Client{}}, nil
	})
}

func (p *MistralProvider) Name() string { return "mistral" }
func (p *MistralProvider) Metadata() llm.ProviderMetadata {
	meta := mistralMetadata()
	if p.pricing != nil {
		meta.PricingAvailable = p.pricing.ModelCount(p.Name()) > 0
	}
	return meta
}

// Endpoint returns the address requests go to: the configured base_url, or Mistral's own, with /v1.
func (p *MistralProvider) Endpoint() string {
	return openaichat.Under(p.baseURL, "/v1")
}

func (p *MistralProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if err := p.ValidateConfig(); err != nil {
		return nil, err
	}
	return openaichat.Endpoint{
		Provider: p.Name(), BaseURL: p.Endpoint(), APIKey: p.apiKey, Client: p.httpClient,
	}.Generate(ctx, req)
}

func (p *MistralProvider) Stream(ctx context.Context, req *llm.Request, ch chan<- llm.StreamChunk) error {
	close(ch)
	return llm.ErrNotImplemented
}

// SetPricing injects the config-driven pricing table for cost estimation.
func (p *MistralProvider) SetPricing(pt *pricing.PricingTable) { p.pricing = pt }

func (p *MistralProvider) EstimateCost(model string, in, out int) float64 {
	if p.pricing == nil {
		return 0
	}
	cost, known := p.pricing.Estimate(p.Metadata().ID, model, in, out)
	if !known {
		pricing.WarnUnknownModelOnce(p.Metadata().ID, model)
	}
	return cost
}

func (p *MistralProvider) ValidateConfig() error {
	if strings.TrimSpace(p.apiKey) == "" {
		return llm.NoAPIKeyError(p.Name())
	}
	return nil
}

// HasAPIKey reports whether the provider was configured with a key.
func (p *MistralProvider) HasAPIKey() bool { return p.apiKey != "" }

// WithAPIKey returns a copy of the provider that uses key.
func (p *MistralProvider) WithAPIKey(key string) llm.Provider {
	c := *p
	c.apiKey = key
	return &c
}

func (p *MistralProvider) HealthCheck(ctx context.Context) error {
	return nil
}

func (p *MistralProvider) WithHTTPClient(client *http.Client) llm.Provider {
	return &MistralProvider{apiKey: p.apiKey, baseURL: p.baseURL, httpClient: client, pricing: p.pricing}
}
