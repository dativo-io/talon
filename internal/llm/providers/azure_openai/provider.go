package azure_openai

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/providers/openaichat"
	"github.com/dativo-io/talon/internal/pricing"
)

// AzureOpenAIProvider implements llm.Provider for Azure OpenAI, through its v1
// API: https://<resource>.openai.azure.com/openai/v1.
type AzureOpenAIProvider struct {
	apiKey     string
	resource   string
	baseURL    string // the resource's address, when it is not the public one
	region     string
	deployment string // when set, every model goes to this deployment
	httpClient *http.Client
	pricing    *pricing.PricingTable
}

type azureOpenAIConfig struct {
	APIKey     string `yaml:"api_key"` // #nosec G117 -- config unmarshaling from operator/vault, not a hardcoded secret
	Resource   string `yaml:"resource_name"`
	BaseURL    string `yaml:"base_url"`
	Deployment string `yaml:"deployment_name"`
	Region     string `yaml:"region"`
}

func init() {
	llm.Register("azure-openai", func(configYAML []byte) (llm.Provider, error) {
		var cfg azureOpenAIConfig
		if err := yaml.Unmarshal(configYAML, &cfg); err != nil {
			return nil, fmt.Errorf("azure-openai config: %w", err)
		}
		return &AzureOpenAIProvider{
			apiKey:     cfg.APIKey,
			resource:   strings.TrimSpace(cfg.Resource),
			baseURL:    strings.TrimSpace(cfg.BaseURL),
			region:     strings.ToLower(strings.TrimSpace(cfg.Region)),
			deployment: cfg.Deployment,
		}, nil
	})
}

func (p *AzureOpenAIProvider) Name() string { return "azure-openai" }

// Region returns the region the operator says the resource is in.
func (p *AzureOpenAIProvider) Region(string) string { return p.region }

func (p *AzureOpenAIProvider) Metadata() llm.ProviderMetadata {
	meta := azureOpenAIMetadata()
	// The static "EU" stands for the EU regions Azure offers. A configured
	// resource is in the EU only when its region is.
	if (p.resource != "" || p.baseURL != "") && !llm.IsEURegion("azure-openai", p.region) {
		meta.Jurisdiction = "US"
	}
	if p.pricing != nil {
		meta.PricingAvailable = p.pricing.ModelCount(p.Name()) > 0
	}
	return meta
}

// Endpoint returns the address requests go to: base_url, or the address of
// the named resource, with /openai/v1. "" when the settings name neither.
func (p *AzureOpenAIProvider) Endpoint() string {
	address := p.baseURL
	if address == "" {
		if p.resource == "" {
			return ""
		}
		address = "https://" + p.resource + ".openai.azure.com"
	}
	return openaichat.Under(address, "/openai/v1")
}

func (p *AzureOpenAIProvider) Generate(ctx context.Context, req *llm.Request) (*llm.Response, error) {
	if err := p.ValidateConfig(); err != nil {
		return nil, err
	}
	return openaichat.Endpoint{
		Provider: p.Name(), BaseURL: p.Endpoint(), APIKey: p.apiKey, KeyHeader: "api-key",
		Model: p.deployment, Client: p.httpClient,
	}.Generate(ctx, req)
}

func (p *AzureOpenAIProvider) Stream(ctx context.Context, req *llm.Request, ch chan<- llm.StreamChunk) error {
	close(ch)
	return llm.ErrNotImplemented
}

// SetPricing injects the config-driven pricing table for cost estimation.
func (p *AzureOpenAIProvider) SetPricing(pt *pricing.PricingTable) { p.pricing = pt }

func (p *AzureOpenAIProvider) EstimateCost(model string, in, out int) float64 {
	if p.pricing == nil {
		return 0
	}
	cost, known := p.pricing.Estimate(p.Metadata().ID, model, in, out)
	if !known {
		pricing.WarnUnknownModelOnce(p.Metadata().ID, model)
	}
	return cost
}

var resourceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

func (p *AzureOpenAIProvider) ValidateConfig() error {
	switch {
	case p.resource == "" && p.baseURL == "":
		return &llm.MissingSettingError{Provider: p.Name(), Setting: "resource_name", Hint: "the name of your Azure OpenAI resource, or set base_url to its address"}
	case p.baseURL == "" && !resourceName.MatchString(p.resource):
		return fmt.Errorf("azure-openai: resource_name %q is not a resource name: use the part before .openai.azure.com, or base_url for an address", p.resource)
	case p.apiKey == "":
		return llm.NoAPIKeyError(p.Name())
	}
	return nil
}

func (p *AzureOpenAIProvider) HealthCheck(ctx context.Context) error { return nil }

// HasAPIKey reports whether the provider was configured with a key.
func (p *AzureOpenAIProvider) HasAPIKey() bool { return p.apiKey != "" }

// WithAPIKey returns a copy of the provider that uses key.
func (p *AzureOpenAIProvider) WithAPIKey(key string) llm.Provider {
	c := *p
	c.apiKey = key
	return &c
}

// WithHTTPClient returns a copy of the provider using the given HTTP client (for tests and transport injection).
func (p *AzureOpenAIProvider) WithHTTPClient(client *http.Client) llm.Provider {
	c := *p
	c.httpClient = client
	return &c
}
