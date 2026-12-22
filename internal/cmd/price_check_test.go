package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/pricing"
)

func priceCheckGateway(models ...string) *gateway.GatewayConfig {
	return &gateway.GatewayConfig{Enabled: true, Providers: map[string]gateway.ProviderConfig{
		"openai": {Enabled: true, BaseURL: "https://api.openai.com", AllowedModels: models},
	}}
}

func scanAllowing(useCases map[string][]string) *agentcatalog.ScanResult {
	scan := &agentcatalog.ScanResult{}
	for name, models := range useCases {
		pol := &policy.Policy{Agent: policy.AgentConfig{Name: name}}
		pol.Policies.Models = &policy.ModelsConfig{Allowed: models}
		scan.Agents = append(scan.Agents, agentcatalog.CatalogAgent{Name: name, Path: "agents/" + name + "/agent.talon.yaml", Policy: pol})
	}
	return scan
}

// warningsOf collects the messages and models logged while fn runs.
func warningsOf(t *testing.T, fn func()) (messages, models []string) {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Logger
	log.Logger = zerolog.New(&buf)
	defer func() { log.Logger = prev }()
	fn()
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &m))
		require.Equal(t, "warn", m["level"])
		messages = append(messages, m["message"].(string))
		if model, ok := m["model"].(string); ok {
			models = append(models, model)
		}
	}
	return messages, models
}

// TestPriceWarnings_AtStartAndForWhatAReloadAdds (#760): serve names each
// configured model without a price once, and a reload only what it brings in.
func TestPriceWarnings_AtStartAndForWhatAReloadAdds(t *testing.T) {
	w := newPriceWarnings(pricing.LoadOrDefault(""), "pricing/models.yaml", priceCheckGateway("gpt-4o-mini", "gpt-9", "gpt-10"))

	messages, models := warningsOf(t, func() { w.log(scanAllowing(map[string][]string{"support": {"gpt-9"}})) })
	assert.Equal(t, []string{"gpt-10", "gpt-9"}, models)
	assert.Equal(t, "configured model has no price: the gateway refuses every request for it (pricing_unavailable)", messages[0])

	_, models = warningsOf(t, func() { w.log(scanAllowing(map[string][]string{"support": {"gpt-9"}})) })
	assert.Empty(t, models, "the same configuration is not repeated")

	scan := scanAllowing(map[string][]string{"support": {"gpt-9"}, "batch": {"gpt-4o-mini"}})
	scan.Agents[0].Policy.Policies.ModelRouting = &policy.ModelRoutingConfig{Tier0: &policy.TierConfig{Primary: "gpt-11"}}
	messages, models = warningsOf(t, func() { w.log(scan) })
	assert.Equal(t, []string{"gpt-11"}, models, "only the model the reload brought in")
	assert.Equal(t, []string{"configured model has no price: talon run does not refuse it, but its cost is unknown and no spending cap counts it"}, messages)

	native := newPriceWarnings(pricing.LoadOrDefault(""), "pricing/models.yaml", nil)
	messages, _ = warningsOf(t, func() { native.log(nil) })
	assert.Empty(t, messages, "nothing is configured, nothing is said")
}

// TestPriceWarnings_EveryProviderWithoutPrices: a provider none of whose models
// has a price is one warning, and a second such provider is another.
func TestPriceWarnings_EveryProviderWithoutPrices(t *testing.T) {
	gw := priceCheckGateway("gpt-4o-mini")
	for _, name := range []string{"proxy-a", "proxy-b"} {
		gw.Providers[name] = gateway.ProviderConfig{Enabled: true, BaseURL: "https://proxy.example.com"}
	}
	w := newPriceWarnings(pricing.LoadOrDefault(""), "pricing/models.yaml", gw)
	messages, _ := warningsOf(t, func() { w.log(nil) })
	const want = "configured provider has no model with a price: the gateway refuses every request to it (pricing_unavailable)"
	assert.Equal(t, []string{want, want}, messages)
	messages, _ = warningsOf(t, func() { w.log(nil) })
	assert.Empty(t, messages, "each is said once")
}

// TestValidatePrices_WarnsAndFailsOnlyWhenStrict: a missing price does not make
// a policy invalid, so validate keeps its exit code; --strict is for a CI that
// must stop a change whose first request would be refused.
func TestValidatePrices_WarnsAndFailsOnlyWhenStrict(t *testing.T) {
	dir := t.TempDir()
	prev, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(prev) })
	cfg := &config.Config{AgentsDir: "agents"}
	run := func(strict bool, models ...string) (string, error) {
		var out bytes.Buffer
		err := validatePrices(&out, cfg, offlineServeContext{Gateway: priceCheckGateway(models...)}, nil, strict)
		return out.String(), err
	}

	out, err := run(true, "gpt-4o-mini")
	require.NoError(t, err)
	assert.Empty(t, out)

	out, err = run(false, "gpt-4o-mini", "gpt-9")
	require.NoError(t, err)
	assert.Equal(t, "⚠ gpt-9 (openai) has no price: the gateway refuses every request for it (pricing_unavailable). Configured in gateway.providers.openai.allowed_models\n"+
		"    → Write the price list with `talon costs pricing update`, add gpt-9 under providers.openai.models in pricing/models.yaml, give `revision` a new name and restart talon serve\n", out)

	_, err = run(true, "gpt-4o-mini", "gpt-9")
	require.EqualError(t, err, "strict validation: 1 price finding(s), listed above")

	// A price file Talon cannot use is a finding too: the operator's prices
	// would silently not apply.
	require.NoError(t, os.Mkdir("pricing", 0o755))
	require.NoError(t, os.WriteFile("pricing/models.yaml", []byte("invalid: [[["), 0o600))
	out, err = run(true, "gpt-4o-mini")
	require.Error(t, err)
	assert.Contains(t, out, "until then Talon uses the prices built into it, not yours")
}

// TestShippedConfigurations_NameOnlyPricedModels (#760): every example, pack
// and template of this repository that names a model names one with a price.
func TestShippedConfigurations_NameOnlyPricedModels(t *testing.T) {
	root := filepath.Join("..", "..")
	checked := 0
	for _, dir := range []string{"examples", filepath.Join("internal", "pack", "templates")} {
		require.NoError(t, filepath.WalkDir(filepath.Join(root, dir), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".yaml") {
				return err
			}
			in := pricecheck.Input{File: path}
			// An example with a price list of its own is checked against it.
			in.Prices, _ = pricing.InEffect(filepath.Join(filepath.Dir(path), "pricing", "models.yaml"))
			if strings.Contains(filepath.Base(path), "talon.config") {
				gw, err := gateway.LoadGatewayConfig(path)
				if err != nil {
					return nil //nolint:nilerr // not a gateway configuration
				}
				in.Gateway = gw
			} else {
				pol, err := policy.LoadPolicy(t.Context(), filepath.Base(path), false, filepath.Dir(path))
				if err != nil {
					return nil //nolint:nilerr // not an agent policy
				}
				in.UseCases = []pricecheck.UseCase{{Name: pol.Agent.Name, Path: path, Policy: pol}}
				in.Gateway = priceCheckGatewayAll()
			}
			r := pricecheck.Check(in)
			checked += r.Checked
			for _, m := range r.Missing {
				t.Errorf("%s: %s", path, m.Message())
			}
			return nil
		}))
	}
	assert.Positive(t, checked, "the examples name models")
}

// priceCheckGatewayAll offers every catalogue provider, for a policy that is
// shipped without the gateway configuration it is used with.
func priceCheckGatewayAll() *gateway.GatewayConfig {
	gw := &gateway.GatewayConfig{Enabled: true, Providers: map[string]gateway.ProviderConfig{}}
	for id := range pricing.Embedded().Providers {
		gw.Providers[id] = gateway.ProviderConfig{Enabled: true, BaseURL: "https://example.com"}
	}
	delete(gw.Providers, "ollama")
	delete(gw.Providers, "local-llama")
	return gw
}
