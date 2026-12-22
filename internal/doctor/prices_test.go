package doctor

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

const pricesGateway = `gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      base_url: "https://api.openai.com"
      secret_name: "openai-api-key"
`

// priceChecks runs the price checks in a new installation directory with this
// price file ("" = none) and gateway block, and returns them by name.
func priceChecks(t *testing.T, cfg *config.Config, prices, gatewayYAML string) map[string][]CheckResult {
	t.Helper()
	dir := t.TempDir()
	prev, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	t.Cleanup(func() { _ = os.Chdir(prev) })
	require.NoError(t, os.WriteFile("talon.config.yaml", []byte(gatewayYAML), 0o600))
	if prices != "" {
		require.NoError(t, os.Mkdir("pricing", 0o755))
		require.NoError(t, os.WriteFile(filepath.Join("pricing", "models.yaml"), []byte(prices), 0o600))
	}
	if cfg == nil {
		cfg = &config.Config{DataDir: filepath.Join(dir, "data"), AgentsDir: "agents"}
	}
	out := map[string][]CheckResult{}
	for _, c := range checkPrices(context.Background(), cfg, "talon.config.yaml", nil) {
		assert.Equal(t, "config", c.Category)
		out[c.Name] = append(out[c.Name], c)
	}
	require.Len(t, out["price_list"], 1)
	require.NotEmpty(t, out["model_prices"])
	return out
}

// edited is the shipped list with one more model, under the given revision.
func edited(revision string) string {
	list := strings.Replace(string(pricing.DefaultModelsYAML()), "      gpt-4o-mini:\n", "      gpt-9:\n        input_per_1m: 1.00\n        output_per_1m: 2.00\n      gpt-4o-mini:\n", 1)
	return strings.Replace(list, `revision: "`+pricing.EmbeddedProvenance().Revision+`"`, `revision: "`+revision+`"`, 1)
}

// TestCheckPrices_PriceList (#760): price_list fails exactly when talon serve
// would refuse to start on the file, or would ignore it.
func TestCheckPrices_PriceList(t *testing.T) {
	shipped := pricing.EmbeddedProvenance().Revision
	for name, tc := range map[string]struct {
		prices, status, message, fix string
	}{
		"the shipped list":      {string(pricing.DefaultModelsYAML()), "pass", "pricing/models.yaml (revision " + shipped + ", ", ""},
		"no file":               {"", "pass", "no file at pricing/models.yaml: Talon uses the list built into it", ""},
		"own prices, own name":  {edited("acme-1"), "pass", "pricing/models.yaml (revision acme-1, ", ""},
		"own prices, old name":  {edited(shipped), "fail", "talon serve refuses to start: the prices in pricing/models.yaml are not the shipped ones, but the file still carries their revision", "Give `revision` in pricing/models.yaml a name of your own"},
		"malformed revision":    {edited("two words"), "fail", "talon serve refuses to start: pricing", "Give `revision` in pricing/models.yaml a name of your own"},
		"not YAML":              {"invalid: [[[", "fail", "talon serve would ignore the file and use the prices built into Talon", "Correct the file"},
		"a negative price":      {strings.Replace(edited("acme-1"), "input_per_1m: 1.00", "input_per_1m: -1", 1), "fail", "talon serve would ignore the file", "Correct the file"},
		"no revision, accepted": {strings.Replace(edited("acme-1"), "revision: \"acme-1\"\n", "", 1), "pass", "pricing/models.yaml (no revision, ", ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := priceChecks(t, nil, tc.prices, pricesGateway)["price_list"][0]
			assert.Equal(t, tc.status, got.Status, got.Message)
			assert.Contains(t, got.Message, tc.message)
			assert.Contains(t, got.Fix, tc.fix)
		})
	}
}

// TestCheckPrices_RevisionThisInstallationUsedBefore: a price changed under a
// revision an earlier start loaded stops the next one. Doctor says so first,
// and writes nothing to find out.
func TestCheckPrices_RevisionThisInstallationUsedBefore(t *testing.T) {
	data := t.TempDir()
	cfg := &config.Config{DataDir: data, AgentsDir: "agents", SigningKey: strings.Repeat("ab", 32)}
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	require.NoError(t, err)
	list := filepath.Join(t.TempDir(), "models.yaml")
	require.NoError(t, os.WriteFile(list, []byte(edited("acme-1")), 0o600))
	table, err := pricing.Load(list)
	require.NoError(t, err)
	p := table.Provenance()
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	_, err = store.ActivatePricing(context.Background(), evidence.PricingActivation{Source: p.Source, Revision: p.Revision, Digest: p.Digest, Currency: p.Currency}, evidence.PricingProcessServe, at, false)
	require.NoError(t, err)
	require.NoError(t, store.Close())

	same := priceChecks(t, cfg, edited("acme-1"), pricesGateway)["price_list"][0]
	assert.Equal(t, "pass", same.Status, same.Message)

	before := treeSnapshot(t, data)
	changed := priceChecks(t, cfg, strings.Replace(edited("acme-1"), "input_per_1m: 1.00", "input_per_1m: 3.00", 1), pricesGateway)["price_list"][0]
	assert.Equal(t, "fail", changed.Status)
	assert.Equal(t, `talon serve refuses to start: revision "acme-1" already names other prices in this installation (loaded 2026-12-01T09:00:00Z)`, changed.Message)
	assert.Contains(t, changed.Fix, "a new name")
	assert.Equal(t, before, treeSnapshot(t, data), "doctor reads the history and changes nothing")
}

// TestCheckPrices_ModelPrices: configured models without a price are warnings
// with their setting and their fix, never a failure: Talon serves the others.
func TestCheckPrices_ModelPrices(t *testing.T) {
	shipped := string(pricing.DefaultModelsYAML())
	withList := strings.Replace(pricesGateway, `      base_url:`, "      allowed_models: [gpt-4o-mini, gpt-9]\n      base_url:", 1)

	missing := priceChecks(t, nil, shipped, withList)["model_prices"]
	require.Len(t, missing, 1)
	assert.Equal(t, "warn", missing[0].Status)
	assert.Contains(t, missing[0].Message, "gpt-9 (openai) has no price: the gateway refuses every request for it")
	assert.Contains(t, missing[0].Message, "gateway.providers.openai.allowed_models")
	assert.Contains(t, missing[0].Fix, "Add gpt-9 under providers.openai.models in pricing/models.yaml")

	priced := priceChecks(t, nil, edited("acme-1"), withList)["model_prices"]
	require.Len(t, priced, 1)
	assert.Equal(t, CheckResult{Name: "model_prices", Category: "config", Status: "pass", Message: "every configured model has a price (2 checked)"}, priced[0])

	open := priceChecks(t, nil, shipped, pricesGateway)["model_prices"][0]
	assert.Equal(t, "pass", open.Status)
	assert.Regexp(t, `^openai: \d+ models have a price, and a request for any other is refused \(no model list is configured\)$`, open.Message)

	lost := priceChecks(t, nil, "version: \"1\"\nproviders:\n  openai:\n    gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}\n", pricesGateway)
	assert.Equal(t, "warn", lost["price_list_entry"][0].Status)
	assert.Contains(t, lost["price_list_entry"][0].Message, "pricing/models.yaml: providers.openai has no `models:` key")
	assert.Equal(t, "warn", lost["model_prices"][0].Status, "every request to the provider is refused")
	assert.Contains(t, lost["model_prices"][0].Message, "provider openai has no model with a price")
}
