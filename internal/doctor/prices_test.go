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
	"github.com/dativo-io/talon/internal/pricecheck"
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
	startedWith(t, cfg, edited("acme-1"))

	same := priceChecks(t, cfg, edited("acme-1"), pricesGateway)["price_list"][0]
	assert.Equal(t, "pass", same.Status, same.Message)

	before := treeSnapshot(t, data)
	changed := priceChecks(t, cfg, strings.Replace(edited("acme-1"), "input_per_1m: 1.00", "input_per_1m: 3.00", 1), pricesGateway)["price_list"][0]
	assert.Equal(t, "fail", changed.Status)
	assert.Equal(t, `talon serve refuses to start: the prices in pricing/models.yaml changed, but revision "acme-1" already names the ones this installation activated at 2026-12-01T09:00:00Z`, changed.Message)
	assert.Contains(t, changed.Fix, "Give `revision` in pricing/models.yaml a name of your own that no other prices had")
	assert.Equal(t, before, treeSnapshot(t, data), "doctor reads the history and changes nothing")
}

// startedWith records a talon serve start with this list on 1 December.
func startedWith(t *testing.T, cfg *config.Config, prices string) {
	t.Helper()
	store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
	require.NoError(t, err)
	table, err := pricing.Parse([]byte(prices))
	require.NoError(t, err)
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	res, err := store.ActivatePricing(context.Background(), pricecheck.Activation(table.Provenance()), evidence.PricingProcessServe, at, false)
	require.NoError(t, err)
	require.NotNil(t, res.Recorded)
	require.NoError(t, store.Close())
}

// TestCheckPrices_PredictsARefusedStart: the history refuses more than a reused
// revision, and refuses the built-in prices as well as a file. A history that
// cannot be read, or is not signed by this installation, is not a clean one.
func TestCheckPrices_PredictsARefusedStart(t *testing.T) {
	inEUR := func(revision string) string {
		return strings.Replace(edited(revision), "currency: USD", "currency: EUR", 1)
	}
	require.Contains(t, inEUR("e1"), "currency: EUR")
	key := strings.Repeat("ab", 32)
	for name, tc := range map[string]struct {
		history              func(t *testing.T, cfg *config.Config)
		prices, status       string
		message, fix, absent string
	}{
		"USD, then EUR under a new revision": {
			func(t *testing.T, cfg *config.Config) { startedWith(t, cfg, edited("acme-1")) }, inEUR("acme-2"), "fail",
			"talon serve refuses to start: the prices are in EUR, and this installation has counted costs in USD since 2026-12-01",
			"Write the prices in USD and `currency: USD` in pricing/models.yaml", "",
		},
		"EUR, then no file": {
			func(t *testing.T, cfg *config.Config) { startedWith(t, cfg, inEUR("acme-1")) }, "", "fail",
			"talon serve refuses to start: the prices are in USD, and this installation has counted costs in EUR since 2026-12-01",
			"Write the prices in EUR and `currency: EUR` in pricing/models.yaml", "writes the file",
		},
		"EUR, then a file Talon cannot use": {
			func(t *testing.T, cfg *config.Config) { startedWith(t, cfg, inEUR("acme-1")) }, "invalid: [[[", "fail",
			"use the prices built into Talon, and refuses to start with those: the prices are in USD, and this installation has counted costs in EUR",
			"Correct the file", "",
		},
		"no activation yet, this month charged in USD": {
			func(t *testing.T, cfg *config.Config) {
				store, err := evidence.NewStore(cfg.EvidenceDBPath(), cfg.SigningKey)
				require.NoError(t, err)
				require.NoError(t, store.Store(context.Background(), &evidence.Evidence{
					ID: "c1", CorrelationID: "c1", TenantID: "default", AgentID: "a", Timestamp: time.Now(),
					InvocationType: "gateway", PolicyDecision: evidence.PolicyDecision{Allowed: true, Action: "allow"}, Execution: evidence.Execution{Cost: 0.5, Currency: "USD"},
				}))
				require.NoError(t, store.Close())
			}, inEUR("acme-1"), "fail",
			"talon serve refuses to start: the prices are in EUR, and the costs recorded this month are in USD",
			"Write the prices in USD", "",
		},
		"a first start":             {func(*testing.T, *config.Config) {}, inEUR("acme-1"), "pass", "pricing/models.yaml (revision acme-1, ", "", "not known"},
		"a first start, no file":    {func(*testing.T, *config.Config) {}, "", "pass", "Talon uses the list built into it", "", "not known"},
		"the same prices as before": {func(t *testing.T, cfg *config.Config) { startedWith(t, cfg, inEUR("acme-1")) }, inEUR("acme-1"), "pass", "revision acme-1", "", "not known"},
		"a history that cannot be read": {
			func(t *testing.T, cfg *config.Config) {
				require.NoError(t, os.WriteFile(cfg.EvidenceDBPath(), []byte("not a database, and long enough to be looked at"), 0o600))
			}, edited("acme-1"), "warn", "Whether talon serve starts on it is not known: the prices of earlier starts cannot be read", "Run talon doctor as the user", "",
		},
		"a history signed with another key": {
			func(t *testing.T, cfg *config.Config) {
				other := *cfg
				other.SigningKey = strings.Repeat("cd", 32)
				startedWith(t, &other, edited("acme-1"))
			}, inEUR("acme-2"), "warn", "1 record(s) of earlier starts fail signature verification", "Check that TALON_SIGNING_KEY is the one talon serve runs with", "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{DataDir: t.TempDir(), AgentsDir: "agents", SigningKey: key}
			tc.history(t, cfg)
			before := treeSnapshot(t, cfg.DataDir)
			got := priceChecks(t, cfg, tc.prices, pricesGateway)["price_list"][0]
			assert.Equal(t, tc.status, got.Status, got.Message)
			assert.Contains(t, got.Message, tc.message)
			assert.Contains(t, got.Fix, tc.fix)
			if tc.absent != "" {
				assert.NotContains(t, got.Message, tc.absent)
			}
			assert.Equal(t, before, treeSnapshot(t, cfg.DataDir), "doctor reads the history and changes nothing")
		})
	}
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
