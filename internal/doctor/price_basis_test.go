package doctor

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	_ "github.com/dativo-io/talon/internal/llm/providers"
	"github.com/dativo-io/talon/internal/pricing"
)

func priceTable(t *testing.T, providers string) *pricing.PricingTable {
	t.Helper()
	table, err := pricing.Parse([]byte("version: \"1\"\nproviders:\n" + providers))
	require.NoError(t, err)
	return table
}

// TestCheckPriceDates (#760): one line about the prices of the providers in
// use, a warning only when a stated day is too long ago or has not come yet.
func TestCheckPriceDates(t *testing.T) {
	const prices = ", models: {m: {input_per_1m: 1, output_per_1m: 1}}}\n"
	table := priceTable(t, "  new: {verified: \"2026-12-30\""+prices+
		"  older: {verified: \"2026-11-01\""+prices+
		"  old: {verified: \"2026-08-01\""+prices+
		"  ahead: {verified: \"2027-12-30\""+prices+
		"  wrong: {verified: \"last week\""+prices+
		"  none: {models: {m: {input_per_1m: 1, output_per_1m: 1}}}\n"+
		"  alias: {inherit: old}\n  free: {models: {}}\n")
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		now             time.Time
		called          []string
		status, message string
	}{
		"current":             {now, []string{"new", "older"}, "pass", "prices compared with the provider's page on 2026-11-01 or later: new, older"},
		"the last day":        {time.Date(2027, 1, 30, 23, 0, 0, 0, time.UTC), []string{"older"}, "pass", "prices compared with the provider's page on 2026-11-01 or later: older"},
		"the day after":       {time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC), []string{"older"}, "warn", "prices to compare with the provider's page again: older (2026-11-01, 91 days ago). Costs and spending caps use them as they are"},
		"only the old one":    {now, []string{"new", "old"}, "warn", "prices to compare with the provider's page again: old (2026-08-01, 152 days ago). Costs and spending caps use them as they are"},
		"an alias of it":      {now, []string{"alias"}, "warn", "prices to compare with the provider's page again: alias (2026-08-01, 152 days ago). Costs and spending caps use them as they are"},
		"a day ahead of time": {now, []string{"ahead"}, "warn", "prices to compare with the provider's page again: ahead (2027-12-30, which has not come yet). Costs and spending caps use them as they are"},
		"no day":              {now, []string{"none"}, "pass", "no `verified` day in the list, so their age is not known: none"},
		"not a day":           {now, []string{"new", "wrong"}, "pass", "prices compared with the provider's page on 2026-12-30 or later: new; no `verified` day in the list, so their age is not known: wrong"},
		"free or not listed":  {now, []string{"free", "unheard-of"}, "", ""},
		"nothing called":      {now, nil, "", ""},
		"free beside current": {now, []string{"free", "new", "new"}, "pass", "prices compared with the provider's page on 2026-12-30 or later: new"},
	} {
		t.Run(name, func(t *testing.T) {
			var called []calledProvider
			for _, name := range tc.called {
				called = append(called, calledProvider{name: name})
			}
			got := checkPriceDates(table, called, "pricing/models.yaml", tc.now)
			if tc.status == "" {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, tc.status, got[0].Status)
			assert.Equal(t, tc.message, got[0].Message)
			assert.Equal(t, tc.status == "warn", got[0].Fix != "")
			if tc.status == "warn" {
				assert.Contains(t, got[0].Fix, "In pricing/models.yaml: ")
				assert.Contains(t, got[0].Fix, "`talon costs pricing update --dry-run`")
			}
		})
	}
	// Prices built into the program are not in a file the operator can correct.
	got := checkPriceDates(pricing.Embedded(), []calledProvider{{name: "openai"}}, "pricing/models.yaml", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC))
	require.Len(t, got, 1)
	assert.Equal(t, "Upgrade Talon for newer prices, or run `talon costs pricing update` to get the list as a file you can correct", got[0].Fix)
}

// TestCheckPriceRegions (#760): the list has one price per model, and some
// providers have several, by address. Talon says so where it sees the address,
// for gateway and native providers, their defaults included.
func TestCheckPriceRegions(t *testing.T) {
	shipped := pricing.Embedded()
	own := func(change func(string) string) *pricing.PricingTable {
		table, err := pricing.Parse([]byte(change(string(pricing.DefaultModelsYAML()))))
		require.NoError(t, err)
		return table
	}
	gatewayAt := func(provider, address string) *gateway.GatewayConfig {
		return &gateway.GatewayConfig{Providers: map[string]gateway.ProviderConfig{
			provider: {Enabled: true, BaseURL: address}, "off": {BaseURL: "https://dashscope.aliyuncs.com"},
		}}
	}
	native := func(provider string, settings map[string]interface{}) *config.Config {
		return &config.Config{LLM: &config.LLMConfig{Providers: map[string]config.LLMProviderConfig{"entry": {Type: provider, Enabled: true, Config: settings}}}}
	}
	limited := func(models ...string) *gateway.GatewayConfig {
		return &gateway.GatewayConfig{Providers: map[string]gateway.ProviderConfig{"openai": {Enabled: true, BaseURL: "https://eu.api.openai.com", AllowedModels: models}}}
	}
	withoutTiers := func(s string) string {
		s = regexp.MustCompile(`(?m)^ +prompt_tiers:\n(?: +- .*\n(?: {12}.*\n)*)+`).ReplaceAllString(s, "")
		return regexp.MustCompile(`, prompt_tiers: \[.*\]`).ReplaceAllString(s, "")
	}
	untiered := own(withoutTiers)
	require.Empty(t, untiered.Providers["openai"].Models["gpt-5.5"].PromptTiers)
	none := &config.Config{}
	for name, tc := range map[string]struct {
		cfg   *config.Config
		gw    *gateway.GatewayConfig
		table *pricing.PricingTable
		want  string // "" = no finding
	}{
		"openai in the EU, models that cost the same there": {none, limited("gpt-4o-mini", "gpt-5", "gpt-5.2-pro", "text-embedding-3-small"), shipped, ""},
		"openai in the EU, one that does not":               {none, limited("gpt-4o-mini", "gpt-5.4-mini"), shipped, "openai is called at eu.api.openai.com, "},
		"the Gemini API is no region of Vertex AI": {none, gatewayAt("gemini", "https://generativelanguage.googleapis.com"), own(func(s string) string {
			return strings.Replace(s, "\nproviders:\n", "\nproviders:\n  gemini: {inherit: vertex}\n", 1)
		}), ""},
		"a list of an earlier release, without tiers": {none, gatewayAt("openai", "https://eu.api.openai.com"), untiered, "openai is called at eu.api.openai.com, "},
		"qwen in China, through the gateway":          {none, gatewayAt("qwen", "https://dashscope.aliyuncs.com/compatible-mode"), shipped, "qwen is called at dashscope.aliyuncs.com, but its prices in the list are those of Alibaba's International scope"},
		"qwen in Singapore":                           {none, gatewayAt("qwen", "https://dashscope-intl.aliyuncs.com/compatible-mode"), shipped, ""},
		"a native run at qwen's default":              {native("qwen", nil), nil, shipped, "qwen is called at dashscope.aliyuncs.com, "},
		"a native run at qwen in Singapore":           {native("qwen", map[string]interface{}{"base_url": "https://dashscope-intl.aliyuncs.com"}), nil, shipped, ""},
		"openai":                                      {none, gatewayAt("openai", "https://api.openai.com"), shipped, ""},
		"openai in the EU":                            {none, gatewayAt("openai", "https://eu.api.openai.com"), shipped, "openai is called at eu.api.openai.com, but its prices in the list are those of api.openai.com; regional addresses cost 10% more"},
		"a look-alike address":                        {none, gatewayAt("openai", "https://api.openai.com.example.com"), shipped, ""},
		"a proxy":                                     {none, gatewayAt("openai", "https://llm.example.com"), shipped, ""},
		"vertex at its default region":                {native("vertex", nil), nil, shipped, "vertex is called at europe-west1-aiplatform.googleapis.com, but its prices in the list are those of the global endpoint"},
		"vertex in the EU multi-region":               {native("vertex", map[string]interface{}{"region": "eu", "project": "p"}), nil, shipped, "vertex is called at aiplatform.eu.rep.googleapis.com, "},
		"vertex at the global endpoint":               {native("vertex", map[string]interface{}{"region": "global"}), nil, shipped, ""},
		"no configuration at all":                     {none, nil, shipped, ""},
		"an entry that takes openai's prices": {none, gatewayAt("openai-eu", "https://eu.api.openai.com"), own(func(s string) string {
			return strings.Replace(s, "\nproviders:\n", "\nproviders:\n  openai-eu: {inherit: openai}\n", 1)
		}), "openai-eu is called at eu.api.openai.com, "},
		"the operator's own prices": {none, gatewayAt("qwen", "https://dashscope.aliyuncs.com/compatible-mode"), own(func(s string) string { return strings.Replace(s, "input_per_1m: 1.60", "input_per_1m: 0.345", 1) }), ""},
		"one more model beside the shipped one": {none, gatewayAt("qwen", "https://dashscope.aliyuncs.com/compatible-mode"), own(func(s string) string {
			return strings.Replace(s, "      qwen-max:\n", "      mine: {input_per_1m: 1, output_per_1m: 1}\n      qwen-max:\n", 1)
		}), "qwen is called at dashscope.aliyuncs.com, "},
	} {
		t.Run(name, func(t *testing.T) {
			got := checkPriceRegions(tc.table, calledProviders(tc.cfg, tc.gw, tc.table), tc.gw, "pricing/models.yaml")
			if tc.want == "" {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, "warn", got[0].Status)
			assert.Contains(t, got[0].Message, tc.want)
			if tc.table == shipped {
				assert.True(t, strings.HasPrefix(got[0].Fix, "Run `talon costs pricing update` to get the built-in list as a file. Then "), got[0].Fix)
			} else {
				assert.Contains(t, got[0].Fix, " in pricing/models.yaml, give `revision` a new name and restart talon serve")
			}
		})
	}
}

// TestCheckPrices_ReportsWhatThePricesRestOn: both checks are part of the run.
func TestCheckPrices_ReportsWhatThePricesRestOn(t *testing.T) {
	list := string(pricing.DefaultModelsYAML())
	old := strings.Replace(list, `verified: "2026-`, `verified: "2020-`, 1) // the first entry, openai
	require.NotEqual(t, list, old)
	got := priceChecks(t, nil, old, strings.Replace(pricesGateway, "https://api", "https://eu.api", 1))
	require.Len(t, got["price_dates"], 1)
	assert.Equal(t, "warn", got["price_dates"][0].Status)
	assert.Contains(t, got["price_dates"][0].Message, "openai (2020-")
	require.Len(t, got["price_region"], 1)
	assert.Equal(t, "pass", got["price_list"][0].Status, "a day is no price: the shipped revision still names this list")
}
