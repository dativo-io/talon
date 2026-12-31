package doctor

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/pricing"
)

// What the prices in use rest on (#760): the day someone compared them with the
// provider's page, and the address they are the prices of. Both are facts about
// the file. Talon asks no provider for a price.

// maxPriceAge is how many days old a comparison may be before doctor asks for a new one.
// The providers in the shipped list change prices or models several times a
// year.
const maxPriceAge = 90

// calledProvider is a provider this installation is configured to call.
type calledProvider struct {
	name string // as the price list keys it
	host string // "" when it is not known
}

// calledProviders returns the enabled providers of the gateway and of
// llm.providers, by name and address. Without either, native runs may use what
// config.UsesProvider says, at the vendor's address.
func calledProviders(cfg *config.Config, gw *gateway.GatewayConfig, table *pricing.PricingTable) []calledProvider {
	found := map[calledProvider]bool{}
	if gw != nil {
		for name := range gw.Providers {
			if p := gw.Providers[name]; p.Enabled {
				found[calledProvider{name, hostOf(p.BaseURL)}] = true
			}
		}
	}
	switch {
	case cfg.LLM != nil && len(cfg.LLM.Providers) > 0:
		for id, p := range cfg.LLM.Providers {
			if p.Enabled {
				providerType := cmp.Or(p.Type, id)
				found[calledProvider{providerType, hostOf(nativeAddress(providerType, p.Config))}] = true
			}
		}
	case gw == nil:
		for id := range table.Providers {
			if cfg.UsesProvider(id) {
				found[calledProvider{id, hostOf(llm.VendorEndpoint(id))}] = true
			}
		}
	}
	return slices.SortedFunc(maps.Keys(found), func(a, b calledProvider) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.host, b.host))
	})
}

// nativeAddress is where a native run would send to with these settings, "" when
// they do not say.
func nativeAddress(providerType string, settings map[string]interface{}) string {
	settings = maps.Clone(settings)
	if settings == nil {
		settings = map[string]interface{}{}
	}
	if providerType == "vertex" && settings["project"] == nil {
		settings["project"] = "unknown" // it can come from the environment and is no part of the host
	}
	raw, err := yaml.Marshal(settings)
	if err != nil {
		return ""
	}
	p, err := llm.NewProvider(providerType, raw)
	if err != nil {
		return ""
	}
	if a, ok := p.(llm.AddressedProvider); ok {
		return a.Endpoint()
	}
	return ""
}

func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// checkPriceDates reports how long ago the prices in use were compared with the
// provider's own. A list that states no day is not a warning: the prices may be
// right, and Talon cannot tell. Nothing is reported without a paid provider.
func checkPriceDates(table *pricing.PricingTable, called []calledProvider, file string, now time.Time) []CheckResult {
	var dated, old, undated []string
	oldest := time.Time{}
	for _, name := range names(called) {
		if table.ModelCount(name) == 0 {
			continue // free, or without prices: model_prices reports that
		}
		day, stated := table.Verified(name)
		if !stated {
			undated = append(undated, name)
			continue
		}
		dated = append(dated, name)
		if oldest.IsZero() || day.Before(oldest) {
			oldest = day
		}
		switch age := now.Sub(day); {
		case age < -24*time.Hour: // a day ahead is another time zone
			old = append(old, fmt.Sprintf("%s (%s, which has not come yet)", name, day.Format(time.DateOnly)))
		case int(age.Hours()/24) > maxPriceAge:
			old = append(old, fmt.Sprintf("%s (%s, %d days ago)", name, day.Format(time.DateOnly), int(age.Hours()/24)))
		}
	}
	if len(dated)+len(undated) == 0 {
		return nil
	}
	r := CheckResult{Name: "price_dates", Category: "config", Status: "pass"}
	var parts []string
	switch {
	case len(old) > 0:
		r.Status = "warn"
		parts = append(parts, fmt.Sprintf("prices to compare with the provider's page again: %s. Costs and spending caps use them as they are", strings.Join(old, ", ")))
		r.Fix = fmt.Sprintf("In %s: correct what changed, set `verified` to today, give `revision` a new name if a price changed, and restart talon serve. A newer Talon ships newer prices: after an upgrade, `%s --dry-run` lists what differs", file, pricing.UpdateCommand)
		if table.Provenance().Source == pricing.SourceEmbedded {
			r.Fix = fmt.Sprintf("Upgrade Talon for newer prices, or run `%s` to get the list as a file you can correct", pricing.UpdateCommand)
		}
	case len(dated) > 0:
		parts = append(parts, fmt.Sprintf("prices compared with the provider's page on %s or later: %s", oldest.Format(time.DateOnly), strings.Join(dated, ", ")))
	}
	if len(undated) > 0 {
		parts = append(parts, "no `verified` day in the list, so their age is not known: "+strings.Join(undated, ", "))
	}
	r.Message = strings.Join(parts, "; ")
	return []CheckResult{r}
}

func names(called []calledProvider) []string {
	var out []string
	for _, c := range called {
		out = append(out, c.name)
	}
	return slices.Compact(out) // called is sorted by name
}

// elsewhere says why the shipped prices of a vendor do not hold at host, ""
// where they do and at an address that is not the vendor's: what a proxy
// charges is the operator's to know.
func elsewhere(vendor, host string) string {
	under := func(domain string) bool { return host == domain || strings.HasSuffix(host, "."+domain) }
	switch {
	case vendor == "openai" && under("api.openai.com") && host != "api.openai.com":
		return "those of api.openai.com; regional addresses cost 10% more for models released since 2026-03-05"
	case vendor == "qwen" && under("aliyuncs.com") && host != "dashscope-intl.aliyuncs.com":
		return "those of Alibaba's International scope (dashscope-intl.aliyuncs.com); each other region has its own, some higher and some lower"
	case vendor == "vertex" && under("googleapis.com") && strings.Contains(host, "aiplatform") && host != "aiplatform.googleapis.com":
		return "those of the global endpoint; regions cost 10% more for most models"
	}
	return ""
}

// sameEverywhere matches the OpenAI models that cost the same at a regional
// address: those released before 2026-03-05.
var sameEverywhere = regexp.MustCompile(`^(gpt-3|gpt-4|chatgpt-4|gpt-5(\.[1-3])?(-|$)|o\d|text-embedding)`)

// checkPriceRegions warns when a provider is called at an address with other
// prices than the list has for it. Prices of the operator's own are not judged.
func checkPriceRegions(table *pricing.PricingTable, called []calledProvider, gw *gateway.GatewayConfig, file string) []CheckResult {
	var out []CheckResult
	for _, c := range called {
		for _, vendor := range []string{"openai", "qwen", "vertex"} {
			why := elsewhere(vendor, c.host)
			if why == "" || !hasShippedPrices(table, c.name, vendor) || vendor == "openai" && onlyModels(gw, c.name, sameEverywhere) {
				continue
			}
			fix := fmt.Sprintf("Write the prices of your region under providers.%s in %s, give `revision` a new name and restart talon serve", c.name, file)
			if table.Provenance().Source == pricing.SourceEmbedded {
				// A file replaces the built-in list: one with this entry alone
				// would leave every other provider without a price.
				fix = fmt.Sprintf("Run `%s` to get the built-in list as a file. Then write the prices of your region under providers.%s, give `revision` a new name and restart talon serve", pricing.UpdateCommand, c.name)
			}
			out = append(out, CheckResult{
				Name: "price_region", Category: "config", Status: "warn",
				Message: fmt.Sprintf("%s is called at %s, but its prices in the list are %s", c.name, c.host, why),
				Fix:     fix,
			})
		}
	}
	return out
}

// onlyModels reports whether a gateway provider is limited to models that match.
func onlyModels(gw *gateway.GatewayConfig, provider string, match *regexp.Regexp) bool {
	if gw == nil || len(gw.Providers[provider].AllowedModels) == 0 {
		return false
	}
	return !slices.ContainsFunc(gw.Providers[provider].AllowedModels, func(m string) bool { return !match.MatchString(m) })
}

// hasShippedPrices reports whether the list prices a provider as the shipped
// one prices the vendor. One other input or output price is enough to say no:
// the operator has then written their own. Cache rates and tiers do not count,
// because lists written by earlier releases have none.
func hasShippedPrices(table *pricing.PricingTable, provider, vendor string) bool {
	theirs := pricing.Embedded().Providers[vendor].Models
	same := false
	for model, rates := range table.Providers[provider].Models {
		if shipped, ok := theirs[model]; ok {
			if rates.InputPer1M != shipped.InputPer1M || rates.OutputPer1M != shipped.OutputPer1M {
				return false
			}
			same = true
		}
	}
	return same
}
