package console

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// pricesService is a running gateway installation whose openai provider lists
// models, with this price file ("" = none) loaded at the last start.
func pricesService(t *testing.T, f *fixture, models, prices string) (svc *Service, priceFile string) {
	t.Helper()
	cfg := filepath.Join(f.dir, "talon.config.yaml")
	if models != "" {
		raw, err := os.ReadFile(cfg)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(cfg, []byte(strings.Replace(string(raw), "      base_url:", "      allowed_models: ["+models+"]\n      base_url:", 1)), 0o600))
	}
	priceFile = filepath.Join(f.dir, "pricing", "models.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(priceFile), 0o755))
	if prices != "" {
		require.NoError(t, os.WriteFile(priceFile, []byte(prices), 0o600))
	}
	loadPrices(t, f, priceFile)
	svc = readinessService(t, f, true)
	svc.cfg.ConfigSources.PriceList = priceFile
	putProc(t, f, svc, "gw1", []string{runtimestatus.RoleGateway}, withKeys(1, 1))
	return svc, priceFile
}

// loadPrices records what a talon serve start loads from path.
func loadPrices(t *testing.T, f *fixture, path string) {
	t.Helper()
	table, _ := pricing.InEffect(path)
	p := table.Provenance()
	_, err := f.writer.ActivatePricing(context.Background(), evidence.PricingActivation{Source: p.Source, Path: p.Path, Revision: p.Revision, Digest: p.Digest, Currency: p.Currency, FallbackReason: p.FallbackReason}, evidence.PricingProcessServe, time.Now(), false)
	require.NoError(t, err)
}

func refuse(t *testing.T, f *fixture, n int, tenant, agent, provider, model string) {
	t.Helper()
	for i := range n {
		id := fmt.Sprintf("gw_%s_%s_%s_%d", tenant, agent, model, i)
		require.NoError(t, f.writer.Store(context.Background(), &evidence.Evidence{
			ID: id, CorrelationID: "corr_" + id, TenantID: tenant, AgentID: agent, InvocationType: "gateway", Timestamp: f.now.Add(-time.Duration(i+1) * time.Minute),
			PolicyDecision:  evidence.PolicyDecision{Allowed: false, Action: "deny", Reasons: []string{fmt.Sprintf("pricing_unavailable: model %q on provider %q has no price", model, provider)}},
			RoutingDecision: &evidence.RoutingDecision{SelectedProvider: provider, SelectedModel: model},
			Execution:       evidence.Execution{ModelUsed: model, Currency: "USD"},
		}))
	}
}

func finding(fs []Finding, code string) *Finding {
	for i := range fs {
		if fs[i].Code == code {
			return &fs[i]
		}
	}
	return nil
}

func withPrice(models ...string) string {
	list := string(pricing.DefaultModelsYAML())
	for _, m := range models {
		list = strings.Replace(list, "      gpt-4o-mini:\n", "      "+m+":\n        input_per_1m: 1.00\n        output_per_1m: 2.00\n      gpt-4o-mini:\n", 1)
	}
	return strings.Replace(list, `revision: "`+pricing.EmbeddedProvenance().Revision+`"`, `revision: "acme-1"`, 1)
}

// TestModelPrices_ConfiguredModelsWithoutAPrice (#760): the Overview says which
// configured models have no price before any request is refused.
func TestModelPrices_ConfiguredModelsWithoutAPrice(t *testing.T) {
	f := seed(t)
	svc, file := pricesService(t, f, "gpt-4o-mini, gpt-9, gpt-10", string(pricing.DefaultModelsYAML()))

	o := svc.Overview(context.Background(), "")
	assert.Equal(t, OverallDegraded, o.Readiness.Overall)
	assert.Equal(t, "2 configured models have no price.", o.Readiness.Summary)
	fd := finding(o.Findings, "models_without_price")
	require.NotNil(t, fd)
	assert.Equal(t, SeverityWarning, fd.Severity)
	assert.Equal(t, FindingInstallation, fd.Scope)
	assert.Equal(t, "gpt-10 (openai), gpt-9 (openai): the gateway refuses every request for them (pricing_unavailable). Add their prices to "+file+", give revision a new name and restart talon serve", fd.Why)
	assert.Equal(t, "/system", fd.Link)
	assert.Equal(t, ReadyDegraded, dim(o.Readiness, DimModelPrices).State)
	assert.Nil(t, finding(o.Findings, "requests_refused_no_price"), "nothing was refused yet")

	assert.Equal(t, ReadyDegraded, dim(svc.System(context.Background()).Readiness, DimModelPrices).State, "System explains the same dimension")
}

// TestModelPrices_AddedButNotLoaded: prices are read when Talon starts. A
// corrected file must not clear the warning while the gateway still refuses.
func TestModelPrices_AddedButNotLoaded(t *testing.T) {
	f := seed(t)
	svc, file := pricesService(t, f, "gpt-4o-mini, gpt-9", string(pricing.DefaultModelsYAML()))
	refuse(t, f, 2, "default", "scratch", "openai", "gpt-9")
	require.NoError(t, os.WriteFile(file, []byte(withPrice("gpt-9")), 0o600))

	o := svc.Overview(context.Background(), "")
	assert.Nil(t, finding(o.Findings, "models_without_price"), "the file has the price")
	fd := finding(o.Findings, "price_list_not_loaded")
	require.NotNil(t, fd)
	assert.Contains(t, fd.Why, "talon serve loaded revision "+pricing.EmbeddedProvenance().Revision+" on ")
	assert.Contains(t, fd.Why, "now holds other prices (revision acme-1). They apply when talon serve restarts")
	refused := finding(o.Findings, "requests_refused_no_price")
	require.NotNil(t, refused)
	assert.Equal(t, "gpt-9 on provider openai. The price list has a price now: restart talon serve to use it", refused.Why)

	loadPrices(t, f, file) // the restart
	o = svc.Overview(context.Background(), "")
	assert.Equal(t, OverallOperational, o.Readiness.Overall, o.Readiness.Summary)
	assert.Nil(t, finding(o.Findings, "requests_refused_no_price"), "refusals of a model that has a price now are history")
	assert.Equal(t, "every configured model has a price (2 checked); prices from "+file+" (revision acme-1)", dim(o.Readiness, DimModelPrices).Reason)
}

// TestModelPrices_RefusedRequests: without a model list the configuration names
// no model, and the refusals in the evidence are the only sign. Each use case
// is told about its own, within its tenant.
func TestModelPrices_RefusedRequests(t *testing.T) {
	f := seed(t)
	svc, file := pricesService(t, f, "", string(pricing.DefaultModelsYAML()))
	refuse(t, f, 3, "default", "scratch", "openai", "gpt-9")
	refuse(t, f, 1, "default", "scratch", "openai", "gpt-10")
	refuse(t, f, 1, "acme", "hr-analytics-assistant", "anthropic", "claude-9")

	o := svc.Overview(context.Background(), "")
	assert.Equal(t, OverallOperational, o.Readiness.Overall, "no configured model lacks a price: %s", o.Readiness.Summary)
	assert.Contains(t, dim(o.Readiness, DimModelPrices).Reason, "a request for any other is refused (no model list is configured)")
	var got []string
	for _, fd := range o.Findings {
		if fd.Code == "requests_refused_no_price" {
			assert.Equal(t, FindingUseCase, fd.Scope)
			got = append(got, fd.TenantID+" · "+fd.Title+" · "+fd.Why)
		}
	}
	assert.Equal(t, []string{
		"acme · hr-analytics-assistant: 1 request refused today for a missing price · claude-9 on provider anthropic. Add it to " + file + " and restart talon serve",
		"default · scratch: 4 requests refused today for a missing price · gpt-9 on provider openai, gpt-10 on provider openai. Add them to " + file + " and restart talon serve",
	}, got)

	// A model this Talon prices and only the file lacks: the command adds it.
	older := strings.Replace(string(pricing.DefaultModelsYAML()), "      gpt-4.1-mini:\n        input_per_1m: 0.40\n        output_per_1m: 1.60\n        cache_read_per_1m: 0.10\n", "", 1)
	require.NotContains(t, older, "gpt-4.1-mini:")
	require.NoError(t, os.WriteFile(file, []byte(strings.Replace(older, "revision: \"", "revision: \"older-", 1)), 0o600))
	loadPrices(t, f, file)
	refuse(t, f, 2, "beta", "scratch", "openai", "gpt-4.1-mini")
	beta := finding(svc.Overview(context.Background(), "beta").Findings, "requests_refused_no_price")
	require.NotNil(t, beta)
	assert.Equal(t, "gpt-4.1-mini on provider openai. This Talon has a price for it that "+file+" lacks: run talon costs pricing update, then restart talon serve", beta.Why)

	acme := svc.Overview(context.Background(), "acme")
	require.NotNil(t, finding(acme.Findings, "requests_refused_no_price"))
	assert.Equal(t, "acme", finding(acme.Findings, "requests_refused_no_price").TenantID)

	uc, err := svc.UseCase(context.Background(), "default", "scratch")
	require.NoError(t, err)
	require.NotNil(t, finding(uc.Findings, "requests_refused_no_price"), "the use case's own page says it too")
}

// TestModelPrices_TheFileItself: a file Talon cannot use, and entries that do
// not state a price, are findings of their own.
func TestModelPrices_TheFileItself(t *testing.T) {
	f := seed(t)
	svc, _ := pricesService(t, f, "", "invalid: [[[")
	fd := finding(svc.Overview(context.Background(), "").Findings, "price_list_unusable")
	require.NotNil(t, fd)
	assert.Contains(t, fd.Why, "ignores the file and uses the prices built into Talon")

	f = seed(t)
	svc, _ = pricesService(t, f, "", "version: \"1\"\nproviders:\n  openai:\n    gpt-4o: {input_per_1m: 2.5, output_per_1m: 10}\n")
	o := svc.Overview(context.Background(), "")
	fd = finding(o.Findings, "price_list_entries")
	require.NotNil(t, fd)
	assert.Contains(t, fd.Why, "providers.openai has no models: key: its models have no price. Put gpt-4o under models:")
	fd = finding(o.Findings, "models_without_price")
	require.NotNil(t, fd)
	assert.Equal(t, "1 configured provider has no prices", fd.Title)
	assert.Contains(t, fd.Why, "provider openai: the gateway refuses every request to it")

	f = seed(t)
	svc, file := pricesService(t, f, "", "")
	assert.Contains(t, dim(svc.Overview(context.Background(), "").Readiness, DimModelPrices).Reason, "there is no file at "+file, "no file is a supported setup")

	svc.cfg.ConfigSources.PriceList = ""
	assert.Empty(t, dim(svc.Overview(context.Background(), "").Readiness, DimModelPrices).Key, "a console without a price list says nothing about prices")
}
