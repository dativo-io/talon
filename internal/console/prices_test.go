package console

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricecheck"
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
	loadPricesAt(t, f, path, time.Now())
}

func loadPricesAt(t *testing.T, f *fixture, path string, at time.Time) {
	t.Helper()
	table, _ := pricing.InEffect(path)
	res, err := f.writer.ActivatePricing(context.Background(), pricecheck.Activation(table.Provenance()), evidence.PricingProcessServe, at, false)
	require.NoError(t, err)
	require.NotNil(t, res.Recorded, "the start was refused")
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
	assert.Equal(t, "gpt-10 (openai), gpt-9 (openai): the gateway refuses every request for them (pricing_unavailable). Add gpt-10, gpt-9 under providers.openai.models in "+file+", give revision a new name and restart talon serve", fd.Why)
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
	assert.Equal(t, "gpt-9 on provider openai. The price list has a price now. Restart talon serve to use it", refused.Why)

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
		"acme · hr-analytics-assistant: 1 request refused today for a missing price · claude-9 on provider anthropic. Add claude-9 under providers.anthropic.models in " + file + ", give revision a new name and restart talon serve",
		"default · scratch: 4 requests refused today for a missing price · gpt-9 on provider openai, gpt-10 on provider openai. Add gpt-9, gpt-10 under providers.openai.models in " + file + ", give revision a new name and restart talon serve",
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

// TestModelPrices_ABlockedModelNeedsNoPrice (#760): an operator can answer a
// refusal with a rule instead of a price. After that the page does not ask for a
// price any more, in the use case that the rule covers.
func TestModelPrices_ABlockedModelNeedsNoPrice(t *testing.T) {
	f := seed(t)
	svc, _ := pricesService(t, f, "", string(pricing.DefaultModelsYAML()))
	refuse(t, f, 2, "default", "scratch", "openai", "gpt-9")
	refuse(t, f, 1, "acme", "hr-analytics-assistant", "openai", "gpt-10")
	refused := func() (titles []string) {
		for _, fd := range svc.Overview(context.Background(), "").Findings {
			if fd.Code == "requests_refused_no_price" {
				titles = append(titles, fd.Title)
			}
		}
		return titles
	}
	require.Len(t, refused(), 2)

	cfg := filepath.Join(f.dir, "talon.config.yaml")
	raw, err := os.ReadFile(cfg)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(cfg, []byte(strings.Replace(string(raw), "      base_url:", "      blocked_models: [gpt-9]\n      base_url:", 1)), 0o600))
	assert.Equal(t, []string{"hr-analytics-assistant: 1 request refused today for a missing price"}, refused())
}

// TestModelPrices_ARefusalIsHistoryOnlyWhenProven: a refusal of today leaves the
// page when a verified start after it loaded the prices on disk. A later start
// with other prices, or a record nobody signed, proves nothing.
func TestModelPrices_ARefusalIsHistoryOnlyWhenProven(t *testing.T) {
	ctx := context.Background()
	refusedNow := func(svc *Service, tenant string) *Finding {
		return finding(svc.Overview(ctx, tenant).Findings, "requests_refused_no_price")
	}

	t.Run("a start whose record does not verify", func(t *testing.T) {
		f := seed(t)
		svc, file := pricesService(t, f, "gpt-4o-mini, gpt-9", string(pricing.DefaultModelsYAML()))
		refuse(t, f, 1, "default", "scratch", "openai", "gpt-9")
		refuse(t, f, 1, "acme", "hr-analytics-assistant", "openai", "gpt-9")
		require.NoError(t, os.WriteFile(file, []byte(withPrice("gpt-9")), 0o600))
		loadPrices(t, f, file)
		assert.Nil(t, refusedNow(svc, "default"))
		tamper(t, f, `UPDATE evidence SET evidence_json = json_set(evidence_json, '$.pricing_activation.path', 'elsewhere') WHERE invocation_type = '`+evidence.InvocationTypePricingActivated+`'`)

		o := svc.Overview(ctx, "")
		d := dim(o.Readiness, DimModelPrices)
		assert.Equal(t, ReadyUnknown, d.State)
		assert.Equal(t, "which prices talon serve uses is not known: the signature of its record does not verify. On disk, every configured model has a price (2 checked)", d.Reason)
		assert.Nil(t, finding(o.Findings, "price_list_not_loaded"), "that other prices are loaded is not known either")
		for tenant, agent := range map[string]string{"default": "scratch", "acme": "hr-analytics-assistant"} {
			fd := refusedNow(svc, tenant)
			require.NotNil(t, fd, "%s: nothing proves that the price is in use", tenant)
			assert.Equal(t, tenant, fd.TenantID)
			assert.Equal(t, agent, fd.UseCase)
			assert.Equal(t, "gpt-9 on provider openai. The price list has a price now. Which prices talon serve uses is not known (the signature of its record does not verify). Restart it to use this list", fd.Why)
		}
	})

	t.Run("no start recorded", func(t *testing.T) {
		f := seed(t)
		svc, _ := pricesService(t, f, "", withPrice("gpt-9"))
		refuse(t, f, 1, "default", "scratch", "openai", "gpt-9")
		tamper(t, f, `DELETE FROM evidence WHERE invocation_type = '`+evidence.InvocationTypePricingActivated+`'`)
		require.NotNil(t, refusedNow(svc, ""))
		assert.Contains(t, refusedNow(svc, "").Why, "Which prices talon serve uses is not known (no start recorded its prices)")
		assert.Equal(t, ReadyUnknown, dim(svc.Overview(ctx, "").Readiness, DimModelPrices).State)
	})

	t.Run("a start before the refusal", func(t *testing.T) {
		f := seed(t)
		svc, _ := pricesService(t, f, "", withPrice("gpt-9"))
		loadPricesAt(t, f, svc.cfg.ConfigSources.PriceList, f.now.Add(-time.Hour))
		tamper(t, f, `DELETE FROM evidence WHERE invocation_type = '`+evidence.InvocationTypePricingActivated+`' AND timestamp > (SELECT MIN(timestamp) FROM evidence WHERE invocation_type = '`+evidence.InvocationTypePricingActivated+`')`)
		refuse(t, f, 1, "default", "scratch", "openai", "gpt-9")
		require.NotNil(t, refusedNow(svc, ""), "the process that refused it had started with other prices than its record says, or is another one")
	})

	t.Run("a list the next start refuses", func(t *testing.T) {
		f := seed(t)
		svc, file := pricesService(t, f, "", string(pricing.DefaultModelsYAML()))
		refuse(t, f, 1, "default", "scratch", "openai", "gpt-9")
		require.NoError(t, os.WriteFile(file, []byte(strings.Replace(withPrice("gpt-9"), "currency: USD", "currency: EUR", 1)), 0o600))

		o := svc.Overview(ctx, "")
		fix := "Talon does not convert between currencies: write the prices in USD and currency: USD in " + file
		fd := finding(o.Findings, "price_list_refused")
		require.NotNil(t, fd)
		assert.Equal(t, "talon serve would refuse to start with the prices on disk", fd.Title)
		assert.Contains(t, fd.Why, "The prices are in EUR, and this installation has counted costs in USD since ")
		assert.Contains(t, fd.Why, fix)
		assert.Contains(t, fd.Why, "The running talon serve still uses revision "+pricing.EmbeddedProvenance().Revision+", loaded on ")
		assert.Nil(t, finding(o.Findings, "price_list_not_loaded"), "a restart does not load it: one finding, with what to do")
		assert.Equal(t, "gpt-9 on provider openai. The price list has a price now. But talon serve refuses to start with this list. "+fix+", then restart talon serve", refusedNow(svc, "").Why)

		// The operator corrects it and restarts.
		require.NoError(t, os.WriteFile(file, []byte(withPrice("gpt-9")), 0o600))
		assert.Nil(t, finding(svc.Overview(ctx, "").Findings, "price_list_refused"))
		loadPrices(t, f, file)
		o = svc.Overview(ctx, "")
		assert.Equal(t, OverallOperational, o.Readiness.Overall, o.Readiness.Summary)
		assert.Nil(t, refusedNow(svc, ""))
	})
}

// TestModelPrices_AMisspelledEntryIsCorrectedByHand: this Talon ships a price for
// gpt-4o, and the update keeps the operator's entry. Naming the command would
// send the operator through a restart that changes nothing.
func TestModelPrices_AMisspelledEntryIsCorrectedByHand(t *testing.T) {
	f := seed(t)
	svc, file := pricesService(t, f, "gpt-4o", "revision: \"acme-1\"\nproviders:\n  openai: {models: {gpt-4o: {input: 2, output: 8}, gpt-4o-mini: {input_per_1m: 1, output_per_1m: 2}}}\n")
	refuse(t, f, 1, "default", "scratch", "openai", "gpt-4o")
	o := svc.Overview(context.Background(), "")
	want := "Correct providers.openai.models.gpt-4o in " + file + ", which states no price, give revision a new name and restart talon serve"
	assert.Contains(t, finding(o.Findings, "models_without_price").Why, want)
	assert.Equal(t, "gpt-4o on provider openai. "+want, finding(o.Findings, "requests_refused_no_price").Why)
}

// tamper changes the evidence store behind Talon's back.
func tamper(t *testing.T, f *fixture, stmt string) {
	t.Helper()
	db, err := sql.Open("sqlite3", f.dbPath)
	require.NoError(t, err)
	defer db.Close()
	res, err := db.ExecContext(context.Background(), stmt)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.Positive(t, n)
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
