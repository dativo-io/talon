package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/pack"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/pricing"
	"github.com/dativo-io/talon/internal/testutil"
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
	checked := 0
	for _, dir := range []string{"examples", filepath.Join("internal", "pack", "templates"), filepath.Join("docs", "guides")} {
		checked += namesOnlyPricedModels(t, filepath.Join("..", "..", dir))
	}
	assert.Positive(t, checked, "the examples name models")
}

// namesOnlyPricedModels checks the configurations and agent policies under dir
// and returns how many models they name.
func namesOnlyPricedModels(t *testing.T, dir string) (checked int) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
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
		for i := range r.Missing {
			t.Errorf("%s: %s", path, r.Missing[i].Message())
		}
		return nil
	}))
	return checked
}

// shutdownNote is how the built-in price list says that a provider shuts a
// model down, in the comment above it.
var shutdownNote = regexp.MustCompile(`(shuts|retires) (this|the) model (down )?on \d{4}-\d\d-\d\d|retirement date, \d{4}-\d\d-\d\d, has passed`)

// namesNoModelBeingShutDown checks the files under dir, but for the price list,
// against the shutdowns the built-in price list notes.
func namesNoModelBeingShutDown(t *testing.T, dir string) {
	t.Helper()
	var list struct {
		Providers map[string]struct {
			Models yaml.Node `yaml:"models"`
		} `yaml:"providers"`
	}
	require.NoError(t, yaml.Unmarshal(pricing.DefaultModelsYAML(), &list))
	notes := map[*regexp.Regexp]string{}
	for id := range list.Providers {
		models := list.Providers[id].Models.Content
		for i := 0; i < len(models); i += 2 {
			model := models[i]
			comment := strings.Join(strings.Fields(strings.ReplaceAll(model.HeadComment, "#", "")), " ")
			if shutdownNote.MatchString(comment) {
				notes[regexp.MustCompile(`(^|[^\w.-])`+regexp.QuoteMeta(model.Value)+`($|[^\w.-])`)] = model.Value + ": " + comment
			}
		}
	}
	require.NotEmpty(t, notes, "the shutdown notes of the price list are not read any more")
	require.NoError(t, filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Base(filepath.Dir(path)) == "pricing" {
			return err
		}
		content, err := os.ReadFile(path)
		require.NoError(t, err)
		for name, note := range notes {
			if name.Match(content) {
				t.Errorf("%s names %s", path, note)
			}
		}
		return nil
	}))
}

// TestInitWizard_EveryModelHasAPriceOrAStep (#760): for each provider the wizard
// offers, with and without a pack that uses the gateway, the files it writes
// are routed as talon run routes them. A model the price list lacks at that
// provider is named, with what to do, whether or not the files are verified.
func TestInitWizard_EveryModelHasAPriceOrAStep(t *testing.T) {
	const haiku = "anthropic.claude-3-haiku-20240307-v1:0"
	// What only the operator can price: Bedrock at the prices of their region,
	// and an endpoint of their own.
	byOperator := map[string]string{
		"bedrock/generic":         haiku + " (bedrock) has no price: talon run does not refuse it",
		"bedrock/openclaw":        haiku + " (bedrock) has no price: the gateway refuses every request for it",
		"generic-openai/openclaw": "provider generic-openai has no model with a price: the gateway refuses every request to it",
	}
	// talon run finds the provider by the model's name and knows none of these.
	notByName := []string{"vertex", "qwen", "cohere"}
	for _, p := range llm.ListForWizard(false) {
		for _, packID := range []string{"generic", "openclaw"} {
			name := p.ID + "/" + packID
			t.Run(name, func(t *testing.T) {
				dir := t.TempDir()
				t.Chdir(dir)
				pol, infra, err := BuildConfigs(WizardState{
					AgentName: "support", OwnerEmail: "owner@example.com", WorkloadType: "agent", PackID: packID, ProviderID: p.ID,
				})
				require.NoError(t, err)
				if infra.Gateway != nil {
					// The operator does what init says where only they know the address.
					if entry := infra.Gateway.Providers[p.ID]; entry.BaseURL == "" {
						entry.Enabled, entry.BaseURL = true, "https://endpoint.example.com"
						infra.Gateway.Providers[p.ID] = entry
					}
				}
				require.NoError(t, WriteConfigs(pol, infra, WriteOptions{ProviderID: p.ID, PackID: packID}))
				namesNoModelBeingShutDown(t, dir)
				require.NoError(t, writePricingFile())

				var out bytes.Buffer
				printPriceStep("agent.talon.yaml", "talon.config.yaml", &out)
				want, unpriced := byOperator[name]
				if !unpriced {
					assert.Empty(t, out.String())
				} else {
					assert.Contains(t, out.String(), want)
					assert.Contains(t, out.String(), " under providers."+p.ID)
					assert.Contains(t, out.String(), " in pricing/models.yaml")
					assert.Contains(t, out.String(), "give `revision` a new name and restart talon serve")
				}

				// The route the output describes is the one the router takes.
				written, err := policy.LoadPolicy(t.Context(), "agent.talon.yaml", false, ".")
				require.NoError(t, err)
				providers := map[string]llm.Provider{}
				for _, id := range llm.ListForWizard(false) {
					providers[id.ID] = &testutil.MockProvider{ProviderName: id.ID}
				}
				router := llm.NewRouter(written.Policies.ModelRouting, providers, nil)
				prices, err := pricing.Load("pricing/models.yaml")
				require.NoError(t, err)
				for tier := range 3 {
					provider, model, _, err := router.Route(t.Context(), tier, nil)
					if slices.Contains(notByName, p.ID) {
						require.ErrorContains(t, err, "cannot infer provider")
						for _, m := range gatewayModelsForProvider(p.ID) {
							_, known, _ := prices.Rates(p.ID, m)
							assert.True(t, known, "%s has no price at %s", m, p.ID)
						}
						continue
					}
					require.NoError(t, err)
					_, known, _ := prices.Rates(provider.Name(), model)
					assert.Equal(t, known, !strings.Contains(out.String(), model+" ("+provider.Name()+") has no price"), "tier %d: %s at %s", tier, model, provider.Name())
				}
				if p.ID != "bedrock" {
					return
				}

				// The operator follows the step. The price in this test is not Amazon's.
				list, err := os.ReadFile("pricing/models.yaml")
				require.NoError(t, err)
				own := strings.Replace(string(list), "      amazon.titan-text-express-v1:\n", "      "+haiku+": {input_per_1m: 1, output_per_1m: 2}\n      amazon.titan-text-express-v1:\n", 1)
				own = strings.Replace(own, `revision: "`+pricing.EmbeddedProvenance().Revision+`"`, `revision: "acme-1"`, 1)
				require.NoError(t, os.WriteFile("pricing/models.yaml", []byte(own), 0o600))
				out.Reset()
				printPriceStep("agent.talon.yaml", "talon.config.yaml", &out)
				assert.Empty(t, out.String())
			})
		}
	}
}

// TestInit_SaysWhichPricesAreMissing: skipping the verification does not hide it.
func TestInit_SaysWhichPricesAreMissing(t *testing.T) {
	for provider, says := range map[string]bool{"bedrock": true, "openai": false} {
		resetInitGatewayFlags()
		t.Cleanup(resetInitGatewayFlags)
		t.Chdir(t.TempDir())
		out := new(bytes.Buffer)
		rootCmd.SetOut(out)
		rootCmd.SetErr(out)
		rootCmd.SetArgs([]string{"init", "--provider", provider, "--name", "support", "--skip-verify"})
		require.NoError(t, rootCmd.Execute())
		assert.Equal(t, says, strings.Contains(out.String(), "Before the first query, price what this configuration names"), out.String())
	}
}

// TestInitPacks_NameOnlyPricedModels (#760): what `talon init --pack` writes.
func TestInitPacks_NameOnlyPricedModels(t *testing.T) {
	prev, err := os.Getwd()
	require.NoError(t, err)
	checked := 0
	for _, id := range pack.ValidPackIDs() {
		t.Run(id, func(t *testing.T) {
			resetInitGatewayFlags()
			t.Cleanup(resetInitGatewayFlags)
			dir, _ := gatewayInitDirs(t)
			require.NoError(t, os.Chdir(dir))
			t.Cleanup(func() { _ = os.Chdir(prev) })
			t.Setenv("TALON_DATA_DIR", "")
			args := []string{"init", "--pack", id}
			if id != "fleet-quickstart" { // it takes no other flag
				args = append(args, "--skip-verify")
			}
			rootCmd.SetArgs(args)
			require.NoError(t, rootCmd.Execute())
			checked += namesOnlyPricedModels(t, dir)
			if id != "fleet-quickstart" { // its provider is a stand-in on this machine
				namesNoModelBeingShutDown(t, dir)
			}
		})
	}
	assert.Positive(t, checked, "the packs name models")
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
