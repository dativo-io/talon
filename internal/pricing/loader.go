// Package pricing provides config-driven LLM cost estimation from a YAML pricing table.
package pricing

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"gopkg.in/yaml.v3"
)

// defaultModelsYAML is the embedded default pricing table used when pricing/models.yaml is not found.
// Keep in sync with repo root pricing/models.yaml when updating provider/model prices.
//
//go:embed default_models.yaml
var defaultModelsYAML []byte

// UpdateCommand adds the prices this Talon ships to an installation's list.
// Every message about a price that only the installation's file lacks names it.
const UpdateCommand = "talon costs pricing update"

// DefaultModelsYAML returns the embedded default pricing table bytes. This is
// the single source scaffolding must write (#231): `talon init` copies these
// bytes into the project's pricing/models.yaml so a scaffolded file can never
// drift behind (and silently shadow) the binary's own table.
func DefaultModelsYAML() []byte {
	return append([]byte(nil), defaultModelsYAML...)
}

// apiModelSuffix matches one version suffix of an API model ID, so that a dated
// ID finds the price of its model: gpt-4o-2024-08-06 -> gpt-4o,
// claude-haiku-4-5-20251001 and claude-haiku-4-5@20251001 -> claude-haiku-4-5.
// An ID can carry two (claude-haiku-4-5-20251001-v1:0): see baseModels.
var apiModelSuffix = regexp.MustCompile(`(?:-20\d{2}-\d{2}-\d{2}|[-@]20\d{6}|-v\d+(?::\d+)?)$`)

// baseModels returns the names model is looked up under when it has no entry
// of its own: the ID without its last version suffix, then without the one
// before it.
func baseModels(model string) []string {
	var out []string
	for range 2 {
		base := apiModelSuffix.ReplaceAllString(model, "")
		if base == model || base == "" {
			break
		}
		out, model = append(out, base), base
	}
	return out
}

// currencyCodeRe matches a 3-letter ISO-4217 currency code (after uppercasing).
var currencyCodeRe = regexp.MustCompile(`^[A-Z]{3}$`)

// unknownModelWarned tracks (providerID, model) pairs we have already logged to avoid spam.
var unknownModelWarned sync.Map

// WarnUnknownModelOnce logs a warning the first time an unknown model is used for cost estimation.
func WarnUnknownModelOnce(providerID, model string) {
	key := providerID + "|" + model
	if _, loaded := unknownModelWarned.LoadOrStore(key, struct{}{}); !loaded {
		log.Warn().Str("provider", providerID).Str("model", model).Msg("unknown model for cost estimation")
	}
}

// DefaultCurrency is the currency assumed when a pricing table declares none.
// The shipped tables are denominated in USD, so USD is the honest default (#216).
const DefaultCurrency = "USD"

// ModelPricing holds per-1M-token prices for a single model, denominated in
// the table's declared currency (see PricingTable.Currency).
type ModelPricing struct {
	InputPer1M  float64 `yaml:"input_per_1m"`
	OutputPer1M float64 `yaml:"output_per_1m"`
	// CacheReadPer1M / CacheWritePer1M price prompt-cache read/write tokens
	// (#196). Optional: when absent (0), cache tokens fall back to the input
	// rate — fail-conservative, never lower than pre-change reported cost.
	CacheReadPer1M  float64 `yaml:"cache_read_per_1m,omitempty"`
	CacheWritePer1M float64 `yaml:"cache_write_per_1m,omitempty"`
	// CacheWriteExtendedPer1M prices cache-write tokens of the provider's
	// extended retention class (#584): Anthropic 1-hour, OpenAI 12-hour.
	// CacheWritePer1M is the standard class (5-minute, 30-minute). Optional:
	// when absent, extended writes are priced at the standard write rate and
	// the amount is marked an estimate (Tokens, Price).
	CacheWriteExtendedPer1M float64 `yaml:"cache_write_extended_per_1m,omitempty"`
	// HighestPromptTier says the provider prices this model by prompt
	// length and the rates above are those of its highest tier (#584). An
	// amount priced with them is an upper estimate for a prompt in a lower
	// tier, never the provider's charge: the fact travels with the rates
	// into the settlement ledger and the signed record. It is not a tier
	// calculation, and says nothing of batch, fast or regional prices.
	//
	// It is the way to state one tier only. A list that states the others too
	// has PromptTiers instead, and exact amounts.
	HighestPromptTier bool `yaml:"highest_prompt_tier,omitempty"`
	// PromptTiers are the rates of longer prompts, ascending (#760). The
	// rates above are then those of the shortest ones. See For.
	PromptTiers []PromptTier `yaml:"prompt_tiers,omitempty"`
}

// Tokens is the token breakdown one amount is calculated from. Input
// excludes cache tokens. CacheWrite is every cache-write token of the
// response; CacheWriteExtended is the part the provider reported in its
// extended retention class, a subset. WriteClassUnknown says the provider
// reported cache writes without their retention classes.
type Tokens struct {
	Input, CacheRead, CacheWrite, CacheWriteExtended, Output int
	WriteClassUnknown                                        bool
}

// ProviderPricing holds model pricing for a provider, with optional inherit from another provider.
type ProviderPricing struct {
	Models  map[string]ModelPricing `yaml:"models"`
	Inherit string                  `yaml:"inherit,omitempty"`
	// Verified is the day someone last compared these prices with the
	// provider's own (PricingTable.Verified). It is no part of the prices:
	// the digest leaves it out.
	Verified string `yaml:"verified,omitempty"`
}

// PricingTable is the root structure of pricing/models.yaml.
//
//nolint:revive // exported type name matches package; "PricingTable" is the documented API
type PricingTable struct {
	// Version is the schema of the file, not the identity of its prices.
	Version string `yaml:"version"`
	// Revision names the pricing values (#583, D23): every change of an
	// effective value needs a new one. Optional; a file without it is
	// identified by its digest only (Provenance).
	Revision string `yaml:"revision,omitempty"`
	// Currency is the ISO-4217 code all prices in this table are denominated
	// in (and therefore the unit of every cost Talon computes and every
	// budget cap compared against those costs). Optional; defaults to USD,
	// matching the shipped tables (#216).
	Currency  string                     `yaml:"currency,omitempty"`
	Providers map[string]ProviderPricing `yaml:"providers"`

	prov     Provenance
	written  writtenList
	unpriced unpricedModels
	problems []Problem
	listed   int // models with a price of their own entry, aliases not counted
	plan     func() *UpdatePlan
}

// CurrencyCode returns the table's ISO-4217 currency code, defaulting to USD
// for tables that predate the currency field. Nil-safe.
func (t *PricingTable) CurrencyCode() string {
	if t == nil || t.Currency == "" {
		return DefaultCurrency
	}
	return t.Currency
}

// FormatAmount prefixes an already-formatted numeric amount with the
// currency's conventional symbol (USD → $, EUR → €); other codes are used as
// a textual prefix ("CHF 1.23"). An empty code falls back to DefaultCurrency.
func FormatAmount(code, amount string) string {
	switch strings.ToUpper(code) {
	case "", DefaultCurrency:
		return "$" + amount
	case "EUR":
		return "€" + amount
	default:
		return strings.ToUpper(code) + " " + amount
	}
}

// loadFromData parses YAML bytes, leaves out entries that state no price
// (Problems), resolves inherit references (single depth, no chains), and
// validates that no prices are negative. Used by Load and by the embedded default.
func loadFromData(data []byte) (*PricingTable, error) {
	var raw PricingTable
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parsing pricing YAML: %w", err)
	}

	written, err := readEntries(data, raw.Providers)
	if err != nil {
		return nil, fmt.Errorf("parsing pricing YAML: %w", err)
	}

	raw.Currency = strings.ToUpper(strings.TrimSpace(raw.Currency))
	if raw.Currency == "" {
		raw.Currency = DefaultCurrency
	}
	if !currencyCodeRe.MatchString(raw.Currency) {
		return nil, fmt.Errorf("invalid currency %q: expected a 3-letter ISO-4217 code (e.g. USD, EUR)", raw.Currency)
	}

	t, err := written.table(raw.Currency)
	if err != nil {
		return nil, err
	}
	rev, problem := checkRevision(raw.Revision)
	t.Version, t.Revision = raw.Version, rev
	t.prov.Version, t.prov.Revision, t.prov.RevisionProblem = raw.Version, rev, problem
	t.plan = sync.OnceValue(func() *UpdatePlan { return planUpdate(t, Embedded()) })
	return t, nil
}

// Load parses the YAML file at path, resolves inherit references (single depth, no chains),
// and validates that no prices are negative. Returns an error if the file is missing or malformed.
func Load(path string) (*PricingTable, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading pricing file %s: %w", path, err)
	}
	table, err := loadFromData(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	table.prov.Source = SourceFile
	if abs, absErr := filepath.Abs(path); absErr == nil {
		table.prov.Path = abs
	} else {
		table.prov.Path = path
	}
	return table, nil
}

// validateProviderPricing refuses any rate that is not a finite,
// non-negative number (#583): a NaN or infinite rate cannot price anything
// and cannot be digested, and a negative one would lower recorded spend.
func validateProviderPricing(providerID string, pp ProviderPricing) error {
	for model, m := range pp.Models {
		if err := validateRates(m); err != nil {
			return fmt.Errorf("provider %q model %q: %w", providerID, model, err)
		}
		for _, tier := range m.PromptTiers {
			if err := validateRates(tier.Rates()); err != nil {
				return fmt.Errorf("provider %q model %q above %d input tokens: %w", providerID, model, tier.AboveInputTokens, err)
			}
		}
	}
	return nil
}

func validateRates(m ModelPricing) error {
	for _, r := range []struct {
		name string
		v    float64
	}{
		{"input_per_1m", m.InputPer1M},
		{"output_per_1m", m.OutputPer1M},
		{"cache_read_per_1m", m.CacheReadPer1M},
		{"cache_write_per_1m", m.CacheWritePer1M},
		{"cache_write_extended_per_1m", m.CacheWriteExtendedPer1M},
	} {
		if math.IsNaN(r.v) || math.IsInf(r.v, 0) || r.v < 0 {
			return fmt.Errorf("%s must be a finite, non-negative price (got %g)", r.name, r.v)
		}
	}
	return nil
}

// InEffect returns the table a Talon process uses for path: the file, or the
// embedded default with the reason the file is not used. It logs nothing and
// never returns nil. LoadOrDefault is the same with the reason logged.
func InEffect(path string) (*PricingTable, error) {
	if path == "" {
		path = "pricing/models.yaml"
	}
	table, err := Load(path)
	if err == nil {
		return table, nil
	}
	defaultTable, defaultErr := loadFromData(defaultModelsYAML)
	if defaultErr != nil {
		empty := &PricingTable{Version: "1", Currency: DefaultCurrency, Providers: map[string]ProviderPricing{}}
		digest, _ := semanticDigest(DefaultCurrency, resolvedList{}) // no rates: cannot fail
		empty.prov = Provenance{
			Source: SourceEmbedded, Version: "1", Currency: DefaultCurrency,
			Digest: digest, FallbackReason: pricingLoadFailure(err),
		}
		return empty, fmt.Errorf("%w (%w)", errEmbeddedInvalid, defaultErr)
	}
	defaultTable.prov.Source = SourceEmbedded
	defaultTable.prov.FallbackReason = pricingLoadFailure(err)
	return defaultTable, err
}

// errEmbeddedInvalid: not even the embedded default can be used.
var errEmbeddedInvalid = errors.New("embedded default pricing invalid")

// LoadOrDefault calls Load and on error falls back to the embedded default pricing table
// (so cost estimation still works when pricing/models.yaml is missing). Logs at info when
// using the embedded default. Never panics.
func LoadOrDefault(path string) *PricingTable {
	table, err := InEffect(path)
	if err == nil {
		return table
	}
	if errors.Is(err, errEmbeddedInvalid) {
		log.Warn().Err(err).Msg("embedded default pricing invalid; cost estimation will return 0")
		return table
	}
	if path == "" {
		path = "pricing/models.yaml"
	}
	abs, absErr := filepath.Abs(path)
	if absErr != nil {
		abs = path
	}
	// A missing file is a supported setup; a file that exists but cannot be
	// used is an operator error the operator must see, not a silent swap.
	switch table.prov.FallbackReason {
	case "missing":
		log.Info().Str("path_attempted", abs).Str("pricing_source", "embedded_default").
			Msg("pricing file not found; embedded default pricing is active")
	case "unreadable":
		log.Warn().Err(err).Str("path_attempted", abs).Str("pricing_source", "embedded_default").
			Msg("pricing file unreadable; embedded default pricing is active instead of the configured file")
	default:
		log.Warn().Err(err).Str("path_attempted", abs).Str("pricing_source", "embedded_default").
			Msg("pricing file invalid; embedded default pricing is active instead of the configured file")
	}
	return table
}

// pricingLoadFailure names why Load could not use a price file: "missing"
// (no such file), "unreadable" (it exists but could not be read, for example a
// directory or no permission) or "invalid" (read, but not a valid catalogue).
func pricingLoadFailure(err error) string {
	var pathErr *fs.PathError
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.As(err, &pathErr):
		return "unreadable"
	default:
		return "invalid"
	}
}

// Estimate looks up provider and model, computes cost in the table's declared
// currency (CurrencyCode), and returns (cost, true) if found.
// Returns (0.0, false) if provider or model is not in the table. Safe for concurrent use.
// If the provider exists with an empty models map (e.g. ollama), returns (0.0, true) for any model (free).
// Model lookup tries exact key first, then a base name (e.g. gpt-4o-2024-08-06 -> gpt-4o) so API-returned
// model IDs still match pricing table keys.
func (t *PricingTable) Estimate(providerID, model string, inputTokens, outputTokens int) (cost float64, known bool) {
	m, known, free := t.resolveModel(providerID, model)
	if !known || free {
		return 0, known
	}
	cost, _, _ = m.Price(Tokens{Input: inputTokens, Output: outputTokens})
	return cost, true
}

// EstimateCached prices a full token breakdown including prompt-cache read and
// write tokens (#196). cacheFallback is true when cache tokens were priced at
// the input rate because the model has no explicit cache rate — a
// fail-conservative fallback that never reports less than the input rate.
func (t *PricingTable) EstimateCached(providerID, model string, inputTokens, cacheReadTokens, cacheWriteTokens, outputTokens int) (cost float64, known, cacheFallback bool) {
	cost, known, cacheFallback, _ = t.EstimateTokens(providerID, model, Tokens{Input: inputTokens, CacheRead: cacheReadTokens, CacheWrite: cacheWriteTokens, Output: outputTokens})
	return cost, known, cacheFallback
}

// EstimateTokens prices a breakdown that may carry cache-write retention
// classes (#584), with the lookup of EstimateCached and the calculation of
// ModelPricing.Price.
func (t *PricingTable) EstimateTokens(providerID, model string, tokens Tokens) (cost float64, known, cacheFallback, writeEstimate bool) {
	m, known, free := t.resolveModel(providerID, model)
	if !known || free {
		return 0, known, false, false
	}
	cost, cacheFallback, writeEstimate = m.Price(tokens)
	return cost, true, cacheFallback, writeEstimate
}

// MaxTokenCount bounds one provider-reported token count that may be priced.
// It is several hundred times any context window or output limit, and small
// enough that no sum of counts over the records of an evidence store can
// leave the 64-bit range.
const MaxTokenCount = 1_000_000_000

// ValidTokenCount reports whether a provider-reported token count may become
// a token or cost fact (#584): not negative and at most MaxTokenCount. Each
// execution path decides what an invalid count costs; none prices it.
func ValidTokenCount(n int) bool { return n >= 0 && n <= MaxTokenCount }

// Cost prices a breakdown without retention classes: Price with every cache
// write in the standard class.
func (m ModelPricing) Cost(inputTokens, cacheReadTokens, cacheWriteTokens, outputTokens int) (cost float64, cacheFallback bool) {
	cost, cacheFallback, _ = m.Price(Tokens{Input: inputTokens, CacheRead: cacheReadTokens, CacheWrite: cacheWriteTokens, Output: outputTokens})
	return cost, cacheFallback
}

// Price prices a token breakdown at these rates: the one calculation behind
// every estimate and behind re-pricing with rates recorded in evidence or
// the settlement ledger. The length of the prompt decides which rates (For).
//
// A zero cache rate prices cache tokens at the input rate (cacheFallback),
// never lower. Cache writes are priced by retention class: the standard part
// at the write rate, the extended part at the extended rate. writeEstimate
// says the write amount is not exact (#584): extended writes were priced at
// the standard rate because no extended rate is declared, or writes of an
// unknown class were priced at the highest write rate declared, so that an
// extended write is never silently priced as a standard one. Without an
// extended rate that highest rate is the standard one and bounds nothing:
// the amount is an estimate either way, never an exact or conservative one.
func (m ModelPricing) Price(t Tokens) (cost float64, cacheFallback, writeEstimate bool) {
	m = m.For(t)
	cacheReadRate := m.CacheReadPer1M
	if cacheReadRate == 0 && t.CacheRead > 0 {
		cacheReadRate = m.InputPer1M
		cacheFallback = true
	}
	standardRate := m.CacheWritePer1M
	if standardRate == 0 && t.CacheWrite > 0 {
		standardRate = m.InputPer1M
		cacheFallback = true
	}
	extendedRate := m.CacheWriteExtendedPer1M
	extended := t.CacheWriteExtended
	switch {
	case t.CacheWrite == 0:
		extended = 0
	case t.WriteClassUnknown:
		extended, writeEstimate = t.CacheWrite, true
		if extendedRate < standardRate {
			extendedRate = standardRate
		}
	case extended > 0 && extendedRate == 0:
		extendedRate, writeEstimate = standardRate, true
	}
	cost = (float64(t.Input)/1e6)*m.InputPer1M +
		(float64(t.CacheRead)/1e6)*cacheReadRate +
		(float64(t.CacheWrite-extended)/1e6)*standardRate +
		(float64(extended)/1e6)*extendedRate +
		(float64(t.Output)/1e6)*m.OutputPer1M
	return cost, cacheFallback, writeEstimate
}

// Rates returns the entry the table applies to (provider, model), prompt tiers
// included (For), with the same lookup as EstimateCached: known is false for an absent provider or
// model, free is true for a provider declared zero-cost (all rates zero).
func (t *PricingTable) Rates(providerID, model string) (rates ModelPricing, known, free bool) {
	return t.resolveModel(providerID, model)
}

// resolveModel looks up a model's pricing. Returns (pricing, known, free):
// known=false when the provider/model is absent; free=true when the provider
// exists with an empty models map (e.g. ollama). Model lookup tries the exact
// key, then the ID without its version suffixes (baseModels), and stops at an
// entry that states no price (unpricedModels).
func (t *PricingTable) resolveModel(providerID, model string) (ModelPricing, bool, bool) {
	if t == nil || t.Providers == nil {
		return ModelPricing{}, false, false
	}
	pp, ok := t.Providers[providerID]
	if !ok || pp.Models == nil {
		return ModelPricing{}, false, false
	}
	if m, ok := pp.Models[model]; ok {
		return m, true, false
	}
	if _, stated := t.entryWithoutPrice(providerID, model); stated {
		return ModelPricing{}, false, false
	}
	if len(pp.Models) == 0 {
		return ModelPricing{}, true, true // free provider (ollama)
	}
	for _, base := range baseModels(model) {
		if m, ok := pp.Models[base]; ok {
			return m, true, false
		}
	}
	return ModelPricing{}, false, false
}

// entryWithoutPrice returns the entry a lookup of model stops at because it
// states no price: the one of the model itself or, for a dated ID, the nearest
// one it would get its price from.
func (t *PricingTable) entryWithoutPrice(providerID, model string) (name string, found bool) {
	unpriced := t.unpriced[providerID]
	if len(unpriced) == 0 {
		return "", false
	}
	models := t.Providers[providerID].Models
	for _, name := range append([]string{model}, baseModels(model)...) {
		if _, priced := models[name]; priced {
			return "", false
		}
		if _, listed := unpriced[name]; listed {
			return name, true
		}
	}
	return "", false
}

// PricedModels counts the models listed with a price. The models a provider
// takes over with inherit are not counted again.
func (t *PricingTable) PricedModels() int {
	if t == nil {
		return 0
	}
	return t.listed
}

// ModelCount returns the number of models configured for a provider (for PricingAvailable / CLI).
func (t *PricingTable) ModelCount(providerID string) int {
	if t == nil || t.Providers == nil {
		return 0
	}
	pp, ok := t.Providers[providerID]
	if !ok || pp.Models == nil {
		return 0
	}
	return len(pp.Models)
}
