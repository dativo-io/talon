package pricing

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Pricing provenance (#583, D23/D24). `version` is the schema of the file;
// `revision` names the pricing values the operator (or the shipped catalogue)
// declares; the digest is computed from the effective values, so a comment or
// formatting edit never changes it and any value change always does.

// Sources of the pricing a process loaded.
const (
	// SourceEmbedded: the catalogue compiled into the binary.
	SourceEmbedded = "embedded"
	// SourceFile: a pricing file on disk (Provenance.Path).
	SourceFile = "file"
)

// DigestScheme names the canonical form the digest is computed over. A
// change to that form is a new scheme, never a silent redefinition.
const DigestScheme = "talon.pricing.digest/v1"

// digestSchemeUnpriced is the form of a table that refuses a model which
// another entry would price (unpricedModels): v1 with those names, which v1
// cannot express. A table without one keeps its v1 digest (#760).
const digestSchemeUnpriced = "talon.pricing.digest/v2"

// MaxRevisionLength bounds a declared revision.
const MaxRevisionLength = 64

// revisionRe: a revision is an opaque identifier ("2026-12-08.1", "q4-eu"),
// safe to store in evidence and print in a log line.
var revisionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:+-]*$`)

// Provenance says which pricing a table is: where it was loaded from, the
// revision it declares and the digest of its effective values.
type Provenance struct {
	Source   string `json:"source"`
	Path     string `json:"path,omitempty"`
	Version  string `json:"version,omitempty"`
	Revision string `json:"revision,omitempty"`
	Digest   string `json:"digest"`
	Currency string `json:"currency"`
	// RevisionProblem explains a declared revision that was not accepted;
	// the table then counts as declaring none. A malformed revision never
	// makes the file invalid, so it can never swap in the embedded prices.
	RevisionProblem string `json:"revision_problem,omitempty"`
	// FallbackReason is set when the embedded catalogue is active instead of
	// the configured file: missing, unreadable or invalid.
	FallbackReason string `json:"fallback_reason,omitempty"`
}

// Provenance returns the table's provenance. Nil-safe: a nil table has none.
func (t *PricingTable) Provenance() Provenance {
	if t == nil {
		return Provenance{}
	}
	return t.prov
}

// digestModel and digestProvider are the canonical form of the effective
// values: resolved inherit, explicit zero-cost providers, every rate. A zero
// cache rate stays zero because it means "priced at the input rate", which
// is itself part of the pricing semantics.
type digestModel struct {
	Input      float64 `json:"input_per_1m"`
	Output     float64 `json:"output_per_1m"`
	CacheRead  float64 `json:"cache_read_per_1m"`
	CacheWrite float64 `json:"cache_write_per_1m"`
	// Omitted when absent, so that a table without the rate keeps the
	// digest it had before the rate existed (#584).
	CacheWriteExtended float64 `json:"cache_write_extended_per_1m,omitempty"`
	// Omitted when false, for the same reason.
	HighestPromptTier bool `json:"highest_prompt_tier,omitempty"`
	// Omitted when there are none, for the same reason (#760).
	PromptTiers []digestTier `json:"prompt_tiers,omitempty"`
}

type digestTier struct {
	Above              int     `json:"above_input_tokens"`
	Input              float64 `json:"input_per_1m"`
	Output             float64 `json:"output_per_1m"`
	CacheRead          float64 `json:"cache_read_per_1m"`
	CacheWrite         float64 `json:"cache_write_per_1m"`
	CacheWriteExtended float64 `json:"cache_write_extended_per_1m"`
}

func digestOfModel(m ModelPricing) digestModel {
	d := digestModel{Input: m.InputPer1M, Output: m.OutputPer1M, CacheRead: m.CacheReadPer1M, CacheWrite: m.CacheWritePer1M, CacheWriteExtended: m.CacheWriteExtendedPer1M, HighestPromptTier: m.HighestPromptTier}
	for _, t := range m.PromptTiers {
		d.PromptTiers = append(d.PromptTiers, digestTier{Above: t.AboveInputTokens, Input: t.InputPer1M, Output: t.OutputPer1M, CacheRead: t.CacheReadPer1M, CacheWrite: t.CacheWritePer1M, CacheWriteExtended: t.CacheWriteExtendedPer1M})
	}
	return d
}

type digestProvider struct {
	ZeroCost bool                   `json:"zero_cost"`
	Models   map[string]digestModel `json:"models"`
	Unpriced []string               `json:"unpriced,omitempty"` // digestSchemeUnpriced only
}

type digestDoc struct {
	Scheme    string                    `json:"scheme"`
	Currency  string                    `json:"currency"`
	Providers map[string]digestProvider `json:"providers"`
}

// semanticDigest is the SHA-256 of the canonical JSON of the effective
// values. encoding/json sorts map keys and prints floats in their shortest
// round-trip form, so the bytes depend on the values only.
func semanticDigest(currency string, list resolvedList) (string, error) {
	doc := digestDoc{Scheme: DigestScheme, Currency: currency, Providers: make(map[string]digestProvider, len(list.providers))}
	for id, pp := range list.providers {
		dp := digestProvider{ZeroCost: len(pp.Models) == 0, Models: make(map[string]digestModel, len(pp.Models))}
		for name, m := range pp.Models {
			dp.Models[name] = digestOfModel(m)
		}
		if dp.Unpriced = list.withheld(id); len(dp.Unpriced) > 0 {
			doc.Scheme = digestSchemeUnpriced
		}
		doc.Providers[id] = dp
	}
	b, err := json.Marshal(doc)
	if err != nil {
		// validateProviderPricing refuses non-finite rates first; an error
		// here is still reported, never a panic.
		return "", fmt.Errorf("computing the pricing digest: %w", err)
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// withheld are the names that the provider's other models, or its being free,
// would price if an entry did not name them without a price, sorted. Any other
// entry without a price has the effect of not being there, and a model that an
// alias overrides is already missing from its resolved models.
func (l resolvedList) withheld(id string) []string {
	var out []string
	models, unpriced := l.providers[id].Models, l.unpriced[id]
	for _, model := range sortedKeys(unpriced) {
		priced := len(models) == 0 // a free provider prices every other name
		for _, base := range baseModels(model) {
			if _, stops := unpriced[base]; stops {
				priced = false
				break
			}
			if _, priced = models[base]; priced {
				break
			}
		}
		if priced {
			out = append(out, model)
		}
	}
	return out
}

// checkRevision validates a declared revision; "" is no revision.
func checkRevision(rev string) (revision, problem string) {
	rev = strings.TrimSpace(rev)
	switch {
	case rev == "":
		return "", ""
	case len(rev) > MaxRevisionLength:
		return "", fmt.Sprintf("revision is longer than %d characters", MaxRevisionLength)
	case !revisionRe.MatchString(rev):
		return "", fmt.Sprintf("revision %q may contain only letters, digits and . _ : + - and must start with a letter or digit", rev)
	}
	return rev, ""
}

var (
	embeddedOnce  sync.Once
	embeddedTable *PricingTable
)

// Embedded is the catalogue compiled into this binary, for comparison with the
// list in use. It is shared: do not modify it.
func Embedded() *PricingTable {
	embeddedOnce.Do(func() {
		if t, err := loadFromData(defaultModelsYAML); err == nil {
			t.prov.Source = SourceEmbedded
			embeddedTable = t
		}
	})
	return embeddedTable
}

// EmbeddedProvenance is the provenance of the catalogue compiled into this
// binary.
func EmbeddedProvenance() Provenance { return Embedded().Provenance() }

// Parse is Load for the bytes of a price file. The provenance has no source.
func Parse(data []byte) (*PricingTable, error) { return loadFromData(data) }

// ProvenanceOfData parses pricing YAML and returns its provenance (no
// source): what Load would report for a file with these bytes.
func ProvenanceOfData(data []byte) (Provenance, error) {
	t, err := Parse(data)
	if err != nil {
		return Provenance{}, err
	}
	return t.prov, nil
}

// DerivedRevision names prices a tool derived from base, a declared
// revision: base without any earlier derivation suffix, then "+" and the
// start of the new digest. The same derived prices always get the same
// revision, and different prices a different one.
func DerivedRevision(base, digest string) string {
	if i := strings.Index(base, "+"); i >= 0 {
		base = base[:i]
	}
	suffix := "+" + strings.TrimPrefix(digest, "sha256:")
	if len(suffix) > 13 {
		suffix = suffix[:13]
	}
	if len(base)+len(suffix) > MaxRevisionLength {
		base = base[:MaxRevisionLength-len(suffix)]
	}
	return base + suffix
}

// ErrRevisionConflict reports a revision that names different pricing
// values than it named before.
type ErrRevisionConflict struct {
	Revision, Digest, PreviousDigest, Where string
}

func (e *ErrRevisionConflict) Error() string {
	return fmt.Sprintf("pricing revision %q names different prices than %s (digest %s, was %s): give changed prices a new revision",
		e.Revision, e.Where, e.Digest, e.PreviousDigest)
}

// ErrCurrencyChange refuses a pricing currency other than the
// installation's accounting currency (#583, D29). A pricing revision may
// change rates, never the accounting currency: Talon never converts
// currencies, and changing the accounting currency is a migration it does
// not perform.
type ErrCurrencyChange struct {
	Currency, Accounting, Reason string
	// EstablishedAt is when the accounting currency was established; zero
	// when it is this month's records of a legacy installation.
	EstablishedAt time.Time
}

func (e *ErrCurrencyChange) Error() string {
	where := e.Reason + " is " + e.Accounting
	if !e.EstablishedAt.IsZero() {
		where += " (established " + e.EstablishedAt.Format(time.RFC3339) + ")"
	}
	return fmt.Sprintf("pricing currency %s cannot be activated: %s; a pricing revision may change rates but not the accounting currency, Talon never converts currencies and does not migrate an installation's accounting currency; price in %s",
		e.Currency, where, e.Accounting)
}

// CheckProvenance refuses pricing whose identity cannot be trusted: a
// declared revision that is malformed, or a file that reuses the embedded
// catalogue's revision for different values. The installation's own history
// (earlier activations) is checked by the caller against its evidence store.
func CheckProvenance(p Provenance) error {
	if p.RevisionProblem != "" {
		return fmt.Errorf("pricing %s: %s", p.where(), p.RevisionProblem)
	}
	emb := EmbeddedProvenance()
	if p.Source == SourceFile && p.Revision != "" && p.Revision == emb.Revision && p.Digest != emb.Digest {
		return &ErrRevisionConflict{Revision: p.Revision, Digest: p.Digest, PreviousDigest: emb.Digest, Where: "the catalogue embedded in this binary"}
	}
	return nil
}

func (p Provenance) where() string {
	if p.Source == SourceFile && p.Path != "" {
		return "file " + p.Path
	}
	return p.Source + " pricing"
}
