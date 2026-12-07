package classifier

import (
	"context"
	"fmt"
	"math/big"
	"strings"

	"go.opentelemetry.io/otel/attribute"

	"github.com/dativo-io/talon/internal/classifier/enrich"
	"github.com/dativo-io/talon/internal/classifier/entity"
	"github.com/dativo-io/talon/internal/classifier/presidio"
	"github.com/dativo-io/talon/internal/classifier/render"
	"github.com/dativo-io/talon/internal/otel"
)

type piiDirectionKey struct{}

const (
	// PIIDirectionRequest marks PII scanning on inbound/request content.
	PIIDirectionRequest = "request"
	// PIIDirectionResponse marks PII scanning on outbound/response content.
	PIIDirectionResponse = "response"
)

// WithPIIDirection returns a child context carrying the given PII scan direction
// ("request" or "response"). Scan and Redact read this to attribute metrics correctly.
func WithPIIDirection(ctx context.Context, direction string) context.Context {
	return context.WithValue(ctx, piiDirectionKey{}, direction)
}

func piiDirection(ctx context.Context) string {
	if v, ok := ctx.Value(piiDirectionKey{}).(string); ok && v != "" {
		return v
	}
	return "unknown"
}

// PIIDirectionFromContext returns the PII scan direction carried by ctx
// ("request", "response", or "unknown"). Exported for engine adapters that
// record the same detection metrics as the built-in scanner.
func PIIDirectionFromContext(ctx context.Context) string {
	return piiDirection(ctx)
}

var tracer = otel.Tracer("github.com/dativo-io/talon/internal/classifier")

const (
	// DefaultMinScore is the Presidio-compatible minimum confidence threshold.
	// Matches below this score are discarded unless boosted by context words.
	DefaultMinScore = 0.5

	// ContextSimilarityFactor is the score boost applied when context words are
	// found near a match. Matches Presidio's default context_similarity_factor.
	ContextSimilarityFactor = 0.35

	// ContextWindowChars is the number of characters to search before and after
	// a match when looking for context words.
	ContextWindowChars = 100
)

// PIIEntity represents a detected PII instance.
//
// Position is a BYTE offset into the analyzed text (Go regexp
// FindAllStringIndex semantics), and the matched span is
// [Position, Position+len(Value)). Adapters for engines that report
// character/rune offsets (e.g. Microsoft Presidio) must convert to byte
// offsets when producing PIIEntity values.
type PIIEntity struct {
	Type        string  `json:"type"`
	Value       string  `json:"value"`
	Position    int     `json:"position"`
	FieldPath   string  `json:"field_path,omitempty"`
	Confidence  float64 `json:"confidence"`
	Sensitivity int     `json:"sensitivity"` // 1-3 from recognizer; 0 means unset (treated as 1 for tiering)
}

// Classification holds the result of PII scanning.
type Classification struct {
	HasPII   bool        `json:"has_pii"`
	Entities []PIIEntity `json:"entities"`
	Tier     int         `json:"tier"` // 0-2
	Redacted string      `json:"redacted,omitempty"`
}

// Scanner detects PII in text using configurable regex patterns.
// Optional semantic enrichment: when Enricher, EnrichmentConfig, and EnrichmentPolicy
// are set and config.Enabled and config.Mode != "off", Redact uses enriched placeholders.
type Scanner struct {
	patterns         []PIIPattern
	minScore         float64
	enricher         enrich.Enricher
	enrichmentConfig *EnrichmentConfig
	enrichmentPolicy EnrichmentPolicy
}

// ScannerOption configures a Scanner via the functional options pattern.
type ScannerOption func(*scannerConfig)

type scannerConfig struct {
	patternFile       string
	enabledEntities   []string
	disabledEntities  []string
	customRecognizers []RecognizerConfig
	minScore          float64
	enricher          enrich.Enricher
	enrichmentConfig  *EnrichmentConfig
	enrichmentPolicy  EnrichmentPolicy
}

// WithMinScore overrides the default minimum confidence threshold for matches.
func WithMinScore(score float64) ScannerOption {
	return func(c *scannerConfig) { c.minScore = score }
}

// WithPatternFile loads additional recognizers from a global patterns.yaml file.
// If the file does not exist, it is silently skipped.
func WithPatternFile(path string) ScannerOption {
	return func(c *scannerConfig) { c.patternFile = path }
}

// WithEnabledEntities sets a whitelist of entity types. When non-empty, only
// recognizers with a matching supported_entity will be active.
func WithEnabledEntities(entities []string) ScannerOption {
	return func(c *scannerConfig) { c.enabledEntities = entities }
}

// WithDisabledEntities sets a blacklist of entity types to exclude.
func WithDisabledEntities(entities []string) ScannerOption {
	return func(c *scannerConfig) { c.disabledEntities = entities }
}

// WithCustomRecognizers adds per-agent custom recognizer definitions.
func WithCustomRecognizers(recognizers []RecognizerConfig) ScannerOption {
	return func(c *scannerConfig) { c.customRecognizers = recognizers }
}

// WithSemanticEnrichment enables semantic enrichment of PII placeholders (e.g. gender, scope).
// When set, Redact may produce <PII type="..." id="..." .../> when config.Mode is "enforce".
func WithSemanticEnrichment(enricher enrich.Enricher, config *EnrichmentConfig, policy EnrichmentPolicy) ScannerOption {
	return func(c *scannerConfig) {
		c.enricher = enricher
		c.enrichmentConfig = config
		c.enrichmentPolicy = policy
	}
}

// NewScanner creates a PII scanner. Without options it uses the embedded EU
// defaults. Options layer global overrides and per-agent customization on top.
func NewScanner(opts ...ScannerOption) (*Scanner, error) {
	var cfg scannerConfig
	for _, o := range opts {
		o(&cfg)
	}

	// Layer 1: embedded defaults
	defaults, err := DefaultRecognizers()
	if err != nil {
		return nil, fmt.Errorf("loading default recognizers: %w", err)
	}
	if err := ValidateRecognizerLayer("built-in", defaults, false); err != nil {
		return nil, fmt.Errorf("validating built-in recognizers: %w", err)
	}

	// Layer 2: global pattern file (optional)
	var globalRecs []*RecognizerConfig
	if cfg.patternFile != "" {
		rf, err := LoadRecognizerFile(cfg.patternFile)
		if err != nil {
			return nil, fmt.Errorf("loading global pattern file: %w", err)
		}
		if rf != nil {
			if err := ValidateRecognizerLayer("global", rf.Recognizers, true); err != nil {
				return nil, fmt.Errorf("validating global recognizers: %w", err)
			}
			globalRecs = toPtrSlice(rf.Recognizers)
		}
	}

	// Layer 3: per-agent custom recognizers
	var agentRecs []*RecognizerConfig
	if len(cfg.customRecognizers) > 0 {
		if err := ValidateRecognizerLayer("per-agent", cfg.customRecognizers, true); err != nil {
			return nil, fmt.Errorf("validating per-agent recognizers: %w", err)
		}
		agentRecs = toPtrSlice(cfg.customRecognizers)
	}

	// Merge all layers
	merged := MergeRecognizers(toPtrSlice(defaults), globalRecs, agentRecs)

	// Apply entity filters
	merged = FilterByEntities(merged, cfg.enabledEntities, cfg.disabledEntities)

	// Compile to runtime patterns
	compiled, err := CompilePIIPatterns(merged)
	if err != nil {
		return nil, fmt.Errorf("compiling patterns: %w", err)
	}

	minScore := DefaultMinScore
	if cfg.minScore > 0 {
		minScore = cfg.minScore
	}

	s := &Scanner{patterns: compiled, minScore: minScore}
	if cfg.enricher != nil {
		s.enricher = cfg.enricher
		s.enrichmentConfig = cfg.enrichmentConfig
		s.enrichmentPolicy = cfg.enrichmentPolicy
	}
	return s, nil
}

// MustNewScanner is like NewScanner but panics on error. Useful for zero-config
// startup where the embedded defaults are expected to always compile.
func MustNewScanner(opts ...ScannerOption) *Scanner {
	s, err := NewScanner(opts...)
	if err != nil {
		panic(fmt.Sprintf("classifier.NewScanner: %v", err))
	}
	return s
}

// Scan analyzes text for PII and returns a classification result.
// Each match goes through hard validation gates (IBAN checksum/length, Luhn)
// and then Presidio-style score-based context filtering before being accepted.
//
//nolint:gocyclo // validation + scoring pipeline is intentionally linear and explicit
func (s *Scanner) Scan(ctx context.Context, text string) *Classification {
	_, span := tracer.Start(ctx, "classifier.scan")
	defer span.End()

	result := &Classification{
		HasPII:   false,
		Entities: []PIIEntity{},
		Tier:     0,
	}
	presidioResults := make([]presidio.RecognizerResult, 0)

	for i := range s.patterns {
		pattern := &s.patterns[i]
		matches := pattern.Pattern.FindAllStringIndex(text, -1)
		for _, match := range matches {
			value := text[match[0]:match[1]]

			// Hard validation gate: IBAN checksum + country length. A grouped
			// match can run into a following word ("... 3201 then"), so the entity
			// is the longest prefix that validates; its offsets stay those of the
			// original text.
			if pattern.ValidateIBAN {
				n := ibanPrefixLength(value)
				if n == 0 {
					continue
				}
				value = value[:n]
				match[1] = match[0] + n
			}

			// Hard validation gate: Luhn checksum for credit cards
			if pattern.ValidateLuhn {
				digits := stripNonDigits(value)
				if !luhnValid(digits) {
					continue
				}
			}

			// Hard validation gate: Dutch BSN 11-test
			if pattern.ValidateBSN {
				digits := stripNonDigits(value)
				if !validateBSN(digits) {
					continue
				}
			}

			// Hard validation gate: Polish PESEL check digit
			if pattern.ValidatePESEL {
				digits := stripNonDigits(value)
				if !validatePESEL(digits) {
					continue
				}
			}

			// Hard validation gate: Spanish DNI checksum letter
			if pattern.ValidateDNI {
				if !validateDNI(value) {
					continue
				}
			}

			// Hard validation gate: Spanish NIE checksum letter
			if pattern.ValidateNIE {
				if !validateNIE(value) {
					continue
				}
			}

			// Hard validation gate: Portuguese NIF check digit
			if pattern.ValidateNIF {
				if !validateNIF(value) {
					continue
				}
			}

			// Hard validation gate: IPv4 octets must be in range 0-255.
			// IPv6 patterns bypass this gate.
			if pattern.ValidateIPv4 {
				if !validateIPv4(value) {
					continue
				}
			}

			// Presidio-style confidence: base score + context word boost
			confidence := enhanceScoreWithContext(text, match[0], pattern.Score, pattern.ContextWords)
			if confidence < s.minScore {
				continue
			}

			entityType := pattern.EntityType
			if entityType == "" {
				entityType = pattern.Type
			}
			presidioResults = append(presidioResults, presidio.RecognizerResult{
				EntityType:          entityType,
				Start:               match[0],
				End:                 match[1],
				Score:               confidence,
				OffsetEncoding:      presidio.OffsetEncodingByte,
				ExpectedSubstring:   value,
				ExpectedSensitivity: pattern.Sensitivity,
				RecognitionMetadata: map[string]interface{}{
					"pattern_name": pattern.Name,
					"sensitivity":  pattern.Sensitivity,
				},
				OptionalSourceString: entity.SourceCustom,
			})
			RecordPIIDetection(ctx, pattern.Type, piiDirection(ctx), "detected")
		}
	}

	if len(presidioResults) > 0 {
		canonical, err := presidio.NormalizeResults(text, presidioResults)
		if err != nil {
			span.RecordError(err)
			span.SetAttributes(attribute.Bool("pii.normalization_failed", true))
			result.Entities = presidioFallbackPIIEntities(presidioResults)
			result.HasPII = true
		} else {
			result.Entities = CanonicalToPIIEntities(canonical)
			result.HasPII = len(result.Entities) > 0
		}
	}

	result.Tier = s.determineTier(result.Entities)

	span.SetAttributes(
		attribute.Bool("pii.detected", result.HasPII),
		attribute.Int("pii.entity_count", len(result.Entities)),
		attribute.Int("pii.tier", result.Tier),
	)

	return result
}

// Redact replaces PII with type-based placeholders (e.g. "[EMAIL]").
// Uses Scan() for validated detection, then position-based replacement
// to handle overlapping patterns correctly.
//
//nolint:gocyclo // merge + enrichment branches; refactor would split pipeline into more files
func (s *Scanner) Redact(ctx context.Context, text string) string {
	ctx, span := tracer.Start(ctx, "classifier.redact")
	defer span.End()

	classification := s.Scan(ctx, text)
	if !classification.HasPII {
		return text
	}

	merged := MergeEntitySpans(text, classification.Entities)

	// Semantic enrichment path: enricher + policy + XML-style placeholders
	if s.enricher != nil && s.enrichmentConfig != nil && s.enrichmentConfig.Enabled && s.enrichmentConfig.Mode != "off" && s.enrichmentPolicy != nil {
		mergedAsPII := make([]PIIEntity, 0, len(merged))
		for _, m := range merged {
			e := m
			e.Confidence = 0.8
			mergedAsPII = append(mergedAsPII, e)
		}
		canonical := PIIEntitiesToCanonical(mergedAsPII)
		if len(canonical) > 0 {
			enrichOpts := &enrich.EnrichOptions{
				ConfidenceMin:   s.enrichmentConfig.ConfidenceThreshold,
				EmitUnknownAttr: s.enrichmentConfig.EmitUnknownAttributes,
				DefaultGender:   s.enrichmentConfig.DefaultPersonGender,
				DefaultScope:    s.enrichmentConfig.DefaultLocationScope,
				PreserveTitles:  s.enrichmentConfig.PreserveTitles,
			}
			if enrichOpts.ConfidenceMin == 0 {
				enrichOpts.ConfidenceMin = 0.8
			}
			enriched, err := s.enricher.Enrich(ctx, canonical, enrichOpts)
			if err == nil {
				allowedMap := make(map[int][]string)
				for _, e := range enriched {
					if e == nil {
						continue
					}
					allowed := s.enrichmentPolicy.EmitAttributes(ctx, s.enrichmentConfig.Mode, s.enrichmentConfig.AllowedAttributes, e.Type, e.Attributes)
					allowedMap[e.Id] = allowed
					RecordEnrichmentAttempt(ctx, e.Type)
					for _, attr := range allowed {
						if v, ok := e.Attributes[attr]; ok && v != "" {
							RecordEnrichmentAttribute(ctx, attr, v)
							if v == "unknown" {
								RecordEnrichmentFallbackUnknown(ctx, e.Type)
							}
						}
					}
				}
				useEnriched := s.enrichmentConfig.Mode == "enforce"
				opts := &render.RedactOptions{UseEnriched: useEnriched, Allowed: func(id int) []string { return allowedMap[id] }}
				out := render.RedactWithPlaceholders(text, enriched, opts)
				for _, m := range merged {
					RecordPIIRedaction(ctx, m.Type, piiDirection(ctx))
				}
				return out
			}
		}
	}

	// Legacy path: [TYPE] placeholders
	return RedactEntities(ctx, text, merged)
}

// RedactText implements the Facade surface for the built-in scanner, whose
// redaction cannot fail.
func (s *Scanner) RedactText(ctx context.Context, text string) (string, error) {
	return s.Redact(ctx, text), nil
}

// RedactEntities replaces merged, non-overlapping entity spans with [TYPE]
// placeholders using byte-exact position replacement. Entities must already be
// merged via MergeEntitySpans. Shared by the built-in scanner and external
// engine adapters so redaction semantics stay byte-identical across engines.
//
// One pass, linear in the text (#575): replacing span by span from the end
// copied the rest of the text on every span, which grew with the square of
// the input (a 1 MiB text with a match every 60 bytes allocated 6.7 GB). A
// span that starts before the previous one ends, or reaches past the text,
// is not a merged span and is skipped.
func RedactEntities(ctx context.Context, text string, merged []PIIEntity) string {
	if len(merged) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, m := range merged {
		end := m.Position + len(m.Value)
		if m.Position < last || end > len(text) {
			continue
		}
		b.WriteString(text[last:m.Position])
		b.WriteString("[")
		b.WriteString(strings.ToUpper(m.Type))
		b.WriteString("]")
		last = end
		RecordPIIRedaction(ctx, m.Type, piiDirection(ctx))
	}
	b.WriteString(text[last:])
	return b.String()
}

// determineTier classifies data sensitivity based on detected entities.
func (s *Scanner) determineTier(entities []PIIEntity) int {
	return DetermineTier(entities)
}

// DetermineTier classifies data sensitivity based on detected entities.
// Tier 0 = no PII, Tier 1 = low-sensitivity PII, Tier 2 = high-sensitivity PII.
// Uses each entity's Sensitivity from the recognizer (1-3); 0 is treated as 1.
// Any entity with sensitivity >= 2 yields tier 2 so model_routing selects
// restrictive providers for passport, SSN, IBAN, and custom high-sensitivity recognizers.
func DetermineTier(entities []PIIEntity) int {
	if len(entities) == 0 {
		return 0
	}

	for _, entity := range entities {
		eff := entity.Sensitivity
		if eff == 0 {
			eff = 1
		}
		if eff >= 2 {
			return 2
		}
	}

	return 1
}

// luhnValid checks whether a digit string passes the Luhn algorithm (ISO/IEC 7812).
func luhnValid(number string) bool {
	n := len(number)
	if n < 2 {
		return false
	}
	sum := 0
	alt := false
	for i := n - 1; i >= 0; i-- {
		d := int(number[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// ibanSeparators are the separators accepted between IBAN groups.
var ibanSeparators = strings.NewReplacer(" ", "", "-", "")

// ibanPrefixLength returns the byte length of the longest prefix of a matched
// IBAN candidate that is valid once separators are removed and letters are
// upper-cased: the whole match first, then without its trailing separated
// groups. It returns 0 when no prefix validates.
func ibanPrefixLength(value string) int {
	for end := len(value); end > 0; {
		clean := strings.ToUpper(ibanSeparators.Replace(value[:end]))
		if validateIBANLength(clean) && validateIBANChecksum(clean) {
			return end
		}
		cut := strings.LastIndexAny(value[:end], " -")
		if cut <= 0 {
			return 0
		}
		end = cut
	}
	return 0
}

// validateIBANChecksum verifies the MOD-97 check digits per ISO 13616.
// The IBAN is rearranged (country+check moved to end) and converted to digits
// (A=10, B=11, ..., Z=35) then checked: remainder must equal 1.
func validateIBANChecksum(iban string) bool {
	if len(iban) < 5 {
		return false
	}
	// Rearrange: move first 4 chars to end
	rearranged := iban[4:] + iban[:4]
	// Convert letters to digits (A=10, ..., Z=35) and compute mod 97
	var numStr strings.Builder
	for _, ch := range rearranged {
		switch {
		case ch >= '0' && ch <= '9':
			numStr.WriteRune(ch)
		case ch >= 'A' && ch <= 'Z':
			fmt.Fprintf(&numStr, "%d", ch-'A'+10)
		default:
			return false
		}
	}
	n := new(big.Int)
	if _, ok := n.SetString(numStr.String(), 10); !ok {
		return false
	}
	mod := new(big.Int)
	mod.Mod(n, big.NewInt(97))
	return mod.Int64() == 1
}

// validateBSN checks the Dutch BSN (Burgerservicenummer) using the 11-test.
// Formula: (9*d1 + 8*d2 + 7*d3 + 6*d4 + 5*d5 + 4*d6 + 3*d7 + 2*d8 - 1*d9) mod 11 == 0.
func validateBSN(digits string) bool {
	if len(digits) != 9 {
		return false
	}
	sum := 0
	weights := []int{9, 8, 7, 6, 5, 4, 3, 2, -1}
	for i := range weights {
		if i >= len(digits) {
			return false
		}
		r := digits[i]
		if r < '0' || r > '9' {
			return false
		}
		w := weights[i] // #nosec G602 -- i from range weights, always in bounds
		sum += int(r-'0') * w
	}
	if sum < 0 {
		sum = -sum
	}
	return sum%11 == 0
}

// validatePESEL checks the Polish PESEL (11 digits) check digit.
// Weights for positions 1-10: 1, 3, 7, 9, 1, 3, 7, 9, 1, 3. Checksum mod 10; control digit = (10 - checksum) mod 10.
func validatePESEL(digits string) bool {
	if len(digits) != 11 {
		return false
	}
	weights := []int{1, 3, 7, 9, 1, 3, 7, 9, 1, 3}
	sum := 0
	for i := range weights {
		if i >= len(digits) {
			return false
		}
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
		w := weights[i] // #nosec G602 -- i from range weights, always in bounds
		sum += int(digits[i]-'0') * w
	}
	if len(digits) < 11 {
		return false
	}
	control := (10 - (sum % 10)) % 10
	return int(digits[10]-'0') == control
}

var dniLetters = []byte("TRWAGMYFPDXBNJZSQVHLCKE")

// validateDNI checks Spanish DNI format (8 digits + checksum letter).
func validateDNI(value string) bool {
	if len(value) != 9 {
		return false
	}
	num := 0
	for i := 0; i < 8; i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
		num = num*10 + int(value[i]-'0')
	}
	letter := value[8]
	if letter >= 'a' && letter <= 'z' {
		letter -= 'a' - 'A'
	}
	return letter == dniLetters[num%23]
}

// validateNIE checks Spanish NIE format (X/Y/Z + 7 digits + checksum letter).
func validateNIE(value string) bool {
	if len(value) != 9 {
		return false
	}
	first := value[0]
	switch first {
	case 'X', 'x':
		first = '0'
	case 'Y', 'y':
		first = '1'
	case 'Z', 'z':
		first = '2'
	default:
		return false
	}

	num := int(first - '0')
	for i := 1; i < 8; i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
		num = num*10 + int(value[i]-'0')
	}
	letter := value[8]
	if letter >= 'a' && letter <= 'z' {
		letter -= 'a' - 'A'
	}
	return letter == dniLetters[num%23]
}

// validateNIF checks Portuguese NIF (9 digits, weighted checksum).
func validateNIF(value string) bool {
	digits := stripNonDigits(value)
	if len(digits) != 9 {
		return false
	}

	first := digits[0]
	if first != '1' && first != '2' && first != '3' && first != '5' && first != '6' && first != '8' && first != '9' {
		return false
	}

	sum := 0
	for i := 0; i < 8; i++ {
		d := digits[i]
		if d < '0' || d > '9' {
			return false
		}
		weight := 9 - i
		sum += int(d-'0') * weight
	}
	check := 11 - (sum % 11)
	if check >= 10 {
		check = 0
	}
	last := digits[8]
	if last < '0' || last > '9' {
		return false
	}
	return int(last-'0') == check
}

// validateIPv4 checks that dotted-quad octets are in range [0,255].
// IPv6 strings bypass this gate.
func validateIPv4(value string) bool {
	if strings.Contains(value, ":") {
		return true
	}
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		n := 0
		for i := 0; i < len(p); i++ {
			ch := p[i]
			if ch < '0' || ch > '9' {
				return false
			}
			n = n*10 + int(ch-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

// validateIBANLength checks that the IBAN has the correct length for its country code.
func validateIBANLength(iban string) bool {
	if len(iban) < 2 {
		return false
	}
	cc := iban[:2]
	expected, ok := IBANLengths[cc]
	if !ok {
		return false
	}
	return len(iban) == expected
}

// enhanceScoreWithContext boosts a match's base score if context words are found
// within +/- ContextWindowChars characters of the match position. This mirrors
// Presidio's LemmaContextAwareEnhancer with a fixed context_similarity_factor.
func enhanceScoreWithContext(text string, position int, baseScore float64, contextWords []string) float64 {
	if len(contextWords) == 0 {
		if baseScore > 1 {
			return 1
		}
		if baseScore < 0 {
			return 0
		}
		return baseScore
	}
	start := position - ContextWindowChars
	if start < 0 {
		start = 0
	}
	end := position + ContextWindowChars
	if end > len(text) {
		end = len(text)
	}
	window := strings.ToLower(text[start:end])

	for _, cw := range contextWords {
		if strings.Contains(window, strings.ToLower(cw)) {
			score := baseScore + ContextSimilarityFactor
			if score > 1 {
				return 1
			}
			if score < 0 {
				return 0
			}
			return score
		}
	}
	if baseScore > 1 {
		return 1
	}
	if baseScore < 0 {
		return 0
	}
	return baseScore
}

// stripNonDigits removes all non-digit characters from s.
func stripNonDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, ch := range s {
		if ch >= '0' && ch <= '9' {
			b.WriteRune(ch)
		}
	}
	return b.String()
}

func presidioFallbackPIIEntities(results []presidio.RecognizerResult) []PIIEntity {
	out := make([]PIIEntity, 0, len(results))
	for i := range results {
		r := &results[i]
		out = append(out, PIIEntity{
			Type:        presidio.EntityToCanonicalType(r.EntityType),
			Value:       r.ExpectedSubstring,
			Position:    r.Start,
			Confidence:  r.Score,
			Sensitivity: r.ExpectedSensitivity,
		})
	}
	return out
}
