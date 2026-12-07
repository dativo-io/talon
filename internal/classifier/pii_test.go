package classifier

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/dativo-io/talon/internal/classifier/enrich"
	"github.com/dativo-io/talon/internal/classifier/presidio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPIIDetection(t *testing.T) {
	scanner := MustNewScanner()
	ctx := context.Background()

	tests := []struct {
		name      string
		text      string
		wantPII   bool
		wantTier  int
		wantTypes []string
	}{
		{
			name:     "no PII",
			text:     "Hello world, this is a test",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:      "email address",
			text:      "Contact me at user@example.com",
			wantPII:   true,
			wantTier:  1,
			wantTypes: []string{"email"},
		},
		{
			name:      "IBAN",
			text:      "My IBAN is DE89370400440532013000",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:      "credit card visa",
			text:      "Card: 4111111111111111",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"credit_card"},
		},
		{
			name:      "credit card mastercard",
			text:      "Card: 5500000000000004",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"credit_card"},
		},
		{
			name:      "german VAT",
			text:      "VAT ID: DE123456789",
			wantPII:   true,
			wantTier:  1, // IBAN regex still matches but fails IBAN validation (wrong length/checksum), so only VAT (sensitivity 1) remains
			wantTypes: []string{"vat_id"},
		},
		{
			name:      "french VAT",
			text:      "TVA: FR12345678901",
			wantPII:   true,
			wantTier:  1, // Same: IBAN validation gate filters out false-positive IBAN match, VAT sensitivity is now 1
			wantTypes: []string{"vat_id"},
		},
		{
			name:      "UK national insurance",
			text:      "NI Number: AB123456C",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"ssn"},
		},
		{
			name:      "IPv4 address",
			text:      "Server at 192.168.1.100",
			wantPII:   true,
			wantTier:  1,
			wantTypes: []string{"ip_address"},
		},
		{
			name:      "multiple PII types",
			text:      "Email: test@example.com, IBAN: DE89370400440532013000",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"email", "iban"},
		},
		{
			name:      "phone E.164 german",
			text:      "Call me at +491234567890",
			wantPII:   true,
			wantTier:  1,
			wantTypes: []string{"phone"},
		},
		{
			name:      "phone E.164 french",
			text:      "Téléphone: +33123456789",
			wantPII:   true,
			wantTier:  1,
			wantTypes: []string{"phone"},
		},
		{
			name:      "phone E.164 minimum 7 digits",
			text:      "Number +1234567",
			wantPII:   true,
			wantTier:  1,
			wantTypes: []string{"phone"},
		},
		{
			name:     "plain numbers are not phone PII",
			text:     "Revenue was 2300000 EUR in 2025. Grew 15 percent.",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:     "short number with plus not phone",
			text:     "Offset +12 from baseline",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:     "empty text",
			text:     "",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:      "many low-sensitivity entities stay tier 1",
			text:      "a@b.com c@d.com e@f.com g@h.com",
			wantPII:   true,
			wantTier:  1,
			wantTypes: []string{"email"},
		},
		{
			name:      "passport with context word yields tier 2",
			text:      "Passport number: AB1234567",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"passport"},
		},
		{
			name:     "passport without context word is filtered",
			text:     "Reference code: AB1234567",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:     "invalid IBAN fails checksum gate",
			text:     "IBAN DE00000000000000000000",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:     "invalid credit card fails Luhn gate",
			text:     "Card: 4111111111111112",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:      "valid IBAN passes checksum gate",
			text:      "IBAN: DE89370400440532013000",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		// Financial identifiers as people write them: grouped by four with
		// spaces or dashes, or lower case. The checksum gates still decide.
		{
			name:      "IBAN grouped with spaces",
			text:      "Please pay IBAN DE89 3704 0044 0532 0130 00 today",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:      "IBAN grouped with dashes",
			text:      "IBAN: DE89-3704-0044-0532-0130-00",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:      "IBAN in lower case",
			text:      "iban de89 3704 0044 0532 0130 00 please",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:      "IBAN with letters in the account part",
			text:      "Our account: GB82 WEST 1234 5698 7654 32 (sort code included)",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:      "IBAN with a short last group",
			text:      "Virement sur FR14 2004 1010 0505 0001 3M02 606 merci",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:      "grouped IBAN followed by a four-letter word",
			text:      "Send it to AT61 1904 3002 3457 3201 then call",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"iban"},
		},
		{
			name:     "grouped IBAN with a wrong checksum stays clean",
			text:     "Reference DE00 3704 0044 0532 0130 00 is a test string",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:      "card grouped with spaces",
			text:      "Charge card 4111 1111 1111 1111 for the licence",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"credit_card"},
		},
		{
			name:      "card grouped with dashes",
			text:      "Card number 5555-5555-5555-4444, expiry 12/29",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"credit_card"},
		},
		{
			name:      "card with mixed separators",
			text:      "Discover 6011 1111-1111 1117 on file",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"credit_card"},
		},
		{
			name:     "grouped card with a wrong Luhn digit stays clean",
			text:     "Ticket 4111 1111 1111 1112 was closed",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:     "grouped order number stays clean",
			text:     "Your order 1234 5678 9012 3456 has shipped",
			wantPII:  false,
			wantTier: 0,
		},
		{
			name:      "passport with German context word",
			text:      "Reisepass Nr: AB1234567",
			wantPII:   true,
			wantTier:  2,
			wantTypes: []string{"passport"},
		},
		// --- New EU country patterns: valid samples and invalid where no other pattern matches ---
		{name: "DE Personalausweis valid 1", text: "Personalausweis L01X00TT42", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "DE Personalausweis valid 2", text: "Ausweisnummer CFGHJKLM00", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "DE Steuer-ID valid", text: "Steuer-ID 12345678901", wantPII: true, wantTier: 2, wantTypes: []string{"tax_id"}},
		{name: "FR NIR valid", text: "NIR 185077501234567", wantPII: true, wantTier: 2, wantTypes: []string{"ssn"}},
		{name: "FR NIR invalid sex digit", text: "NIR 385077501234567", wantPII: false, wantTier: 0},
		{name: "FR identity card valid", text: "Carte d'identité 123456789012", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "NL BSN valid", text: "BSN 123456782", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "NL BSN valid 2", text: "burgerservicenummer 000000000", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "PL PESEL valid", text: "PESEL 12345678903", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "PL PESEL valid 2", text: "numer pesel 02070803628", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "PL NIP valid", text: "NIP 123-456-32-18", wantPII: true, wantTier: 2, wantTypes: []string{"tax_id"}},
		{name: "PL NIP no dash", text: "NIP 1234563218", wantPII: true, wantTier: 2, wantTypes: []string{"tax_id"}},
		{name: "ES DNI valid", text: "DNI 12345678Z", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "ES DNI invalid no letter", text: "DNI 1234567", wantPII: false, wantTier: 0}, // 7 digits, no letter
		{name: "ES DNI invalid checksum", text: "DNI 12345678A", wantPII: false, wantTier: 0},
		{name: "ES NIE valid", text: "NIE X1234567L", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "ES NIE invalid prefix", text: "NIE A1234567L", wantPII: false, wantTier: 0},
		{name: "ES NIE invalid checksum", text: "NIE X1234567A", wantPII: false, wantTier: 0},
		{name: "BE Rijksregister valid", text: "Rijksregisternummer 12.34.56-789.12", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "AT SVN valid", text: "Sozialversicherungsnummer 1234010190", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "IMSI EU", text: "IMSI 232011234567890", wantPII: true, wantTier: 2, wantTypes: []string{"imsi"}},
		{name: "ICCID", text: "ICCID 8943102012345678901", wantPII: true, wantTier: 2, wantTypes: []string{"iccid"}},
		{name: "EID", text: "eUICC EID 12345678901234567890123456789012", wantPII: true, wantTier: 2, wantTypes: []string{"eid"}},
		{name: "SE Personnummer valid", text: "Personnummer 550713-1234", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "DK CPR valid", text: "CPR 010190-1234", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "IE PPS valid", text: "PPS 1234567T", wantPII: true, wantTier: 2, wantTypes: []string{"national_id"}},
		{name: "PT NIF valid", text: "NIF 123456789", wantPII: true, wantTier: 2, wantTypes: []string{"tax_id"}},
		{name: "PT NIF invalid checksum", text: "NIF 123456780", wantPII: false, wantTier: 0},
		{name: "LOCATION with context", text: "Our office city is Berlin", wantPII: true, wantTier: 1, wantTypes: []string{"location"}},
		{name: "LOCATION without context", text: "The Paris agreement entered force in 2016", wantPII: false, wantTier: 0},
		{name: "PERSON with context", text: "Customer Mrs Smith lives in Berlin", wantPII: true, wantTier: 1, wantTypes: []string{"person", "location"}},
		{name: "PERSON without context", text: "Mrs Board approved the budget", wantPII: false, wantTier: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := scanner.Scan(ctx, tt.text)

			assert.Equal(t, tt.wantPII, result.HasPII, "HasPII mismatch")
			assert.Equal(t, tt.wantTier, result.Tier, "Tier mismatch")

			if len(tt.wantTypes) > 0 {
				types := make(map[string]bool)
				for _, entity := range result.Entities {
					types[entity.Type] = true
				}
				for _, wantType := range tt.wantTypes {
					assert.True(t, types[wantType], "missing type: %s", wantType)
				}
			}
		})
	}
}

func TestPIIRedaction(t *testing.T) {
	scanner := MustNewScanner()
	ctx := context.Background()

	tests := []struct {
		name         string
		text         string
		wantContains []string
		wantAbsent   []string
	}{
		{
			name:         "redact email and IBAN",
			text:         "Email user@example.com, IBAN DE89370400440532013000",
			wantContains: []string{"[EMAIL]", "[IBAN]"},
			wantAbsent:   []string{"user@example.com", "DE89370400440532013000"},
		},
		{
			name:         "no PII unchanged",
			text:         "Hello world",
			wantContains: []string{"Hello world"},
			wantAbsent:   []string{},
		},
		{
			name:       "redact IP address",
			text:       "Server at 192.168.1.100",
			wantAbsent: []string{"192.168.1.100"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			redacted := scanner.Redact(ctx, tt.text)

			for _, want := range tt.wantContains {
				assert.Contains(t, redacted, want)
			}
			for _, absent := range tt.wantAbsent {
				assert.NotContains(t, redacted, absent)
			}
		})
	}
}

// TestFinancialIdentifierSpans pins the offsets of grouped identifiers: the
// entity is exactly the identifier as written (separators included), at its
// byte offset in the original text, so redaction replaces that span and
// nothing around it, also after multi-byte characters and before a word the
// grouped pattern could otherwise run into.
func TestFinancialIdentifierSpans(t *testing.T) {
	scanner := MustNewScanner()
	ctx := context.Background()

	tests := []struct {
		name         string
		text         string
		wantType     string
		wantValue    string
		wantRedacted string
	}{
		{
			name:         "grouped IBAN after multi-byte text",
			text:         "Überweisung an DE89 3704 0044 0532 0130 00, danke",
			wantType:     "iban",
			wantValue:    "DE89 3704 0044 0532 0130 00",
			wantRedacted: "Überweisung an [IBAN], danke",
		},
		{
			name:         "grouped IBAN followed by a word",
			text:         "Send it to AT61 1904 3002 3457 3201 then call",
			wantType:     "iban",
			wantValue:    "AT61 1904 3002 3457 3201",
			wantRedacted: "Send it to [IBAN] then call",
		},
		{
			name:         "dashed card",
			text:         "Karte: 5555-5555-5555-4444 – danke",
			wantType:     "credit_card",
			wantValue:    "5555-5555-5555-4444",
			wantRedacted: "Karte: [CREDIT_CARD] – danke",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := scanner.Scan(ctx, tt.text)
			var found *PIIEntity
			for i := range result.Entities {
				if result.Entities[i].Type == tt.wantType {
					found = &result.Entities[i]
				}
			}
			require.NotNil(t, found, "expected a %s entity in %q", tt.wantType, tt.text)
			assert.Equal(t, tt.wantValue, found.Value)
			assert.Equal(t, tt.wantValue, tt.text[found.Position:found.Position+len(found.Value)],
				"Position must be the byte offset of the value in the original text")

			redacted, err := scanner.RedactText(ctx, tt.text)
			require.NoError(t, err)
			assert.Equal(t, tt.wantRedacted, redacted)
		})
	}
}

// allowAllEnrichmentPolicy is a test stub that returns allowed attributes when mode is enforce.
type allowAllEnrichmentPolicy struct{}

func (allowAllEnrichmentPolicy) EmitAttributes(_ context.Context, mode string, allowed []string, _ string, _ map[string]string) []string {
	if mode == "enforce" {
		return allowed
	}
	return nil
}

func TestPIIRedactionWithSemanticEnrichment(t *testing.T) {
	ctx := context.Background()

	// Use text that yields one PERSON, one LOCATION, one EMAIL without overlapping matches.
	text := "Mrs Smith lives in Berlin. Email: user@example.com"

	// Scanner without enrichment: legacy [TYPE] placeholders
	scannerLegacy, err := NewScanner()
	require.NoError(t, err)
	legacy := scannerLegacy.Redact(ctx, text)
	assert.Contains(t, legacy, "[PERSON]")
	assert.Contains(t, legacy, "[LOCATION]")
	assert.Contains(t, legacy, "[EMAIL]")
	assert.NotContains(t, legacy, "<PII ")
	assert.NotContains(t, legacy, "Mrs Smith")
	assert.NotContains(t, legacy, "Berlin")
	assert.NotContains(t, legacy, "user@example.com")

	// Scanner with enrichment enforce: XML-style placeholders with attributes
	cfg := &EnrichmentConfig{
		Enabled:             true,
		Mode:                "enforce",
		AllowedAttributes:   []string{"gender", "scope"},
		ConfidenceThreshold: 0.5,
	}
	scannerEnriched, err := NewScanner(WithSemanticEnrichment(enrich.NewBuiltInEnricher(), cfg, allowAllEnrichmentPolicy{}))
	require.NoError(t, err)
	enriched := scannerEnriched.Redact(ctx, text)
	assert.Contains(t, enriched, "<PII type=\"person\"")
	assert.Contains(t, enriched, "gender=\"female\"")
	assert.Contains(t, enriched, "<PII type=\"location\"")
	assert.Contains(t, enriched, "scope=\"city\"")
	assert.Contains(t, enriched, "type=\"email\"") // email uses same XML placeholder format (no extra attributes)
	assert.NotContains(t, enriched, "Mrs Smith")
	assert.NotContains(t, enriched, "Berlin")
	assert.NotContains(t, enriched, "user@example.com")
}

func TestDetermineTier(t *testing.T) {
	scanner := MustNewScanner()

	tests := []struct {
		name     string
		entities []PIIEntity
		wantTier int
	}{
		{
			name:     "no entities",
			entities: []PIIEntity{},
			wantTier: 0,
		},
		{
			name: "single low sensitivity",
			entities: []PIIEntity{
				{Type: "email", Sensitivity: 1},
			},
			wantTier: 1,
		},
		{
			name: "credit card sensitivity 3 yields tier 2",
			entities: []PIIEntity{
				{Type: "credit_card", Sensitivity: 3},
			},
			wantTier: 2,
		},
		{
			name: "SSN sensitivity 3 yields tier 2",
			entities: []PIIEntity{
				{Type: "ssn", Sensitivity: 3},
			},
			wantTier: 2,
		},
		{
			name: "IBAN sensitivity 3 yields tier 2",
			entities: []PIIEntity{
				{Type: "iban", Sensitivity: 3},
			},
			wantTier: 2,
		},
		{
			name: "passport sensitivity 3 yields tier 2",
			entities: []PIIEntity{
				{Type: "passport", Sensitivity: 3},
			},
			wantTier: 2,
		},
		{
			name: "custom recognizer sensitivity 2 yields tier 2",
			entities: []PIIEntity{
				{Type: "employee_id", Sensitivity: 2},
			},
			wantTier: 2,
		},
		{
			name: "4 low sensitivity entities stay tier 1",
			entities: []PIIEntity{
				{Type: "email", Sensitivity: 1},
				{Type: "email", Sensitivity: 1},
				{Type: "email", Sensitivity: 1},
				{Type: "email", Sensitivity: 1},
			},
			wantTier: 1,
		},
		{
			name: "3 low sensitivity entities stay at tier 1",
			entities: []PIIEntity{
				{Type: "email", Sensitivity: 1},
				{Type: "ip_address", Sensitivity: 1},
				{Type: "phone", Sensitivity: 1},
			},
			wantTier: 1,
		},
		{
			name: "unset sensitivity treated as 1",
			entities: []PIIEntity{
				{Type: "email", Sensitivity: 0},
			},
			wantTier: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tier := scanner.determineTier(tt.entities)
			assert.Equal(t, tt.wantTier, tier)
		})
	}
}

func TestNewScanner(t *testing.T) {
	scanner, err := NewScanner()
	require.NoError(t, err)
	require.NotNil(t, scanner)
	assert.Greater(t, len(scanner.patterns), 0, "scanner should have patterns loaded")
}

func TestNewScannerWithEnabledEntities(t *testing.T) {
	scanner, err := NewScanner(WithEnabledEntities([]string{"EMAIL_ADDRESS"}))
	require.NoError(t, err)

	ctx := context.Background()
	result := scanner.Scan(ctx, "user@example.com and +491234567890")

	assert.True(t, result.HasPII, "should detect email")
	types := make(map[string]bool)
	for _, e := range result.Entities {
		types[e.Type] = true
	}
	assert.True(t, types["email"], "email should be detected")
	assert.False(t, types["phone"], "phone should be filtered out")
}

func TestNewScannerWithDisabledEntities(t *testing.T) {
	scanner, err := NewScanner(WithDisabledEntities([]string{"IP_ADDRESS", "PASSPORT"}))
	require.NoError(t, err)

	ctx := context.Background()
	result := scanner.Scan(ctx, "Server at 192.168.1.100")

	assert.False(t, result.HasPII, "IP should be filtered out")
	assert.Empty(t, result.Entities)
}

func TestNewScannerWithCustomRecognizers(t *testing.T) {
	score095 := 0.95
	custom := []RecognizerConfig{
		{
			Name:            "Employee ID",
			SupportedEntity: "EMPLOYEE_ID",
			Patterns: []PatternConfig{
				{Name: "emp id", Regex: `\bEMP-\d{6}\b`, Score: &score095},
			},
			Sensitivity: 2,
		},
	}

	scanner, err := NewScanner(WithCustomRecognizers(custom))
	require.NoError(t, err)

	ctx := context.Background()
	result := scanner.Scan(ctx, "Contact EMP-123456 for details")

	assert.True(t, result.HasPII)
	assert.Equal(t, 2, result.Tier, "custom recognizer with sensitivity 2 should yield tier 2")
	found := false
	for _, e := range result.Entities {
		if e.Type == "employee_id" && e.Value == "EMP-123456" {
			found = true
		}
	}
	assert.True(t, found, "custom employee ID pattern should match")
}

// TestNewScannerWithCustomRecognizersOmittedScore verifies that when score is
// omitted (nil), CompilePIIPatterns uses DefaultMinScore so custom patterns
// are not filtered out by the scanner's minScore threshold.
func TestNewScannerWithCustomRecognizersOmittedScore(t *testing.T) {
	custom := []RecognizerConfig{
		{
			Name:            "Ticket ID",
			SupportedEntity: "TICKET_ID",
			Patterns: []PatternConfig{
				{Name: "ticket", Regex: `\bTKT-\d{5}\b`, Score: nil}, // omitted score
			},
			Sensitivity: 1,
		},
	}

	scanner, err := NewScanner(WithCustomRecognizers(custom))
	require.NoError(t, err)

	ctx := context.Background()
	result := scanner.Scan(ctx, "See TKT-12345 for details")

	assert.True(t, result.HasPII, "custom pattern with omitted score should match")
	found := false
	for _, e := range result.Entities {
		if e.Type == "ticket_id" && e.Value == "TKT-12345" {
			found = true
			assert.GreaterOrEqual(t, e.Confidence, 0.5, "confidence should be at least DefaultMinScore")
		}
	}
	assert.True(t, found, "ticket_id entity should be present when score is omitted")
}

func TestNewScannerWithPatternFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom_patterns.yaml")
	yaml := `
recognizers:
  - name: "Project Code"
    supported_entity: "PROJECT_CODE"
    patterns:
      - name: "project code"
        regex: '\bPROJ-[A-Z]{3}-\d{4}\b'
        score: 0.9
    sensitivity: 1
`
	require.NoError(t, os.WriteFile(path, []byte(yaml), 0o644))

	scanner, err := NewScanner(WithPatternFile(path))
	require.NoError(t, err)

	ctx := context.Background()
	result := scanner.Scan(ctx, "Working on PROJ-ABC-1234")

	assert.True(t, result.HasPII)
	found := false
	for _, e := range result.Entities {
		if e.Type == "project_code" {
			found = true
		}
	}
	assert.True(t, found, "pattern file recognizer should be loaded")
}

func TestNewScannerWithMissingPatternFile(t *testing.T) {
	scanner, err := NewScanner(WithPatternFile("/nonexistent/patterns.yaml"))
	require.NoError(t, err, "missing pattern file should be silently skipped")
	require.NotNil(t, scanner)
	assert.Greater(t, len(scanner.patterns), 0, "should still have defaults")
}

func TestNewScannerBackwardCompatibility(t *testing.T) {
	scanner := MustNewScanner()
	ctx := context.Background()

	result := scanner.Scan(ctx, "Email user@example.com, IBAN DE89370400440532013000")
	assert.True(t, result.HasPII)
	assert.Equal(t, 2, result.Tier)

	types := make(map[string]bool)
	for _, e := range result.Entities {
		types[e.Type] = true
	}
	assert.True(t, types["email"])
	assert.True(t, types["iban"])
}

// FuzzPIIScan runs the PII scanner on fuzz input to catch panics and edge cases.
func FuzzPIIScan(f *testing.F) {
	scanner := MustNewScanner()
	ctx := context.Background()
	f.Add([]byte("hello"))
	f.Add([]byte("user@example.com"))
	f.Add([]byte("DE89370400440532013000"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("input too large")
		}
		_ = scanner.Scan(ctx, string(data))
	})
}

func TestPresidioFallbackPIIEntitiesUsesCanonicalTypes(t *testing.T) {
	entities := presidioFallbackPIIEntities([]presidio.RecognizerResult{
		{
			EntityType:          "EMAIL_ADDRESS",
			Start:               0,
			End:                 16,
			Score:               0.9,
			ExpectedSubstring:   "user@example.com",
			ExpectedSensitivity: 2,
		},
		{
			EntityType:          "CUSTOM_TICKET",
			Start:               20,
			End:                 28,
			Score:               0.8,
			ExpectedSubstring:   "TKT-1234",
			ExpectedSensitivity: 1,
		},
	})

	require.Len(t, entities, 2)
	assert.Equal(t, "email", entities[0].Type)
	assert.Equal(t, "custom_ticket", entities[1].Type)
}

func BenchmarkPIIScan(b *testing.B) {
	scanner := MustNewScanner()
	ctx := context.Background()
	text := "Contact hans.mueller@acme.de about IBAN DE89370400440532013000 and card 4111111111111111"
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = scanner.Scan(ctx, text)
	}
}
