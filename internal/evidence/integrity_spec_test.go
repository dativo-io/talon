package evidence

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/requestctx"
)

// TestEvidenceIntegritySpecRoundTrip is the executable counterpart to
// docs/reference/evidence-integrity-spec.md. It proves that following the
// documented procedure — serialize with signature="" (§3), HMAC-SHA256 and
// prefix with "hmac-sha256:" (§4), then verify (§5) — produces a signature the
// verifier accepts, and that any post-signing mutation is detected.
func TestEvidenceIntegritySpecRoundTrip(t *testing.T) {
	// A representative record. Fields are populated across types (strings,
	// numbers, bools, slices, nested objects, timestamp) to exercise the
	// canonical-serialization rules in the spec.
	ev := &Evidence{
		ID:             "evt_spec_roundtrip",
		CorrelationID:  "corr_123",
		Timestamp:      time.Date(2026, 6, 2, 21, 15, 2, 123456789, time.UTC),
		TenantID:       "acme",
		AgentID:        "support-bot",
		InvocationType: "gateway",
		PolicyDecision: PolicyDecision{
			Allowed:       true,
			Action:        "allow",
			Reasons:       []string{"within budget"},
			PolicyVersion: "v1",
		},
		Classification: Classification{
			InputTier:   1,
			PIIDetected: []string{"email", "iban"},
			PIIRedacted: true,
			// response_scan (spec 1.10, #476): the nested optional field is
			// populated so its canonical serialization is covered too.
			OutputPIIDetected: true,
			OutputPIITypes:    []string{"email"},
			ResponseScan: &ResponseScan{
				Action: "warn", Enforcement: ResponseScanEnforcementPostDelivery, Streamed: true,
				Status: ResponseScanStatusComplete, BytesObserved: 2048, CaptureLimit: 4 << 20,
			},
		},
		Execution: Execution{
			ModelUsed:  "gpt-4o-mini",
			Cost:       0.0031,
			DurationMS: 142,
		},
		AuditTrail: AuditTrail{
			InputHash:  "sha256:aaa",
			OutputHash: "sha256:bbb",
		},
		Compliance: Compliance{
			Frameworks:   []string{"gdpr", "eu-ai-act"},
			DataLocation: "eu-central-1",
		},
		// data_flow (spec §2 field 46, optional): exercised so the canonical
		// serialization of the appended field is covered by the round trip.
		DataFlow: &DataFlow{
			Detector: "talon-regex",
			Items: []DataFlowItem{
				{
					Source:       FlowSourcePrompt,
					Tier:         2,
					EntityTypes:  []string{"email", "iban"},
					EntityCount:  2,
					ValueDigests: []string{"0123456789abcdef", "fedcba9876543210"},
					Disposition:  FlowDispositionForwarded,
					Destination: FlowDestination{
						Kind:     FlowDestLLMProvider,
						Name:     "openai",
						Model:    "gpt-4o-mini",
						Endpoint: "api.openai.com",
						Region:   "US",
					},
				},
			},
		},
		// egress_decision (spec §2 field 47, optional): exercised so the
		// canonical serialization of the appended field is covered too.
		EgressDecision: &EgressDecision{
			Tier:        2,
			Provider:    "openai",
			Region:      "US",
			Decision:    "deny",
			MatchedRule: "tier_2",
			Reason:      "egress_tier_destination_disallowed",
		},
		// cache_source_correlation_id (§2 field 39) sits between
		// cache_entry_id and cache_similarity: it was inserted there (#266),
		// not appended, so the round trip pins its position.
		CacheHit:                 true,
		CacheEntryID:             "cache_ent_1",
		CacheSourceCorrelationID: "corr_source_1",
		CacheSimilarity:          0.97,
		// pricing_activation (§2 field 56, spec 1.13).
		PricingActivation: &PricingActivation{
			Source: "embedded", Version: "1", Revision: "2026-12-08.1",
			Digest: "sha256:d1", Currency: "USD",
		},
		// consumer (§2 field 57, spec 1.14): the last field.
		Consumer: &requestctx.Consumer{
			PrincipalID: "p-7f3a", PrincipalType: requestctx.ConsumerHuman,
			Department: "finance", Team: "ap-automation", CredentialRef: "invoice-triage-p-7f3a",
		},
		// context_mounts (spec 1.16): exercised so the appended array is
		// covered by the round trip.
		ContextMounts: []ContextMount{
			{Name: "handbook", Tier: 1, PIITypes: []string{"email"}, PrivateSections: 2},
			{Name: "policies", Tier: 0},
		},
		// Signature is intentionally empty; it is set by the signing procedure.
	}

	// §3: canonical bytes are the JSON encoding with signature == "".
	require.Empty(t, ev.Signature, "record must be unsigned before computing canonical bytes")
	canonical, err := json.Marshal(ev)
	require.NoError(t, err)

	// The canonical form always carries an empty signature field (no omitempty).
	assert.Contains(t, string(canonical), `"signature":""`,
		"canonical form must include an empty signature field")

	// §3.2: members follow the §2 table, including the two fields it lists
	// at positions 39 and 56, and the last one (57).
	keys := []string{`"cache_entry_id"`, `"cache_source_correlation_id"`, `"cache_similarity"`, `"egress_decision"`, `"pricing_activation"`, `"consumer"`}
	for i := 1; i < len(keys); i++ {
		assert.Less(t, bytes.Index(canonical, []byte(keys[i-1])), bytes.Index(canonical, []byte(keys[i])),
			"%s must serialize before %s", keys[i-1], keys[i])
	}

	// §4: HMAC-SHA256, hex-encoded, with the "hmac-sha256:" prefix.
	signer, err := NewSigner(testSigningKey)
	require.NoError(t, err)
	sig, err := signer.Sign(canonical)
	require.NoError(t, err)

	const prefix = "hmac-sha256:"
	require.True(t, strings.HasPrefix(sig, prefix), "signature must carry the hmac-sha256: prefix")
	hexPart := strings.TrimPrefix(sig, prefix)
	assert.Len(t, hexPart, 64, "SHA-256 hex digest must be 64 characters")
	assert.Equal(t, strings.ToLower(hexPart), hexPart, "hex digest must be lowercase")

	ev.Signature = sig

	// §5 (independent verifier): a third party with the same key, re-deriving
	// the canonical bytes per the spec, accepts the signature.
	independent, err := NewSigner(testSigningKey)
	require.NoError(t, err)
	saved := ev.Signature
	ev.Signature = ""
	recomputed, err := json.Marshal(ev)
	require.NoError(t, err)
	ev.Signature = saved
	assert.True(t, independent.Verify(recomputed, sig),
		"independently serialized + verified record must validate")

	// §5 (Talon verifier): Store.VerifyRecord agrees.
	store := newTestStore(t)
	assert.True(t, store.VerifyRecord(ev), "Store.VerifyRecord must accept a spec-conformant signature")

	// Tamper detection: mutating any signed field invalidates the signature.
	originalModel := ev.Execution.ModelUsed
	ev.Execution.ModelUsed = originalModel + "-tampered"
	assert.False(t, store.VerifyRecord(ev), "mutating a signed field must invalidate the signature")
	ev.Execution.ModelUsed = originalModel
	assert.True(t, store.VerifyRecord(ev), "restoring the field must re-validate the signature")

	// data_flow is covered by the signature too.
	originalDest := ev.DataFlow.Items[0].Destination.Name
	ev.DataFlow.Items[0].Destination.Name = "tampered-provider"
	assert.False(t, store.VerifyRecord(ev), "mutating data_flow must invalidate the signature")
	ev.DataFlow.Items[0].Destination.Name = originalDest
	assert.True(t, store.VerifyRecord(ev), "restoring data_flow must re-validate the signature")

	// egress_decision is covered by the signature too.
	originalDecision := ev.EgressDecision.Decision
	ev.EgressDecision.Decision = "allow"
	assert.False(t, store.VerifyRecord(ev), "mutating egress_decision must invalidate the signature")
	ev.EgressDecision.Decision = originalDecision
	assert.True(t, store.VerifyRecord(ev), "restoring egress_decision must re-validate the signature")

	// cache_source_correlation_id and pricing_activation are covered too.
	ev.CacheSourceCorrelationID = "corr_tampered"
	assert.False(t, store.VerifyRecord(ev), "mutating cache_source_correlation_id must invalidate the signature")
	ev.CacheSourceCorrelationID = "corr_source_1"
	ev.PricingActivation.Digest = "sha256:tampered"
	assert.False(t, store.VerifyRecord(ev), "mutating pricing_activation must invalidate the signature")
	ev.PricingActivation.Digest = "sha256:d1"
	assert.True(t, store.VerifyRecord(ev), "restoring both fields must re-validate the signature")
}

// TestEvidenceIntegrityWithoutDataFlow proves records without the optional
// data_flow / egress_decision fields (all pre-1.1 / pre-1.2 records) keep
// verifying: the omitempty fields contribute no bytes to the canonical form
// when absent.
func TestEvidenceIntegrityWithoutDataFlow(t *testing.T) {
	ev := &Evidence{
		ID:             "evt_no_dataflow",
		CorrelationID:  "corr_456",
		Timestamp:      time.Date(2026, 6, 2, 21, 15, 2, 0, time.UTC),
		TenantID:       "acme",
		AgentID:        "support-bot",
		InvocationType: "gateway",
		PolicyDecision: PolicyDecision{Allowed: true, Action: "allow", PolicyVersion: "v1"},
	}
	canonical, err := json.Marshal(ev)
	require.NoError(t, err)
	assert.NotContains(t, string(canonical), "data_flow",
		"absent data_flow must not appear in canonical bytes")
	assert.NotContains(t, string(canonical), "egress_decision",
		"absent egress_decision must not appear in canonical bytes")

	signer, err := NewSigner(testSigningKey)
	require.NoError(t, err)
	sig, err := signer.Sign(canonical)
	require.NoError(t, err)
	ev.Signature = sig

	store := newTestStore(t)
	assert.True(t, store.VerifyRecord(ev), "record without data_flow must verify")
}

// TestEvidenceIntegritySpec_FieldTableIsTheSerializationOrder: §3.2 makes
// the §2 field table the normative top-level order of the signed bytes, so
// an independent verifier rebuilds them from it. The table must list every
// serialized Evidence field, numbered, in declaration order, and mark it
// optional exactly when encoding/json can omit it.
func TestEvidenceIntegritySpec_FieldTableIsTheSerializationOrder(t *testing.T) {
	var declared []string
	typ := reflect.TypeOf(Evidence{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		tag := f.Tag.Get("json")
		name, opts, _ := strings.Cut(tag, ",")
		// encoding/json's naming: only an exact "-" drops a field ("-,"
		// is the key "-"); an empty tag name means the Go field name; an
		// untagged embedded struct promotes its fields into the record.
		switch {
		case tag == "-" || (!f.IsExported() && !f.Anonymous):
			continue
		case f.Anonymous && name == "":
			t.Fatalf("embedded field %s: encoding/json can promote its fields into the signed bytes; list them in §2 and extend this guard", f.Name)
		case name == "":
			name = f.Name
		}
		// omitempty never omits a struct value; omitzero does.
		omittable := (hasTagOption(opts, "omitempty") && f.Type.Kind() != reflect.Struct) || hasTagOption(opts, "omitzero")
		presence := "always"
		if omittable {
			presence = "optional"
		}
		declared = append(declared, name+" "+presence)
	}
	spec, err := os.ReadFile("../../docs/reference/evidence-integrity-spec.md")
	require.NoError(t, err)
	var listed []string
	for i, m := range regexp.MustCompile("(?m)^\\| (\\d+) \\| `([a-z0-9_]+)` \\| [^|]+ \\| ([a-z]+)").FindAllStringSubmatch(string(spec), -1) {
		n, err := strconv.Atoi(m[1])
		require.NoError(t, err)
		require.Equal(t, i+1, n, "row %q is numbered out of sequence", m[2])
		listed = append(listed, m[2]+" "+m[3])
	}
	assert.Equal(t, declared, listed, "the §2 table must list every serialized field, in declaration order, with its presence")
}

func hasTagOption(opts, want string) bool {
	for _, o := range strings.Split(opts, ",") {
		if o == want {
			return true
		}
	}
	return false
}
