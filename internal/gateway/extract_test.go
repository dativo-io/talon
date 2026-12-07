package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExtractOpenAI(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"Hello world"}]}`)
	got, err := ExtractOpenAI(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-4o" {
		t.Errorf("model = %q, want gpt-4o", got.Model)
	}
	if got.Text != "Hello world" {
		t.Errorf("text = %q, want Hello world", got.Text)
	}
}

func TestExtractOpenAI_ArrayContent(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":[{"type":"text","text":"Hi"}]}]}`)
	got, err := ExtractOpenAI(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-4o" {
		t.Errorf("model = %q", got.Model)
	}
	if got.Text != "Hi" {
		t.Errorf("text = %q, want Hi", got.Text)
	}
}

func TestExtractAnthropic(t *testing.T) {
	body := []byte(`{"model":"claude-3-5-sonnet","system":"You are helpful.","messages":[{"role":"user","content":[{"type":"text","text":"Hello"}]}]}`)
	got, err := ExtractAnthropic(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "claude-3-5-sonnet" {
		t.Errorf("model = %q", got.Model)
	}
	if got.Text != "You are helpful.\nHello" && got.Text != "You are helpful.\n\nHello" {
		t.Errorf("text = %q", got.Text)
	}
}

func TestExtractModel(t *testing.T) {
	body := []byte(`{"model":"gpt-4o-mini","messages":[]}`)
	model, err := ExtractModel(body)
	if err != nil {
		t.Fatal(err)
	}
	if model != "gpt-4o-mini" {
		t.Errorf("model = %q", model)
	}
}

func TestExtractForProvider(t *testing.T) {
	body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"x"}]}`)
	got, err := ExtractForProvider("openai", body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-4o" || got.Text != "x" {
		t.Errorf("got %+v", got)
	}
	got, err = ExtractForProvider("anthropic", body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "gpt-4o" {
		t.Errorf("model = %q", got.Model)
	}
}

func TestRedactRequestBody(t *testing.T) {
	scanner := classifier.MustNewScanner()
	ctx := context.Background()

	t.Run("openai_no_pii", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"Hello"}]}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		require.NotNil(t, redacted)
		got, _ := ExtractOpenAI(redacted)
		require.Equal(t, "Hello", got.Text)
	})

	t.Run("openai_string_content", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"My email is test@example.com"}]}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		require.NotNil(t, redacted)
		got, _ := ExtractOpenAI(redacted)
		require.Contains(t, got.Text, "[EMAIL]")
	})

	t.Run("anthropic", func(t *testing.T) {
		body := []byte(`{"model":"claude-3","system":"Help","messages":[{"role":"user","content":[{"type":"text","text":"Hi"}]}]}`)
		redacted, err := RedactRequestBody(ctx, "anthropic", body, scanner)
		require.NoError(t, err)
		require.NotNil(t, redacted)
	})

	t.Run("nil_scanner", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"x"}]}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, nil)
		require.NoError(t, err)
		require.Equal(t, body, redacted)
	})

	t.Run("responses_api_string_input", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":"Send report to alice@example.com"}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		got, _ := ExtractOpenAI(redacted)
		require.Contains(t, got.Text, "[EMAIL]")
		require.NotContains(t, got.Text, "alice@example.com")
	})

	t.Run("responses_api_array_input", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":[{"role":"user","content":"Contact bob@test.eu"}]}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		got, _ := ExtractOpenAI(redacted)
		require.Contains(t, got.Text, "[EMAIL]")
		require.NotContains(t, got.Text, "bob@test.eu")
	})

	t.Run("responses_api_preserves_other_fields", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":"Email alice@test.com","store":true,"previous_response_id":"rs_abc"}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		require.Contains(t, string(redacted), `"store":true`)
		require.Contains(t, string(redacted), `"previous_response_id":"rs_abc"`)
		require.NotContains(t, string(redacted), "alice@test.com")
	})

	t.Run("responses_api_input_text_blocks", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":[{"role":"user","content":[{"type":"input_text","text":"Email bob@test.eu now"}]}]}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		require.NotContains(t, string(redacted), "bob@test.eu")
		require.Contains(t, string(redacted), "[EMAIL]")
	})

	t.Run("responses_api_no_content_on_reference_items", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":[{"type":"item_reference","id":"rs_abc123"},{"role":"user","content":"Email alice@test.com"}],"previous_response_id":"rs_prev"}`)
		redacted, err := RedactRequestBody(ctx, "openai", body, scanner)
		require.NoError(t, err)
		require.NotContains(t, string(redacted), "alice@test.com")
		require.Contains(t, string(redacted), "item_reference")
		require.Contains(t, string(redacted), "rs_abc123")
		require.NotContains(t, string(redacted), `"content":null`, "must not add content:null to items that had no content field")
	})
}

func TestExtractOpenAI_ResponsesAPI(t *testing.T) {
	t.Run("string_input", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":"What is 2+2?"}`)
		got, err := ExtractOpenAI(body)
		require.NoError(t, err)
		require.Equal(t, "gpt-4o", got.Model)
		require.Equal(t, "What is 2+2?", got.Text)
	})

	t.Run("array_input_with_content_string", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":[{"role":"user","content":"Hello there"}]}`)
		got, err := ExtractOpenAI(body)
		require.NoError(t, err)
		require.Contains(t, got.Text, "Hello there")
	})

	t.Run("array_input_with_content_blocks", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","input":[{"role":"user","content":[{"type":"input_text","text":"Hi from blocks"}]}]}`)
		got, err := ExtractOpenAI(body)
		require.NoError(t, err)
		require.Contains(t, got.Text, "Hi from blocks")
	})

	t.Run("preserves_chat_completions", func(t *testing.T) {
		body := []byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"Still works"}]}`)
		got, err := ExtractOpenAI(body)
		require.NoError(t, err)
		require.Equal(t, "Still works", got.Text)
	})
}

// ---------------------------------------------------------------------------
// Component tests — request-path PII through the Gateway handler
// ---------------------------------------------------------------------------

func TestGateway_PIIRedactedBeforeForwarding(t *testing.T) {
	var capturedBody []byte
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"content":"Processed"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	})

	gw, _, evStore := setupOpenClawGateway(t, "redact", handler)

	requestBody := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Send report to hans.mueller@example.de with IBAN DE89370400440532013000, phone +34612345678, and VAT ESB12345678"}]}`
	w := makeGatewayRequest(gw, requestBody)
	require.Equal(t, http.StatusOK, w.Code)

	forwarded := string(capturedBody)

	assert.NotContains(t, forwarded, "hans.mueller@example.de",
		"email address must be redacted before forwarding to upstream")
	assert.NotContains(t, forwarded, "DE89370400440532013000",
		"IBAN must be redacted before forwarding to upstream")

	assert.Contains(t, forwarded, "Send report to",
		"non-PII content must be preserved in forwarded request")

	records, err := evStore.List(context.Background(), "test-tenant", "openclaw-main",
		time.Now().Add(-time.Minute), time.Now().Add(time.Minute), 10)
	require.NoError(t, err)
	require.NotEmpty(t, records)
	assert.True(t, records[0].Classification.PIIRedacted,
		"evidence should mark input redaction when pii_action=redact")
}

func TestGateway_PIIBlockModePreventsForwarding(t *testing.T) {
	upstreamCalled := false
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalled = true
		w.WriteHeader(http.StatusOK)
	})

	gw, _, _ := setupOpenClawGateway(t, "block", handler)

	requestBody := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Contact hans.mueller@example.de about IBAN DE89370400440532013000"}]}`
	w := makeGatewayRequest(gw, requestBody)

	assert.Equal(t, http.StatusBadRequest, w.Code,
		"block mode should return 400 when PII detected")
	assert.False(t, upstreamCalled,
		"upstream must NOT be called when PII is blocked")
	assert.Contains(t, w.Body.String(), "PII",
		"error response should mention PII")
}

// TestGateway_PIIBlock_GroupedFinancialIdentifiersNeverForwarded proves the
// preventive claim for identifiers written the way people write them: with
// the only PII in the request being a grouped IBAN or card number, block mode
// refuses and the counting upstream receives nothing. A clean request on an
// identical gateway reaches it, so the counter is live. (Each request gets its
// own gateway: the fixture's rate limit admits one request per window.)
func TestGateway_PIIBlock_GroupedFinancialIdentifiersNeverForwarded(t *testing.T) {
	counting := func(calls *int) http.HandlerFunc {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			*calls++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
		})
	}
	for _, content := range []string{
		"Pay the supplier to IBAN DE89 3704 0044 0532 0130 00",
		"IBAN: DE89-3704-0044-0532-0130-00",
		"iban de89 3704 0044 0532 0130 00",
		"Charge card 4111 1111 1111 1111 for the licence",
		"Card number 5555-5555-5555-4444",
	} {
		t.Run(content, func(t *testing.T) {
			var calls int
			gw, _, _ := setupOpenClawGateway(t, "block", counting(&calls))
			w := makeGatewayRequest(gw, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"`+content+`"}]}`)
			assert.Equal(t, http.StatusBadRequest, w.Code, "block mode refuses a request with a grouped identifier")
			assert.Contains(t, w.Body.String(), "pii_policy_violation")
			assert.Equal(t, 0, calls, "the upstream must receive nothing")
		})
	}
	t.Run("clean request reaches the counting upstream", func(t *testing.T) {
		var calls int
		gw, _, _ := setupOpenClawGateway(t, "block", counting(&calls))
		w := makeGatewayRequest(gw, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"What is 2 + 2?"}]}`)
		assert.Equal(t, http.StatusOK, w.Code)
		assert.Equal(t, 1, calls)
	})
}

// TestRedactAnthropicBody_SystemBlockArray verifies that PII inside a
// block-array system prompt (the form Claude Code sends on every request) is
// redacted while cache_control markers on the blocks survive untouched.
func TestRedactAnthropicBody_SystemBlockArray(t *testing.T) {
	scanner := classifier.MustNewScanner()
	ctx := context.Background()

	t.Run("block_array_system", func(t *testing.T) {
		body := []byte(`{"model":"claude-3-5-sonnet","system":[{"type":"text","text":"contact jane.doe@example.com now","cache_control":{"type":"ephemeral"}},{"type":"text","text":"clean block"}],"messages":[{"role":"user","content":"Hi"}]}`)
		redacted, err := RedactRequestBody(ctx, "anthropic", body, scanner)
		require.NoError(t, err)

		var m map[string]interface{}
		require.NoError(t, json.Unmarshal(redacted, &m), "redacted body must be valid JSON")
		require.NotContains(t, string(redacted), "jane.doe@example.com",
			"email in block-array system must be redacted")
		require.Contains(t, string(redacted), "[EMAIL]",
			"redaction placeholder must be present")

		sys, ok := m["system"].([]interface{})
		require.True(t, ok, "system must remain a block array")
		require.Len(t, sys, 2)

		first, ok := sys[0].(map[string]interface{})
		require.True(t, ok)
		require.Equal(t, map[string]interface{}{"type": "ephemeral"}, first["cache_control"],
			"cache_control must survive redaction exactly")

		second, ok := sys[1].(map[string]interface{})
		require.True(t, ok)
		require.Equal(t, "clean block", second["text"],
			"PII-free block text must be unchanged")
	})

	t.Run("string_system_still_redacts", func(t *testing.T) {
		body := []byte(`{"model":"claude-3-5-sonnet","system":"escalate to jane.doe@example.com","messages":[{"role":"user","content":"Hi"}]}`)
		redacted, err := RedactRequestBody(ctx, "anthropic", body, scanner)
		require.NoError(t, err)
		require.NotContains(t, string(redacted), "jane.doe@example.com",
			"string-form system must still be redacted")
		require.Contains(t, string(redacted), "[EMAIL]")
	})
}

// TestRedactAnthropicBody_Deterministic verifies that redacting the same
// PII-bearing body twice produces byte-identical output (evidence hashes and
// dedup depend on this).
func TestRedactAnthropicBody_Deterministic(t *testing.T) {
	scanner := classifier.MustNewScanner()
	ctx := context.Background()

	body := []byte(`{"model":"claude-3-5-sonnet","system":[{"type":"text","text":"contact jane.doe@example.com now","cache_control":{"type":"ephemeral"}},{"type":"text","text":"clean block"}],"messages":[{"role":"user","content":[{"type":"text","text":"My email is test@example.com and my colleague is bob@example.com"}]}]}`)

	first, err := RedactRequestBody(ctx, "anthropic", body, scanner)
	require.NoError(t, err)

	second, err := RedactRequestBody(ctx, "anthropic", body, scanner)
	require.NoError(t, err)

	require.Equal(t, string(first), string(second),
		"redacting the same body twice must produce byte-identical output")
}
