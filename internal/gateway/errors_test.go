package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/dativo-io/talon/internal/govcode"
)

func TestWriteOpenAIError(t *testing.T) {
	w := httptest.NewRecorder()
	WriteOpenAIError(w, http.StatusForbidden, "Model not allowed", "policy_denied")
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
	body := w.Body.String()
	if body == "" {
		t.Error("body empty")
	}
	if !strings.Contains(body, "error") || !strings.Contains(body, "Model not allowed") {
		t.Errorf("body missing expected fields: %s", body)
	}
}

func TestWriteAnthropicError(t *testing.T) {
	w := httptest.NewRecorder()
	WriteAnthropicError(w, http.StatusUnauthorized, "Invalid API key", "authentication_error")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", w.Code)
	}
	body := w.Body.String()
	if !strings.Contains(body, "type") || !strings.Contains(body, "error") || !strings.Contains(body, "Invalid API key") {
		t.Errorf("body missing expected fields: %s", body)
	}
}

func TestWriteProviderError(t *testing.T) {
	t.Run("openai", func(t *testing.T) {
		w := httptest.NewRecorder()
		WriteProviderError(w, "openai", http.StatusBadRequest, "Bad request")
		if w.Code != 400 {
			t.Errorf("status = %d", w.Code)
		}
		if w.Header().Get("Content-Type") != "application/json" {
			t.Error("content-type not json")
		}
	})
	t.Run("openai budget_exceeded code", func(t *testing.T) {
		w := httptest.NewRecorder()
		WriteProviderError(w, "openai", http.StatusForbidden, "budget_exceeded: request would exceed caller daily cost limit (10.00)")
		if w.Code != 403 {
			t.Errorf("status = %d", w.Code)
		}
		var body openAIErrorBody
		if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if body.Error.Code != "budget_exceeded" {
			t.Fatalf("code = %q", body.Error.Code)
		}
		if strings.Contains(strings.ToLower(body.Error.Message), "budget_exceeded:") {
			t.Fatalf("message still contains machine prefix: %q", body.Error.Message)
		}
	})
	t.Run("anthropic", func(t *testing.T) {
		w := httptest.NewRecorder()
		WriteProviderError(w, "anthropic", http.StatusForbidden, "Forbidden")
		if w.Code != 403 {
			t.Errorf("status = %d", w.Code)
		}
	})
	t.Run("ollama", func(t *testing.T) {
		w := httptest.NewRecorder()
		WriteProviderError(w, "ollama", http.StatusInternalServerError, "Error")
		if w.Code != 500 {
			t.Errorf("status = %d", w.Code)
		}
	})
}

// #195: an empty errType must fall back to a member of Anthropic's error
// enum mapped from the HTTP status — never the invalid literal "error".
func TestWriteAnthropicError_StatusMappedTypes(t *testing.T) {
	cases := map[int]string{
		400: "invalid_request_error",
		401: "authentication_error",
		403: "permission_error",
		404: "not_found_error",
		413: "request_too_large",
		429: "rate_limit_error",
		500: "api_error",
		502: "api_error",
		529: "overloaded_error",
		418: "invalid_request_error", // unmapped 4xx → safest member
	}
	for status, wantType := range cases {
		w := httptest.NewRecorder()
		WriteAnthropicError(w, status, "denied", "")
		var body struct {
			Type  string `json:"type"`
			Error struct {
				Type    string `json:"type"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		if body.Error.Type != wantType {
			t.Errorf("status %d: error.type = %q, want %q", status, body.Error.Type, wantType)
		}
		if body.Type != "error" {
			t.Errorf("status %d: envelope type = %q, want error", status, body.Type)
		}
		if body.Error.Type == "error" {
			t.Errorf("status %d: the invalid literal \"error\" must never appear as error.type", status)
		}
	}

	// Machine codes from the prefix convention are preserved, not remapped.
	w := httptest.NewRecorder()
	WriteAnthropicError(w, 403, "session spend 6.00 exceeds limit", "session_budget_exceeded")
	if !strings.Contains(w.Body.String(), `"type":"session_budget_exceeded"`) {
		t.Errorf("machine code must stay in error.type: %s", w.Body.String())
	}
}

// #195: providerErrorBody renders the same envelopes as the Write* functions.
func TestProviderErrorBody_PerFamily(t *testing.T) {
	anth := providerErrorBody("anthropic", 451, "blocked", "pii_policy_violation")
	var ab struct {
		Type  string `json:"type"`
		Error struct{ Type, Message string }
	}
	if err := json.Unmarshal(anth, &ab); err != nil {
		t.Fatal(err)
	}
	if ab.Type != "error" || ab.Error.Type != "pii_policy_violation" {
		t.Errorf("anthropic envelope wrong: %s", anth)
	}

	oai := providerErrorBody("openai", 451, "blocked", "pii_policy_violation")
	var ob struct {
		Error struct{ Message, Type, Code string }
	}
	if err := json.Unmarshal(oai, &ob); err != nil {
		t.Fatal(err)
	}
	if ob.Error.Type != "pii_policy_violation" || ob.Error.Code != "pii_policy_violation" {
		t.Errorf("openai envelope wrong: %s", oai)
	}

	// Empty errType: anthropic maps by status; openai uses its default.
	anthEmpty := providerErrorBody("anthropic", 502, "scanner down", "")
	if !strings.Contains(string(anthEmpty), `"type":"api_error"`) {
		t.Errorf("anthropic empty type must map 502→api_error: %s", anthEmpty)
	}
}

// #195: a semantic-cache hit on an anthropic route must be an Anthropic
// Messages object, not an OpenAI chat completion.
func TestWriteCachedCompletion_AnthropicShape(t *testing.T) {
	w := httptest.NewRecorder()
	writeCachedCompletion(w, "anthropic", "claude-opus-4-8", "cached answer")
	var msg struct {
		Type       string `json:"type"`
		Role       string `json:"role"`
		Content    []struct{ Type, Text string }
		StopReason string `json:"stop_reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Type != "message" || msg.Role != "assistant" || msg.StopReason != "end_turn" {
		t.Errorf("not a Messages object: %s", w.Body.String())
	}
	if len(msg.Content) != 1 || msg.Content[0].Text != "cached answer" {
		t.Errorf("content block wrong: %s", w.Body.String())
	}

	// OpenAI routes keep the chat-completion shape.
	w2 := httptest.NewRecorder()
	writeCachedCompletion(w2, "openai", "gpt-5.3-codex", "cached answer")
	if !strings.Contains(w2.Body.String(), `"object":"chat.completion"`) {
		t.Errorf("openai cache hit must stay chat.completion: %s", w2.Body.String())
	}
}

// errorContractDoc is the public error-contract page whose contract table is
// the list of documented machine codes (#720). The tests below derive the
// code list from it, so a code added to the page alone cannot pass them.
const errorContractDoc = "../../docs/reference/error-contract.md"

var (
	contractStatusCell = regexp.MustCompile(`^[1-5][0-9]{2}$`)
	// A code cell is one code, optionally naming the code family it heads:
	// "`egress_tier_destination_disallowed` (and the `egress_*` family)".
	contractCodeCell = regexp.MustCompile("^`([a-z][a-z0-9_]*)`(?: \\(and the `([a-z][a-z0-9_]*_)\\*` family\\))?$")
)

// parseErrorContractTable returns the codes and code-family prefixes of the
// "## Contract table" section. It is strict: a header or separator of
// another shape, a row without exactly four cells, a non-numeric status or a
// code cell of any other shape is an error naming its line, so a
// reformatted table fails loudly instead of silently shrinking the list.
func parseErrorContractTable(doc string) (codes, families []string, err error) {
	const heading = "## Contract table"
	seen := map[string]bool{}
	found, inSection, rows := false, false, 0
	for i, line := range strings.Split(doc, "\n") {
		if strings.HasPrefix(line, "## ") {
			if inSection {
				break
			}
			inSection = line == heading
			found = found || inSection
			continue
		}
		if !inSection || !strings.HasPrefix(line, "|") {
			continue
		}
		rows++
		code, family, rowErr := parseContractTableLine(rows, line)
		if rowErr != nil {
			return nil, nil, fmt.Errorf("line %d: %w", i+1, rowErr)
		}
		if code != "" && !seen[code] {
			seen[code] = true
			codes = append(codes, code)
		}
		if family != "" {
			families = append(families, family)
		}
	}
	if !found {
		return nil, nil, fmt.Errorf("no %q section", heading)
	}
	if len(codes) == 0 {
		return nil, nil, fmt.Errorf("%q has no code rows", heading)
	}
	sort.Strings(codes)
	return codes, families, nil
}

// parseContractTableLine checks the n-th table line of the contract table:
// the header, the separator, then code rows.
func parseContractTableLine(n int, line string) (code, family string, err error) {
	const header = "| HTTP status | Machine code | Trigger | Retriable? |"
	switch n {
	case 1:
		if line != header {
			return "", "", fmt.Errorf("contract-table header %q, want %q", line, header)
		}
		return "", "", nil
	case 2:
		if line != "|---|---|---|---|" {
			return "", "", fmt.Errorf("contract-table separator %q", line)
		}
		return "", "", nil
	}
	cells := strings.Split(line, "|")
	if len(cells) != 6 || cells[0] != "" || cells[5] != "" {
		return "", "", fmt.Errorf("contract-table row has %d cells, want 4: %q", len(cells)-2, line)
	}
	if status := strings.TrimSpace(cells[1]); !contractStatusCell.MatchString(status) {
		return "", "", fmt.Errorf("contract-table status %q is not an HTTP status", status)
	}
	m := contractCodeCell.FindStringSubmatch(strings.TrimSpace(cells[2]))
	if m == nil {
		return "", "", fmt.Errorf("contract-table code cell %q is not one backquoted code", strings.TrimSpace(cells[2]))
	}
	return m[1], m[2], nil
}

// documentedErrorCodes reads and parses the contract table; a malformed
// table fails the calling test with the offending line.
func documentedErrorCodes(t *testing.T) (codes, families []string) {
	t.Helper()
	doc, err := os.ReadFile(errorContractDoc)
	if err != nil {
		t.Fatalf("read %s: %v", errorContractDoc, err)
	}
	codes, families, err = parseErrorContractTable(string(doc))
	if err != nil {
		t.Fatalf("%s: %v", errorContractDoc, err)
	}
	return codes, families
}

func TestParseErrorContractTable_Strict(t *testing.T) {
	const head = "# Gateway error contract\n\n## Contract table\n\n| HTTP status | Machine code | Trigger | Retriable? |\n|---|---|---|---|\n"
	codes, families, err := parseErrorContractTable(head +
		"| 401 | `invalid_agent_key` | Missing key | No |\n" +
		"| 403 | `egress_tier_destination_disallowed` (and the `egress_*` family) | Egress | No |\n" +
		"| 400 | `invalid_agent_key` | Duplicate rows name one code | No |\n" +
		"\nProse after the table.\n\n## Next section\n\n| 999 | not a contract row |\n")
	if err != nil {
		t.Fatalf("well-formed table: %v", err)
	}
	if want := []string{"egress_tier_destination_disallowed", "invalid_agent_key"}; strings.Join(codes, ",") != strings.Join(want, ",") {
		t.Errorf("codes = %v, want %v", codes, want)
	}
	if len(families) != 1 || families[0] != "egress_" {
		t.Errorf("families = %v, want [egress_]", families)
	}

	for name, tc := range map[string]struct{ doc, want string }{
		"missing section":    {"# Gateway error contract\n\n| 401 | `x` | y | No |\n", "no \"## Contract table\" section"},
		"header renamed":     {"## Contract table\n\n| Status | Code | Trigger | Retriable? |\n|---|---|---|---|\n| 401 | `x` | y | No |\n", "line 3: contract-table header"},
		"no rows":            {"## Contract table\n\n| HTTP status | Machine code | Trigger | Retriable? |\n|---|---|---|---|\n", "has no code rows"},
		"extra cell":         {head + "| 401 | `invalid_agent_key` | Missing | No | extra |\n", "line 7: contract-table row has 5 cells"},
		"missing cell":       {head + "| 401 | `invalid_agent_key` | No |\n", "line 7: contract-table row has 3 cells"},
		"status not numeric": {head + "| 4xx | `invalid_agent_key` | Missing | No |\n", "line 7: contract-table status"},
		"code not quoted":    {head + "| 401 | invalid_agent_key | Missing | No |\n", "line 7: contract-table code cell"},
		"two codes":          {head + "| 401 | `invalid_agent_key`, `agent_disabled` | Missing | No |\n", "line 7: contract-table code cell"},
		"upper-case code":    {head + "| 401 | `Invalid_Agent_Key` | Missing | No |\n", "line 7: contract-table code cell"},
	} {
		if _, _, err := parseErrorContractTable(tc.doc); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, tc.want)
		}
	}
}

// TestErrorContract_DocumentedCodes pins the public error-contract table
// (docs/reference/error-contract.md, #142): every documented machine code
// must survive the normalization layer into the envelope's error type — a
// silently broken prefix would degrade a stable public code into the generic
// fallback and break client retry logic. Codes are additive-only public API.
// The list is the table's code column (#720), not a copy of it.
func TestErrorContract_DocumentedCodes(t *testing.T) {
	codes, _ := documentedErrorCodes(t)
	for _, code := range codes {
		msg, errType := normalizeGatewayError(code + ": human-readable detail")
		if errType != code {
			t.Errorf("normalizeGatewayError(%q: ...) type = %q, want the documented code", code, errType)
		}
		if msg != "human-readable detail" {
			t.Errorf("normalizeGatewayError(%q: ...) message = %q, want the detail without the prefix", code, msg)
		}
	}
	// Unregistered shapes keep the fallback path: no accidental code minting.
	if _, errType := normalizeGatewayError("Free-form denial text with no prefix"); errType != "" {
		t.Errorf("unprefixed reason must not mint a machine code, got %q", errType)
	}
}

// TestErrorContract_CodesRegisteredInGovcode: the gateway's documented codes
// are the canonical spelling in the one governance registry (#372), so the
// MCP governance extension and the Action Gateway cannot drift from them.
// Both directions are derived (#720): every code in the error-contract table
// is registered and emitted today, and every registered gateway code is in
// the table, by name or under a documented code family.
func TestErrorContract_CodesRegisteredInGovcode(t *testing.T) {
	codes, families := documentedErrorCodes(t)
	documented := map[string]bool{}
	for _, code := range codes {
		documented[code] = true
		spec, ok := govcode.Lookup(code)
		if !ok {
			t.Errorf("documented code %q (%s) is not registered in internal/govcode", code, errorContractDoc)
			continue
		}
		if spec.IsTarget() {
			t.Errorf("documented code %q is emitted today and must not be tagged target", code)
		}
	}
	inFamily := func(code string) bool {
		for _, prefix := range families {
			if strings.HasPrefix(code, prefix) {
				return true
			}
		}
		return false
	}
	for _, spec := range govcode.All() {
		if !slices.Contains(spec.Producers, govcode.ProducerGateway) {
			continue
		}
		if !documented[spec.Code] && !inFamily(spec.Code) {
			t.Errorf("govcode registers %q as a gateway code but %s does not document it", spec.Code, errorContractDoc)
		}
	}
	for _, prefix := range families {
		found := false
		for _, spec := range govcode.All() {
			found = found || (strings.HasPrefix(spec.Code, prefix) && slices.Contains(spec.Producers, govcode.ProducerGateway))
		}
		if !found {
			t.Errorf("documented code family %q* names no registered gateway code", prefix)
		}
	}
}
