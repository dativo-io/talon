package gateway

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier"
	"github.com/dativo-io/talon/internal/evidence"
)

// rbShapes are ways to send text beside plain text parts: %s in path order is
// the wire, before and after stand around the text.
var rbShapes = []struct{ name, path, before, after string }{
	{"document: a text source", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"`, `"},"citations":{"enabled":true}},{"type":"text","text":"Summarize"}]}]}`},
	{"document: a content source with blocks", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":[{"type":"text","text":"clean"},{"type":"text","text":"`, `"}]}}]}]}`},
	{"document: a content source with one text", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"content","content":"`, `"}}]}]}`},
	{"document: its title", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"document","title":"`, `","source":{"type":"url","url":"https://files.example/a.pdf"}}]}]}`},
	{"document: its context", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"document","context":"`, `","source":{"type":"file","file_id":"file_1"}}]}]}`},
	{"search result", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"search_result","source":"s","title":"t","content":[{"type":"text","text":"`, `"}]}]}]}`},
	{"a quoted passage of an earlier answer", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"assistant","content":[{"type":"text","text":"See the file.","citations":[{"type":"char_location","cited_text":"`, `","document_index":0}]}]},{"role":"user","content":"hi"}]}`},
	{"a document in the system text", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"system":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"`, `"}}],"messages":[{"role":"user","content":"hi"}]}`},
	{"instructions for a summary", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"compaction":{"type":"summarize","instructions":"`, `"},"messages":[{"role":"user","content":"hi"}]}`},
	{"instructions for a summary at a threshold", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"context_management":{"edits":[{"type":"compact_20260112","instructions":"`, `"}]},"messages":[{"role":"user","content":"hi"}]}`},
	{"a summary nobody signed", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"assistant","content":[{"type":"compaction","content":"`, `"}]},{"role":"user","content":"hi"}]}`},
	{"a kind of block nobody documents", "anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"note","body":{"lines":["`, `"]}}]}]}`},

	{"chat: a refusal", "openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"refusal":"`, `"},{"role":"user","content":"hi"}]}`},
	{"chat: a refusal part", "openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":[{"type":"refusal","refusal":"`, `"}]},{"role":"user","content":"hi"}]}`},
	{"chat: a predicted answer", "openai/v1/chat/completions", `{"model":"gpt-a","prediction":{"type":"content","content":"`, `"},"messages":[{"role":"user","content":"hi"}]}`},
	{"chat: documents beside the messages", "openai/v1/chat/completions", `{"model":"gpt-a","documents":[{"title":"a","text":"`, `"}],"messages":[{"role":"user","content":"hi"}]}`},
	{"chat: a document's own field with a name like an id", "openai/v1/chat/completions", `{"model":"gpt-a","documents":[{"customer_id":"`, `"}],"messages":[{"role":"user","content":"hi"}]}`},
	{"chat: a document that is itself about a call", "openai/v1/chat/completions", `{"model":"gpt-a","documents":[{"type":"phone_call","body":"`, `"}],"messages":[{"role":"user","content":"hi"}]}`},
	{"chat: a file name", "openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"file_1","filename":"`, `"}}]}]}`},
	{"chat: a participant's name", "openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"user","content":"hi","name":"`, `"}]}`},
	{"chat: reasoning sent back", "openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":"ok","reasoning_content":"`, `"},{"role":"user","content":"hi"}]}`},
	{"chat: a plain string as a part", "openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"user","content":["`, `"]}]}`},
	{"responses: a refusal part", "openai/v1/responses", `{"model":"gpt-a","input":[{"role":"assistant","content":[{"type":"refusal","refusal":"`, `"}]},{"role":"user","content":"hi"}]}`},
	{"responses: a summary of reasoning", "openai/v1/responses", `{"model":"gpt-a","input":[{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"`, `"}]},{"role":"user","content":"hi"}]}`},
	{"responses: a file name", "openai/v1/responses", `{"model":"gpt-a","input":[{"role":"user","content":[{"type":"input_file","file_id":"file_1","filename":"`, `"}]}]}`},
}

// TestRequestBlocks_Scanned: the request PII policy covers the text of every
// kind of block, not only that of plain text parts. A kind Talon does not know
// is read like the others.
func TestRequestBlocks_Scanned(t *testing.T) {
	for _, s := range rbShapes {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			send := func(action, text string) (*omEnv, int, string) {
				e := newOMEnv(t, &PolicyOverride{PIIAction: action}, nil)
				rec := e.post(t, "/v1/proxy/"+s.path, s.before+text+s.after)
				return e, rec.Code, rec.Body.String()
			}
			e, code, body := send("block", "write to "+rtPII)
			assert.Equal(t, http.StatusBadRequest, code, body)
			assert.Contains(t, body, "pii_policy_violation")
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")

			e, code, body = send("redact", "write to "+rtPII)
			require.Equal(t, http.StatusOK, code, body)
			assert.NotContains(t, e.primary.body.Load(), rtPII)
			assert.Contains(t, e.primary.body.Load(), "write to [EMAIL]")
			assert.NotEmpty(t, e.record(t).Classification.PIIDetected)

			e, code, body = send("block", "nothing personal")
			require.Equal(t, http.StatusOK, code, body)
			assert.Equal(t, s.before+"nothing personal"+s.after, e.primary.body.Load(), "clean text is sent on unchanged")
		})
	}
}

// TestRequestBlocks_PartEdges: the text parts of a message are separate texts.
// A value at the edge of one is found although the word before or behind it
// has no space, and so is a value that is split between two.
func TestRequestBlocks_PartEdges(t *testing.T) {
	const iban = "DE89370400440532013000"
	parts := func(typ string, texts ...string) string {
		blocks := make([]string, len(texts))
		for i, s := range texts {
			blocks[i] = `{"type":"` + typ + `","text":"` + s + `"}`
		}
		return `[` + strings.Join(blocks, ",") + `]`
	}
	wires := map[string]struct{ path, before, after, typ string }{
		"messages":  {"anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":`, `}]}`, "text"},
		"system":    {"anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":"hi"}],"system":`, `}`, "text"},
		"chat":      {"openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"user","content":`, `}]}`, "text"},
		"responses": {"openai/v1/responses", `{"model":"gpt-a","input":[{"role":"user","content":`, `}]}`, "input_text"},
	}
	for name, w := range wires {
		for _, texts := range [][]string{
			{"IBAN of the customer", iban},
			{"IBAN " + iban, "please check"},
			{strings.Repeat("some longer text ", 40) + "customer", iban + " " + strings.Repeat("and more ", 40)},
			{"IBAN of the customer", iban, "please check"},
		} {
			t.Run(name+"/"+strings.Fields(texts[0])[0]+" "+strings.Fields(texts[1])[0], func(t *testing.T) {
				t.Parallel()
				body := w.before + parts(w.typ, texts...) + w.after
				e := newOMEnv(t, &PolicyOverride{PIIAction: "block"}, nil)
				rec := e.post(t, "/v1/proxy/"+w.path, body)
				assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
				assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")

				e = newOMEnv(t, &PolicyOverride{PIIAction: "redact"}, nil)
				rec = e.post(t, "/v1/proxy/"+w.path, body)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				assert.NotContains(t, e.primary.body.Load(), iban)
				assert.Contains(t, e.primary.body.Load(), "[IBAN]")
			})
		}
		t.Run(name+"/behind blank text", func(t *testing.T) {
			e := newOMEnv(t, &PolicyOverride{PIIAction: "block"}, nil)
			rec := e.post(t, "/v1/proxy/"+w.path, w.before+parts(w.typ, strings.Repeat(" ", 40), "IBAN of the customer", iban)+w.after)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
		})
		t.Run(name+"/a value split between two parts", func(t *testing.T) {
			for _, action := range []string{"block", "redact"} {
				e := newOMEnv(t, &PolicyOverride{PIIAction: action}, nil)
				rec := e.post(t, "/v1/proxy/"+w.path, w.before+parts(w.typ, "write to jan.kowalski@exa", "mple.com")+w.after)
				assert.Equal(t, http.StatusBadRequest, rec.Code, action)
				assert.Zero(t, e.primary.calls.Load(), action)
			}
		})
	}
}

// TestRequestBlocks_CountedOnce: a part that meets another in the middle of a
// word is scanned twice, but the record counts what is in it once, as when the
// same words come in one text.
func TestRequestBlocks_CountedOnce(t *testing.T) {
	const iban, mail = "DE89370400440532013000", "jan.kowalski@example.com"
	for name, tc := range map[string]struct {
		texts []string
		count int
	}{
		"values away from the edge": {[]string{"Read this", "IBAN " + iban + ", mail " + mail + "."}, 2},
		"a value at the edge":       {[]string{"IBAN of the customer", iban, "please check"}, 1},
		"both":                      {[]string{"  mail " + mail + " and the IBAN", iban, "as well as " + iban + "  "}, 3},
		"a mail that seems longer":  {[]string{"mail " + mail, "please"}, 1},
		"split":                     {[]string{"mail jan.kowalski@exa", "mple.com today"}, 1},
		"no edge":                   {[]string{"mail " + mail + ". ", "IBAN " + iban}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			item := func(content string) *evidence.DataFlowItem {
				e := newOMEnv(t, &PolicyOverride{PIIAction: "warn"}, nil)
				rec := e.messages(t, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":`+content+`}]}`)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				return findFlowItem(t, e.record(t).DataFlow, evidence.FlowSourcePrompt)
			}
			blocks := make([]string, len(tc.texts))
			for i, s := range tc.texts {
				blocks[i] = `{"type":"text","text":"` + s + `"}`
			}
			got := item(`[` + strings.Join(blocks, ",") + `]`)
			assert.Equal(t, tc.count, got.EntityCount)

			body := `{"messages":[{"role":"user","content":[` + strings.Join(blocks, ",") + `]}]}`
			req, err := ExtractAnthropic([]byte(body))
			require.NoError(t, err)
			gw := &Gateway{classifier: classifier.MustNewScanner()}
			found, err := gw.classifyRequest(context.Background(), &req)
			require.NoError(t, err)
			require.NotEmpty(t, found.Entities)
			for _, f := range found.Entities {
				assert.Equal(t, f.Value, req.Text[f.Position:f.Position+len(f.Value)], "each has its place in the text")
			}
		})
	}
}

// TestRequestBlocks_NoInventedNames: scanning the parts one by one does not make
// a name out of the last word of one and the first of the next.
func TestRequestBlocks_NoInventedNames(t *testing.T) {
	scan := func(text string) []classifier.PIIEntity {
		found, err := classifier.MustNewScanner().Analyze(context.Background(), text)
		require.NoError(t, err)
		return found.Entities
	}
	req, err := ExtractAnthropic([]byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"see the Report"},{"type":"text","text":"Customer data"}]}]}`))
	require.NoError(t, err)
	assert.Equal(t, "see the ReportCustomer data", req.Text)
	assert.Equal(t, "see the ReportCustomer data;see the Report;Customer data", req.scan)
	assert.Empty(t, scan(req.scan))
}

// TestRequestBlocks_NotText pins what a message holds beside its text: none of
// it is scanned, so a number in an id or in a file does not refuse a request.
func TestRequestBlocks_NotText(t *testing.T) {
	for name, tc := range map[string]struct{ path, body string }{
		"ids, addresses and image bytes": {"anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[` +
			`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"jan@example.com"}},` +
			`{"type":"image","source":{"type":"url","url":"https://files.example/jan@example.com.png"}},` +
			`{"type":"container_upload","file_id":"jan@example.com"},` +
			`{"type":"redacted_thinking","data":"jan@example.com"},` +
			`{"type":"text","text":"hi","cache_control":{"type":"ephemeral"}}]}]}`},
		"chat media": {"openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"user","content":[` +
			`{"type":"image_url","image_url":{"url":"https://files.example/jan@example.com.png","detail":"auto"}},` +
			`{"type":"input_audio","input_audio":{"data":"jan@example.com","format":"mp3"}},` +
			`{"type":"text","text":"hi"}],"images":["jan@example.com"]}]}`},
		"a signature beside the text": {"openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":"ok","extra_content":{"google":{"thought_signature":"jan@example.com"}}},{"role":"user","content":"hi"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOMEnv(t, &PolicyOverride{PIIAction: "block"}, nil)
			rec := e.post(t, "/v1/proxy/"+tc.path, tc.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, tc.body, e.primary.body.Load())
			assert.Empty(t, e.record(t).Classification.PIIDetected)
		})
	}
}

// TestRequestBlocks_RecordedOnly pins what is scanned for the record only: what
// tools were called with and returned, and text that a provider wrote and
// signed, which it refuses when it is changed.
func TestRequestBlocks_RecordedOnly(t *testing.T) {
	anthropicBlocks := func(blocks string) string {
		return `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[` + blocks + `]},{"role":"user","content":"go on"}]}`
	}
	const messages, chat, responses = "anthropic/v1/messages", "openai/v1/chat/completions", "openai/v1/responses"
	for name, tc := range map[string]struct{ path, body string }{
		"signed thinking":                          {messages, anthropicBlocks(`{"type":"thinking","thinking":"write to ` + rtPII + `","signature":"c2ln"},{"type":"text","text":"ok"}`)},
		"a signed summary":                         {messages, anthropicBlocks(`{"type":"compaction","content":"write to ` + rtPII + `","signature":"c2ln"}`)},
		"a document in a tool result":              {messages, anthropicBlocks(`{"type":"tool_result","tool_use_id":"t1","content":[{"type":"document","source":{"type":"text","media_type":"text/plain","data":"write to ` + rtPII + `"}}]}`)},
		"a provider's own tool":                    {messages, anthropicBlocks(`{"type":"server_tool_use","id":"t1","name":"web_search","input":{"query":"` + rtPII + `"}}`)},
		"what a provider's tool found":             {messages, anthropicBlocks(`{"type":"web_search_tool_result","tool_use_id":"t1","content":[{"type":"web_search_result","title":"` + rtPII + `","url":"https://a.example","encrypted_content":"x"}]}`)},
		"a custom tool call":                       {chat, `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"custom","custom":{"name":"mail","input":"to ` + rtPII + `"}}]},{"role":"user","content":"hi"}]}`},
		"a function call of the old kind":          {chat, `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"function_call":{"name":"mail","arguments":"{\"to\":\"` + rtPII + `\"}"}},{"role":"user","content":"hi"}]}`},
		"a shell call":                             {responses, `{"model":"gpt-a","input":[{"type":"shell_call","call_id":"c1","action":{"commands":["mail ` + rtPII + `"]}},{"role":"user","content":"hi"}]}`},
		"what a shell returned":                    {responses, `{"model":"gpt-a","input":[{"type":"shell_call_output","call_id":"c1","output":[{"stdout":"` + rtPII + `","stderr":""}]},{"role":"user","content":"hi"}]}`},
		"a program that calls tools":               {responses, `{"model":"gpt-a","input":[{"type":"program","call_id":"c1","code":"mail(\"` + rtPII + `\")","fingerprint":"x"},{"role":"user","content":"hi"}]}`},
		"what a program returned":                  {responses, `{"model":"gpt-a","input":[{"type":"program_output","call_id":"c1","result":"` + rtPII + `"},{"role":"user","content":"hi"}]}`},
		"a summary of sealed reasoning":            {responses, `{"model":"gpt-a","input":[{"type":"reasoning","id":"rs_1","encrypted_content":"x","summary":[{"type":"summary_text","text":"` + rtPII + `"}]},{"role":"user","content":"hi"}]}`},
		"a value behind a line break in arguments": {chat, `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"mail","arguments":"{\"body\":\"Hello\\nDE89370400440532013000\"}"}}]},{"role":"user","content":"hi"}]}`},
		"a value in a tag in a tool's input":       {messages, anthropicBlocks(`{"type":"tool_use","id":"t1","name":"write","input":{"xml":"<iban>DE89370400440532013000</iban>"}}`)},
	} {
		t.Run(name, func(t *testing.T) {
			for _, action := range []string{"block", "redact"} {
				e := newOMEnv(t, &PolicyOverride{PIIAction: action}, nil)
				rec := e.post(t, "/v1/proxy/"+tc.path, tc.body)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				assert.Equal(t, tc.body, e.primary.body.Load(), "it is sent on unchanged")
				ev := e.record(t)
				assert.Empty(t, ev.Classification.PIIDetected)
				require.NotNil(t, ev.Classification.ToolContent)
				assert.True(t, ev.Classification.ToolContent.HasPII)
			}
		})
	}
}

// TestRequestBlocks_NoSealWithoutItsBlock: a signature on any other block does
// not take its text out of the policy.
func TestRequestBlocks_NoSealWithoutItsBlock(t *testing.T) {
	for _, block := range []string{
		`{"type":"text","text":"` + rtPII + `","signature":"c2ln"}`,
		`{"type":"note","text":"` + rtPII + `","signature":"c2ln","encrypted_content":"x"}`,
		`{"type":"thinking","thinking":"` + rtPII + `"}`,
		`{"type":"thinking","thinking":"` + rtPII + `","signature":""}`,
		`{"type":"thinking","thinking":"` + rtPII + `","Signature":"c2ln"}`,
	} {
		e := newOMEnv(t, &PolicyOverride{PIIAction: "block"}, nil)
		rec := e.messages(t, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[`+block+`]}]}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code, block)
		assert.Zero(t, e.primary.calls.Load(), block)
	}
}

// keepsAll finds personal data and leaves it in place, as an engine might whose
// answer Talon cannot apply.
type keepsAll struct{ classifier.Facade }

func (keepsAll) RedactText(_ context.Context, text string) (string, error) { return text, nil }

// TestRequestBlocks_LeftBehind: what the redaction leaves in a text part is seen
// behind it as well, also where the part meets another one.
func TestRequestBlocks_LeftBehind(t *testing.T) {
	for _, text := range []string{"DE89370400440532013000", " DE89370400440532013000"} {
		e := newOMEnv(t, &PolicyOverride{PIIAction: "redact"}, nil)
		e.gw.classifier = keepsAll{e.gw.classifier}
		rec := e.messages(t, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"text","text":"IBAN of the customer"},{"type":"text","text":"`+text+`"}]}]}`)
		assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "remains after redaction")
		assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
	}
}
