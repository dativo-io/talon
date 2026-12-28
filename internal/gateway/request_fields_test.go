package gateway

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRequestFields_ReadOneWay: a field that a rule reads must read the same
// for Talon and for the provider. JSON leaves open which of two equal keys
// counts, and some servers ignore the case of a key: such a request could show
// the rule something else than the provider gets, so it is refused.
func TestRequestFields_ReadOneWay(t *testing.T) {
	const (
		pii         = "my email is jan.kowalski@example.com"
		messages    = "/v1/proxy/anthropic/v1/messages"
		chat        = "/v1/proxy/openai/v1/chat/completions"
		responses   = "/v1/proxy/openai/v1/responses"
		countTokens = messages + "/count_tokens"
	)
	said := func(text string) string { return `[{"role":"user","content":"` + text + `"}]` }
	blockPII := func(o *PolicyOverride) { o.PIIAction = "block" }
	noShell := func(o *PolicyOverride) { o.ForbiddenTools = []string{"shell"} }
	noSearch := func(o *PolicyOverride) { o.ForbiddenTools = []string{"web_search", "code_interpreter"} }
	const shell = `[{"name":"shell","input_schema":{"type":"object"}}]`
	cases := []struct {
		name, path, body string
		policy           func(*PolicyOverride)
		field            string // the field the refusal names; "" = sent on
	}{
		{"messages twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":` + said(pii) + `,"messages":` + said("hi") + `}`, blockPII, "messages"},
		{"messages in another case behind it", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":` + said(pii) + `,"Messages":` + said("hi") + `}`, blockPII, "Messages"},
		{"messages in another case before it", messages, `{"model":"claude-fable-5-2","max_tokens":9,"MESSAGES":` + said(pii) + `,"messages":` + said("hi") + `}`, blockPII, "MESSAGES"},
		{"a letter that only folds to the documented one", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":` + said(pii) + `,"me\u017f\u017fages":` + said("hi") + `}`, blockPII, "me\u017f\u017fages"},
		{"counting tokens", countTokens, `{"model":"claude-fable-5-2","messages":` + said(pii) + `,"Messages":` + said("hi") + `}`, blockPII, "Messages"},
		{"system twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"system":"` + pii + `","system":"be kind","messages":` + said("hi") + `}`, blockPII, "system"},
		{"content twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":"` + pii + `","Content":"hi"}]}`, blockPII, "Content"},
		{"text of a block twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"text","text":"` + pii + `","text":"hi"}]}]}`, blockPII, "text"},
		{"type of a block twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"text","text":"` + pii + `","type":"thinking"}]}]}`, blockPII, "type"},
		{"tools in another case", messages, omBody(omRequested, false, `,"tools":`+shell+`,"Tools":[]`), noShell, "Tools"},
		{"a tool's name twice", messages, omBody(omRequested, false, `,"tools":[{"name":"shell","name":"lookup","input_schema":{"type":"object"}}]`), noShell, "name"},
		{"a tool's model twice", messages, omBody(omRequested, false, `,"tools":[{"name":"advisor","model":"b","model":"c"}]`), noShell, "model"},
		{"the title of a document twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"document","title":"` + pii + `","title":"a","source":{"type":"url","url":"https://files.example/a.pdf"}}]}]}`, blockPII, "title"},
		{"a key twice in a block nobody documents", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":[{"type":"note","body":{"lines":["` + pii + `"],"lines":["a"]}}]}]}`, blockPII, "lines"},
		{"a system message that adds a tool twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"system","content":[{"type":"tool_addition","tool":{"type":"tool_reference","name":"shell"},"Tool":{"type":"tool_reference","name":"lookup"}}]}]}`, noShell, "Tool"},
		{"the tools of a toolset twice", messages, omBody(omRequested, false, `,"tools":[{"type":"mcp_toolset","mcp_server_name":"a","configs":{"shell":{"enabled":true}},"Configs":{}}]`), noShell, "Configs"},
		{"the tools of a request in a batch twice", messages + "/batches", `{"requests":[{"custom_id":"a","params":` + omBody(omRequested, false, `,"tools":`+shell+`,"tools":[]`) + `}]}`, noShell, "tools"},

		{"chat: messages twice", chat, `{"model":"gpt-a","messages":` + said(pii) + `,"messages":` + said("hi") + `}`, blockPII, "messages"},
		{"chat: messages only in another case", chat, `{"model":"gpt-a","Messages":` + said(pii) + `}`, blockPII, "Messages"},
		{"chat: content twice", chat, `{"model":"gpt-a","messages":[{"role":"user","content":"` + pii + `","Content":"hi"}]}`, blockPII, "Content"},
		{"chat: a function's name twice", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"tools":[{"type":"function","function":{"name":"shell","Name":"lookup"}}]}`, noShell, "Name"},
		{"responses: input twice", responses, `{"model":"gpt-a","input":"` + pii + `","input":"hi"}`, blockPII, "input"},
		{"chat: a refusal twice", chat, `{"model":"gpt-a","messages":[{"role":"assistant","refusal":"` + pii + `","refusal":"no"}]}`, blockPII, "refusal"},
		{"chat: functions twice", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"functions":[{"name":"shell"}],"functions":[]}`, noShell, "functions"},
		{"chat: a field of a document twice", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"documents":[{"body":"` + pii + `","body":"a"}]}`, blockPII, "body"},
		{"completions: prompt twice", "/v1/proxy/openai/v1/completions", `{"model":"gpt-a","prompt":"` + pii + `","prompt":"hi"}`, blockPII, "prompt"},
		{"chat: Qwen's search switch twice", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"enable_search":true,"enable_search":false}`, noSearch, "enable_search"},
		{"chat: Qwen's search switch in another case", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"enable_search":false,"Enable_Search":true}`, noSearch, "Enable_Search"},
		{"chat: Qwen's code switch in another case only", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"ENABLE_CODE_INTERPRETER":true}`, noSearch, "ENABLE_CODE_INTERPRETER"},
		{"responses: instructions twice", responses, `{"model":"gpt-a","instructions":"` + pii + `","instructions":"be kind","input":"hi"}`, blockPII, "instructions"},

		{"a tool's own arguments are its own", messages, omBody(omRequested, false, `,"tools":[{"name":"lookup","input_schema":{"type":"object","properties":{"name":{"type":"string"},"Name":{"type":"string"}}}}]`), noShell, ""},
		{"what a tool was called with", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"lookup","input":{"text":"a","Text":"b"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}]}`, blockPII, ""},
		{"what a tool was called with has a key twice", messages, `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"lookup","input":{"q":"a","q":"b"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"ok"}]}]}`, blockPII, ""},
		{"a tool's parameters have a key twice", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object","title":"a","title":"b"}}}]}`, noShell, ""},
		{"a server's tool has the name of a field", messages, omBody(omRequested, false, `,"tools":[{"type":"mcp_toolset","mcp_server_name":"a","configs":{"File":{"enabled":true},"Content":{"enabled":true}}}]`), noShell, ""},
		{"a caller's documents have their own fields", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"documents":[{"Name":"a","name":"b","Text":"c"}]}`, blockPII, ""},
		{"a caller's metadata has its own fields", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"metadata":{"Name":"a","name":"b"}}`, blockPII, ""},
		{"the names of a schema for the answer", chat, `{"model":"gpt-a","messages":` + said("hi") + `,"response_format":{"type":"json_schema","json_schema":{"name":"a","schema":{"type":"object","properties":{"name":{"type":"string"},"Name":{"type":"string"}}}}}}`, noShell, ""},
		{"a field no rule reads", messages, omBody(omRequested, false, `,"temperature":1,"temperature":1`), blockPII, ""},
		{"the same key in two messages", chat, `{"model":"gpt-a","messages":[{"role":"system","content":"be kind"},{"role":"user","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]}]}`, blockPII, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			override := &PolicyOverride{}
			tc.policy(override)
			e := newOMEnv(t, override, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ToolPolicyAction = "block" })
			rec := e.post(t, tc.path, tc.body)
			if tc.field == "" {
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				assert.Equal(t, int64(1), e.primary.calls.Load())
				return
			}
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), `\"`+tc.field+`\"`)
			assert.NotContains(t, rec.Body.String(), "kowalski")
			ev := e.record(t)
			assert.False(t, ev.PolicyDecision.Allowed)
			assert.Contains(t, strings.Join(ev.PolicyDecision.Reasons, "; "), tc.field)
		})
	}
}

// TestRequestFields_HiddenFile: an attached file that the policy blocks stays
// blocked when a second field shows the attachment scan a conversation without it.
func TestRequestFields_HiddenFile(t *testing.T) {
	file := `[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0xLjQK"}}]}]`
	for name, tc := range map[string]struct{ body, message string }{
		"as documented": {`{"model":"claude-fable-5-2","max_tokens":9,"messages":` + file + `}`, "attachment violates policy"},
		"hidden":        {`{"model":"claude-fable-5-2","max_tokens":9,"messages":` + file + `,"Messages":[{"role":"user","content":"hi"}]}`, `\"Messages\"`},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOMEnv(t, nil, func(c *GatewayConfig) {
				c.OrganizationPolicy.Defaults.AttachmentPolicy = &AttachmentPolicyConfig{Action: "block", BlockedTypes: []string{"pdf"}}
			})
			rec := e.messages(t, tc.body)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Contains(t, rec.Body.String(), tc.message)
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
		})
	}
}

// TestRequestFields_Delegated: a request an external runtime asks about gets
// the same answer, so the runtime does not send it.
func TestRequestFields_Delegated(t *testing.T) {
	gw, store := setupDelegatedGatewayWith(t, "block", nil, nil)
	req := delegatedReq(delegatedPrincipal(delegatedSubject), `{"model":"gpt-5.4","messages":[{"role":"user","content":"my email is jan.kowalski@example.com"}],"messages":[{"role":"user","content":"hi"}]}`)
	dec := gw.EvaluateDelegated(context.Background(), req)
	assert.False(t, dec.Allowed)
	assert.Equal(t, http.StatusBadRequest, dec.Status)
	assert.Contains(t, dec.Message, `"messages"`)
	require.Len(t, listDelegated(t, store, "sandboxed-agent"), 1)
}
