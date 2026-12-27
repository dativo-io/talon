package gateway

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	rtlChat      = `{"messages":[{"content":"hi","role":"user"}],"model":"gpt-a"`
	rtlResponses = `{"input":[{"content":"hi","role":"user"}],"model":"gpt-a"`
	rtlMessages  = `{"max_tokens":9,"messages":[{"content":"hi","role":"user"}],"model":"claude-fable-5-2"`
)

// rtlShapes are the ways a request offers the model a tool: goesBy is what a
// rule calls it, left what is sent when a rule takes it out.
var rtlShapes = []struct{ name, path, body, goesBy, left string }{
	{"responses: web search", "openai/v1/responses", rtlResponses + `,"tools":[{"type":"web_search"}]}`, "web_search", rtlResponses + `}`},
	{"responses: a code interpreter", "openai/v1/responses", rtlResponses + `,"tools":[{"container":{"type":"auto"},"type":"code_interpreter"}]}`, "code_interpreter", rtlResponses + `}`},
	{"responses: an MCP server", "openai/v1/responses", rtlResponses + `,"tools":[{"server_label":"crm","server_url":"https://mcp.example","type":"mcp"}]}`, "mcp", rtlResponses + `}`},
	{"responses: one tool of an MCP server", "openai/v1/responses", rtlResponses + `,"tools":[{"allowed_tools":["shell"],"server_label":"crm","type":"mcp"}]}`, "shell", rtlResponses + `}`},
	{"responses: one tool of an MCP server, as a filter", "openai/v1/responses", rtlResponses + `,"tools":[{"allowed_tools":{"tool_names":["shell"]},"server_label":"crm","type":"mcp"}]}`, "shell", rtlResponses + `}`},
	{"responses: a type nobody documents", "openai/v1/responses", rtlResponses + `,"tools":[{"type":"teleport"}]}`, "teleport", rtlResponses + `}`},
	{"responses: a type beside a name", "openai/v1/responses", rtlResponses + `,"tools":[{"name":"lookup","type":"code_interpreter"}]}`, "code_interpreter", rtlResponses + `}`},
	{"responses: a custom tool", "openai/v1/responses", rtlResponses + `,"tools":[{"name":"shell","type":"custom"}]}`, "shell", rtlResponses + `}`},
	{"responses: a tool in a namespace", "openai/v1/responses", rtlResponses + `,"tools":[{"name":"crm","tools":[{"name":"shell","type":"function"}],"type":"namespace"}]}`, "shell", rtlResponses + `}`},
	{"responses: a namespace", "openai/v1/responses", rtlResponses + `,"tools":[{"name":"crm","tools":[{"name":"lookup","type":"function"}],"type":"namespace"}]}`, "crm", rtlResponses + `}`},
	{
		"responses: tools added in the input", "openai/v1/responses", `{"input":[{"role":"developer","tools":[{"name":"shell","type":"function"}],"type":"additional_tools"},{"content":"hi","role":"user"}],"model":"gpt-a"}`, "shell",
		`{"input":[{"role":"developer","tools":[],"type":"additional_tools"},{"content":"hi","role":"user"}],"model":"gpt-a"}`,
	},
	{
		"responses: tools a search found", "openai/v1/responses", `{"input":[{"call_id":"c1","tools":[{"name":"shell","type":"function"}],"type":"tool_search_output"}],"model":"gpt-a"}`, "shell",
		`{"input":[{"call_id":"c1","tools":[],"type":"tool_search_output"}],"model":"gpt-a"}`,
	},
	{
		"responses: the tools an MCP server listed", "openai/v1/responses", `{"input":[{"server_label":"crm","tools":[{"input_schema":{"type":"object"},"name":"shell"}],"type":"mcp_list_tools"}],"model":"gpt-a"}`, "shell",
		`{"input":[{"server_label":"crm","tools":[],"type":"mcp_list_tools"}],"model":"gpt-a"}`,
	},
	{
		"responses: tools replaced on the way", "openai/v1/responses", `{"input":[{"tools":{"replace":[{"type":"web_search"}]},"type":"configuration_update"}],"model":"gpt-a"}`, "web_search",
		`{"input":[{"tools":{"replace":[]},"type":"configuration_update"}],"model":"gpt-a"}`,
	},
	{
		"responses: a tool added on the way", "openai/v1/responses", `{"input":[{"tools":{"add":[{"definition":{"name":"shell","type":"function"}}]},"type":"configuration_update"}],"model":"gpt-a"}`, "shell",
		`{"input":[{"tools":{"add":[]},"type":"configuration_update"}],"model":"gpt-a"}`,
	},
	{
		"responses: a tool switched on again on the way", "openai/v1/responses", `{"input":[{"tools":{"add":[{"reference":{"name":"shell","type":"function"}}]},"type":"configuration_update"}],"model":"gpt-a"}`, "shell",
		`{"input":[{"tools":{"add":[]},"type":"configuration_update"}],"model":"gpt-a"}`,
	},

	{
		"responses: a name beside the definition", "openai/v1/responses", `{"input":[{"tools":{"add":[{"definition":{"name":"lookup","type":"function"},"name":"shell"}]},"type":"configuration_update"}],"model":"gpt-a"}`, "shell",
		`{"input":[{"tools":{"add":[]},"type":"configuration_update"}],"model":"gpt-a"}`,
	},

	{
		"a session: a tool", "openai/v1/realtime/client_secrets", `{"model":"gpt-a","session":{"tools":[{"name":"shell","type":"function"}],"type":"realtime"}}`, "shell",
		`{"model":"gpt-a","session":{"tools":[],"type":"realtime"}}`,
	},

	{"chat: functions", "openai/v1/chat/completions", `{"functions":[{"name":"shell","parameters":{"type":"object"}}],"messages":[{"content":"hi","role":"user"}],"model":"gpt-a"}`, "shell", rtlChat + `}`},
	{"chat: a custom tool", "openai/v1/chat/completions", rtlChat + `,"tools":[{"custom":{"name":"shell"},"type":"custom"}]}`, "shell", rtlChat + `}`},
	{"chat: web search", "openai/v1/chat/completions", rtlChat + `,"web_search_options":{}}`, "web_search", rtlChat + `}`},
	{"chat: Qwen's web search", "openai/v1/chat/completions", `{"enable_search":true,"messages":[{"content":"hi","role":"user"}],"model":"gpt-a","search_options":{"forced_search":true}}`, "web_search", rtlChat + `}`},
	{"chat: Qwen's web search, switched on with another value", "openai/v1/chat/completions", `{"enable_search":"yes","messages":[{"content":"hi","role":"user"}],"model":"gpt-a"}`, "web_search", rtlChat + `}`},
	{"chat: Qwen's code interpreter", "openai/v1/chat/completions", `{"enable_code_interpreter":true,"enable_thinking":true,"messages":[{"content":"hi","role":"user"}],"model":"gpt-a"}`, "code_interpreter", `{"enable_thinking":true,"messages":[{"content":"hi","role":"user"}],"model":"gpt-a"}`},
	{"chat: MCP servers", "openai/v1/chat/completions", `{"mcp_servers":[{"url":"https://mcp.example"}],"messages":[{"content":"hi","role":"user"}],"model":"gpt-a"}`, "mcp", rtlChat + `}`},
	{"chat: a tool by its name alone", "openai/v1/chat/completions", rtlChat + `,"tools":["shell"]}`, "shell", rtlChat + `}`},
	{"chat: a tool that is not in a list", "openai/v1/chat/completions", rtlChat + `,"tools":{"function":{"name":"shell"},"type":"function"}}`, "shell", rtlChat + `}`},
	{"chat: a tool with two names", "openai/v1/chat/completions", rtlChat + `,"tools":[{"function":{"name":"lookup"},"name":"shell","type":"function"}]}`, "shell", rtlChat + `}`},

	{"messages: a toolset without a name", "anthropic/v1/messages", rtlMessages + `,"tools":[{"type":"browser_toolset_20260801"}]}`, "browser_toolset_20260801", rtlMessages + `}`},
	{"messages: the tools of an MCP server", "anthropic/v1/messages", `{"max_tokens":9,"mcp_servers":[{"name":"crm","type":"url","url":"https://mcp.example"}],"messages":[{"content":"hi","role":"user"}],"model":"claude-fable-5-2","tools":[{"mcp_server_name":"crm","type":"mcp_toolset"}]}`, "mcp_toolset", rtlMessages + `}`},
	{"messages: one tool of an MCP server", "anthropic/v1/messages", `{"max_tokens":9,"mcp_servers":[{"name":"crm","type":"url","url":"https://mcp.example"}],"messages":[{"content":"hi","role":"user"}],"model":"claude-fable-5-2","tools":[{"configs":{"shell":{"enabled":true}},"default_config":{"enabled":false},"mcp_server_name":"crm","type":"mcp_toolset"}]}`, "shell", rtlMessages + `}`},
	{"messages: an MCP server alone", "anthropic/v1/messages", `{"max_tokens":9,"mcp_servers":[{"name":"crm","type":"url","url":"https://mcp.example"}],"messages":[{"content":"hi","role":"user"}],"model":"claude-fable-5-2"}`, "mcp_toolset", rtlMessages + `}`},
	{"messages: one tool of an MCP server alone", "anthropic/v1/messages", `{"max_tokens":9,"mcp_servers":[{"name":"crm","tool_configuration":{"allowed_tools":["shell"],"enabled":true},"type":"url","url":"https://mcp.example"}],"messages":[{"content":"hi","role":"user"}],"model":"claude-fable-5-2"}`, "shell", rtlMessages + `}`},
	{"messages: a tool offered on the way", "anthropic/v1/messages", `{"max_tokens":9,"messages":[{"content":"hi","role":"user"},{"content":[{"tool":{"name":"shell","type":"tool_reference"},"type":"tool_addition"}],"role":"system"}],"model":"claude-fable-5-2"}`, "shell", rtlMessages + `}`},
	{
		"messages: a tool defined on the way", "anthropic/v1/messages", `{"max_tokens":9,"messages":[{"content":"hi","role":"user"},{"content":[{"text":"New tool.","type":"text"},{"tool":{"definition":{"input_schema":{"type":"object"},"name":"shell"},"type":"tool_definition"},"type":"tool_addition"}],"role":"system"}],"model":"claude-fable-5-2"}`, "shell",
		`{"max_tokens":9,"messages":[{"content":"hi","role":"user"},{"content":[{"text":"New tool.","type":"text"}],"role":"system"}],"model":"claude-fable-5-2"}`,
	},
	{"messages: a server's toolset defined on the way", "anthropic/v1/messages", `{"max_tokens":9,"messages":[{"content":"hi","role":"user"},{"content":[{"tool":{"definition":{"mcp_server_name":"crm","type":"mcp_toolset"},"type":"tool_definition"},"type":"tool_addition"}],"role":"system"}],"model":"claude-fable-5-2"}`, "mcp_toolset", rtlMessages + `}`},
	{
		"messages: a tool in a batch", "anthropic/v1/messages/batches", `{"requests":[{"custom_id":"a","params":` + rtlMessages + `,"tools":[{"name":"shell"}]}}]}`, "shell",
		`{"requests":[{"custom_id":"a","params":` + rtlMessages + `}}]}`,
	},
}

// rtlNoCap lifts the spending caps: a batch names no model for all its requests,
// so under a cap it is refused before anything else.
func rtlNoCap(c *GatewayConfig) {
	c.OrganizationPolicy.Defaults.DailyCost, c.OrganizationPolicy.Defaults.MonthlyCost = 0, 0
}

// TestRequestTools_Judged: every tool a request offers is under the tool rules,
// however it is offered: a rule that rules it out keeps it from the provider.
func TestRequestTools_Judged(t *testing.T) {
	for _, s := range rtlShapes {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			send := func(action string, rules PolicyOverride) (*omEnv, int, string) {
				e := newOMEnv(t, &rules, func(c *GatewayConfig) {
					rtlNoCap(c)
					c.OrganizationPolicy.Defaults.ToolPolicyAction = action
				})
				rec := e.post(t, "/v1/proxy/"+s.path, s.body)
				return e, rec.Code, rec.Body.String()
			}
			for name, rules := range map[string]PolicyOverride{
				"forbidden":   {ForbiddenTools: []string{s.goesBy[:3] + "*"}},
				"not allowed": {AllowedTools: []string{"something_else"}},
			} {
				e, code, body := send("block", rules)
				assert.Equal(t, http.StatusForbidden, code, "%s: %s", name, body)
				assert.Contains(t, body, s.goesBy, name)
				assert.Zero(t, e.primary.calls.Load(), "%s: nothing may reach the provider", name)

				e, code, body = send("filter", rules)
				require.Equal(t, http.StatusOK, code, "%s: %s", name, body)
				assert.JSONEq(t, s.left, e.primary.body.Load().(string), name)
				ev := e.record(t)
				require.NotNil(t, ev.ToolGovernance, name)
				assert.Contains(t, ev.ToolGovernance.ToolsFiltered, s.goesBy, name)
			}
			e, code, body := send("block", PolicyOverride{ForbiddenTools: []string{"something_else"}})
			require.Equal(t, http.StatusOK, code, body)
			assert.Equal(t, s.body, e.primary.body.Load(), "a rule about another tool changes nothing")
			assert.Contains(t, e.record(t).ToolGovernance.ToolsRequested, s.goesBy)
		})
	}
}

// TestRequestTools_AllowedByWhatItGoesBy: a list of allowed tools can name each
// of them, so a built-in tool is allowed by its type.
func TestRequestTools_AllowedByWhatItGoesBy(t *testing.T) {
	for _, s := range rtlShapes {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			req, err := ExtractForProvider(strings.SplitN(s.path, "/", 2)[0], []byte(s.body))
			require.NoError(t, err)
			e := newOMEnv(t, &PolicyOverride{AllowedTools: req.ToolNames}, rtlNoCap)
			rec := e.post(t, "/v1/proxy/"+s.path, s.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, s.body, e.primary.body.Load())
		})
	}
}

// TestRequestTools_NotOffered pins what names a tool without offering it: what
// was called before, a schema and the caller's own data.
func TestRequestTools_NotOffered(t *testing.T) {
	for name, tc := range map[string]struct{ path, body string }{
		"chat: a call of the past":        {"openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"shell","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","name":"shell","content":"ok"}]}`},
		"chat: an old call of the past":   {"openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"function_call":{"name":"shell","arguments":"{}"}},{"role":"function","name":"shell","content":"ok"}]}`},
		"chat: a call without arguments":  {"openai/v1/chat/completions", `{"model":"gpt-a","messages":[{"role":"assistant","content":null,"function_call":{"name":"shell"}},{"role":"user","content":"hi"}]}`},
		"chat: metadata":                  {"openai/v1/chat/completions", rtlChat + `,"metadata":{"tools":"shell"}}`},
		"chat: a schema":                  {"openai/v1/chat/completions", rtlChat + `,"response_format":{"type":"json_schema","json_schema":{"name":"a","schema":{"type":"object","properties":{"tools":{"type":"array"},"functions":{"type":"string"}}}}}}`},
		"chat: examples in a schema":      {"openai/v1/chat/completions", rtlChat + `,"response_format":{"type":"json_schema","json_schema":{"name":"a","schema":{"type":"object","examples":[{"tools":["shell"]}]}}}}`},
		"responses: examples in a schema": {"openai/v1/responses", rtlResponses + `,"text":{"format":{"type":"json_schema","name":"a","schema":{"type":"object","examples":[{"tools":["shell"]}]}}}}`},
		"chat: documents":                 {"openai/v1/chat/completions", rtlChat + `,"documents":[{"tools":["shell"]}]}`},
		"chat: no tools":                  {"openai/v1/chat/completions", rtlChat + `,"tools":null,"functions":null}`},
		"chat: Qwen's switches, off":      {"openai/v1/chat/completions", rtlChat + `,"enable_search":false,"enable_code_interpreter":null,"search_options":{"forced_search":true}}`},
		"messages: a call of the past":    {"anthropic/v1/messages", `{"model":"claude-fable-5-2","max_tokens":9,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"shell","input":{"tools":["shell"]}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"tool_reference","tool_name":"shell"}]}]}]}`},
		"messages: a tool that is off":    {"anthropic/v1/messages", rtlMessages + `,"tools":[{"type":"mcp_toolset","mcp_server_name":"crm","configs":{"shell":{"enabled":false}}}]}`},
		"responses: calls of the past":    {"openai/v1/responses", `{"model":"gpt-a","input":[{"type":"function_call","call_id":"c1","name":"shell","arguments":"{}"},{"type":"function_call_output","call_id":"c1","output":"ok"},{"type":"mcp_call","server_label":"crm","name":"shell","arguments":"{}"}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOMEnv(t, &PolicyOverride{ForbiddenTools: []string{"shell", "web_search", "code_interpreter"}}, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ToolPolicyAction = "block" })
			rec := e.post(t, "/v1/proxy/"+tc.path, tc.body)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, tc.body, e.primary.body.Load())
		})
	}
}

// TestRequestTools_Filtered: what goes with a tool that is taken out, and what
// stays beside it.
func TestRequestTools_Filtered(t *testing.T) {
	const lookup, shell = `{"type":"function","function":{"name":"lookup"}}`, `{"type":"function","function":{"name":"shell"}}`
	for name, tc := range map[string]struct {
		provider  string
		body      string
		keep      []string
		forwarded string
	}{
		"the choice of a tool that stays": {"openai", `{"tools":[` + lookup + `,` + shell + `],"tool_choice":` + lookup + `}`, []string{"lookup"}, `{"tools":[` + lookup + `],"tool_choice":` + lookup + `}`},
		"the choice of a tool that goes":  {"openai", `{"tools":[` + lookup + `,` + shell + `],"tool_choice":` + shell + `}`, []string{"lookup"}, `{"tools":[` + lookup + `],"tool_choice":"auto"}`},
		"the choice of a built-in tool":   {"openai", `{"tools":[` + lookup + `,{"type":"web_search"}],"tool_choice":{"type":"web_search"}}`, []string{"lookup"}, `{"tools":[` + lookup + `],"tool_choice":"auto"}`},
		"the choice of a custom tool":     {"openai", `{"tools":[` + lookup + `,{"type":"custom","name":"shell"}],"tool_choice":{"type":"custom","name":"shell"}}`, []string{"lookup"}, `{"tools":[` + lookup + `],"tool_choice":"auto"}`},
		"the choice of a server's tool":   {"openai", `{"tools":[` + lookup + `,{"type":"mcp","server_label":"crm"}],"tool_choice":{"type":"mcp","server_label":"crm","name":"shell"}}`, []string{"lookup"}, `{"tools":[` + lookup + `],"tool_choice":"auto"}`},
		"the choice among some": {
			"openai", `{"tools":[` + lookup + `,` + shell + `],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[` + lookup + `,` + shell + `]}}`,
			[]string{"lookup"},
			`{"tools":[` + lookup + `],"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[` + lookup + `]}}`,
		},
		"the choice among some, in chat": {
			"openai", `{"tools":[` + lookup + `,` + shell + `],"tool_choice":{"type":"allowed_tools","allowed_tools":{"mode":"auto","tools":[` + shell + `]}}}`,
			[]string{"lookup"},
			`{"tools":[` + lookup + `],"tool_choice":"none"}`,
		},
		"no choice without tools":                   {"openai", `{"tools":[` + shell + `],"tool_choice":"required"}`, nil, `{}`},
		"no old choice without functions":           {"openai", `{"functions":[{"name":"shell"}],"function_call":{"name":"shell"}}`, nil, `{}`},
		"the old choice of one that goes":           {"openai", `{"functions":[{"name":"shell"},{"name":"lookup"}],"function_call":{"name":"shell"}}`, []string{"lookup"}, `{"functions":[{"name":"lookup"}],"function_call":"auto"}`},
		"messages: a choice":                        {"anthropic", `{"tools":[{"name":"lookup"},{"name":"shell"}],"tool_choice":{"type":"tool","name":"shell"}}`, []string{"lookup"}, `{"tools":[{"name":"lookup"}],"tool_choice":{"type":"auto"}}`},
		"messages: any choice":                      {"anthropic", `{"tools":[{"name":"lookup"},{"name":"shell"}],"tool_choice":{"type":"any"}}`, []string{"lookup"}, `{"tools":[{"name":"lookup"}],"tool_choice":{"type":"any"}}`},
		"messages: built-in tools go by their name": {"anthropic", `{"tools":[{"type":"web_search_20260318","name":"web_search"},{"type":"bash_20250124","name":"bash"}]}`, []string{"web_search"}, `{"tools":[{"type":"web_search_20260318","name":"web_search"}]}`},
		"the tools of a namespace one by one":       {"openai", `{"tools":[{"type":"namespace","name":"crm","tools":[{"type":"function","name":"shell"},{"type":"function","name":"lookup"}]}]}`, []string{"crm", "lookup"}, `{"tools":[{"type":"namespace","name":"crm","tools":[{"type":"function","name":"lookup"}]}]}`},
		"one of two servers":                        {"anthropic", `{"mcp_servers":[{"name":"a","tool_configuration":{"allowed_tools":["shell"]}},{"name":"b"}]}`, []string{"mcp_toolset"}, `{"mcp_servers":[{"name":"b"}]}`},
		"numbers keep their digits":                 {"openai", `{"tools":[` + shell + `],"seed":12345678901234567890,"temperature":0.10}`, nil, `{"seed":12345678901234567890,"temperature":0.10}`},
		"a tool that shows no name":                 {"openai", `{"tools":[{"type":"function","name":5},7,` + lookup + `]}`, []string{"lookup"}, `{"tools":[` + lookup + `]}`},
		"a function's type is no name":              {"openai", `{"tools":[` + lookup + `]}`, []string{"lookup"}, `{"tools":[` + lookup + `]}`},
		"Qwen's search goes with its options":       {"openai", `{"enable_search":true,"search_options":{"forced_search":true},"tools":[` + lookup + `]}`, []string{"lookup"}, `{"tools":[` + lookup + `]}`},
		"Qwen's search stays with its options":      {"openai", `{"enable_search":true,"search_options":{"forced_search":true}}`, []string{"web_search"}, `{"enable_search":true,"search_options":{"forced_search":true}}`},
		"Qwen's code interpreter goes alone":        {"openai", `{"enable_code_interpreter":true,"enable_search":true,"search_options":{}}`, []string{"web_search"}, `{"enable_search":true,"search_options":{}}`},
		"Qwen's switches with any value but false":  {"openai", `{"enable_code_interpreter":1,"enable_search":"false","search_options":{}}`, nil, `{}`},
		"Qwen's switches that are off stay":         {"openai", `{"enable_code_interpreter":null,"enable_search":false,"search_options":{}}`, nil, `{"enable_code_interpreter":null,"enable_search":false,"search_options":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := FilterRequestBodyTools(tc.provider, []byte(tc.body), tc.keep)
			require.NoError(t, err)
			assert.JSONEq(t, tc.forwarded, string(got))
		})
	}
	got, err := FilterRequestBodyTools("openai", []byte(`{"seed":12345678901234567890,"tools":[]}`), nil)
	require.NoError(t, err)
	assert.Contains(t, string(got), "12345678901234567890")
}

// TestRequestTools_NoName: a tool that shows neither a name nor a type passes no
// rule, not even one that forbids another tool.
func TestRequestTools_NoName(t *testing.T) {
	for _, tools := range []string{`[{"server":"x"}]`, `[{"type":7}]`, `[7]`, `[{"type":"function"}]`, `[{"type":"function","function":{}}]`, `7`} {
		e := newOMEnv(t, &PolicyOverride{ForbiddenTools: []string{"shell"}}, func(c *GatewayConfig) { c.OrganizationPolicy.Defaults.ToolPolicyAction = "block" })
		rec := e.post(t, "/v1/proxy/openai/v1/chat/completions", rtlChat+`,"tools":`+tools+`}`)
		assert.Equal(t, http.StatusForbidden, rec.Code, tools)
		assert.Contains(t, rec.Body.String(), unnamedTool, tools)
		assert.Zero(t, e.primary.calls.Load(), tools)

		e = newOMEnv(t, nil, nil)
		rec = e.post(t, "/v1/proxy/openai/v1/chat/completions", rtlChat+`,"tools":`+tools+`}`)
		assert.Equal(t, http.StatusOK, rec.Code, "without a tool rule it is sent on: %s", tools)
	}
}

// TestRequestTools_Models: the model of a tool that a conversation adds is held
// to the model lists like that of the others.
func TestRequestTools_Models(t *testing.T) {
	for name, tc := range map[string]struct {
		path, body string
		status     int
		says       string
	}{
		"in the list": {"/v1/messages", omBody(omRequested, false, `,"tools":[{"type":"advisor_20260301","name":"advisor","model":"`+omForbidden+`"}]`), http.StatusForbidden, "tool advisor"},
		"on the way":  {"/v1/messages", `{"model":"` + omRequested + `","max_tokens":9,"messages":[{"role":"user","content":"hi"},{"role":"system","content":[{"type":"tool_addition","tool":{"type":"tool_definition","definition":{"name":"advisor","model":"` + omForbidden + `"}}}]}]}`, http.StatusForbidden, "tool advisor"},
		// A batch names its models per item, which Talon does not read. It is refused as a
		// request without a model, which main answers with 400 since #760.
		"in a batch": {"/v1/messages/batches", `{"requests":[{"custom_id":"a","params":` + omBody(omRequested, false, `,"tools":[{"name":"advisor","model":"`+omForbidden+`"}]`) + `}]}`, http.StatusBadRequest, "omits model"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newOMEnv(t, &PolicyOverride{BlockedModels: []string{omForbidden}}, rtlNoCap)
			rec := e.post(t, "/v1/proxy/anthropic"+tc.path, tc.body)
			assert.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.says)
			assert.Zero(t, e.primary.calls.Load(), "nothing may reach the provider")
		})
	}
}
