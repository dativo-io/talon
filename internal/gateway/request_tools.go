package gateway

import (
	"encoding/json"
	"fmt"
	"slices"
)

// unnamedTool stands for a tool that shows neither a name nor a type. No rule
// can speak about it, so it does not pass where a tool rule applies.
const unnamedTool = "(unnamed tool)"

// toolWalk visits every tool that a request offers the model: those of the
// request, or of each request in a batch, those a conversation adds on the way,
// and the services that a field of their own switches on. Reading the names and
// taking tools out go the same way, so that a rule judges what is sent.
type toolWalk struct {
	openAI bool
	// offer gets one tool with everything it goes by, and reports whether it
	// stays in the request.
	offer func(names []string, tool map[string]interface{}) bool
	// withdrawn are the MCP servers whose tools were taken out.
	withdrawn []string
}

// readTools returns what the tools of a request go by, each name once, and adds
// the models they call to others.
func readTools(req map[string]interface{}, family string, others *otherModels) (names []string) {
	seen := make(map[string]bool)
	w := toolWalk{openAI: family == "openai", offer: func(goesBy []string, tool map[string]interface{}) bool {
		for _, name := range goesBy {
			if !seen[name] {
				seen[name] = true
				names = append(names, name)
			}
		}
		others.readTool(goesBy[0], tool)
		return true
	}}
	w.walk(req)
	return names
}

// FilterRequestBodyTools removes the tools from the JSON request body that go by
// a name not in keep. What refers to them goes with them: a tool_choice that
// names one is reset to the provider's auto format, "auto" (string) for OpenAI
// and {"type":"auto"} (object) for Anthropic.
func FilterRequestBodyTools(provider string, body []byte, keep []string) ([]byte, error) {
	req, err := decodeRequest(body)
	if err != nil {
		return nil, fmt.Errorf("parsing request body for tool filtering: %w", err)
	}
	keepSet := makeSet(keep)
	w := toolWalk{openAI: requestFamily(provider) == "openai", offer: func(names []string, _ map[string]interface{}) bool {
		return !slices.ContainsFunc(names, func(name string) bool { return !keepSet[name] })
	}}
	w.walk(req)
	return json.Marshal(req)
}

// switchedOn are the fields with which a request switches on a tool that the
// provider runs, and what a rule calls that tool. They are Alibaba's (Qwen) on
// the Chat Completions API; any value but false counts as on.
var switchedOn = map[string]string{
	"enable_search":           "web_search",
	"enable_code_interpreter": "code_interpreter",
}

// callerData are the keys whose value is a schema or data of the caller's own:
// "tools" in there is a name they chose, not an offer.
var callerData = map[string]bool{
	"arguments": true, "parameters": true, "input_schema": true, "output_schema": true,
	"schema": true, "json_schema": true, "response_format": true, "format": true,
	"properties": true, "$defs": true, "definitions": true,
	"metadata": true, "documents": true, "prompt": true,
}

// walk visits a part of a request and returns it without the tools that do not
// stay; stays is false when the part only offered one of them.
func (w *toolWalk) walk(v interface{}) (left interface{}, stays bool) {
	switch x := v.(type) {
	case []interface{}:
		kept := x[:0]
		for _, e := range x {
			if e, stays := w.walk(e); stays {
				kept = append(kept, e)
			}
		}
		return kept, true
	case map[string]interface{}:
		return x, w.object(x)
	}
	return v, true
}

// object visits a request, a message or a block in one.
func (w *toolWalk) object(x map[string]interface{}) (stays bool) {
	if typ, _ := x["type"].(string); isToolContent(typ) {
		return true // what a tool was called with or returned
	}
	content, _ := x["content"].([]interface{})
	had := len(content)
	for _, key := range sortedKeys(x) {
		tool, isObject := x[key].(map[string]interface{})
		switch {
		case x[key] == nil, callerData[key], key == "mcp_servers":
		case key == "tools", key == "functions":
			w.list(x, key)
		case key == "tool" && isObject:
			if !w.tool(tool) {
				return false
			}
		case key == "web_search_options":
			if !w.offer([]string{"web_search"}, nil) {
				delete(x, key)
			}
		case switchedOn[key] != "":
			w.switched(x, key)
		default:
			x[key], _ = w.walk(x[key])
		}
	}
	w.servers(x)
	w.choice(x, "tool_choice")
	if x["role"] == nil { // in a message it is a call of the past
		w.choice(x, "function_call")
	}
	// A message that only offered tools goes with them.
	content, _ = x["content"].([]interface{})
	return had == 0 || len(content) > 0
}

// switched judges the tool that a field of x switches on. When it does not
// stay, the field goes, and with enable_search its settings.
func (w *toolWalk) switched(x map[string]interface{}, key string) {
	if x[key] == false || w.offer([]string{switchedOn[key]}, nil) {
		return
	}
	delete(x, key)
	if key == "enable_search" {
		delete(x, "search_options")
	}
}

// list keeps the tools under a key of x that stay. When none does, a request
// must not have the field at all, nor a choice among them.
func (w *toolWalk) list(x map[string]interface{}, key string) {
	left, some := w.tools(x[key])
	switch {
	case some:
		x[key] = left
	case x["type"] != nil:
		x[key] = []interface{}{}
	default:
		delete(x, key)
		if key == "tools" {
			delete(x, "tool_choice")
		} else {
			delete(x, "function_call")
		}
	}
}

// tools returns the tools of v that stay, and whether there are some. v is a
// list, or an object with such lists: a change to the tools on the way.
func (w *toolWalk) tools(v interface{}) (left interface{}, some bool) {
	switch x := v.(type) {
	case []interface{}:
		kept := slices.DeleteFunc(x, func(t interface{}) bool { return !w.tool(t) })
		return kept, len(kept) > 0
	case map[string]interface{}:
		if x["type"] != nil || x["name"] != nil {
			break
		}
		for _, key := range sortedKeys(x) {
			if list, ok := x[key].([]interface{}); ok {
				x[key], _ = w.tools(list)
				some = true
			}
		}
		if some {
			return x, true
		}
	}
	return v, w.tool(v)
}

// tool reports whether a tool stays. An entry can hold it under a key of its own
// ({"definition": {...}}, {"reference": {...}}). The tools inside one, those of a
// namespace, are judged one by one; it goes when none of them is left.
func (w *toolWalk) tool(v interface{}) bool {
	t, _ := v.(map[string]interface{})
	names, held := w.names(v), false
	for _, key := range []string{"definition", "reference"} {
		if inner, ok := t[key].(map[string]interface{}); ok {
			if held = true; !w.tool(inner) {
				return false
			}
		}
	}
	if len(names) == 0 {
		if held {
			return true
		}
		names = []string{unnamedTool}
	}
	if !w.offer(names, t) {
		if server, _ := t["mcp_server_name"].(string); server != "" {
			w.withdrawn = append(w.withdrawn, server)
		}
		return false
	}
	if inside, ok := t["tools"].([]interface{}); ok && len(inside) > 0 {
		left, some := w.tools(inside)
		t["tools"] = left
		return some
	}
	return true
}

// names are what a tool goes by in the rules: every name it shows, and its type
// where that tells the provider what to run. Each of them must pass.
func (w *toolWalk) names(v interface{}) (names []string) {
	add := func(v interface{}) {
		if s, _ := v.(string); s != "" {
			names = append(names, s)
		}
	}
	add(v) // some servers take the name alone
	t, _ := v.(map[string]interface{})
	for _, key := range []string{"function", "custom"} {
		f, _ := t[key].(map[string]interface{})
		add(f["name"])
	}
	add(t["name"])
	switch t["type"] {
	case "function", "custom", "namespace", "tool", "tool_definition", "tool_reference":
	default:
		// Anthropic ties the type of a built-in tool to its name. OpenAI's
		// have a type only: a name beside it does not speak for it.
		if w.openAI || len(names) == 0 {
			add(t["type"])
		}
	}
	return append(names, mcpTools(t)...)
}

// mcpTools are the tools of an MCP server that a request shows, because it limits
// itself to them or sets them up. The provider knows the others, Talon does not.
func mcpTools(t map[string]interface{}) (names []string) {
	older, _ := t["tool_configuration"].(map[string]interface{})
	for _, v := range []interface{}{t["allowed_tools"], older["allowed_tools"]} {
		if filter, ok := v.(map[string]interface{}); ok {
			v = filter["tool_names"]
		}
		list, _ := v.([]interface{})
		for _, e := range list {
			if name, ok := e.(string); ok && name != "" {
				names = append(names, name)
			}
		}
	}
	configs, _ := t["configs"].(map[string]interface{})
	for _, name := range sortedKeys(configs) {
		config, _ := configs[name].(map[string]interface{})
		if enabled, set := config["enabled"].(bool); !set || enabled {
			names = append(names, name)
		}
	}
	return names
}

// servers keeps the MCP servers of a request whose tools stay. In the older form
// of the API a server brings its tools without a toolset among the tools.
func (w *toolWalk) servers(x map[string]interface{}) {
	if x["mcp_servers"] == nil {
		return
	}
	list, isList := x["mcp_servers"].([]interface{})
	if !isList {
		list = []interface{}{x["mcp_servers"]}
	}
	goesBy := "mcp_toolset"
	if w.openAI {
		goesBy = "mcp"
	}
	left := slices.DeleteFunc(list, func(v interface{}) bool {
		server, _ := v.(map[string]interface{})
		name, _ := server["name"].(string)
		return !w.offer(append([]string{goesBy}, mcpTools(server)...), nil) || slices.Contains(w.withdrawn, name)
	})
	if len(left) == 0 {
		delete(x, "mcp_servers")
	} else if isList {
		x["mcp_servers"] = left
	}
}

// choice takes back the choice of a tool that does not stay.
func (w *toolWalk) choice(x map[string]interface{}, key string) {
	c, ok := x[key].(map[string]interface{})
	if !ok {
		return
	}
	switch c["type"] {
	case "auto", "any", "none", "required":
	case "allowed_tools":
		among := c["tools"]
		if inner, ok := c["allowed_tools"].(map[string]interface{}); ok {
			among = inner["tools"]
		}
		if list, _ := among.([]interface{}); len(list) == 0 {
			x[key] = "none" // a choice among tools that are all gone
		}
	default:
		names := w.names(c)
		if len(names) == 0 || w.offer(names, nil) {
			return
		}
		x[key] = "auto"
		if !w.openAI {
			x[key] = map[string]interface{}{"type": "auto"}
		}
	}
}
