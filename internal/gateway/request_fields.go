package gateway

import (
	"bytes"
	"encoding/json"
	"strings"
)

// keyRule says which keys of an object make it ambiguous.
type keyRule int

const (
	// noRule: nothing reads the keys here, or they are a tool's own.
	noRule keyRule = iota
	// onceRule: a key that is there twice. The keys are the caller's, or of a
	// kind of block Talon does not know, and every value is read.
	onceRule
	// blockRule: in addition a governed key in another spelling. These are the
	// messages, their blocks and the tools.
	blockRule
	// requestRule: a governed key that is there twice or in another spelling.
	// These are the fields of a request; most of them no rule reads.
	requestRule
)

// governedFields are the keys that rules read by their name, for the text and
// the files that are scanned and for the tools, each with the rule for what is
// below it. The keys that name a model are not among them: readOtherModels
// counts every occurrence.
var governedFields = map[string]keyRule{
	"system": blockRule, "messages": blockRule, "input": blockRule, "content": blockRule,
	"prediction": blockRule, "compaction": blockRule, "context_management": blockRule,
	"instructions": onceRule, "prompt": onceRule, "suffix": onceRule, "documents": onceRule,
	"type": noRule, "text": noRule, "signature": noRule, "encrypted_content": noRule,

	"source": blockRule, "media_type": noRule, "data": noRule,
	"image_url": blockRule, "url": noRule,
	"file": blockRule, "file_data": noRule, "filename": noRule,

	"tools": blockRule, "functions": blockRule, "function": blockRule, "custom": blockRule, "name": noRule,
	"tool": blockRule, "definition": blockRule, "reference": blockRule,
	"tool_choice": blockRule, "function_call": blockRule, "web_search_options": onceRule,
	"enable_search": noRule, "enable_code_interpreter": noRule,
	"mcp_servers": blockRule, "mcp_server_name": noRule, "tool_configuration": blockRule,
	"allowed_tools": blockRule, "tool_names": noRule, "configs": onceRule,
	"tool_calls": blockRule, "arguments": noRule, "output": blockRule,
}

// ambiguousField returns the first field of a request that Talon and the
// provider could read differently ("" = none): JSON leaves open which of two
// equal keys counts, and some servers ignore the case of a key. Such a request
// could show a rule something else than the provider gets. body is valid JSON.
func ambiguousField(body []byte) string {
	field, _ := ambiguousValue(json.NewDecoder(bytes.NewReader(body)), requestRule)
	return field
}

// ambiguousValue reads the next value of dec.
func ambiguousValue(dec *json.Decoder, rule keyRule) (field string, err error) {
	if rule == noRule {
		var skipped json.RawMessage
		return "", dec.Decode(&skipped)
	}
	start, err := dec.Token()
	if err != nil {
		return "", err
	}
	switch start {
	case json.Delim('['):
		for dec.More() && field == "" && err == nil {
			field, err = ambiguousValue(dec, rule)
		}
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() && field == "" && err == nil {
			field, err = ambiguousMember(dec, seen, rule)
		}
	default:
		return "", nil
	}
	if field == "" && err == nil {
		_, err = dec.Token() // the closing bracket
	}
	return field, err
}

// ambiguousMember reads the next key and value of an object; seen are the keys
// it had before.
func ambiguousMember(dec *json.Decoder, seen map[string]bool, rule keyRule) (field string, err error) {
	token, err := dec.Token()
	if err != nil {
		return "", err
	}
	key, _ := token.(string)
	name := ""
	if rule != onceRule {
		name = governedField(key)
	}
	if (name != "" && name != key) || (seen[key] && (name != "" || rule != requestRule)) {
		return key, nil
	}
	seen[key] = true
	return ambiguousValue(dec, ruleBelow(rule, key, name))
}

// ruleBelow returns the rule for the value of a key in an object under rule;
// name is the governed field the key is, if any.
func ruleBelow(rule keyRule, key, name string) keyRule {
	switch {
	case rule == requestRule && name == "":
		if key == "requests" || key == "params" || key == "session" {
			return requestRule // a batch, and a request inside another object
		}
		return noRule
	case callerData[key] && key != "prompt" && key != "documents":
		return noRule
	case name == "":
		return onceRule
	case rule == blockRule && name == "input":
		return noRule // what a tool was called with
	}
	return governedFields[name]
}

// governedField returns the documented spelling of a governed key, "" when key
// is none. It folds letters as encoding/json does to fill a struct.
func governedField(key string) string {
	if _, ok := governedFields[key]; ok {
		return key
	}
	for name := range governedFields {
		if strings.EqualFold(name, key) {
			return name
		}
	}
	return ""
}
