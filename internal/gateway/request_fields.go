package gateway

import (
	"bytes"
	"encoding/json"
	"strings"
)

// governedFields are the keys of a request that rules read: the text and files
// that are scanned, and the tools. True marks those whose value holds more of
// them. The keys that name a model are not among them: readOtherModels counts
// every occurrence.
var governedFields = map[string]bool{
	"system": true, "instructions": false, "prompt": false, "suffix": false,
	"messages": true, "input": true,
	"content": true, "type": false, "text": false,
	"tools": true, "function": true, "name": false,
	"tool_calls": true, "arguments": false, "output": true,
	"source": true, "media_type": false, "data": false,
	"image_url": true, "url": false,
	"file": true, "file_data": false, "filename": false,
}

// ambiguousField returns the first governed field of a request that Talon and
// the provider could read differently ("" = none): JSON leaves open which of
// two equal keys counts, and some servers ignore the case of a key. Such a
// request could show a rule something else than the provider gets. body is
// valid JSON.
func ambiguousField(body []byte) string {
	field, _ := ambiguousValue(json.NewDecoder(bytes.NewReader(body)), true)
	return field
}

// ambiguousValue reads the next value of dec. governed is false for an object
// whose keys are a tool's own.
func ambiguousValue(dec *json.Decoder, governed bool) (field string, err error) {
	start, err := dec.Token()
	if err != nil {
		return "", err
	}
	switch start {
	case json.Delim('['):
		for dec.More() && field == "" && err == nil {
			field, err = ambiguousValue(dec, true)
		}
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() && field == "" && err == nil {
			field, err = ambiguousMember(dec, seen, governed)
		}
	default:
		return "", nil
	}
	if field == "" && err == nil {
		_, err = dec.Token() // the closing bracket
	}
	return field, err
}

// ambiguousMember reads the next key and value of an object; seen are the
// governed keys it had before.
func ambiguousMember(dec *json.Decoder, seen map[string]bool, governed bool) (field string, err error) {
	token, err := dec.Token()
	if err != nil {
		return "", err
	}
	key, _ := token.(string)
	name := ""
	if governed {
		name = governedField(key)
	}
	if name != "" && (key != name || seen[name]) {
		return key, nil
	}
	seen[name] = true
	if governedFields[name] {
		// An object under "input" is what a tool was called with.
		return ambiguousValue(dec, name != "input")
	}
	var skipped json.RawMessage
	return "", dec.Decode(&skipped)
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
