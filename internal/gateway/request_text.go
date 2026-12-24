package gateway

import (
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/dativo-io/talon/internal/classifier"
)

// The text of a request is read by exception: every string a provider gets in
// the prompt is text, unless it is known to be something else. A kind of block
// Talon does not know is so scanned like the others, not passed on unseen.
// Reading and redacting go the same way through a request, so what is found is
// also what is replaced.

// promptField is a field of a request that holds text for the model.
type promptField struct {
	name string
	kind textKind
	// beside marks a field that only accompanies others; see ofFormat.
	beside bool
}

// promptFields are these fields by API family, in the order they are read.
var promptFields = map[string][]promptField{
	// system is Ollama's, prompt and suffix belong to completions, and prompt
	// to the prompt templates of the Responses API as well. documents is what
	// some servers take beside the messages.
	"openai": {
		{name: "system", kind: callerText},
		{name: "instructions", kind: callerText},
		{name: "prompt", kind: callerText},
		{name: "suffix", kind: callerText},
		{name: "messages", kind: partText},
		{name: "input", kind: partText},
		{name: "prediction", kind: otherText, beside: true},
		{name: "documents", kind: callerText, beside: true},
	},
	"anthropic": {
		{name: "system", kind: partText},
		{name: "messages", kind: partText},
		{name: "compaction", kind: otherText, beside: true},
		{name: "context_management", kind: otherText, beside: true},
	},
}

// ofFormat reports whether a request has one of the fields that hold the text
// of its format. One that has none is of another shape and is read whole.
func ofFormat(req map[string]interface{}, fields []promptField) bool {
	return slices.ContainsFunc(fields, func(f promptField) bool {
		_, ok := req[f.name]
		return ok && !f.beside
	})
}

// textKind is what the strings below a point of a request are.
type textKind int

const (
	// partText is the text of a message. It may be split into parts, and each
	// continues the one before it.
	partText textKind = iota
	// otherText stands beside it: the title of a document, say.
	otherText
	// callerText is in fields that the caller names, so that a name says
	// nothing about the value: every string counts.
	callerText
)

// textVisitor gets the strings of a request one after the other.
type textVisitor struct {
	// text gets one string of the prompt and returns what to put in its place.
	text func(s string, kind textKind) (string, error)
	// aside gets what is scanned for the record only, and stays as it is.
	aside func(v interface{})
	// next is called behind each message.
	next func()
}

// errMessages: the messages of a request are no list of messages. Neither text
// nor files are where the rules look for them, so it is not sent.
var errMessages = errors.New("messages is not a list of objects")

// walkRequest hands the text of a decoded request to the visitor and puts what
// it returns in its place. It leaves a request of another shape alone.
func walkRequest(req map[string]interface{}, fields []promptField, to textVisitor) error {
	if !ofFormat(req, fields) {
		return nil
	}
	for _, f := range fields {
		value, ok := req[f.name]
		if !ok {
			continue
		}
		messages, isList := value.([]interface{})
		if f.name == "messages" && value != nil && (!isList || slices.ContainsFunc(messages, isNoObject)) {
			return errMessages
		}
		isList = isList && (f.name == "messages" || f.name == "input")
		if !isList {
			messages = []interface{}{value}
		}
		for i := range messages {
			var err error
			if messages[i], err = walkText(messages[i], f.kind, to); err != nil {
				return err
			}
			to.next()
		}
		if !isList {
			req[f.name] = messages[0]
		}
	}
	return nil
}

// tokenFields are the fields in which a client may send text as token numbers:
// input (embeddings), prompt (completions) and context (Ollama's generate).
var tokenFields = []string{"input", "prompt", "context"}

// tokenField names the first of them that holds token numbers, or "". No scan
// can read these, so a rule that blocks or redacts personal data cannot hold
// for the request.
func tokenField(req map[string]interface{}) string {
	for _, name := range tokenFields {
		if list, isList := req[name].([]interface{}); isList && slices.ContainsFunc(list, isTokens) {
			return name
		}
	}
	return ""
}

// isTokens reports whether v is a token number or a list with one.
func isTokens(v interface{}) bool {
	if list, isList := v.([]interface{}); isList {
		return slices.ContainsFunc(list, isNumber)
	}
	return isNumber(v)
}

func isNumber(v interface{}) bool {
	_, ok := v.(json.Number) // decodeRequest keeps numbers as they were sent
	return ok
}

func isNoObject(v interface{}) bool {
	_, isObject := v.(map[string]interface{})
	return v != nil && !isObject
}

func walkText(v interface{}, kind textKind, to textVisitor) (_ interface{}, err error) {
	switch x := v.(type) {
	case string:
		return to.text(x, kind)
	case []interface{}:
		for i := range x {
			if x[i], err = walkText(x[i], kind, to); err != nil {
				return nil, err
			}
		}
	case map[string]interface{}:
		typ, _ := x["type"].(string)
		if kind != callerText && isToolContent(typ) {
			to.aside(x)
			return x, nil
		}
		for _, key := range sortedKeys(x) {
			below := kind
			if kind != callerText {
				if isAside(x, typ, key) {
					to.aside(x[key])
					continue
				}
				if !isText(typ, key) {
					continue
				}
				if !continues(typ, key) {
					below = otherText
				}
			}
			if x[key], err = walkText(x[key], below, to); err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

// continues reports whether a value belongs to the text of the message itself:
// the content of a message, and the text of its text parts.
func continues(typ, key string) bool {
	switch typ {
	case "", "message":
		return key == "content"
	case "text", "input_text", "output_text":
		return key == "text"
	}
	return false
}

// notText are the keys of a message or a block whose value is no text: what it
// is, file contents (the attachment scan reads those) and tool definitions.
var notText = map[string]bool{
	"type": true, "role": true, "status": true, "phase": true, "model": true, "detail": true,
	"cache_control": true, "output_config": true, "logprobs": true, "fingerprint": true,
	"media_type": true, "mime_type": true, "format": true, "file_data": true, "b64_json": true,
	"image": true, "images": true, "audio": true, "input_audio": true, "video": true,
	"id": true, "url": true, "tool": true, "tools": true,
}

func isText(typ, key string) bool {
	switch {
	case notText[key], strings.HasSuffix(key, "_id"), strings.HasSuffix(key, "_url"),
		strings.HasSuffix(key, "signature"), strings.HasPrefix(key, "encrypted_"):
		return false
	case key == "data":
		return typ != "base64" && typ != "redacted_thinking" && typ != "reasoning.encrypted"
	case key == "result":
		return typ != "image_generation_call"
	}
	return true
}

// isToolContent reports whether a block or an item of this type is what a tool
// was called with or returned. It is scanned for the record only (#212).
func isToolContent(typ string) bool {
	switch typ {
	case "mcp_approval_request", "program", "program_output":
		return true
	}
	return strings.HasSuffix(typ, "tool_use") || strings.HasSuffix(typ, "tool_result") ||
		strings.HasSuffix(typ, "_call") || strings.HasSuffix(typ, "_call_output")
}

// isAside reports whether a value is scanned for the record only: the calls in
// a message, and what the provider wrote and signed or encrypted. It refuses a
// changed copy of that, so there would be nothing to redact.
func isAside(block map[string]interface{}, typ, key string) bool {
	var seal string
	switch {
	case key == "tool_calls", key == "function_call":
		return true
	case key == "thinking" && typ == "thinking", key == "content" && typ == "compaction", key == "text" && typ == "reasoning.text":
		seal, _ = block["signature"].(string)
	case key == "summary" && typ == "reasoning":
		seal, _ = block["encrypted_content"].(string)
	}
	return seal != ""
}

// requestReader collects the text of a request.
type requestReader struct {
	prompt strings.Builder
	aside  strings.Builder
	// beside is the text beside the parts of the current message, and last the
	// part before.
	beside strings.Builder
	last   string
	glued  []gluedPart
}

func (r *requestReader) visitor() textVisitor {
	return textVisitor{text: r.text, aside: r.toolText, next: r.next}
}

// text adds one string. The parts of a message are read as one text, so that a
// value split between two of them is found.
func (r *requestReader) text(s string, kind textKind) (string, error) {
	switch {
	case s == "":
	case kind != partText:
		writeLine(&r.beside, s)
	default:
		before, _ := utf8.DecodeLastRuneInString(r.last)
		first, _ := utf8.DecodeRuneInString(s)
		if at := r.prompt.Len(); inWord(before) && inWord(first) {
			if n := len(r.glued); n == 0 || r.glued[n-1].to != at {
				r.glued = append(r.glued, gluedPart{from: at - len(r.last), to: at})
			}
			r.glued = append(r.glued, gluedPart{from: at, to: at + len(s)})
		}
		r.prompt.WriteString(s)
		r.last = s
	}
	return s, nil
}

// next ends a message: what stands beside its text follows, line by line.
func (r *requestReader) next() {
	if r.last != "" {
		r.prompt.WriteString("\n")
	}
	r.prompt.WriteString(r.beside.String())
	r.beside.Reset()
	r.last = ""
}

// toolText adds what is scanned for the record only. Arguments are read as the
// JSON they are, because their keys help to tell what a value is.
func (r *requestReader) toolText(v interface{}) {
	switch x := v.(type) {
	case string:
		writeLine(&r.aside, x)
	case []interface{}:
		for _, e := range x {
			r.toolText(e)
		}
	case map[string]interface{}:
		typ, _ := x["type"].(string)
		for _, key := range sortedKeys(x) {
			switch {
			case x[key] == nil, key == "name":
			case key == "input", key == "arguments":
				raw, isString := x[key].(string)
				if !isString {
					encoded, _ := json.Marshal(x[key]) // it was decoded from JSON
					raw = string(encoded)
				}
				writeLine(&r.aside, fragmentText([]byte(raw)))
			case isText(typ, key):
				r.toolText(x[key])
			}
		}
	}
}

// writeLine appends a non-empty s as one line.
func writeLine(sb *strings.Builder, s string) {
	if s != "" {
		sb.WriteString(s)
		sb.WriteString("\n")
	}
}

func inWord(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

// gluedPart is a text part that meets the one before or behind it in the middle
// of a word. A value at that end would not be found, because it is only found
// where a word begins and ends, so the part is scanned once more by itself.
type gluedPart struct {
	from, to int // its place in the text
	again    int // its place in the scanned text
}

// partBreak stands between texts that are scanned one by one. No recognizer
// matches across it, as some do across a line break.
const partBreak = ";"

// promptText returns the text of the prompt, and what to scan for it: the same,
// with the glued parts behind it.
func (r *requestReader) promptText() (text, scan string, glued []gluedPart) {
	read := r.prompt.String()
	text = strings.TrimSpace(read)
	if len(r.glued) == 0 {
		return text, text, nil
	}
	trimmed := len(read) - len(strings.TrimLeftFunc(read, unicode.IsSpace))
	var sb strings.Builder
	sb.WriteString(text)
	for _, p := range r.glued {
		sb.WriteString(partBreak)
		p = gluedPart{from: max(p.from-trimmed, 0), to: min(p.to-trimmed, len(text)), again: sb.Len()}
		sb.WriteString(text[p.from:p.to])
		glued = append(glued, p)
	}
	return text, sb.String(), glued
}

// inText moves what was found in a glued part to its place in the text, where
// it is the same as what was found there before.
func (e *ExtractedRequest) inText(found []classifier.PIIEntity) []classifier.PIIEntity {
	if len(e.glued) == 0 {
		return found
	}
	found = slices.Clone(found)
	for i := range found {
		f := &found[i]
		n := sort.Search(len(e.glued), func(n int) bool { return e.glued[n].again > f.Position })
		if n == 0 {
			continue
		}
		p := e.glued[n-1]
		from := min(p.from+f.Position-p.again, p.to)
		f.Position, f.Value = from, e.Text[from:min(from+len(f.Value), p.to)]
	}
	return found
}
