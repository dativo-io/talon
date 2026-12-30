package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// A fallback entry is another endpoint and often another model. A request may
// move there only when it carries everything it needs (#778): a chat or text
// request of the entry's own API family that names nothing the entry that was
// asked holds. Embeddings never move: a vector of another model is of another
// space, and neither an equal name nor an equal length says the spaces are
// one. A request that continues a stored conversation or names an uploaded
// file can only be answered where that state is, whatever the model.

// portabilityFilter is the filter that skips a fallback entry for a request
// that stays on the entry that was asked.
const portabilityFilter = "portability"

// Why a request stays. The texts are fixed: they are signed with the record
// and name no path, identifier or other value of the request.
const (
	skipOperation  = "operation_not_portable: only chat completions, completions, responses and messages requests move to a fallback entry; embeddings and every other operation stay on the entry that was asked"
	skipUnreadable = "portability_unknown: the request cannot be read as one that carries everything it needs"
)

// heldState is state of the entry that was asked that a request depends on.
type heldState string

const (
	heldPreviousResponse heldState = "continues a previous response"
	heldConversation     heldState = "continues a stored conversation"
	heldItem             heldState = "refers to a stored item"
	heldFile             heldState = "refers to an uploaded file"
	heldContainer        heldState = "refers to a container"
	heldPrompt           heldState = "refers to a stored prompt"
	heldVectorStore      heldState = "refers to a vector store"
	heldSkill            heldState = "refers to a stored skill"
)

func (h heldState) reason() string {
	return "provider_state_referenced: the request " + string(h) + " that the entry that was asked holds"
}

// fallbackOperation is an operation whose request can carry everything it needs.
type fallbackOperation int

const (
	opPinned fallbackOperation = iota
	opChat
	opCompletions
	opResponses
	opMessages
)

// portableOperation returns the operation that method and path are, exactly:
// a longer path is a stored object or another operation (count_tokens, a
// response by its id), and any other spelling is one that the provider, not
// Talon, would resolve. path is the routed path: it has no query string, and
// it is what every entry is sent. family decides which paths count, so an
// entry of another name with that format is held to the same list.
func portableOperation(method, family, path string) fallbackOperation {
	if method != http.MethodPost {
		return opPinned
	}
	switch family {
	case "openai":
		switch path {
		case "/v1/chat/completions":
			return opChat
		case "/v1/completions":
			return opCompletions
		case "/v1/responses":
			return opResponses
		}
	case "anthropic":
		if path == "/v1/messages" {
			return opMessages
		}
	}
	return opPinned
}

// fallbackPortability returns why a request must stay on the entry that was
// asked, "" when it may be sent to another one of the same family.
func fallbackPortability(method, family, path string, body []byte) string {
	op := portableOperation(method, family, path)
	if op == opPinned {
		return skipOperation
	}
	req, err := readFields(body)
	if err != nil || req.kind != jsonObject {
		return skipUnreadable
	}
	w := stateWalk{op: op}
	w.request(req)
	if w.held != "" {
		return w.held.reason()
	}
	return ""
}

// stateWalk looks for what a request names that the entry holds. It goes by
// the fields of the two formats and where they stand, never by what a value
// looks like: text that mentions file_id is text, a tool's own parameter of
// that name is the caller's, and the ids that tie a tool call to its result
// are part of the request itself. So is content that a provider signed or
// encrypted (a thinking block, encrypted reasoning): it is no reference. What
// an entry does with one it cannot read is the provider's own: one drops it
// and answers, another refuses the request.
type stateWalk struct {
	op   fallbackOperation
	held heldState
}

func (w *stateWalk) hold(h heldState) {
	if w.held == "" {
		w.held = h
	}
}

// request reads the fields of the request itself.
func (w *stateWalk) request(req *fieldValue) {
	for _, f := range req.fields {
		key := strings.ToLower(f.key)
		switch {
		case w.op == opResponses && key == "previous_response_id":
			if f.value.names() {
				w.hold(heldPreviousResponse)
			}
		case w.op == opResponses && key == "conversation":
			if f.value.names() {
				w.hold(heldConversation)
			}
		case w.op == opResponses && key == "prompt":
			// A prompt template that the provider stores, by its id. What it
			// is filled with is the caller's.
			if f.value.field("id").names() {
				w.hold(heldPrompt)
			}
		case w.op == opResponses && key == "input":
			w.items(f.value)
		case w.op == opChat && key == "messages":
			w.messages(f.value)
		default:
			w.member("", key, f.value)
		}
	}
}

// items reads the input of a Responses request. An item with nothing but an
// id is a reference, with or without its type and whatever that type is: an
// image, a message or a tool call that comes back as its id is one that the
// provider keeps. So is reasoning that comes back by its id alone: the
// provider keeps what the model thought, unless the item carries it,
// encrypted or as text.
func (w *stateWalk) items(input *fieldValue) {
	for _, item := range input.items {
		if item.kind != jsonObject || !item.field("id").names() {
			continue
		}
		switch typ := item.field("type"); {
		case typ == nil && item.field("role") == nil, item.byIDAlone():
			w.hold(heldItem)
		case typ.string() == "reasoning" && !item.field("encrypted_content").names() && !item.field("content").names():
			w.hold(heldItem)
		}
	}
	w.value(input)
}

// byIDAlone reports whether an item carries nothing of its own: besides its
// id, its type and its status, every field is null or empty.
func (v *fieldValue) byIDAlone() bool {
	for _, f := range v.fields {
		switch strings.ToLower(f.key) {
		case "id", "type", "status":
		default:
			if f.value.names() {
				return false
			}
		}
	}
	return true
}

// messages reads the messages of a Chat Completions request. An assistant
// message can stand for an audio answer that the provider keeps, by its id.
func (w *stateWalk) messages(messages *fieldValue) {
	for _, m := range messages.items {
		if m.field("audio").field("id").names() {
			w.hold(heldPreviousResponse)
		}
	}
	w.value(messages)
}

// value reads a list, a message, a block or a tool.
func (w *stateWalk) value(v *fieldValue) {
	for _, e := range v.items {
		w.value(e)
	}
	typ := v.field("type").string()
	if typ == "item_reference" {
		w.hold(heldItem)
	}
	for _, f := range v.fields {
		w.member(typ, strings.ToLower(f.key), f.value)
	}
}

// heldByKey are the fields that name, by an id of the provider's, something
// that the provider keeps.
var heldByKey = map[string]heldState{
	"file_id":          heldFile,
	"file_ids":         heldFile,
	"container_id":     heldContainer,
	"vector_store_ids": heldVectorStore,
	"skill_id":         heldSkill,
}

// member reads one field of an object of the given type; key is in lower case.
func (w *stateWalk) member(typ, key string, v *fieldValue) {
	switch {
	case callerData[key], key == "input_examples", key == "configs":
		// A schema or data of the caller's own: a key in there is a name
		// they chose.
	case isToolContent(typ) && (key == "input" || key == "action"):
		// What a tool was called with.
	case key == "container":
		// A container by its id, alone or in an object. One that is yet to
		// be made holds nothing but the files it is given.
		if (v.kind != jsonObject && v.names()) || v.field("id").names() {
			w.hold(heldContainer)
		}
		w.value(v)
	default:
		if held, ok := heldByKey[key]; ok {
			if v.names() {
				w.hold(held)
			}
			return
		}
		w.value(v)
	}
}

// fieldValue is a JSON value with the members of an object in their order and
// each as often as it is there: which of two equal keys a provider goes by is
// not known, so a reference counts wherever it stands.
type fieldValue struct {
	kind   jsonKind
	text   string // of a string
	fields []fieldMember
	items  []*fieldValue
}

type fieldMember struct {
	key   string
	value *fieldValue
}

type jsonKind int

const (
	jsonNull jsonKind = iota
	jsonScalar
	jsonString
	jsonArray
	jsonObject
)

// field returns the first member of an object that is key in any letter case,
// nil when v is no object or has none.
func (v *fieldValue) field(key string) *fieldValue {
	if v == nil {
		return nil
	}
	for _, f := range v.fields {
		if strings.EqualFold(f.key, key) {
			return f.value
		}
	}
	return nil
}

// string returns the text of a string, "" for any other value.
func (v *fieldValue) string() string {
	if v == nil || v.kind != jsonString {
		return ""
	}
	return v.text
}

// names reports whether a value names something: null, an empty string, an
// empty list and an empty object do not. A value of an unexpected kind does,
// so that what cannot be read is not passed on.
func (v *fieldValue) names() bool {
	if v == nil {
		return false
	}
	switch v.kind {
	case jsonNull:
		return false
	case jsonString:
		return v.text != ""
	case jsonArray:
		return len(v.items) > 0
	case jsonObject:
		return len(v.fields) > 0
	}
	return true
}

// maxFieldDepth bounds how deep a request is read. The requests of both
// formats stay far below it; one that goes deeper is not read at all.
const maxFieldDepth = 64

var errFieldDepth = errors.New("request is nested too deep")

// readFields decodes a JSON document in one pass.
func readFields(body []byte) (*fieldValue, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	v, err := readValue(dec, 0)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data after the JSON document")
	}
	return v, nil
}

func readValue(dec *json.Decoder, depth int) (*fieldValue, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case nil:
		return &fieldValue{kind: jsonNull}, nil
	case string:
		return &fieldValue{kind: jsonString, text: t}, nil
	case json.Delim:
		if depth >= maxFieldDepth {
			return nil, errFieldDepth
		}
		v := &fieldValue{kind: jsonArray}
		if t == '{' {
			v.kind = jsonObject
		}
		for dec.More() {
			var m fieldMember
			if v.kind == jsonObject {
				key, err := dec.Token()
				if err != nil {
					return nil, err
				}
				m.key, _ = key.(string)
			}
			if m.value, err = readValue(dec, depth+1); err != nil {
				return nil, err
			}
			if v.kind == jsonObject {
				v.fields = append(v.fields, m)
			} else {
				v.items = append(v.items, m.value)
			}
		}
		_, err := dec.Token() // the closing bracket
		return v, err
	}
	return &fieldValue{kind: jsonScalar}, nil
}
