package gateway

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The operations a fallback entry may be sent are an exact list per API
// family (#778). Everything else stays on the entry that was asked: longer
// paths, other spellings of a listed path, other methods, and the operations
// whose answer depends on the model or on stored state.
func TestPortableOperation(t *testing.T) {
	cases := []struct {
		name, method, family, path string
		want                       fallbackOperation
	}{
		{"chat completions", http.MethodPost, "openai", "/v1/chat/completions", opChat},
		{"completions", http.MethodPost, "openai", "/v1/completions", opCompletions},
		{"responses", http.MethodPost, "openai", "/v1/responses", opResponses},
		{"messages", http.MethodPost, "anthropic", "/v1/messages", opMessages},

		{"embeddings", http.MethodPost, "openai", "/v1/embeddings", opPinned},
		{"moderation", http.MethodPost, "openai", "/v1/moderations", opPinned},
		{"image generation", http.MethodPost, "openai", "/v1/images/generations", opPinned},
		{"image edit", http.MethodPost, "openai", "/v1/images/edits", opPinned},
		{"speech", http.MethodPost, "openai", "/v1/audio/speech", opPinned},
		{"transcription", http.MethodPost, "openai", "/v1/audio/transcriptions", opPinned},
		{"rerank", http.MethodPost, "openai", "/v1/rerank", opPinned},
		{"batch", http.MethodPost, "openai", "/v1/batches", opPinned},
		{"file upload", http.MethodPost, "openai", "/v1/files", opPinned},
		{"conversation", http.MethodPost, "openai", "/v1/conversations", opPinned},
		{"token count of a message", http.MethodPost, "anthropic", "/v1/messages/count_tokens", opPinned},
		{"token count of a response", http.MethodPost, "openai", "/v1/responses/input_tokens", opPinned},
		{"message batch", http.MethodPost, "anthropic", "/v1/messages/batches", opPinned},
		{"compaction of a response", http.MethodPost, "openai", "/v1/responses/compact", opPinned},

		{"a stored response", http.MethodPost, "openai", "/v1/responses/resp_synthetic_1", opPinned},
		{"cancel of a stored response", http.MethodPost, "openai", "/v1/responses/resp_synthetic_1/cancel", opPinned},
		{"a stored chat completion", http.MethodPost, "openai", "/v1/chat/completions/chatcmpl-synthetic-1", opPinned},
		{"messages of a stored chat completion", http.MethodPost, "openai", "/v1/chat/completions/chatcmpl-synthetic-1/messages", opPinned},

		{"trailing slash", http.MethodPost, "openai", "/v1/chat/completions/", opPinned},
		{"prefix of another word", http.MethodPost, "openai", "/v1/chat/completionsx", opPinned},
		{"responses with a suffix", http.MethodPost, "openai", "/v1/responses-beta", opPinned},
		{"doubled slash", http.MethodPost, "openai", "//v1/chat/completions", opPinned},
		{"dot segment", http.MethodPost, "openai", "/v1/./chat/completions", opPinned},
		{"parent segment that a server would resolve", http.MethodPost, "openai", "/v1/embeddings/../chat/completions", opPinned},
		{"another letter case", http.MethodPost, "openai", "/V1/Chat/Completions", opPinned},
		{"a decoded question mark in the path", http.MethodPost, "openai", "/v1/chat/completions?x=1", opPinned},
		{"without the version", http.MethodPost, "openai", "/chat/completions", opPinned},
		{"another version", http.MethodPost, "openai", "/v2/chat/completions", opPinned},
		{"Ollama's own chat", http.MethodPost, "openai", "/api/chat", opPinned},
		{"Ollama's own embeddings", http.MethodPost, "openai", "/api/embed", opPinned},
		{"a deployment path", http.MethodPost, "openai", "/openai/deployments/d1/chat/completions", opPinned},
		{"empty", http.MethodPost, "openai", "", opPinned},
		{"root", http.MethodPost, "openai", "/", opPinned},

		{"GET", http.MethodGet, "openai", "/v1/chat/completions", opPinned},
		{"PUT", http.MethodPut, "openai", "/v1/responses", opPinned},
		{"DELETE", http.MethodDelete, "anthropic", "/v1/messages", opPinned},
		{"a method in another letter case", "post", "openai", "/v1/chat/completions", opPinned},

		{"chat completions on an Anthropic-format entry", http.MethodPost, "anthropic", "/v1/chat/completions", opPinned},
		{"messages on an OpenAI-format entry", http.MethodPost, "openai", "/v1/messages", opPinned},
		{"an unknown family", http.MethodPost, "gemini", "/v1/chat/completions", opPinned},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, portableOperation(c.method, c.family, c.path))
			if c.want == opPinned {
				assert.Equal(t, skipOperation, fallbackPortability(c.method, c.family, c.path, []byte(`{"model":"m","messages":[{"role":"user","content":"hi"}]}`)),
					"a pinned operation is refused whatever its body")
			}
		})
	}
}

// What a request names decides whether it carries everything it needs. The
// rule goes by fields and where they stand: a reference counts in every place
// a provider reads one, and nowhere else.
func TestFallbackPortability_RequestShapes(t *testing.T) {
	const (
		chat      = "/v1/chat/completions"
		complete  = "/v1/completions"
		responses = "/v1/responses"
		messages  = "/v1/messages"
	)
	cases := []struct {
		name, path, body string
		// want is the state that pins the request, "" when it may move.
		want heldState
	}{
		// Self-contained requests of each operation.
		{"chat", chat, `{"model":"m","messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"hi"}]}`, ""},
		{"chat stream", chat, `{"model":"m","stream":true,"stream_options":{"include_usage":true},"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"chat with an inline file", chat, `{"model":"m","messages":[{"role":"user","content":[{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","filename":"a.pdf"}}]}]}`, ""},
		{"chat with an image by URL", chat, `{"model":"m","messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}]}]}`, ""},
		{"chat that asks for audio", chat, `{"model":"m","modalities":["text","audio"],"audio":{"voice":"alloy","format":"wav"},"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"chat that asks to store the answer", chat, `{"model":"m","store":true,"metadata":{"file_id":"mine"},"messages":[{"role":"user","content":"hi"}]}`, ""},
		{"completions", complete, `{"model":"m","prompt":"Once upon a time","suffix":"the end"}`, ""},
		{"completions with a prompt that is an object", complete, `{"model":"m","prompt":{"id":"not a stored prompt here"}}`, ""},
		{"responses with text", responses, `{"model":"m","input":"hi","instructions":"Be brief.","store":false}`, ""},
		{"responses with messages", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"hi"}]}]}`, ""},
		{"responses with an inline file", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_file","filename":"a.pdf","file_data":"data:application/pdf;base64,JVBERi0="}]}]}`, ""},
		{"responses with a file by URL", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_file","file_url":"https://example.com/a.pdf"}]}]}`, ""},
		{"responses with an explicit null continuation", responses, `{"model":"m","previous_response_id":null,"conversation":null,"prompt":null,"input":"hi"}`, ""},
		{"responses with an empty continuation", responses, `{"model":"m","previous_response_id":"","input":"hi"}`, ""},
		{"responses that replays an answer with its id", responses, `{"model":"m","input":[{"role":"user","content":"hi"},{"type":"message","id":"msg_1","role":"assistant","status":"completed","content":[{"type":"output_text","text":"hello","annotations":[]}]},{"role":"user","content":"more"}]}`, ""},
		{"responses with a container that is yet to be made", responses, `{"model":"m","input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto"}}]}`, ""},
		{"messages", messages, `{"model":"m","max_tokens":64,"system":"Be brief.","messages":[{"role":"user","content":"hi"}]}`, ""},
		{"messages with an inline document", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}},{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}]}`, ""},
		{"responses with reasoning that carries its encrypted content", responses, `{"model":"m","store":false,"input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_synthetic_1","summary":[],"encrypted_content":"c2VhbGVk"},{"role":"user","content":"and then?"}]}`, ""},
		{"responses with reasoning that carries its text", responses, `{"model":"m","input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_synthetic_1","summary":[],"content":[{"type":"reasoning_text","text":"the user greets"}]},{"role":"user","content":"and then?"}]}`, ""},
		{"responses with a replayed answer that has an id", responses, `{"model":"m","input":[{"role":"user","content":"hi"},{"type":"message","id":"msg_synthetic_1","role":"assistant","content":[{"type":"output_text","text":"hello"}]},{"role":"user","content":"and then?"}]}`, ""},
		{"messages with a signed thinking block", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"hi"},{"role":"assistant","content":[{"type":"thinking","thinking":"hm","signature":"c2lnbmVk"},{"type":"text","text":"hello"}]},{"role":"user","content":"more"}]}`, ""},

		// What only looks like a reference.
		{"text that mentions the field names", chat, `{"model":"m","messages":[{"role":"user","content":"Send file_id file-abc123 and previous_response_id resp_1 to container cntr_9."}]}`, ""},
		{"text parts that mention the field names", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"{\"file_id\":\"file-abc123\",\"previous_response_id\":\"resp_1\"}"}]}]}`, ""},
		{"a tool with a parameter named file_id (chat)", chat, `{"model":"m","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"read_file","parameters":{"type":"object","properties":{"file_id":{"type":"string"},"container_id":{"type":"string"}},"required":["file_id"]}}}]}`, ""},
		{"a tool with a parameter named file_id (responses)", responses, `{"model":"m","input":"hi","tools":[{"type":"function","name":"read_file","parameters":{"type":"object","properties":{"file_id":{"type":"string"},"vector_store_ids":{"type":"array"}}}}]}`, ""},
		{"a tool with a parameter named file_id (messages)", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"tools":[{"name":"read_file","input_schema":{"type":"object","properties":{"file_id":{"type":"string"},"container":{"type":"string"}}},"input_examples":[{"file_id":"example-1","container":"example"}]}]}`, ""},
		{"a tool exchange (chat)", chat, `{"model":"m","messages":[{"role":"user","content":"read it"},{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{\"file_id\":\"file-abc123\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"{\"file_id\":\"file-abc123\",\"text\":\"done\"}"}]}`, ""},
		{"a tool exchange (responses)", responses, `{"model":"m","input":[{"role":"user","content":"read it"},{"type":"function_call","id":"fc_1","call_id":"call_1","name":"read_file","arguments":"{\"file_id\":\"file-abc123\"}"},{"type":"function_call_output","call_id":"call_1","output":"{\"file_id\":\"file-abc123\"}"}]}`, ""},
		{"a tool exchange (messages)", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"read it"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"read_file","input":{"file_id":"file-abc123","container":"cntr_9","previous_response_id":"resp_1"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"{\"file_id\":\"file-abc123\"}"}]}]}`, ""},
		{"a response schema with a property named file_id", chat, `{"model":"m","messages":[{"role":"user","content":"hi"}],"response_format":{"type":"json_schema","json_schema":{"name":"out","schema":{"type":"object","properties":{"file_id":{"type":"string"}}}}}}`, ""},
		{"a text format with a property named file_id", responses, `{"model":"m","input":"hi","text":{"format":{"type":"json_schema","name":"out","schema":{"type":"object","properties":{"file_ids":{"type":"array"}}}}}}`, ""},
		{"a tool with a parameter named skill_id, and its call", messages, `{"model":"m","max_tokens":64,"tools":[{"name":"run_skill","input_schema":{"type":"object","properties":{"skill_id":{"type":"string"}}}}],"messages":[{"role":"user","content":"run it"},{"role":"assistant","content":[{"type":"tool_use","id":"toolu_1","name":"run_skill","input":{"skill_id":"mine"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"done"}]}]}`, ""},
		{"caller metadata with these names", responses, `{"model":"m","input":"hi","metadata":{"file_id":"mine","previous_response_id":"mine","container":"mine"}}`, ""},
		{"a continuation field outside the Responses API", chat, `{"model":"m","previous_response_id":"resp_1","conversation":"conv_1","messages":[{"role":"user","content":"hi"}]}`, ""},
		{"a nested field named like a continuation", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"hi","conversation":"mine"}]}]}`, ""},

		// Responses: stored conversation, previous response, items, prompts.
		{"previous response", responses, `{"model":"m","previous_response_id":"resp_synthetic_1","input":"and then?"}`, heldPreviousResponse},
		{"previous response in another letter case", responses, `{"model":"m","Previous_Response_ID":"resp_synthetic_1","input":"and then?"}`, heldPreviousResponse},
		{"previous response named twice", responses, `{"model":"m","previous_response_id":"resp_synthetic_1","input":"and then?","previous_response_id":null}`, heldPreviousResponse},
		{"previous response of an unexpected kind", responses, `{"model":"m","previous_response_id":17,"input":"and then?"}`, heldPreviousResponse},
		{"conversation by id", responses, `{"model":"m","conversation":"conv_synthetic_1","input":"and then?"}`, heldConversation},
		{"conversation as an object", responses, `{"model":"m","conversation":{"id":"conv_synthetic_1"},"input":"and then?"}`, heldConversation},
		{"stored prompt", responses, `{"model":"m","prompt":{"id":"pmpt_synthetic_1","version":"2","variables":{"city":"Berlin"}}}`, heldPrompt},
		{"item reference", responses, `{"model":"m","input":[{"type":"item_reference","id":"msg_synthetic_1"},{"role":"user","content":"and then?"}]}`, heldItem},
		{"item reference without its type", responses, `{"model":"m","input":[{"id":"msg_synthetic_1"},{"role":"user","content":"and then?"}]}`, heldItem},
		{"reasoning that comes back by its id alone", responses, `{"model":"m","input":[{"role":"user","content":"hi"},{"type":"reasoning","id":"rs_synthetic_1","summary":[]},{"type":"message","id":"msg_synthetic_1","role":"assistant","content":[{"type":"output_text","text":"hello"}]},{"role":"user","content":"and then?"}]}`, heldItem},

		// An item of any type that comes back as its id and nothing else, and
		// the same item with what it carries.
		{"image by its id", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"Now make it look realistic"}]},{"type":"image_generation_call","id":"ig_synthetic_1"}],"tools":[{"type":"image_generation"}]}`, heldItem},
		{"image by its id with a null result", responses, `{"model":"m","input":[{"role":"user","content":"again"},{"type":"image_generation_call","id":"ig_synthetic_1","status":"completed","result":null}],"tools":[{"type":"image_generation"}]}`, heldItem},
		{"image with its result", responses, `{"model":"m","input":[{"role":"user","content":"again"},{"type":"image_generation_call","id":"ig_synthetic_1","status":"completed","result":"iVBORw0KGgo="}],"tools":[{"type":"image_generation"}]}`, ""},
		{"message by its id", responses, `{"model":"m","input":[{"type":"message","id":"msg_synthetic_1"},{"role":"user","content":"and then?"}]}`, heldItem},
		{"message by its id with empty content", responses, `{"model":"m","input":[{"type":"message","id":"msg_synthetic_1","status":"completed","content":[]},{"role":"user","content":"and then?"}]}`, heldItem},
		{"message with its content", responses, `{"model":"m","input":[{"type":"message","id":"msg_synthetic_1","status":"completed","role":"assistant","content":[{"type":"output_text","text":"hello"}]},{"role":"user","content":"and then?"}]}`, ""},
		{"web search call with its action", responses, `{"model":"m","input":[{"role":"user","content":"weather?"},{"type":"web_search_call","id":"ws_synthetic_1","status":"completed","action":{"type":"search","query":"weather in Berlin"}},{"role":"user","content":"and tomorrow?"}],"tools":[{"type":"web_search"}]}`, ""},
		{"function call with its output", responses, `{"model":"m","input":[{"role":"user","content":"look it up"},{"type":"function_call","id":"fc_synthetic_1","status":"completed","call_id":"call_1","name":"lookup","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":"done"}]}`, ""},

		// Uploaded files, wherever a provider reads one.
		{"file in a Responses message", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_text","text":"Summarize."},{"type":"input_file","file_id":"file-synthetic-1"}]}]}`, heldFile},
		{"image file in a Responses message", responses, `{"model":"m","input":[{"type":"message","role":"user","content":[{"type":"input_image","file_id":"file-synthetic-1","detail":"low"}]}]}`, heldFile},
		{"file in a tool result (responses)", responses, `{"model":"m","input":[{"type":"function_call","call_id":"call_1","name":"render","arguments":"{}"},{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_file","file_id":"file-synthetic-1"}]}]}`, heldFile},
		{"file cited by a replayed answer", responses, `{"model":"m","input":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"see the report","annotations":[{"type":"file_citation","file_id":"file-synthetic-1","index":3}]}]},{"role":"user","content":"more"}]}`, heldFile},
		{"file in a chat message", chat, `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"Summarize."},{"type":"file","file":{"file_id":"file-synthetic-1"}}]}]}`, heldFile},
		{"file in an Anthropic document", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":[{"type":"document","source":{"type":"file","file_id":"file_synthetic_1"}},{"type":"text","text":"Summarize."}]}]}`, heldFile},
		{"file in an Anthropic image", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"file","file_id":"file_synthetic_1"}}]}]}`, heldFile},
		{"file in an Anthropic tool result", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"document","source":{"type":"file","file_id":"file_synthetic_1"}}]}]}]}`, heldFile},
		{"file handed to a container", messages, `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":[{"type":"container_upload","file_id":"file_synthetic_1"}]}]}`, heldFile},
		{"files of a code interpreter", responses, `{"model":"m","input":"plot it","tools":[{"type":"code_interpreter","container":{"type":"auto","file_ids":["file-synthetic-1"]}}]}`, heldFile},
		{"file named twice, null last", responses, `{"model":"m","input":[{"role":"user","content":[{"type":"input_file","file_id":"file-synthetic-1","file_id":null}]}]}`, heldFile},
		{"vector store of a file search", responses, `{"model":"m","input":"find it","tools":[{"type":"file_search","vector_store_ids":["vs_synthetic_1"]}]}`, heldVectorStore},

		// Containers.
		{"container of a code interpreter", responses, `{"model":"m","input":"plot it","tools":[{"type":"code_interpreter","container":"cntr_synthetic_1"}]}`, heldContainer},
		{"container of a replayed tool call", responses, `{"model":"m","input":[{"type":"code_interpreter_call","id":"ci_1","container_id":"cntr_synthetic_1","code":"1+1","outputs":[]},{"role":"user","content":"more"}]}`, heldContainer},
		{"container of a message request", messages, `{"model":"m","max_tokens":64,"container":"container_synthetic_1","messages":[{"role":"user","content":"continue"}]}`, heldContainer},
		{"container of a message request as an object", messages, `{"model":"m","max_tokens":64,"container":{"id":"container_synthetic_1"},"messages":[{"role":"user","content":"continue"}]}`, heldContainer},

		// Skills that the provider keeps.
		{"skill of a message request", messages, `{"model":"m","max_tokens":64,"container":{"skills":[{"type":"custom","skill_id":"skill_synthetic_1","version":"latest"}]},"messages":[{"role":"user","content":"make the slides"}]}`, heldSkill},
		{"skill of a shell tool", responses, `{"model":"m","input":"make the slides","tools":[{"type":"shell","environment":{"type":"container_auto","skills":[{"type":"skill_reference","skill_id":"skill_synthetic_1"}]}}]}`, heldSkill},

		// A stored audio answer of a chat.
		{"audio answer by id", chat, `{"model":"m","messages":[{"role":"user","content":"hi"},{"role":"assistant","audio":{"id":"audio_synthetic_1"}},{"role":"user","content":"again"}]}`, heldPreviousResponse},
	}
	family := map[string]string{chat: "openai", complete: "openai", responses: "openai", messages: "anthropic"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := fallbackPortability(http.MethodPost, family[c.path], c.path, []byte(c.body))
			want := ""
			if c.want != "" {
				want = c.want.reason()
			}
			assert.Equal(t, want, got)
			// The reason is fixed text: nothing of the request is in it.
			for _, value := range []string{"synthetic", "file-", "resp_", "cntr_", "conv_"} {
				assert.NotContains(t, got, value)
			}
		})
	}
}

// A request that cannot be read is not passed on: portability is unknown.
func TestFallbackPortability_Unreadable(t *testing.T) {
	deep := strings.Repeat(`{"a":`, maxFieldDepth+1) + `1` + strings.Repeat(`}`, maxFieldDepth+1)
	atLimit := strings.Repeat(`{"a":`, maxFieldDepth-1) + `1` + strings.Repeat(`}`, maxFieldDepth-1)
	cases := []struct{ name, body, want string }{
		{"no JSON", `model=m`, skipUnreadable},
		{"empty", ``, skipUnreadable},
		{"a list", `[{"model":"m"}]`, skipUnreadable},
		{"a string", `"hi"`, skipUnreadable},
		{"cut off", `{"model":"m","messages":[`, skipUnreadable},
		{"two documents", `{"model":"m"}{"previous_response_id":"resp_1"}`, skipUnreadable},
		{"nested deeper than is read", `{"model":"m","messages":[],"x":` + deep + `}`, skipUnreadable},
		{"nested as deep as is read", atLimit, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, fallbackPortability(http.MethodPost, "openai", "/v1/chat/completions", []byte(c.body)))
		})
	}
}

// readFields keeps every member of an object, in order: a reference counts
// each time it is named.
func TestReadFields_KeepsRepeatedKeys(t *testing.T) {
	v, err := readFields([]byte(`{"a":1,"A":"x","a":null,"list":[{},[],"s",true]}`))
	require.NoError(t, err)
	require.Len(t, v.fields, 4)
	assert.Equal(t, []string{"a", "A", "a", "list"}, []string{v.fields[0].key, v.fields[1].key, v.fields[2].key, v.fields[3].key})
	assert.Equal(t, jsonScalar, v.field("a").kind, "the first of them")
	assert.Equal(t, "x", v.fields[1].value.string())
	assert.False(t, v.fields[2].value.names())
	list := v.field("LIST")
	require.Len(t, list.items, 4)
	assert.False(t, list.items[0].names(), "an empty object names nothing")
	assert.False(t, list.items[1].names(), "an empty list names nothing")
	assert.True(t, list.items[2].names())
	assert.True(t, list.items[3].names(), "a value of an unexpected kind counts")
	assert.Nil(t, v.field("missing"))
	assert.False(t, v.field("missing").field("deeper").names())
}
