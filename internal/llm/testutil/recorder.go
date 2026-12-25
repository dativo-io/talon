package testutil

import (
	"io"
	"net/http"
	"strings"

	"github.com/dativo-io/talon/internal/llm"
)

// ChatAnswer is a chat completion in OpenAI's format: "hello", 5 tokens in and
// 2 out.
const ChatAnswer = `{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`

// Recorder answers every request itself and keeps the last one. It connects to
// nothing, so a client can be tested with its real address.
type Recorder struct {
	Status int // 200 when zero
	Answer string

	Request *http.Request
	Body    string
}

// Client returns an HTTP client for WithHTTPClient.
func (r *Recorder) Client() *http.Client { return &http.Client{Transport: r} }

// RoundTrip implements http.RoundTripper.
func (r *Recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	r.Request, r.Body = req, string(body)
	status := r.Status
	if status == 0 {
		status = http.StatusOK
	}
	return &http.Response{
		StatusCode: status, Status: http.StatusText(status), Request: req,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(r.Answer)),
	}, nil
}

// Prompt is a short request for model.
func Prompt(model string) *llm.Request {
	return &llm.Request{Model: model, Messages: []llm.Message{{Role: "user", Content: "hi"}}, MaxTokens: 50, Temperature: 0.7}
}
