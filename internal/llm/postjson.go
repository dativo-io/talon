package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// maxAnswerBytes bounds what a provider can make Talon read into memory.
const maxAnswerBytes = 16 << 20

// PostJSON sends in to url as JSON and decodes the answer into out. An answer
// with an error status becomes a StatusError with the provider's message.
func PostJSON(ctx context.Context, client *http.Client, providerType, url string, header http.Header, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("%s request: %w", providerType, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s request: %w", providerType, err)
	}
	req.Header = header.Clone()
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req) // #nosec G704 -- URL from the operator's configuration
	if err != nil {
		return fmt.Errorf("%s: %w", providerType, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerBytes+1))
	if err != nil {
		return fmt.Errorf("%s: reading the answer: %w", providerType, err)
	}
	if resp.StatusCode != http.StatusOK {
		return StatusError(providerType, resp.StatusCode, errorMessage(answer))
	}
	if len(answer) > maxAnswerBytes {
		return fmt.Errorf("%s: the answer is larger than %d bytes", providerType, maxAnswerBytes)
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("%s: decoding the answer: %w", providerType, err)
	}
	return nil
}

// errorMessage reads {"message": …} and {"error": {"message": …}}.
func errorMessage(answer []byte) string {
	var body struct {
		Message string `json:"message"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(answer, &body)
	switch {
	case body.Error.Message != "":
		return body.Error.Message
	case body.Message != "":
		return body.Message
	default:
		return "no error message"
	}
}
