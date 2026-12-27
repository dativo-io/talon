package llm

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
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
		return StatusError(providerType, resp.StatusCode, ErrorMessage(answer))
	}
	if len(answer) > maxAnswerBytes {
		return fmt.Errorf("%s: the answer is larger than %d bytes", providerType, maxAnswerBytes)
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("%s: decoding the answer: %w", providerType, err)
	}
	return nil
}

// ErrorMessage returns the text of a provider's error answer. It reads
// {"message": …}, {"error": {"message": …}} and Mistral's {"detail": …}, which
// is a text or, for a request that does not validate, a list.
func ErrorMessage(answer []byte) string {
	var body struct {
		Message string `json:"message"`
		Error   struct {
			Message string `json:"message"`
		} `json:"error"`
		Detail json.RawMessage `json:"detail"`
	}
	_ = json.Unmarshal(answer, &body)
	return cmp.Or(body.Error.Message, body.Message, detailMessage(body.Detail), "no error message")
}

// detailMessage takes only the place and the text of each entry of a list: the
// others repeat the request.
func detailMessage(detail json.RawMessage) string {
	var text string
	if json.Unmarshal(detail, &text) == nil {
		return text
	}
	var list []struct {
		Loc []any  `json:"loc"`
		Msg string `json:"msg"`
	}
	_ = json.Unmarshal(detail, &list)
	var texts []string
	for _, entry := range list {
		if entry.Msg == "" {
			continue
		}
		var place []string
		for _, part := range entry.Loc {
			place = append(place, fmt.Sprint(part))
		}
		texts = append(texts, strings.TrimPrefix(strings.Join(place, ".")+": "+entry.Msg, ": "))
	}
	return strings.Join(texts, "; ")
}
