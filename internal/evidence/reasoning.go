package evidence

import (
	"context"
	"unicode/utf8"

	"github.com/dativo-io/talon/internal/classifier"
)

const (
	// maxReasoningBytes bounds a client's reasoning text in a record and in
	// the session row. It is the bound an approver's decision reason already
	// has (action.validateDecideRequest): both are free text a client
	// supplies for the signed record.
	maxReasoningBytes  = 1024
	reasoningTruncated = " [truncated]"
)

// RecordableReasoning turns the reasoning text a client supplied
// (X-Talon-Reasoning, or _talon_reasoning on the native API) into what a
// record or the session row may hold. Evidence is never deleted, so the raw
// text must not enter it: personal data the scanner detects is redacted by
// SanitizeForEvidence (a text that cannot be scanned is withheld with its
// fixed marker), and the result is cut to maxReasoningBytes on a rune
// boundary. Talon only records this text; a request is never refused
// because of it.
func RecordableReasoning(ctx context.Context, scanner classifier.Facade, text string) string {
	if text == "" {
		return ""
	}
	if scanner == nil {
		// SanitizeForEvidence passes text through without a scanner; an
		// unscanned reasoning text is withheld instead.
		return contentWithheldUnscanned
	}
	out := SanitizeForEvidence(ctx, text, scanner)
	if len(out) <= maxReasoningBytes {
		return out
	}
	cut := maxReasoningBytes - len(reasoningTruncated)
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + reasoningTruncated
}
