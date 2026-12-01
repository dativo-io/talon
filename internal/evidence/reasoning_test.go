package evidence

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"

	"github.com/dativo-io/talon/internal/classifier"
)

type redactFailingScanner struct{ classifier.Facade }

// countingScanner counts the texts it was asked to redact.
type countingScanner struct {
	classifier.Facade
	calls int
}

func (c *countingScanner) RedactText(ctx context.Context, text string) (string, error) {
	c.calls++
	return c.Facade.RedactText(ctx, text)
}

func (redactFailingScanner) RedactText(context.Context, string) (string, error) {
	return "", errors.New("scanner unavailable")
}

func TestRecordableReasoning(t *testing.T) {
	ctx := context.Background()
	scanner := classifier.MustNewScanner()

	t.Run("empty stays empty", func(t *testing.T) {
		assert.Equal(t, "", RecordableReasoning(ctx, scanner, ""))
	})
	t.Run("clean text is unchanged", func(t *testing.T) {
		assert.Equal(t, "batch-summarization", RecordableReasoning(ctx, scanner, "batch-summarization"))
	})
	t.Run("personal data is redacted", func(t *testing.T) {
		got := RecordableReasoning(ctx, scanner, "Refund approved for jan.kowalski@example.com")
		assert.Equal(t, "Refund approved for [EMAIL]", got)
	})
	t.Run("a long text is cut to the bound on a rune boundary", func(t *testing.T) {
		got := RecordableReasoning(ctx, scanner, strings.Repeat("ż", 4096))
		assert.LessOrEqual(t, len(got), maxReasoningBytes)
		assert.True(t, utf8.ValidString(got))
		assert.True(t, strings.HasSuffix(got, reasoningTruncated))
	})
	t.Run("a text at the bound is kept whole", func(t *testing.T) {
		text := strings.Repeat("a", maxReasoningBytes)
		assert.Equal(t, text, RecordableReasoning(ctx, scanner, text))
	})
	t.Run("redaction runs before the cut", func(t *testing.T) {
		// 1029 raw bytes: a raw cut would keep part of the address.
		prefix := strings.Repeat("a ", 500)
		got := RecordableReasoning(ctx, scanner, prefix+"jan.kowalski@example.com tail")
		assert.Equal(t, prefix+"[EMAIL] tail", got)
	})
	t.Run("scanner failure withholds the text", func(t *testing.T) {
		got := RecordableReasoning(ctx, redactFailingScanner{scanner}, "Refund approved for jan.kowalski@example.com")
		assert.Equal(t, contentWithheldUnscanned, got)
	})
	t.Run("a text at the scan bound is scanned, redacted and cut", func(t *testing.T) {
		text := "Refund approved for jan.kowalski@example.com " + strings.Repeat("a", maxScannedReasoningBytes-45)
		cs := &countingScanner{Facade: scanner}
		got := RecordableReasoning(ctx, cs, text)
		assert.Equal(t, 1, cs.calls)
		assert.True(t, strings.HasPrefix(got, "Refund approved for [EMAIL] "))
		assert.True(t, strings.HasSuffix(got, reasoningTruncated))
	})
	t.Run("a text over the scan bound is withheld without a scan", func(t *testing.T) {
		text := "Refund approved for jan.kowalski@example.com " + strings.Repeat("a", maxScannedReasoningBytes)
		cs := &countingScanner{Facade: scanner}
		assert.Equal(t, reasoningTooLongToScan, RecordableReasoning(ctx, cs, text))
		assert.Equal(t, 0, cs.calls, "nothing is scanned")
	})
	t.Run("no scanner withholds the text", func(t *testing.T) {
		assert.Equal(t, contentWithheldUnscanned, RecordableReasoning(ctx, nil, "Refund approved for jan.kowalski@example.com"))
	})
}
