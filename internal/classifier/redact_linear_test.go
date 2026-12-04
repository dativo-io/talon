package classifier

import (
	"context"
	"math/rand"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/classifier/entity"
	"github.com/dativo-io/talon/internal/classifier/render"
)

// Redaction is one pass over the text (#575). Replacing span by span from
// the end copied the rest of the text on every span: a 1 MiB text with a
// match every 60 bytes took seconds and allocated 6.7 GB, on every response
// scan, tool argument and reasoning text redacted.

// redactFromTheEnd is the replaced algorithm, kept as the reference output.
func redactFromTheEnd(text string, merged []PIIEntity) string {
	result := []byte(text)
	for i := len(merged) - 1; i >= 0; i-- {
		m := merged[i]
		result = append(result[:m.Position], append([]byte("["+strings.ToUpper(m.Type)+"]"), result[m.Position+len(m.Value):]...)...)
	}
	return string(result)
}

// redactionText is n bytes with an e-mail address every 60 bytes, and the
// address spans, in order and non-overlapping.
func redactionText(n int) (string, []PIIEntity, []*entity.CanonicalEntity) {
	const unit = "Refund approved for jan.kowalski@example.com after review. "
	text := strings.Repeat(unit, n/len(unit)+1)[:n]
	var ents []PIIEntity
	var canon []*entity.CanonicalEntity
	for pos := 20; pos+24 <= len(text); pos += len(unit) {
		ents = append(ents, PIIEntity{Type: "email", Value: text[pos : pos+24], Position: pos})
		canon = append(canon, &entity.CanonicalEntity{Type: "EMAIL", Start: pos, End: pos + 24})
	}
	return text, ents, canon
}

func TestRedactEntities_SameOutputAsTheReplacedAlgorithm(t *testing.T) {
	r := rand.New(rand.NewSource(575))
	for round := 0; round < 200; round++ {
		var sb strings.Builder
		for sb.Len() < 400 {
			sb.WriteString([]string{"ab ", "żółć ", "IBAN ", "日本 ", "x"}[r.Intn(5)])
		}
		text := sb.String()
		var merged []PIIEntity
		for pos := r.Intn(10); pos < len(text)-8; pos += 9 + r.Intn(30) {
			end := pos + 1 + r.Intn(8)
			merged = append(merged, PIIEntity{Type: []string{"email", "iban"}[r.Intn(2)], Value: text[pos:end], Position: pos})
		}
		require.Equal(t, redactFromTheEnd(text, merged), RedactEntities(context.Background(), text, merged), "round %d", round)
	}
	assert.Equal(t, "Contact [EMAIL] now", RedactEntities(context.Background(), "Contact a@b.co now", []PIIEntity{{Type: "email", Value: "a@b.co", Position: 8}}))
	assert.Equal(t, "nothing", RedactEntities(context.Background(), "nothing", nil))
}

func TestRedaction_AllocationIsLinearInTheText(t *testing.T) {
	text, ents, canon := redactionText(1 << 20)
	for name, redact := range map[string]func(){
		"RedactEntities":         func() { _ = RedactEntities(context.Background(), text, ents) },
		"RedactWithPlaceholders": func() { _ = render.RedactWithPlaceholders(text, canon, nil) },
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		redact()
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		assert.Less(t, allocated, uint64(64<<20), "%s of 1 MiB with %d matches allocated %d bytes (the replaced algorithm: 6.7 GB)", name, len(ents), allocated)
	}
}

func BenchmarkRedactEntities(b *testing.B) {
	text, ents, _ := redactionText(1 << 20)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = RedactEntities(context.Background(), text, ents)
	}
}
