package render

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/dativo-io/talon/internal/classifier/entity"
)

// One pass in text order (#575): the output equals the replaced end-to-start
// algorithm for entities that do not overlap, in whatever order they come.
func TestRedactWithPlaceholders_OnePassSameOutput(t *testing.T) {
	text := "mail a@b.co and c@d.io, IBAN DE89370400440532013000."
	ents := []*entity.CanonicalEntity{
		{Type: "IBAN", Start: 29, End: 51},
		{Type: "EMAIL", Start: 5, End: 11},
		{Type: "EMAIL", Start: 16, End: 22},
	}
	assert.Equal(t, "mail [EMAIL] and [EMAIL], IBAN [IBAN].", RedactWithPlaceholders(text, ents, nil))
}
