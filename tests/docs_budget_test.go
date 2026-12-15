package tests

// Word budgets for documentation (docs/contributor/documentation.md, "Word
// budgets"). Pages a reader goes through in order have a hard page budget;
// reference entries get an advisory entry budget (reported, not failed);
// formal specifications and contracts, CHANGELOG and archives are exempt.
//
// Prose words are counted the same way everywhere: fenced code blocks, HTML
// comments, HTML tags and link targets are excluded; headings, lists, table
// cells and inline code count. Code is reported separately by
// docsProseWords, never folded into the budget.

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// docsPageBudgets are hard budgets (prose words per page).
var docsPageBudgets = map[string]int{
	"README.md":          1000,
	"docs/README.md":     1200,
	"docs/QUICKSTART.md": 1500,
	"docs/guides/add-talon-to-existing-app.md": 3500,
	"LIMITATIONS.md":                                     5000,
	"docs/contributor/documentation.md":                  1500,
	"docs/contributor/documentation-acceptance.md":       1500,
	"docs/contributor/onboarding-acceptance-protocol.md": 1500,
}

// docsIntegrationPages are reader-facing integration guides: 2,500 prose
// words each, not counting the one compatibility table under "## Supported
// versions and execution paths".
var docsIntegrationPages = []string{
	"docs/integration/openshell.md",
	"docs/guides/openclaw-integration.md",
	"docs/guides/codex-cli-integration.md",
	"docs/guides/claude-code-integration.md",
	"docs/guides/copaw-integration.md",
}

const (
	docsIntegrationBudget  = 2500
	docsReferencePageLimit = 4000 // each docs/reference/configuration*.md page
	docsEntryBudget        = 150  // one LIMITATIONS entry (### section)
	docsEntryLeadBudget    = 40   // its opening sentence
	docsConfigKeyBudget    = 120  // explanatory prose of one configuration table row
)

var (
	docsFenceRe   = regexp.MustCompile("(?ms)^(```|~~~)[^\n]*\n.*?^(```|~~~)[ \t]*$")
	docsCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)
	docsLinkRe    = regexp.MustCompile(`\]\([^)]*\)`)
	docsTagRe     = regexp.MustCompile(`<[^>]+>`)
	docsMarkupRe  = regexp.MustCompile("[|*_#>`]")
	docsWordRe    = regexp.MustCompile(`[A-Za-z0-9]`)
)

// docsProseWords counts the prose words of Markdown text.
func docsProseWords(md string) int {
	t := docsFenceRe.ReplaceAllString(md, "")
	t = docsCommentRe.ReplaceAllString(t, "")
	t = docsLinkRe.ReplaceAllString(t, "]")
	t = docsTagRe.ReplaceAllString(t, " ")
	t = docsMarkupRe.ReplaceAllString(t, " ")
	n := 0
	for _, w := range strings.Fields(t) {
		if docsWordRe.MatchString(w) {
			n++
		}
	}
	return n
}

// withoutCompatibilityTable drops the first table of the "Supported versions
// and execution paths" section, the one table an integration page's budget
// does not count.
func withoutCompatibilityTable(md string) string {
	i := strings.Index(md, "\n## Supported versions and execution paths")
	if i < 0 {
		return md
	}
	i++ // keep the newline before the heading in the prefix
	lines := strings.Split(md[i:], "\n")
	start, end := -1, -1
	for j, l := range lines {
		if j > 0 && strings.HasPrefix(l, "## ") {
			break
		}
		if strings.HasPrefix(l, "|") {
			if start < 0 {
				start = j
			}
			end = j
		} else if start >= 0 {
			break
		}
	}
	if start < 0 {
		return md
	}
	return md[:i] + strings.Join(append(lines[:start:start], lines[end+1:]...), "\n")
}

func readDoc(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestDocs_WordBudgets(t *testing.T) {
	for rel, budget := range docsPageBudgets {
		if n := docsProseWords(readDoc(t, rel)); n > budget {
			t.Errorf("%s: %d prose words, budget %d (docs/contributor/documentation.md, \"Word budgets\")", rel, n, budget)
		}
	}
	for _, rel := range docsIntegrationPages {
		if n := docsProseWords(withoutCompatibilityTable(readDoc(t, rel))); n > docsIntegrationBudget {
			t.Errorf("%s: %d prose words, integration page budget %d", rel, n, docsIntegrationBudget)
		}
	}
	pages, err := filepath.Glob(filepath.Join("..", "docs", "reference", "configuration*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pages {
		rel, _ := filepath.Rel("..", p)
		md := readDoc(t, filepath.ToSlash(rel))
		if n := docsProseWords(md); n > docsReferencePageLimit {
			t.Errorf("%s: %d prose words, reference page limit %d", rel, n, docsReferencePageLimit)
		}
		for _, row := range strings.Split(md, "\n") {
			if strings.HasPrefix(row, "| `") {
				if n := docsProseWords(row); n > docsConfigKeyBudget {
					t.Logf("advisory: %s: configuration row %.60q… has %d words (entry budget %d)", rel, row, n, docsConfigKeyBudget)
				}
			}
		}
	}
	// LIMITATIONS entries: advisory, so an unrelated change never fails on them.
	lim := readDoc(t, "LIMITATIONS.md")
	for _, entry := range regexp.MustCompile(`(?m)^### `).Split(lim, -1)[1:] {
		title := strings.SplitN(entry, "\n", 2)[0]
		body := entry[strings.Index(entry, "\n")+1:]
		body = regexp.MustCompile(`(?m)^## .*$`).Split(body, 2)[0]
		if n := docsProseWords(body); n > docsEntryBudget {
			t.Logf("advisory: LIMITATIONS.md %q: %d words (entry budget %d)", title, n, docsEntryBudget)
		}
		lead := strings.TrimSpace(body)
		if i := strings.Index(lead, ". "); i > 0 {
			lead = lead[:i]
		}
		if n := docsProseWords(lead); n > docsEntryLeadBudget {
			t.Logf("advisory: LIMITATIONS.md %q: opening sentence %d words (budget %d)", title, n, docsEntryLeadBudget)
		}
	}
}

func TestDocs_WithoutCompatibilityTable(t *testing.T) {
	md := "Intro.\n\n## Supported versions and execution paths\n\n| A | B |\n|---|---|\n| x | y |\n\nAfter.\n\n| kept | table |\n"
	got := withoutCompatibilityTable(md)
	if strings.Contains(got, "| x | y |") || !strings.Contains(got, "| kept | table |") || !strings.Contains(got, "After.") {
		t.Errorf("withoutCompatibilityTable = %q", got)
	}
}

// TestDocs_ProseWordCount pins the counting rules.
func TestDocs_ProseWordCount(t *testing.T) {
	md := "# Title here\n\nOne two [three](https://x.example/a b) four.\n\n```bash\nnot counted at all\n```\n\n<!-- hidden words -->\n| `a` | five six |\n"
	if n := docsProseWords(md); n != 9 {
		t.Errorf("prose words = %d, want 9 (title, here, one, two, three, four, a, five, six)", n)
	}
}
