package tests

// Word budgets for documentation (docs/contributor/documentation.md, "Word
// budgets"). Every budget below fails the test when exceeded. Pages not named
// or matched here (other how-to guides, CONTRIBUTING.md, CHANGELOG entries)
// are reviewed by hand; formal specifications, contracts, evidence records
// (release-evidence-*, *-validation.md) and CHANGELOG archives are exempt.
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
	"LIMITATIONS.md": 5000,
}

// docsPrimaryPaths are hard budgets for the part of a page a new reader goes
// through first: from the start of the page (or the named heading) to the
// next "## " heading after it, or to the named end heading.
var docsPrimaryPaths = []struct {
	file, from, to string
	budget         int
}{
	{"docs/QUICKSTART.md", "## Try Talon in five minutes", "", 500},
	{"docs/guides/add-talon-to-existing-app.md", "", "## When it does not work", 2000},
}

// docsIntegrationGlobs match reader-facing integration pages: 2,500 prose
// words each, not counting the one compatibility table under "## Supported
// versions and execution paths". *-validation.md pages are engineering
// records and exempt.
var docsIntegrationGlobs = []string{
	"docs/integration/*.md",
	"docs/guides/*-integration.md",
	"docs/guides/governing-coding-agents.md",
	"docs/guides/connect-n8n.md",
}

// docsContributorGlob matches contributor pages: 1,500 prose words each,
// except release-evidence-* records.
const docsContributorGlob = "docs/contributor/*.md"

const (
	docsIntegrationBudget  = 2500
	docsContributorBudget  = 1500
	docsReferencePageLimit = 4000 // each docs/reference/configuration*.md page
	docsEntryBudget        = 150  // one LIMITATIONS entry (### section)
	docsEntryLeadBudget    = 40   // its opening sentence
	docsConfigKeyBudget    = 120  // one configuration table row (a key and its explanation)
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

func docsGlob(t *testing.T, pattern string) []string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join("..", filepath.FromSlash(pattern)))
	if err != nil {
		t.Fatal(err)
	}
	var rels []string
	for _, m := range matches {
		rel, err := filepath.Rel("..", m)
		if err != nil {
			t.Fatal(err)
		}
		rels = append(rels, filepath.ToSlash(rel))
	}
	return rels
}

// docsSection returns md from the line starting with from ("" = the start)
// to the line starting with to ("" = the next "## " heading after from).
func docsSection(md, from, to string) (string, bool) {
	start := 0
	if from != "" {
		i := strings.Index(md, "\n"+from)
		if i < 0 {
			return "", false
		}
		start = i + 1
	}
	rest := md[start:]
	end := len(rest)
	if to != "" {
		i := strings.Index(rest, "\n"+to)
		if i < 0 {
			return "", false
		}
		end = i
	} else if i := strings.Index(rest[1:], "\n## "); i >= 0 {
		end = i + 1
	}
	return rest[:end], true
}

const docsBudgetSee = "(docs/contributor/documentation.md, \"Word budgets\")"

// checkDocBudget logs a page's count (go test -v prints the whole table) and
// fails the test when it exceeds the budget.
func checkDocBudget(t *testing.T, label string, n, budget int) {
	t.Helper()
	t.Logf("%-60s %5d / %d", label, n, budget)
	if n > budget {
		t.Errorf("%s: %d prose words, budget %d %s", label, n, budget, docsBudgetSee)
	}
}

func TestDocs_WordBudgets(t *testing.T) {
	t.Run("pages", testDocsPageBudgets)
	t.Run("primary paths", testDocsPrimaryPaths)
	t.Run("integration pages", testDocsIntegrationBudgets)
	t.Run("contributor pages", testDocsContributorBudgets)
	t.Run("configuration reference", testDocsConfigurationBudgets)
	t.Run("limitations entries", testDocsLimitationEntries)
}

func testDocsPageBudgets(t *testing.T) {
	for rel, budget := range docsPageBudgets {
		checkDocBudget(t, rel, docsProseWords(readDoc(t, rel)), budget)
	}
}

func testDocsPrimaryPaths(t *testing.T) {
	for _, p := range docsPrimaryPaths {
		sec, ok := docsSection(readDoc(t, p.file), p.from, p.to)
		if !ok {
			t.Errorf("%s: primary path bounds %q..%q not found; update docsPrimaryPaths with the page", p.file, p.from, p.to)
			continue
		}
		checkDocBudget(t, p.file+" (primary path)", docsProseWords(sec), p.budget)
	}
}

func testDocsIntegrationBudgets(t *testing.T) {
	for _, g := range docsIntegrationGlobs {
		for _, rel := range docsGlob(t, g) {
			if strings.HasSuffix(rel, "-validation.md") {
				continue
			}
			checkDocBudget(t, rel, docsProseWords(withoutCompatibilityTable(readDoc(t, rel))), docsIntegrationBudget)
		}
	}
}

func testDocsContributorBudgets(t *testing.T) {
	for _, rel := range docsGlob(t, docsContributorGlob) {
		if strings.HasPrefix(filepath.Base(rel), "release-evidence-") {
			continue
		}
		checkDocBudget(t, rel, docsProseWords(readDoc(t, rel)), docsContributorBudget)
	}
}

func testDocsConfigurationBudgets(t *testing.T) {
	for _, rel := range docsGlob(t, "docs/reference/configuration*.md") {
		md := readDoc(t, rel)
		checkDocBudget(t, rel, docsProseWords(md), docsReferencePageLimit)
		for _, row := range strings.Split(md, "\n") {
			if strings.HasPrefix(row, "| `") {
				if n := docsProseWords(row); n > docsConfigKeyBudget {
					t.Errorf("%s: configuration row %.60q… has %d words, budget %d %s", rel, row, n, docsConfigKeyBudget, docsBudgetSee)
				}
			}
		}
	}
}

func testDocsLimitationEntries(t *testing.T) {
	lim := readDoc(t, "LIMITATIONS.md")
	sectionRe := regexp.MustCompile(`(?m)^## .*$`)
	for _, entry := range regexp.MustCompile(`(?m)^### `).Split(lim, -1)[1:] {
		title := strings.SplitN(entry, "\n", 2)[0]
		body := sectionRe.Split(entry[strings.Index(entry, "\n")+1:], 2)[0]
		if n := docsProseWords(body); n > docsEntryBudget {
			t.Errorf("LIMITATIONS.md %q: %d words, entry budget %d %s", title, n, docsEntryBudget, docsBudgetSee)
		}
		lead := strings.TrimSpace(body)
		if i := strings.Index(lead, ". "); i > 0 {
			lead = lead[:i]
		}
		if n := docsProseWords(lead); n > docsEntryLeadBudget {
			t.Errorf("LIMITATIONS.md %q: opening sentence %d words, budget %d %s", title, n, docsEntryLeadBudget, docsBudgetSee)
		}
	}
}

func TestDocs_Section(t *testing.T) {
	md := "# T\n\nintro\n\n## A\n\none\n\n## B\n\ntwo\n"
	if got, ok := docsSection(md, "## A", ""); !ok || got != "## A\n\none\n" {
		t.Errorf("from ## A = %q, %v", got, ok)
	}
	if got, ok := docsSection(md, "", "## B"); !ok || !strings.Contains(got, "one") || strings.Contains(got, "two") {
		t.Errorf("to ## B = %q, %v", got, ok)
	}
	if _, ok := docsSection(md, "## C", ""); ok {
		t.Error("missing heading reported as found")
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
