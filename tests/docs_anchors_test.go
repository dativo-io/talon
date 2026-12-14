package tests

// Markdown anchors must resolve (docs CI guard).
//
// TestDocs_MarkdownAnchorsResolve checks every relative Markdown link with a
// fragment in the scanned Markdown (docsMarkdownFiles: README.md,
// CONTRIBUTING.md, LIMITATIONS.md, docs/**, examples/**; CHANGELOG.md and the
// ADRs are history and not scanned): `other.md#anchor` must name an existing
// file that has that anchor, and `#anchor` must exist in the same file. The
// link checker (markdown-link-check in docs.yml) checks that files and URLs
// exist; it does not check fragments of relative links, which is how a renamed
// heading leaves links pointing at nothing.
//
// Anchors are GitHub's: one per ATX or setext heading, from the heading's
// rendered text (link text kept, inline code kept without its backquotes,
// emphasis markers and HTML tags dropped), lowercased, with every character
// other than a letter, a digit, a combining mark, '_', '-' and ' ' removed,
// and each space replaced by '-'; a repeated slug gets -1, -2, … in document
// order. Explicit `<a id="…">`/`<a name="…">` (any HTML `id="…"`) also count.
// Links and headings inside fenced code blocks and inline code are ignored.
// Fragments of links to non-Markdown files (`file.go#L10`) are not checked.

import (
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

var (
	atxHeadingRe   = regexp.MustCompile(`^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$`)
	setextRe       = regexp.MustCompile(`^ {0,3}(=+|-+)[ \t]*$`)
	htmlIDRe       = regexp.MustCompile(`<[A-Za-z][^>]*?\s(?:id|name)\s*=\s*["']([^"']+)["']`)
	mdLinkRe       = regexp.MustCompile(`\]\(\s*<?([^)\s>]+)>?(?:\s+["'(][^)]*)?\)`)
	mdRefDefRe     = regexp.MustCompile(`^ {0,3}\[[^\]]+\]:\s*<?([^\s>]+)>?`)
	htmlHrefRe     = regexp.MustCompile(`<a\s[^>]*href\s*=\s*["']([^"']+)["']`)
	mdInlineLinkRe = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	mdRefLinkRe    = regexp.MustCompile(`!?\[([^\]]*)\]\[[^\]]*\]`)
	htmlTagRe      = regexp.MustCompile(`</?[A-Za-z][^>]*>`)
)

// githubSlug returns GitHub's anchor for a heading's Markdown text, before
// duplicate numbering.
//
//nolint:gocyclo // GitHub's heading-ID rule, character class by character class
func githubSlug(heading string) string {
	// Render the inline Markdown to text: code spans verbatim, the rest with
	// links reduced to their text and emphasis/HTML removed.
	var text strings.Builder
	rest := heading
	for {
		i := strings.IndexByte(rest, '`')
		if i < 0 {
			text.WriteString(renderInlineText(rest))
			break
		}
		j := i
		for j < len(rest) && rest[j] == '`' {
			j++
		}
		closeAt := strings.Index(rest[j:], rest[i:j])
		if closeAt < 0 {
			text.WriteString(renderInlineText(rest))
			break
		}
		text.WriteString(renderInlineText(rest[:i]))
		text.WriteString(strings.TrimSpace(rest[j : j+closeAt]))
		rest = rest[j+closeAt+(j-i):]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(text.String())) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Nl, r) || unicode.Is(unicode.No, r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func renderInlineText(s string) string {
	s = mdInlineLinkRe.ReplaceAllString(s, "$1")
	s = mdRefLinkRe.ReplaceAllString(s, "$1")
	s = htmlTagRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, `\`, "")
	return strings.NewReplacer("**", "", "__", "", "*", "", "~~", "").Replace(s)
}

// markdownAnchors returns the anchors a Markdown file defines.
//
//nolint:gocyclo // ATX, setext and explicit anchors with duplicate numbering, in one pass
func markdownAnchors(content string) map[string]bool {
	anchors := map[string]bool{}
	seen := map[string]int{}
	addSlug := func(slug string) {
		if n, dup := seen[slug]; dup {
			seen[slug] = n + 1
			for {
				candidate := slug + "-" + strconv.Itoa(seen[slug])
				if !anchors[candidate] {
					anchors[candidate] = true
					return
				}
				seen[slug]++
			}
		}
		seen[slug] = 0
		anchors[slug] = true
	}
	lines := mdLines(content)
	for i, l := range lines {
		if l.inFence {
			continue
		}
		for _, m := range htmlIDRe.FindAllStringSubmatch(stripInlineCode(l.text), -1) {
			anchors[m[1]] = true
		}
		if m := atxHeadingRe.FindStringSubmatch(l.text); m != nil {
			if _, _, isFence := mdFence(l.text); !isFence {
				addSlug(githubSlug(m[2]))
				continue
			}
		}
		if i > 0 && setextRe.MatchString(l.text) {
			prev := lines[i-1]
			p := strings.TrimSpace(prev.text)
			if !prev.inFence && p != "" && !strings.HasPrefix(p, "|") && !strings.HasPrefix(p, "<") &&
				!atxHeadingRe.MatchString(prev.text) && !setextRe.MatchString(prev.text) && !strings.HasPrefix(p, "- ") && !strings.HasPrefix(p, "* ") {
				if _, _, isFence := mdFence(prev.text); !isFence {
					addSlug(githubSlug(p))
				}
			}
		}
	}
	return anchors
}

// stripInlineCode blanks inline code spans so that links shown as code are not read.
func stripInlineCode(line string) string {
	for _, span := range inlineCodeSpans(line) {
		if span != "" {
			line = strings.Replace(line, span, strings.Repeat(" ", len(span)), 1)
		}
	}
	return line
}

// mdLinkTarget is one link with a fragment.
type mdLinkTarget struct {
	line   int
	target string
}

// markdownFragmentLinks returns the links of a file that carry a fragment.
func markdownFragmentLinks(content string) []mdLinkTarget {
	var out []mdLinkTarget
	for _, l := range mdLines(content) {
		if l.inFence {
			continue
		}
		text := stripInlineCode(l.text)
		var targets []string
		for _, m := range mdLinkRe.FindAllStringSubmatch(text, -1) {
			targets = append(targets, m[1])
		}
		for _, m := range htmlHrefRe.FindAllStringSubmatch(text, -1) {
			targets = append(targets, m[1])
		}
		if m := mdRefDefRe.FindStringSubmatch(text); m != nil {
			targets = append(targets, m[1])
		}
		for _, tgt := range targets {
			if strings.Contains(tgt, "#") && !strings.Contains(tgt, "://") && !strings.HasPrefix(tgt, "mailto:") {
				out = append(out, mdLinkTarget{line: l.num, target: tgt})
			}
		}
	}
	return out
}

//nolint:gocyclo // resolves same-file and cross-file links in one walk so each failure names its line
func TestDocs_MarkdownAnchorsResolve(t *testing.T) {
	cache := map[string]map[string]bool{}
	anchorsOf := func(rel string) (map[string]bool, bool) {
		if a, ok := cache[rel]; ok {
			return a, a != nil
		}
		b, err := os.ReadFile(filepath.Join("..", filepath.FromSlash(rel)))
		if err != nil {
			cache[rel] = nil
			return nil, false
		}
		cache[rel] = markdownAnchors(string(b))
		return cache[rel], true
	}
	checked := 0
	for _, rel := range docsMarkdownFiles(t) {
		b, err := os.ReadFile(filepath.Join("..", rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, link := range markdownFragmentLinks(string(b)) {
			file, frag, _ := strings.Cut(link.target, "#")
			if frag == "" {
				continue
			}
			target := rel
			if file != "" {
				if !strings.HasSuffix(strings.ToLower(file), ".md") {
					continue // a source file's line anchor, a directory, an image
				}
				if unescaped, err := url.PathUnescape(file); err == nil {
					file = unescaped
				}
				if strings.HasPrefix(file, "/") {
					target = path.Clean(strings.TrimPrefix(file, "/"))
				} else {
					target = path.Clean(path.Join(path.Dir(rel), file))
				}
				if strings.HasPrefix(target, "../") {
					t.Errorf("%s:%d: link %q leaves the repository", rel, link.line, link.target)
					continue
				}
			}
			if decoded, err := url.PathUnescape(frag); err == nil {
				frag = decoded
			}
			anchors, ok := anchorsOf(target)
			if !ok {
				t.Errorf("%s:%d: link %q: file %s does not exist", rel, link.line, link.target, target)
				continue
			}
			checked++
			if !anchors[frag] {
				t.Errorf("%s:%d: link %q: %s has no anchor #%s (a heading's GitHub slug or an <a id>)", rel, link.line, link.target, target, frag)
			}
		}
	}
	if checked < 100 {
		t.Errorf("only %d fragment links checked: the link reader is broken", checked)
	}
	t.Logf("%d fragment links checked", checked)
}

// TestDocs_GitHubSlug pins the slug rule with headings from this repository
// whose GitHub anchors are linked today.
func TestDocs_GitHubSlug(t *testing.T) {
	cases := map[string]string{
		"8. Migrating from the MCP proxy (`--proxy-config`, `/mcp/proxy`)":      "8-migrating-from-the-mcp-proxy---proxy-config-mcpproxy",
		"Three use cases under one company policy, on your machine (no Docker)": "three-use-cases-under-one-company-policy-on-your-machine-no-docker",
		"Step 2 — Connect [your app](x.md) **now**":                             "step-2--connect-your-app-now",
		"`talon audit verify` & <code>exports</code>":                           "talon-audit-verify--exports",
		"Über café_bar: 1.2/3":                                                  "über-café_bar-123",
	}
	for heading, want := range cases {
		if got := githubSlug(heading); got != want {
			t.Errorf("githubSlug(%q) = %q, want %q", heading, got, want)
		}
	}
	a := markdownAnchors("# Setup\n\n## Setup\n\n## Setup\n\nTitle\n=====\n\n```\n# not a heading\n```\n<a id=\"kept-anchor\"></a>\n")
	for _, want := range []string{"setup", "setup-1", "setup-2", "title", "kept-anchor"} {
		if !a[want] {
			t.Errorf("anchor %q missing from %v", want, a)
		}
	}
	if a["not-a-heading"] {
		t.Error("a heading inside a fenced block made an anchor")
	}
}
