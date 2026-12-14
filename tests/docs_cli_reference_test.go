package tests

// Documented CLI invocations must exist (docs CI guard).
//
// TestDocs_CLIInvocationsExist reads every `talon …` invocation in the
// user-facing Markdown and checks that its subcommand path and its flags exist
// in the REAL cobra command tree of internal/cmd, built in this process. Only
// the command path and the flag names are checked; positional arguments and
// flag values are not.
//
// Scope (the link check's scope, minus history): README.md, CONTRIBUTING.md,
// LIMITATIONS.md, docs/**/*.md and examples/**/*.md. Not scanned:
// CHANGELOG.md (release history: it names commands and flags as they were
// when each release shipped) and the ADRs under docs/adr and
// docs/contributor/adr (dated decision records whose text is not rewritten
// when the CLI changes).
//
// What counts as an invocation:
//   - In fenced code blocks whose info string is empty, bash, sh, shell, zsh,
//     console or text: every simple command whose command word is `talon` or
//     a path ending in `/talon` (`./talon`, `./bin/talon`,
//     `/usr/local/bin/talon`: the same binary). Lines are joined at a trailing
//     `\`; commands are split at `|`, `||`, `&&`, `;`, `&`, `$(`, `(`, `)`
//     and backquotes; leading `VAR=value` assignments and `sudo`, `env`,
//     `time`, `exec`, `nohup`, `command`, `!`, `if`, `then`, `do`, `else` are
//     skipped, and so is the container part of `docker exec`, `docker compose
//     exec`, `docker-compose exec`, `podman exec` and `kubectl exec` (the
//     command they run is checked). Here-document bodies and `#` comments are
//     not read. A `$ ` prompt is removed; in a `console` block only prompted
//     lines are commands.
//   - In prose: every inline code span (on one line) whose text starts with
//     `talon ` or a path ending in `/talon `, parsed the same way. In a table
//     row `\|` is a literal pipe.
//   - Not invocations: `talon` as an argument (`cd talon`, `docker compose
//     exec talon …` where it names the service), as part of a word or a path
//     (`talon.config.yaml`, `talon-ui`, `ghcr.io/dativo-io/talon:1.18.3`), the
//     image entrypoint in `docker run <image> serve` (the binary name is not
//     written), and commands in YAML, JSON, Dockerfile or other blocks.
//
// Arguments: `<placeholder>`, `$VAR`, `${VAR}`, `[optional]`, `{a|b}` and
// `...` are placeholders. A placeholder where a subcommand is required ends
// the check of that invocation (the path cannot be known); a flag inside
// `[...]` (for example `[--json]`) is checked. Flags are matched by long name
// (`--name`, `--name=value`, `--name value`) or shorthand (`-n`, `-n5`,
// grouped boolean `-abc`) against the resolved command's own flags and the
// persistent flags of its parents; `-h`/`--help` are always valid, and
// `help`/`completion` are cobra's built-in commands. `--` ends the flags.
//
// Historical text: a line or block that deliberately shows a removed command
// or flag (a migration table, an upgrade note) carries a marker that names
// exactly what was removed, in double quotes, followed by a reason:
//
//	<!-- docs-cli: removed "talon serve --dashboard", "talon enforce" since v1.17 -->
//
// An item is the command path plus the unknown flag (`talon serve
// --dashboard`, `talon x -d`) or the unknown command path (`talon enforce`).
// On a prose line the marker covers that line's inline code spans; on its own
// line it covers the next fenced code block (blank lines may separate them).
// A covered invocation may fail only on the listed items: any other unknown
// command or flag in the same example is still reported. Every marker must
// list at least one item, and every item must match a failure it covers, so a
// marker that covers nothing (no invocation, prose instead of a block, a
// command that exists again) is reported as stale. There is no per-file or
// per-line exemption list.
//
// Extraction boundary. Checked: the command path and flag names of the
// invocations described above. Not checked, so a wrong command there passes
// silently:
//   - positional arguments, their number, and flag values;
//   - the rest of an invocation whose command path is a placeholder
//     (`talon <command> --x`: the check stops at the placeholder);
//   - commands in YAML, JSON, Dockerfile, Compose, systemd, Kubernetes or other
//     non-shell blocks, in GitHub workflow files, and in scripts;
//   - container arguments where the binary name is not written (`docker run
//     <image> serve --gateway`, a Compose `command:`);
//   - inline code spans that wrap across lines, HTML `<code>`, and commands
//     in prose without code formatting;
//   - CHANGELOG.md and the ADR directories (see Scope).
// The scanned Markdown cannot drop out: a directory or Markdown file that
// cannot be read fails the test.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/dativo-io/talon/internal/cmd"
)

// docsCLIMarker marks a line or the next fenced block as a deliberate mention
// of a removed command or flag.
const docsCLIMarker = "<!-- docs-cli: removed"

// docsMarkerItemRe extracts the quoted items of a docs-cli marker.
var docsMarkerItemRe = regexp.MustCompile(`"([^"]+)"`)

// docsMarkdownFiles returns the scanned Markdown files of the repository,
// slash-separated and relative to its root, sorted.
func docsMarkdownFiles(t *testing.T) []string {
	t.Helper()
	files, err := docsMarkdownFilesIn(os.DirFS(".."))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// docsSkippedDir reports whether the walk of top skips directory rel: build
// output, hidden directories and the dated ADR records.
func docsSkippedDir(rel, top string) bool {
	name := path.Base(rel)
	return name == "node_modules" || (strings.HasPrefix(name, ".") && rel != top) || rel == "docs/adr" || rel == "docs/contributor/adr"
}

// docsMarkdownFilesIn lists the scanned Markdown files of fsys and checks that
// each can be read. A directory that cannot be listed or a Markdown file that
// cannot be read is an error: an unreadable page must fail the guards, not
// drop out of them. An unreadable file that is not Markdown (a protected
// .env.example) is not scanned and does not matter.
func docsMarkdownFilesIn(fsys fs.FS) ([]string, error) {
	files := []string{"README.md", "CONTRIBUTING.md", "LIMITATIONS.md"}
	for _, dir := range []string{"docs", "examples"} {
		err := fs.WalkDir(fsys, dir, func(rel string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && !d.IsDir() && !strings.HasSuffix(rel, ".md") {
					return nil
				}
				return err
			}
			if d.IsDir() {
				if docsSkippedDir(rel, dir) {
					return fs.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(rel, ".md") {
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	for _, rel := range files {
		if _, err := fs.ReadFile(fsys, rel); err != nil {
			return nil, err
		}
	}
	sort.Strings(files)
	return files, nil
}

// mdFence reports whether line opens or closes a fenced code block and
// returns the fence run (``` or ~~~, possibly longer) and the info string.
func mdFence(line string) (fence, info string, ok bool) {
	s := strings.TrimLeft(line, " \t>")
	for _, ch := range []string{"`", "~"} {
		if strings.HasPrefix(s, ch+ch+ch) {
			n := len(s) - len(strings.TrimLeft(s, ch))
			info = strings.TrimSpace(s[n:])
			if ch == "`" && strings.Contains(info, "`") {
				return "", "", false // inline code, not a fence
			}
			if i := strings.IndexAny(info, " \t{"); i >= 0 {
				info = info[:i]
			}
			return s[:n], strings.ToLower(info), true
		}
	}
	return "", "", false
}

// mdLine is one Markdown source line with its fenced-block context.
type mdLine struct {
	num     int    // 1-based
	text    string // the line
	inFence bool   // inside a fenced code block (fence lines excluded)
	lang    string // the block's info string when inFence
	block   int    // ordinal of the fenced block when inFence
}

// mdLines splits a Markdown file into lines annotated with fenced-block context.
func mdLines(content string) []mdLine {
	var out []mdLine
	var open string
	var lang string
	block := 0
	for i, l := range strings.Split(content, "\n") {
		l = strings.TrimSuffix(l, "\r")
		if fence, info, ok := mdFence(l); ok {
			if open == "" {
				open, lang = fence, info
				block++
				out = append(out, mdLine{num: i + 1, text: l})
				continue
			}
			if fence[0] == open[0] && len(fence) >= len(open) && info == "" {
				open, lang = "", ""
				out = append(out, mdLine{num: i + 1, text: l})
				continue
			}
		}
		out = append(out, mdLine{num: i + 1, text: l, inFence: open != "", lang: lang, block: block})
	}
	return out
}

// inlineCodeSpans returns the code spans of one prose line: CommonMark's rule
// that a span closes at the next backquote run of the same length (spans
// across lines are not read).
func inlineCodeSpans(line string) []string {
	var spans []string
	for i := 0; i < len(line); {
		if line[i] != '`' {
			i++
			continue
		}
		j := i
		for j < len(line) && line[j] == '`' {
			j++
		}
		run := line[i:j]
		end := -1
		for k := j; k < len(line); {
			if line[k] != '`' {
				k++
				continue
			}
			m := k
			for m < len(line) && line[m] == '`' {
				m++
			}
			if m-k == len(run) {
				end = k
				break
			}
			k = m
		}
		if end < 0 {
			i = j
			continue
		}
		spans = append(spans, strings.TrimSpace(line[j:end]))
		i = end + len(run)
	}
	return spans
}

// shellWord is one word of a simple command.
type shellWord struct {
	text        string
	placeholder bool // <x>, $X, ${X}, [x], {x}, ..., or contains an expansion
	optional    bool // [ ... ] group: its flags are checked, nothing else
}

// shellSimpleCommands splits a (continuation-joined) shell line into simple
// commands. It is a documentation reader, not a shell: it understands
// quoting, the operators that start a new command, redirections, comments,
// and the placeholder notations used in docs.
//
//nolint:gocyclo // a small shell tokenizer: one branch per quoting, operator and continuation rule
func shellSimpleCommands(line string) [][]shellWord {
	var cmds [][]shellWord
	var cur []shellWord
	flushCmd := func() {
		if len(cur) > 0 {
			cmds = append(cmds, cur)
		}
		cur = nil
	}
	var b strings.Builder
	inWord, ph := false, false
	flushWord := func() {
		if inWord {
			w := b.String()
			if w == "..." || strings.HasPrefix(w, "…") {
				ph = true
			}
			cur = append(cur, shellWord{text: w, placeholder: ph})
		}
		b.Reset()
		inWord, ph = false, false
	}
	matching := func(i int, open, close byte) int {
		depth := 0
		for k := i; k < len(line); k++ {
			switch line[k] {
			case open:
				depth++
			case close:
				depth--
				if depth == 0 {
					return k
				}
			}
		}
		return -1
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == ' ' || c == '\t':
			flushWord()
		case c == '#' && !inWord:
			flushWord()
			flushCmd()
			return cmds
		case c == '\\' && i+1 < len(line):
			b.WriteByte(line[i+1])
			inWord = true
			i++
		case c == '\'':
			end := strings.IndexByte(line[i+1:], '\'')
			if end < 0 {
				end = len(line) - i - 1
			}
			b.WriteString(line[i+1 : i+1+end])
			inWord = true
			i += end + 1
		case c == '"':
			k := i + 1
			for k < len(line) && line[k] != '"' {
				if line[k] == '\\' {
					k++
				}
				k++
			}
			if k > len(line) {
				k = len(line)
			}
			s := line[i+1 : k]
			if strings.ContainsAny(s, "$`<") {
				ph = true
			}
			b.WriteString(s)
			inWord = true
			i = k
		case c == '$' && i+1 < len(line) && line[i+1] == '(':
			if line[min(i+2, len(line)-1)] == '(' { // $(( arithmetic ))
				end := strings.Index(line[i:], "))")
				if end < 0 {
					end = len(line) - i - 2
				}
				b.WriteString(line[i : i+end+2])
				inWord, ph = true, true
				i += end + 1
				continue
			}
			flushWord()
			flushCmd()
			i++
		case c == '$':
			ph, inWord = true, true
			b.WriteByte(c)
			if i+1 < len(line) && line[i+1] == '{' {
				if end := matching(i+1, '{', '}'); end > 0 {
					b.WriteString(line[i+1 : end+1])
					i = end
				}
			}
		case c == '<' && i+1 < len(line) && isLetter(line[i+1]):
			// <placeholder>, possibly with spaces or pipes inside
			if end := strings.IndexByte(line[i:], '>'); end > 0 && !strings.Contains(line[i+1:i+end], "<") {
				b.WriteString(line[i : i+end+1])
				inWord, ph = true, true
				i += end
				continue
			}
			flushWord()
			cur = append(cur, shellWord{text: "<"})
		case (c == '[' || c == '{') && !inWord && i+1 < len(line) && line[i+1] != ' ':
			close := byte(']')
			if c == '{' {
				close = '}'
			}
			if end := matching(i, c, close); end > 0 {
				flushWord()
				cur = append(cur, shellWord{text: line[i : end+1], placeholder: true, optional: c == '['})
				i = end
				continue
			}
			b.WriteByte(c)
			inWord = true
		case c == '|' || c == ';' || c == '(' || c == ')' || c == '`':
			flushWord()
			flushCmd()
		case c == '&':
			if i+1 < len(line) && line[i+1] == '>' { // &> redirection
				flushWord()
				cur = append(cur, shellWord{text: "&>"})
				i++
				continue
			}
			if inWord && b.Len() > 0 && strings.HasSuffix(b.String(), ">") { // 2>&1
				b.WriteByte(c)
				continue
			}
			flushWord()
			flushCmd()
		case c == '>' || c == '<':
			// redirection operator; a leading fd digit is part of it
			if inWord && isAllDigits(b.String()) {
				b.WriteByte(c)
				cur = append(cur, shellWord{text: b.String()})
				b.Reset()
				inWord = false
			} else {
				flushWord()
				cur = append(cur, shellWord{text: string(c)})
			}
			for i+1 < len(line) && (line[i+1] == '>' || line[i+1] == '&') {
				i++
				cur[len(cur)-1].text += string(line[i])
			}
			if strings.HasSuffix(cur[len(cur)-1].text, "&") { // >&2, 2>&1, >&-
				for i+1 < len(line) && (line[i+1] >= '0' && line[i+1] <= '9' || line[i+1] == '-') {
					i++
					cur[len(cur)-1].text += string(line[i])
				}
			}
		default:
			b.WriteByte(c)
			inWord = true
		}
	}
	flushWord()
	flushCmd()
	return cmds
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isRedirect(w shellWord) bool {
	s := strings.TrimLeft(w.text, "0123456789&")
	return !w.placeholder && (strings.HasPrefix(s, ">") || strings.HasPrefix(s, "<"))
}

var heredocRe = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

var envAssignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// talonInvocation returns the arguments after the talon command word when the
// simple command runs talon, else ok=false.
//
//nolint:gocyclo // one branch per command prefix a doc can put before talon (env, sudo, exec wrappers)
func talonInvocation(words []shellWord) (args []shellWord, ok bool) {
	i := 0
	for i < len(words) {
		w := words[i].text
		switch {
		case envAssignRe.MatchString(w):
			i++
		case w == "sudo":
			i++
			for i < len(words) && strings.HasPrefix(words[i].text, "-") {
				if words[i].text == "-u" || words[i].text == "-g" {
					i++
				}
				i++
			}
		case w == "env" || w == "time" || w == "exec" || w == "nohup" || w == "command" || w == "!" ||
			w == "if" || w == "then" || w == "do" || w == "else" || w == "elif" || w == "while" || w == "until":
			i++
		case w == "docker" || w == "podman" || w == "docker-compose" || w == "kubectl":
			return containerExecTalon(words[i:])
		default:
			if isTalonWord(words[i]) {
				return words[i+1:], true
			}
			return nil, false
		}
	}
	return nil, false
}

func isTalonWord(w shellWord) bool {
	return !w.placeholder && (w.text == "talon" || strings.HasSuffix(w.text, "/talon"))
}

// containerExecTalon handles `docker [compose] exec [opts] <container> talon …`
// and `kubectl exec [opts] <pod> [--] talon …`.
func containerExecTalon(words []shellWord) ([]shellWord, bool) {
	i := 1
	if words[0].text == "docker" && i < len(words) && words[i].text == "compose" {
		i++
	}
	if i >= len(words) || words[i].text != "exec" {
		return nil, false
	}
	i++
	valued := map[string]bool{
		"-e": true, "--env": true, "-u": true, "--user": true, "-w": true, "--workdir": true,
		"--env-file": true, "-c": true, "--container": true, "-n": true, "--namespace": true, "--index": true,
	}
	for i < len(words) && strings.HasPrefix(words[i].text, "-") && words[i].text != "--" {
		if valued[words[i].text] {
			i++
		}
		i++
	}
	i++ // the container, service or pod
	if i < len(words) && words[i].text == "--" {
		i++
	}
	if i < len(words) && isTalonWord(words[i]) {
		return words[i+1:], true
	}
	return nil, false
}

// cliFinding is one nonexistent command or flag named by a documented
// invocation. key is what a docs-cli marker lists to accept it: the command
// path plus the flag (`talon serve --dashboard`) or the unknown command path
// (`talon enforce`).
type cliFinding struct {
	problem string
	key     string
}

// findChildCommand returns the subcommand of c named (or aliased) name.
func findChildCommand(c *cobra.Command, name string) *cobra.Command {
	for _, sub := range c.Commands() {
		if sub.Name() == name || sub.HasAlias(name) {
			return sub
		}
	}
	return nil
}

// lookupFlag finds a long or shorthand flag on c or the persistent flags of
// its ancestors.
func lookupFlag(c *cobra.Command, name string, short bool) *pflag.Flag {
	for cc := c; cc != nil; cc = cc.Parent() {
		sets := []*pflag.FlagSet{cc.PersistentFlags()}
		if cc == c {
			sets = append(sets, cc.Flags(), cc.LocalFlags())
		}
		for _, fs := range sets {
			var f *pflag.Flag
			if short {
				f = fs.ShorthandLookup(name)
			} else {
				f = fs.Lookup(name)
			}
			if f != nil {
				return f
			}
		}
	}
	return nil
}

func flagTakesValue(f *pflag.Flag) bool { return f != nil && f.NoOptDefVal == "" }

// checkTalonInvocation validates one invocation's command path and flags and
// returns every unknown flag, or the unknown command that ends the path.
func checkTalonInvocation(root *cobra.Command, args []shellWord) []cliFinding {
	return checkCommandFrom(root, args, nil)
}

// docsFlagUse is one flag named by an invocation.
type docsFlagUse struct {
	name  string
	short bool
}

// checkCommandFrom walks args from command cur; flags holds the flags named
// before cur was reached (cobra parses them against the final command).
//
//nolint:gocyclo // walks the command path and every flag form (long, short, grouped, =value, inherited) once
func checkCommandFrom(cur *cobra.Command, args []shellWord, flags []docsFlagUse) []cliFinding {
	descending := true
	addBracketFlags := func(w shellWord) {
		inner := strings.Trim(w.text, "[]")
		for _, part := range strings.FieldsFunc(inner, func(r rune) bool { return r == ' ' || r == '|' || r == ',' }) {
			if strings.HasPrefix(part, "--") && len(part) > 2 {
				flags = append(flags, docsFlagUse{name: strings.SplitN(strings.TrimPrefix(part, "--"), "=", 2)[0]})
			} else if strings.HasPrefix(part, "-") && len(part) == 2 {
				flags = append(flags, docsFlagUse{name: part[1:], short: true})
			}
		}
	}
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w.text == "--" && !w.placeholder:
			i = len(args)
		case isRedirect(w):
			if strings.TrimLeft(w.text, "0123456789&<>") == "" && i+1 < len(args) {
				i++ // the redirection target
			}
		case w.optional:
			addBracketFlags(w)
		case strings.HasPrefix(w.text, "--") && len(w.text) > 2 && !strings.ContainsAny(strings.SplitN(w.text, "=", 2)[0], "$<{["):
			name, _, hasValue := strings.Cut(strings.TrimPrefix(w.text, "--"), "=")
			flags = append(flags, docsFlagUse{name: name})
			if f := lookupFlag(cur, name, false); !hasValue && flagTakesValue(f) {
				i++
			}
		case strings.HasPrefix(w.text, "-") && len(w.text) > 1 && w.text[1] != '-' && isLetter(w.text[1]):
			// -x, -xVALUE, -abc (grouped booleans)
			s := w.text[1:]
			for k := 0; k < len(s); k++ {
				flags = append(flags, docsFlagUse{name: s[k : k+1], short: true})
				f := lookupFlag(cur, s[k:k+1], true)
				if flagTakesValue(f) {
					if k == len(s)-1 {
						i++
					}
					break
				}
				if f == nil {
					break
				}
			}
		case descending && cur.HasSubCommands():
			if w.placeholder || w.text == "" {
				if !cur.Runnable() {
					return nil // the command path is a placeholder: nothing more can be known
				}
				descending = false
				continue
			}
			if child := findChildCommand(cur, w.text); child != nil {
				cur = child
				continue
			}
			if alts := strings.Split(w.text, "/"); len(alts) > 1 && alts[0] != "" && alts[0] != "." {
				// Prose shorthand for alternatives (`talon actions list/show`):
				// every alternative must exist, and the rest must hold for each.
				for _, alt := range alts {
					child := findChildCommand(cur, alt)
					if child == nil {
						return []cliFinding{{problem: "unknown command " + quote(alt) + " (in " + quote(w.text) + ") for " + quote(cur.CommandPath()), key: cur.CommandPath() + " " + alt}}
					}
					if f := checkCommandFrom(child, args[i+1:], slices.Clone(flags)); f != nil {
						return f
					}
				}
				return nil
			}
			if !cur.Runnable() {
				return []cliFinding{{problem: "unknown command " + quote(w.text) + " for " + quote(cur.CommandPath()), key: cur.CommandPath() + " " + w.text}}
			}
			descending = false
		default:
			descending = false
		}
	}
	var out []cliFinding
	for _, f := range flags {
		if (f.short && f.name == "h") || (!f.short && f.name == "help") {
			continue
		}
		if lookupFlag(cur, f.name, f.short) == nil {
			if f.short {
				out = append(out, cliFinding{problem: "unknown shorthand flag -" + f.name + " for " + quote(cur.CommandPath()), key: cur.CommandPath() + " -" + f.name})
			} else {
				out = append(out, cliFinding{problem: "unknown flag --" + f.name + " for " + quote(cur.CommandPath()), key: cur.CommandPath() + " --" + f.name})
			}
		}
	}
	return out
}

func quote(s string) string { return `"` + s + `"` }

// docsInvocation is one talon invocation found in a Markdown file.
type docsInvocation struct {
	line int
	args []shellWord
	mark int // line of the covering docs-cli marker, 0 when not covered
}

// docsMarker is one docs-cli marker and the removed commands and flags it
// names (see the file comment).
type docsMarker struct {
	line  int
	items []string
}

// parseDocsMarker returns the marker on a prose line, inline or alone.
func parseDocsMarker(num int, line string) (docsMarker, bool) {
	line = stripInlineCode(line) // a marker shown as code documents the syntax
	i := strings.Index(line, docsCLIMarker)
	if i < 0 {
		return docsMarker{}, false
	}
	rest := line[i+len(docsCLIMarker):]
	if end := strings.Index(rest, "-->"); end >= 0 {
		rest = rest[:end]
	}
	m := docsMarker{line: num}
	for _, sub := range docsMarkerItemRe.FindAllStringSubmatch(rest, -1) {
		m.items = append(m.items, strings.Join(strings.Fields(sub[1]), " "))
	}
	return m, true
}

func joinWords(ws []shellWord) string {
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = w.text
	}
	return strings.Join(append([]string{"talon"}, parts...), " ")
}

// docsTalonInvocations extracts every talon invocation and every docs-cli
// marker from one Markdown file.
//
//nolint:gocyclo // one pass over fences, inline spans and markers, kept together so line numbers stay exact
func docsTalonInvocations(content string) ([]docsInvocation, []docsMarker) {
	lines := mdLines(content)
	var out []docsInvocation
	var markers []docsMarker
	scannedLang := map[string]bool{"": true, "bash": true, "sh": true, "shell": true, "zsh": true, "console": true, "text": true}

	// Every marker is collected, whatever it covers, so one that covers
	// nothing is reported. A marker alone on its line covers the next fenced
	// block, if only blank lines separate them.
	blockMark := map[int]int{}
	pending := 0
	for _, l := range lines {
		trimmed := strings.TrimSpace(l.text)
		if !l.inFence {
			if m, ok := parseDocsMarker(l.num, l.text); ok {
				markers = append(markers, m)
			}
		}
		switch {
		case !l.inFence && strings.HasPrefix(trimmed, docsCLIMarker) && strings.HasSuffix(trimmed, "-->"):
			pending = l.num
		case l.inFence:
			if pending != 0 {
				blockMark[l.block] = pending
				pending = 0
			}
		case trimmed == "" || strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~"):
		default:
			pending = 0
		}
	}

	heredoc := ""
	for idx := 0; idx < len(lines); idx++ {
		l := lines[idx]
		if !l.inFence {
			heredoc = ""
			if !strings.Contains(l.text, "talon") {
				continue
			}
			mark := 0
			if strings.Contains(l.text, docsCLIMarker) {
				mark = l.num
			}
			for _, span := range inlineCodeSpans(l.text) {
				span = strings.ReplaceAll(span, `\|`, "|")
				first := strings.Fields(span)
				if len(first) == 0 || !isTalonWord(shellWord{text: first[0]}) {
					continue
				}
				for _, sc := range shellSimpleCommands(span) {
					// A bare `talon` or `cmd/talon` span names the binary or a path, not an invocation.
					if args, ok := talonInvocation(sc); ok && len(args) > 0 {
						out = append(out, docsInvocation{line: l.num, args: args, mark: mark})
					}
				}
			}
			continue
		}
		if !scannedLang[l.lang] {
			continue
		}
		start := l
		text := l.text
		for strings.HasSuffix(strings.TrimRight(text, " "), `\`) && idx+1 < len(lines) && lines[idx+1].inFence {
			idx++
			text = strings.TrimSuffix(strings.TrimRight(text, " "), `\`) + " " + strings.TrimSpace(lines[idx].text)
		}
		if heredoc != "" {
			if strings.TrimSpace(text) == heredoc {
				heredoc = ""
			}
			continue
		}
		if m := heredocRe.FindStringSubmatch(text); m != nil {
			heredoc = m[1]
		}
		cmdText := strings.TrimSpace(text)
		if strings.HasPrefix(cmdText, "$ ") {
			cmdText = cmdText[2:]
		} else if l.lang == "console" {
			continue
		}
		if !strings.Contains(cmdText, "talon") {
			continue
		}
		for _, sc := range shellSimpleCommands(cmdText) {
			if args, ok := talonInvocation(sc); ok {
				out = append(out, docsInvocation{line: start.num, args: args, mark: blockMark[l.block]})
			}
		}
	}
	return out, markers
}

// docsCLIProblems checks one file and returns how many invocations it checked
// and one message per problem: an unknown command or flag that no marker
// covering it names, a marker that names nothing, or a marker item that
// matches no failure it covers.
func docsCLIProblems(root *cobra.Command, rel, content string) (checked int, problems []string) {
	invs, markers := docsTalonInvocations(content)
	items := map[int]map[string]bool{} // marker line -> item -> matched a failure
	for _, m := range markers {
		items[m.line] = map[string]bool{}
		for _, it := range m.items {
			items[m.line][it] = false
		}
	}
	for _, inv := range invs {
		checked++
		for _, f := range checkTalonInvocation(root, inv.args) {
			if _, ok := items[inv.mark][f.key]; ok {
				items[inv.mark][f.key] = true
				continue
			}
			hint := fmt.Sprintf("fix the command, or mark a deliberate mention of a removed command with %s \"%s\" <reason> -->", docsCLIMarker, f.key)
			if inv.mark != 0 {
				hint = fmt.Sprintf("the marker on line %d does not name %q", inv.mark, f.key)
			}
			problems = append(problems, fmt.Sprintf("%s:%d: `%s`: %s (%s)", rel, inv.line, joinWords(inv.args), f.problem, hint))
		}
	}
	for _, m := range markers {
		if len(m.items) == 0 {
			problems = append(problems, fmt.Sprintf("%s:%d: %q marker names no removed command or flag; list each in double quotes", rel, m.line, docsCLIMarker))
			continue
		}
		for _, it := range m.items {
			if !items[m.line][it] {
				problems = append(problems, fmt.Sprintf("%s:%d: stale %q marker item %q: no invocation it covers fails on it; remove the item", rel, m.line, docsCLIMarker, it))
			}
		}
	}
	return checked, problems
}

func TestDocs_CLIInvocationsExist(t *testing.T) {
	root := cmd.RootCommand()
	if root == nil || !root.HasSubCommands() {
		t.Fatal("internal/cmd's root command is not linked: the guard would check nothing")
	}
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()

	checked := 0
	for _, rel := range docsMarkdownFiles(t) {
		b, err := os.ReadFile(filepath.Join("..", rel))
		if err != nil {
			t.Fatal(err)
		}
		n, problems := docsCLIProblems(root, rel, string(b))
		checked += n
		for _, p := range problems {
			t.Error(p)
		}
	}
	if checked < 200 {
		t.Errorf("only %d documented talon invocations found: the extractor is broken", checked)
	}
	t.Logf("%d documented talon invocations checked", checked)
}

// TestDocs_CLIInvocationExtractor pins the reader's shell and Markdown rules,
// including what it deliberately does not read (the extraction boundary).
func TestDocs_CLIInvocationExtractor(t *testing.T) {
	root := cmd.RootCommand()
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	doc := strings.Join([]string{
		"Run `talon audit list --json` and `talon.config.yaml`, `talon-ui`, `cd talon`.", // 2
		"```bash",
		"TALON_ADMIN_KEY=x sudo -E talon --config ./x.yaml audit show <id> \\", // 4
		"  --json | jq .",
		"ID=$(talon audit list --json | jq -r '.[0].id') && talon audit verify \"$ID\"", // 6
		"docker compose exec -T talon talon costs --by-agent 2>&1",                      // 7
		"cat <<EOF > x.yaml",
		"talon frobnicate --nope",
		"EOF",
		"./bin/talon secrets set openai-api-key \"$KEY\" # talon nonsense", // 11
		"talon <command> --whatever",                                       // 12: placeholder command path
		"talon audit verify [--file <path>] -v",                            // 13
		"talon actions list/show --json; talon actions list/nope",          // 14
		"talon serve --gateway-modez --dashboardz",                         // 15: every unknown flag
		"talon audit list --config x.yaml",                                 // 16: inherited persistent flag
		"```",
		"```yaml",
		"run: talon frobnicate", // not read: YAML
		"```",
		"`talon serve --gateway-modez`", // 21
		"```",
		"docker run ghcr.io/dativo-io/talon:1.18.3 serve --nope", // not read: no binary name
		"```",
		"A span that wraps `talon frobnicate", // not read: spans do not cross lines
		"--nope` here.",
	}, "\n")
	type got struct {
		line int
		cmd  string
		bad  string
	}
	var results []got
	invs, markers := docsTalonInvocations("\n" + doc)
	if len(markers) != 0 {
		t.Fatalf("markers = %+v, want none", markers)
	}
	for _, inv := range invs {
		g := got{line: inv.line, cmd: joinWords(inv.args)}
		var bad []string
		for _, f := range checkTalonInvocation(root, inv.args) {
			bad = append(bad, f.problem)
		}
		g.bad = strings.Join(bad, "; ")
		results = append(results, g)
	}
	want := []got{
		{2, "talon audit list --json", ""},
		{4, "talon --config ./x.yaml audit show <id> --json", ""},
		{6, "talon audit list --json", ""},
		{6, "talon audit verify $ID", ""},
		{7, "talon costs --by-agent 2>&1", "unknown flag --by-agent for \"talon costs\""},
		{11, "talon secrets set openai-api-key $KEY", ""},
		{12, "talon <command> --whatever", ""},
		{13, "talon audit verify [--file <path>] -v", ""},
		{14, "talon actions list/show --json", ""},
		{14, "talon actions list/nope", "unknown command \"nope\" (in \"list/nope\") for \"talon actions\""},
		{15, "talon serve --gateway-modez --dashboardz", "unknown flag --gateway-modez for \"talon serve\"; unknown flag --dashboardz for \"talon serve\""},
		{16, "talon audit list --config x.yaml", ""},
		{21, "talon serve --gateway-modez", "unknown flag --gateway-modez for \"talon serve\""},
	}
	if len(results) != len(want) {
		t.Fatalf("extracted %d invocations, want %d:\n%+v", len(results), len(want), results)
	}
	for i := range want {
		if results[i] != want[i] {
			t.Errorf("invocation %d = %+v, want %+v", i, results[i], want[i])
		}
	}
	if f := checkTalonInvocation(root, shellSimpleCommands("talon frobnicate")[0][1:]); len(f) != 1 || f[0].problem != `unknown command "frobnicate" for "talon"` || f[0].key != "talon frobnicate" {
		t.Errorf("unknown root command not reported: %+v", f)
	}
}

// TestDocs_CLIRemovedMarker pins the marker rules: a marker names what was
// removed; it covers the next fenced block or its own line, never other lines;
// it does not exempt an unrelated unknown command or flag in the example it
// covers; and a marker, or a marker item, that matches no failure is stale,
// whether or not it covers any invocation.
func TestDocs_CLIRemovedMarker(t *testing.T) {
	root := cmd.RootCommand()
	doc := strings.Join([]string{
		`<!-- docs-cli: removed "talon serve --dashboard" in v1.17 -->`, // 1
		"",
		"```bash",
		"talon serve --dashboard", // 4: covered
		"talon serve --gatewayz",  // 5: same block, not named: reported
		"```",
		"```bash",
		"talon serve --dashboard", // 8: not covered (a marker applies to one block)
		"```",
		"Removed: `talon enforce status` <!-- docs-cli: removed \"talon enforce\" -->", // 10: covered
		"Still here: `talon enforce report`",                                           // 11: not covered
		`<!-- docs-cli: removed "talon serve --gateway" -->`,                           // 12: stale item, the flag exists
		"```bash",
		"talon serve --gateway",
		"```",
		"Fine: `talon audit list` <!-- docs-cli: removed \"talon audit list\" -->", // 16: stale item
		`<!-- docs-cli: removed "talon plan list" -->`,                             // 17: covers prose, not a block: stale
		"Prose follows the marker.",
		"```bash",
		"talon plan list", // 20: not covered
		"```",
		"No invocation here <!-- docs-cli: removed \"talon agent kill\" -->", // 22: covers nothing: stale
		"Old: `talon enforce` <!-- docs-cli: removed for history -->",        // 23: names nothing; the span is still reported
		"```bash",
		"<!-- docs-cli: removed \"talon x\" -->", // 25: inside a block: not a marker
		"```",
	}, "\n")
	_, problems := docsCLIProblems(root, "x.md", doc)
	want := []string{
		"x.md:5: `talon serve --gatewayz`: unknown flag --gatewayz for \"talon serve\" (the marker on line 1 does not name \"talon serve --gatewayz\")",
		"x.md:8: `talon serve --dashboard`: unknown flag --dashboard",
		"x.md:11: `talon enforce report`: unknown command \"enforce\"",
		"x.md:20: `talon plan list`: unknown command \"list\"",
		"x.md:23: `talon enforce`: unknown command \"enforce\" for \"talon\" (the marker on line 23 does not name \"talon enforce\")",
		"x.md:12: stale \"<!-- docs-cli: removed\" marker item \"talon serve --gateway\"",
		"x.md:16: stale \"<!-- docs-cli: removed\" marker item \"talon audit list\"",
		"x.md:17: stale \"<!-- docs-cli: removed\" marker item \"talon plan list\"",
		"x.md:22: stale \"<!-- docs-cli: removed\" marker item \"talon agent kill\"",
		"x.md:23: \"<!-- docs-cli: removed\" marker names no removed command or flag",
	}
	if len(problems) != len(want) {
		t.Fatalf("problems:\n%s\nwant %d", strings.Join(problems, "\n"), len(want))
	}
	for i := range want {
		if !strings.HasPrefix(problems[i], want[i]) {
			t.Errorf("problem %d = %q, want prefix %q", i, problems[i], want[i])
		}
	}
}

// failingFS makes one directory unlistable and one file unreadable.
type failingFS struct {
	fstest.MapFS
	badDir, badFile string
}

func (f failingFS) Open(name string) (fs.File, error) {
	if name == f.badFile {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.Open(name)
}

func (f failingFS) ReadFile(name string) ([]byte, error) {
	if name == f.badFile {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.ReadFile(name)
}

func (f failingFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == f.badDir {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrPermission}
	}
	return f.MapFS.ReadDir(name)
}

// TestDocs_UnreadableMarkdownFails pins that a page the guards cannot read
// fails them instead of dropping out of the scan.
func TestDocs_UnreadableMarkdownFails(t *testing.T) {
	base := fstest.MapFS{
		"README.md":                  {Data: []byte("x")},
		"CONTRIBUTING.md":            {Data: []byte("x")},
		"LIMITATIONS.md":             {Data: []byte("x")},
		"docs/a.md":                  {Data: []byte("x")},
		"docs/sub/b.md":              {Data: []byte("x")},
		"docs/adr/0001.md":           {Data: []byte("x")},
		"examples/e/README.md":       {Data: []byte("x")},
		"examples/e/.env.example":    {Data: []byte("x")},
		"examples/e/talon.yaml":      {Data: []byte("x")},
		"docs/.hidden/skipped.md":    {Data: []byte("x")},
		"docs/sub/node_modules/n.md": {Data: []byte("x")},
	}
	files, err := docsMarkdownFilesIn(base)
	if err != nil {
		t.Fatal(err)
	}
	wantFiles := []string{"CONTRIBUTING.md", "LIMITATIONS.md", "README.md", "docs/a.md", "docs/sub/b.md", "examples/e/README.md"}
	if !slices.Equal(files, wantFiles) {
		t.Errorf("files = %q, want %q", files, wantFiles)
	}
	for _, tc := range []struct{ name, badDir, badFile string }{
		{"unlistable directory", "docs/sub", ""},
		{"unreadable Markdown page", "", "docs/sub/b.md"},
		{"unreadable top-level page", "", "LIMITATIONS.md"},
	} {
		if _, err := docsMarkdownFilesIn(failingFS{MapFS: base, badDir: tc.badDir, badFile: tc.badFile}); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: err = %v, want a permission error", tc.name, err)
		}
	}
	if _, err := docsMarkdownFilesIn(failingFS{MapFS: base, badFile: "examples/e/.env.example"}); err != nil {
		t.Errorf("an unreadable non-Markdown file must not fail the scan: %v", err)
	}
}
