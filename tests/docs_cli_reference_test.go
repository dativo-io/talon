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
// or flag (a migration table, an upgrade note) carries the marker
//
//	<!-- docs-cli: removed -->
//
// optionally followed by a reason before `-->`. On the line of an inline code
// span it covers the spans of that line; on its own line it covers the next
// fenced code block (blank lines may separate them). A marker must cover at
// least one invocation that fails the check: a stale marker is an error, so
// the marker cannot become a blanket exemption. There is no per-file
// exemption. docsCLIAllowlist holds the few historical mentions that have no
// marker yet, each keyed by file and exact line text, with its reason; an
// entry that no longer matches a failure is an error too.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/dativo-io/talon/internal/cmd"
)

// docsCLIMarker marks a line or the next fenced block as a deliberate mention
// of a removed command or flag.
const docsCLIMarker = "<!-- docs-cli: removed"

// docsCLIAllowlist lists historical mentions that are not marked yet: file
// (slash-separated, relative to the repository), the exact text that must
// appear on the failing line, and why the mention is correct as written.
// Prefer the marker; keep this list minimal.
var docsCLIAllowlist = []struct{ file, text, reason string }{}

// docsMarkdownFiles returns the scanned Markdown files, slash-separated and
// relative to the repository root, sorted.
func docsMarkdownFiles(t *testing.T) []string {
	t.Helper()
	root := ".."
	files := []string{"README.md", "CONTRIBUTING.md", "LIMITATIONS.md"}
	for _, dir := range []string{"docs", "examples"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if d != nil && !d.IsDir() {
					return nil // unreadable non-directory (sandbox-protected file): not Markdown we scan
				}
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				name := d.Name()
				if name == "node_modules" || (strings.HasPrefix(name, ".") && rel != dir) || rel == "docs/adr" || rel == "docs/contributor/adr" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(rel, ".md") {
				files = append(files, rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(files)
	return files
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

// cliFinding is one documented invocation that names a nonexistent command or flag.
type cliFinding struct {
	problem string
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

// checkTalonInvocation validates one invocation's command path and flags.
func checkTalonInvocation(root *cobra.Command, args []shellWord) *cliFinding {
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
func checkCommandFrom(cur *cobra.Command, args []shellWord, flags []docsFlagUse) *cliFinding {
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
						return &cliFinding{problem: "unknown command " + quote(alt) + " (in " + quote(w.text) + ") for " + quote(cur.CommandPath())}
					}
					if f := checkCommandFrom(child, args[i+1:], slices.Clone(flags)); f != nil {
						return f
					}
				}
				return nil
			}
			if !cur.Runnable() {
				return &cliFinding{problem: "unknown command " + quote(w.text) + " for " + quote(cur.CommandPath())}
			}
			descending = false
		default:
			descending = false
		}
	}
	for _, f := range flags {
		if (f.short && f.name == "h") || (!f.short && f.name == "help") {
			continue
		}
		if lookupFlag(cur, f.name, f.short) == nil {
			if f.short {
				return &cliFinding{problem: "unknown shorthand flag -" + f.name + " for " + quote(cur.CommandPath())}
			}
			return &cliFinding{problem: "unknown flag --" + f.name + " for " + quote(cur.CommandPath())}
		}
	}
	return nil
}

func quote(s string) string { return `"` + s + `"` }

// docsInvocation is one talon invocation found in a Markdown file.
type docsInvocation struct {
	line   int
	text   string // the source line (for the allowlist and messages)
	args   []shellWord
	marked bool // covered by a docs-cli marker
	mark   int  // line of the covering marker
}

func joinWords(ws []shellWord) string {
	parts := make([]string, len(ws))
	for i, w := range ws {
		parts[i] = w.text
	}
	return strings.Join(append([]string{"talon"}, parts...), " ")
}

// docsTalonInvocations extracts every talon invocation from one Markdown file.
//
//nolint:gocyclo // one pass over fences, inline spans and markers, kept together so line numbers stay exact
func docsTalonInvocations(content string) []docsInvocation {
	lines := mdLines(content)
	var out []docsInvocation
	scannedLang := map[string]bool{"": true, "bash": true, "sh": true, "shell": true, "zsh": true, "console": true, "text": true}

	// The block a marker on its own line covers: the next fenced block.
	blockMark := map[int]int{}
	pending := 0
	for _, l := range lines {
		trimmed := strings.TrimSpace(l.text)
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
			marked := strings.Contains(l.text, docsCLIMarker)
			for _, span := range inlineCodeSpans(l.text) {
				span = strings.ReplaceAll(span, `\|`, "|")
				first := strings.Fields(span)
				if len(first) == 0 || !isTalonWord(shellWord{text: first[0]}) {
					continue
				}
				for _, sc := range shellSimpleCommands(span) {
					// A bare `talon` or `cmd/talon` span names the binary or a path, not an invocation.
					if args, ok := talonInvocation(sc); ok && len(args) > 0 {
						inv := docsInvocation{line: l.num, text: l.text, args: args, marked: marked}
						if marked {
							inv.mark = l.num
						}
						out = append(out, inv)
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
				m := blockMark[l.block]
				out = append(out, docsInvocation{line: start.num, text: text, args: args, marked: m != 0, mark: m})
			}
		}
	}
	return out
}

// docsCLIProblems checks one file's invocations and returns how many it
// checked and one message per problem: an invocation naming a nonexistent
// command or flag that no marker or allowlist entry covers, or a stale marker.
// usedAllow[i] is set when docsCLIAllowlist[i] covered a failure.
func docsCLIProblems(root *cobra.Command, rel, content string, usedAllow []bool) (checked int, problems []string) {
	markHit := map[int]bool{} // marker line -> covers a failing invocation
	var markLines []int
	for _, inv := range docsTalonInvocations(content) {
		checked++
		f := checkTalonInvocation(root, inv.args)
		if inv.marked {
			if _, seen := markHit[inv.mark]; !seen {
				markLines = append(markLines, inv.mark)
			}
			markHit[inv.mark] = markHit[inv.mark] || f != nil
			continue
		}
		if f == nil {
			continue
		}
		allowed := false
		for i, a := range docsCLIAllowlist {
			if a.file == rel && strings.Contains(inv.text, a.text) {
				usedAllow[i], allowed = true, true
			}
		}
		if !allowed {
			problems = append(problems, fmt.Sprintf("%s:%d: `%s`: %s (fix the command, or mark a deliberate mention of a removed command with %q)",
				rel, inv.line, joinWords(inv.args), f.problem, docsCLIMarker+" -->"))
		}
	}
	for _, line := range markLines {
		if !markHit[line] {
			problems = append(problems, fmt.Sprintf("%s:%d: stale %q marker: every invocation it covers exists; remove the marker", rel, line, docsCLIMarker+" -->"))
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

	usedAllow := make([]bool, len(docsCLIAllowlist))
	checked := 0
	for _, rel := range docsMarkdownFiles(t) {
		b, err := os.ReadFile(filepath.Join("..", rel))
		if err != nil {
			t.Fatal(err)
		}
		n, problems := docsCLIProblems(root, rel, string(b), usedAllow)
		checked += n
		for _, p := range problems {
			t.Error(p)
		}
	}
	for i, a := range docsCLIAllowlist {
		if !usedAllow[i] {
			t.Errorf("stale docsCLIAllowlist entry %s %q: no failing invocation on such a line; remove the entry", a.file, a.text)
		}
	}
	if checked < 200 {
		t.Errorf("only %d documented talon invocations found: the extractor is broken", checked)
	}
	t.Logf("%d documented talon invocations checked", checked)
}

// TestDocs_CLIInvocationExtractor pins the reader's shell and Markdown rules.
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
		"```",
		"```yaml",
		"run: talon frobnicate",
		"```",
		"`talon serve --gateway-modez`", // 19
	}, "\n")
	type got struct {
		line int
		cmd  string
		bad  string
	}
	var results []got
	for _, inv := range docsTalonInvocations("\n" + doc) {
		g := got{line: inv.line, cmd: joinWords(inv.args)}
		if f := checkTalonInvocation(root, inv.args); f != nil {
			g.bad = f.problem
		}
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
		{19, "talon serve --gateway-modez", "unknown flag --gateway-modez for \"talon serve\""},
	}
	if len(results) != len(want) {
		t.Fatalf("extracted %d invocations, want %d:\n%+v", len(results), len(want), results)
	}
	for i := range want {
		if results[i] != want[i] {
			t.Errorf("invocation %d = %+v, want %+v", i, results[i], want[i])
		}
	}
	if f := checkTalonInvocation(root, shellSimpleCommands("talon frobnicate")[0][1:]); f == nil || f.problem != `unknown command "frobnicate" for "talon"` {
		t.Errorf("unknown root command not reported: %+v", f)
	}
}

// TestDocs_CLIRemovedMarker pins the marker rules: it covers the next fenced
// block or its own line, never other lines, and a marker covering nothing
// that fails is reported as stale.
func TestDocs_CLIRemovedMarker(t *testing.T) {
	root := cmd.RootCommand()
	doc := strings.Join([]string{
		"<!-- docs-cli: removed in v1.17 -->", // 1
		"",
		"```bash",
		"talon serve --dashboard", // 4: covered
		"```",
		"```bash",
		"talon serve --dashboard", // 7: not covered (marker applies to one block)
		"```",
		"Removed: `talon enforce status` <!-- docs-cli: removed -->", // 9: covered
		"Still here: `talon enforce report`",                         // 10: not covered
		"<!-- docs-cli: removed -->",                                 // 11: stale
		"```bash",
		"talon serve --gateway",
		"```",
		"Fine: `talon audit list` <!-- docs-cli: removed -->", // 15: stale
	}, "\n")
	_, problems := docsCLIProblems(root, "x.md", doc, make([]bool, len(docsCLIAllowlist)))
	want := []string{
		"x.md:7: `talon serve --dashboard`: unknown flag --dashboard",
		"x.md:10: `talon enforce report`: unknown command \"enforce\"",
		"x.md:11: stale",
		"x.md:15: stale",
	}
	if len(problems) != len(want) {
		t.Fatalf("problems = %q, want %d starting with %q", problems, len(want), want)
	}
	for i := range want {
		if !strings.HasPrefix(problems[i], want[i]) {
			t.Errorf("problem %d = %q, want prefix %q", i, problems[i], want[i])
		}
	}
}
