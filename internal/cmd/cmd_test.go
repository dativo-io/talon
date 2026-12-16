package cmd

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRootCommand_HasExpectedSubcommands(t *testing.T) {
	expected := []string{
		"version",
		"init",
		"validate",
		"run",
		"serve",
		"audit",
		"costs",
		"secrets",
		"memory",
		"plan",
		"config",
		"report",
	}
	registered := make(map[string]bool)
	for _, cmd := range rootCmd.Commands() {
		registered[cmd.Name()] = true
	}
	for _, name := range expected {
		assert.True(t, registered[name], "subcommand %q should be registered", name)
	}
}

func TestRootCommand_HelpOutput(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"--help"})

	err := rootCmd.Execute()
	require.NoError(t, err)

	output := buf.String()
	assert.Contains(t, output, "Talon is a self-hosted control plane for your company's AI use cases.")
	assert.Contains(t, output, "supporting evidence for reviews,\n  not a compliance determination")
	assert.Contains(t, output, "Talon controls only traffic that reaches its supported boundaries.")
	assert.Contains(t, output, "Talon is not an orchestrator.")
	assert.Contains(t, output, "List, register, enable, disable and inspect AI use cases")
	assert.Contains(t, output, "version")
	assert.Contains(t, output, "init")
	assert.Contains(t, output, "serve")
}

func TestVersionVars_ArePopulated(t *testing.T) {
	assert.NotEmpty(t, Version)
	assert.NotEmpty(t, Commit)
	assert.NotEmpty(t, BuildDate)
}

func TestRootCommand_GlobalFlags(t *testing.T) {
	tests := []struct {
		name     string
		flagName string
	}{
		{"config flag", "config"},
		{"verbose flag", "verbose"},
		{"log-level flag", "log-level"},
		{"log-format flag", "log-format"},
		{"otel flag", "otel"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			flag := rootCmd.PersistentFlags().Lookup(tt.flagName)
			assert.NotNil(t, flag, "flag %q should be registered", tt.flagName)
		})
	}
}

func TestRootCommand_UseAndShort(t *testing.T) {
	assert.Equal(t, "talon", rootCmd.Use)
	assert.Equal(t, "Policy-as-code for AI agents", rootCmd.Short)
}

// TestCommandHelp_UseCaseCommandsDescribeWhatTheyDo pins #724: `talon agents`
// manages AI use cases and `talon report` summarises evidence and spend.
func TestCommandHelp_UseCaseCommandsDescribeWhatTheyDo(t *testing.T) {
	assert.Equal(t, "List, register, enable, disable and inspect AI use cases", agentsCmd.Short)
	assert.Equal(t, "Summarize the evidence records and spend of one tenant (counts, cost, denials)", reportCmd.Short)
	long := strings.Join(strings.Fields(reportCmd.Long), " ")
	assert.Contains(t, long, "Summarizes the evidence records and spend Talon recorded for one tenant")
	assert.Contains(t, long, "supporting evidence for reviews, not a compliance determination")
}

// rejectedHelpWording is help text the product boundaries rule out (#724):
// orchestration and audience positioning, and compliance outcomes. The
// outcome patterns are those of scripts/check-claim-discipline.sh, which reads
// Markdown only, plus "compliance summary/report/review" labels.
var rejectedHelpWording = []struct {
	name string
	re   *regexp.Regexp
}{
	{"orchestration", regexp.MustCompile(`(?i)orchestration`)},
	{"compliance-first", regexp.MustCompile(`(?i)compliance-first`)},
	{"audience statement", regexp.MustCompile(`(?i)\bsmbs?\b|small and medium|for european`)},
	{"compliance label", regexp.MustCompile(`(?i)compliance (summary|summaries|reports?|reviews?)\b|\(compliance:`)},
	{"compliance outcome", regexp.MustCompile(`(?i)makes? (you|your|them|it)[^.]{0,40}compliant` +
		`|(ensures?|guarantees?)[^.]{0,25}(compliance|gdpr|nis2|dora|iso ?27001|ai act)` +
		`|compliance (is )?guaranteed|fully compliant|100% compliant` +
		`|[0-9]+ (hours?|days?|weeks?) to compliant| to compliant\b`)},
}

// TestCommandHelp_NoRejectedPositioning walks the registered command tree, so
// a command added later is checked without editing this test (#724).
func TestCommandHelp_NoRejectedPositioning(t *testing.T) {
	var visited int
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		visited++
		for _, field := range []struct{ name, text string }{{"Short", c.Short}, {"Long", c.Long}} {
			for _, rule := range rejectedHelpWording {
				if m := rule.re.FindString(field.text); m != "" {
					t.Errorf("%s %s contains %s wording %q", c.CommandPath(), field.name, rule.name, m)
				}
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(RootCommand())
	require.Greater(t, visited, 50, "the walk must reach the registered subcommands")
}

func TestPackageLevelTracer_IsNotNil(t *testing.T) {
	assert.NotNil(t, tracer, "package-level tracer should be initialized")
}

// TestRuntimeError_NoUsageDump pins #339: a RUNTIME error (command parsed
// fine, execution failed) must print only the error — no usage block
// burying the message the operator needs.
func TestRuntimeError_NoUsageDump(t *testing.T) {
	t.Setenv("TALON_DATA_DIR", t.TempDir())

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"audit", "show", "al_does-not-exist"})

	err := rootCmd.Execute()
	require.Error(t, err)
	assert.NotContains(t, buf.String(), "Usage:", "runtime errors must not dump the usage block")
}

// TestParseError_KeepsUsage pins the #339 counterpart: a flag PARSE error is
// a syntax mistake and still gets the usage block (via the FlagErrorFunc).
func TestParseError_KeepsUsage(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"version", "--no-such-flag"})

	err := rootCmd.Execute()
	require.Error(t, err)
	assert.Contains(t, buf.String(), "unknown flag: --no-such-flag")
	assert.Contains(t, buf.String(), "Usage:", "flag parse errors must keep the usage block")
}

// TestUnknownCommand_KeepsHelpHint: unknown commands keep cobra's
// "Run 'talon --help' for usage." pointer (unaffected by SilenceUsage).
func TestUnknownCommand_KeepsHelpHint(t *testing.T) {
	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"no-such-command"})

	err := rootCmd.Execute()
	require.Error(t, err)
	assert.Contains(t, buf.String(), "unknown command")
	assert.Contains(t, buf.String(), "--help")
}

func TestMemoryAsOfCmd_EmptyStore(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TALON_DATA_DIR", dir)

	// memory as-of uses fmt.Printf (stdout), so capture process stdout
	oldOut := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)
	os.Stdout = w
	defer func() { os.Stdout = oldOut }()

	rootCmd.SetArgs([]string{"memory", "as-of", "2020-01-01T00:00:00Z"})
	done := make(chan struct{})
	var out []byte
	go func() {
		defer close(done)
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		out = buf.Bytes()
	}()

	err = rootCmd.Execute()
	require.NoError(t, err)
	w.Close()
	<-done
	assert.Contains(t, string(out), "No memory entries valid at")
}
