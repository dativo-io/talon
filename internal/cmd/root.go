package cmd

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/otel"
)

func init() {
	initBuildInfo()
}

// initBuildInfo fills Version, Commit, and BuildDate from Go's embedded VCS
// metadata when they were not set via ldflags (i.e. still at defaults).
// This covers `go install ...@tag` and plain `go build` from a git checkout.
func initBuildInfo() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return
	}

	if Version == "dev" {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			Version = v
		}
	}

	settings := make(map[string]string, len(info.Settings))
	for _, s := range info.Settings {
		settings[s.Key] = s.Value
	}

	if Commit == "none" {
		if rev, ok := settings["vcs.revision"]; ok && len(rev) >= 7 {
			short := rev[:7]
			if settings["vcs.modified"] == "true" {
				short += "-dirty"
			}
			Commit = short
		}
	}

	if BuildDate == "unknown" {
		if t, ok := settings["vcs.time"]; ok {
			BuildDate = t
		}
	}
}

// resolvedVersion returns the current Version string (already resolved by initBuildInfo).
func resolvedVersion() string {
	return Version
}

// tracer is the package-level tracer for all CLI commands
var tracer = otel.Tracer("github.com/dativo-io/talon/internal/cmd")

var (
	// otelShutdown holds the OTel shutdown function, called from Execute()
	otelShutdown func(context.Context) error

	// Version info injected via ldflags at build time
	Version   = "dev"
	Commit    = "none"
	BuildDate = "unknown"

	// Global flags
	cfgFile   string
	verbose   bool
	logLevel  string
	logFormat string
	otelFlag  bool
)

// rootCmd represents the base command
var rootCmd = &cobra.Command{
	Use:   "talon",
	Short: "Policy-as-code for AI agents",
	Long: `Talon is a self-hosted control plane for your company's AI use cases.

Applications send model requests, MCP tool calls and declared HTTP actions
through Talon, which applies one company policy before a provider or tool is
reached:
- Budgets per use case and session, checked before the provider is called
  (caps on Talon's cost estimates; native 'talon run' budgets are weaker)
- Detection, redaction or blocking of sensitive data in requests, responses
  and governed MCP tool calls
- Allow, human approval or denial of declared HTTP and MCP actions
- Fallback to the providers the policy allows when a provider fails
- An HMAC-signed record of each decision: supporting evidence for reviews,
  not a compliance determination

Talon controls only traffic that reaches its supported boundaries. Calls an
application makes directly to a provider, and the shell, file and browser
actions it runs itself, are not controlled. Talon is not an orchestrator.
Limitations: https://github.com/dativo-io/talon/blob/main/LIMITATIONS.md`,

	// Runtime errors print only the error, not the full usage block (#339):
	// a failed RunE means the operator needs the message (an evidence id, a
	// path, a fix hint), not flag documentation. Parse errors still get
	// usage via the FlagErrorFunc in init(), and unknown commands keep
	// cobra's "Run 'talon --help' for usage." hint.
	SilenceUsage: true,

	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Initialize logging
		setupLogging()

		// Initialize OpenTelemetry when --otel, -v, or TALON_OTEL_ENABLED=true
		otelEnabled := otelFlag || verbose || os.Getenv("TALON_OTEL_ENABLED") == "true"
		shutdown, err := otel.Setup("dativo-talon", resolvedVersion(), otelEnabled)
		if err != nil {
			return fmt.Errorf("initializing OpenTelemetry: %w", err)
		}

		// Store shutdown for call on exit from Execute()
		otelShutdown = shutdown

		return nil
	},
}

func setupLogging() {
	// Flags are bound to viper, so these resolve flag > talon.config.yaml > default.
	logLevelResolved := viper.GetString("log_level")
	logFormatResolved := viper.GetString("log_format")

	// Parse log level
	level, err := zerolog.ParseLevel(logLevelResolved)
	if err != nil {
		level = zerolog.InfoLevel
	}
	zerolog.SetGlobalLevel(level)

	// All structured logs go to stderr so stdout stays clean for piping (e.g. talon costs | jq).
	if logFormatResolved == "json" {
		log.Logger = zerolog.New(os.Stderr).With().Timestamp().Logger()
	} else {
		log.Logger = zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr}).
			With().
			Timestamp().
			Logger()
	}

	if verbose {
		zerolog.SetGlobalLevel(zerolog.DebugLevel)
	}
}

func init() {
	cobra.OnInitialize(initConfig)

	// Flag PARSE errors (unknown flag, bad value) are syntax mistakes and DO
	// warrant usage — SilenceUsage on the root suppresses cobra's default
	// print, so append the usage block to the error here (#339).
	rootCmd.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return fmt.Errorf("%w\n\n%s", err, cmd.UsageString())
	})

	// Global flags
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "infrastructure config file (default: ./talon.config.yaml or ~/.talon/talon.config.yaml)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "verbose output")
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", "info", "log level (debug, info, warn, error)")
	rootCmd.PersistentFlags().StringVar(&logFormat, "log-format", "console", "log format (console, json)")
	rootCmd.PersistentFlags().BoolVar(&otelFlag, "otel", false, "enable OpenTelemetry (traces and metrics to stdout)")

	// Bind to viper
	_ = viper.BindPFlag("verbose", rootCmd.PersistentFlags().Lookup("verbose"))
	_ = viper.BindPFlag("otel", rootCmd.PersistentFlags().Lookup("otel"))
	_ = viper.BindPFlag("log_level", rootCmd.PersistentFlags().Lookup("log-level"))
	_ = viper.BindPFlag("log_format", rootCmd.PersistentFlags().Lookup("log-format"))
}

func initConfig() {
	if cfgFile != "" {
		viper.SetConfigFile(cfgFile)
	} else {
		// Search the current directory first, then ~/.talon — the project's
		// own talon.config.yaml must win over a machine-wide one (this is
		// also the documented order of the --config default).
		viper.AddConfigPath(".")
		home, err := os.UserHomeDir()
		if err == nil {
			viper.AddConfigPath(home + "/.talon")
		}
		viper.SetConfigName("talon.config")
		viper.SetConfigType("yaml")
	}

	// Environment variables with TALON_ prefix
	viper.SetEnvPrefix("TALON")
	viper.AutomaticEnv()

	// Read the config. Only "not found on the search path" means configless;
	// an existing file that cannot be read or parsed (or an explicitly named
	// --config that is missing) makes config.Load fail with the cause (#575).
	config.RecordFileRead(viper.ReadInConfig())
	// A config file that names its installation's key file
	// (credentials_file, written by `talon init --gateway`) provides the
	// keys; a failure makes config.Load fail with the cause (#575).
	config.LoadCredentialsFile()
}

// hardenParentCommands makes every parent-only command fail loudly on an
// unknown subcommand. Cobra's default for a runless parent is to print help
// and exit 0 — so a typo'd or nonexistent destructive command (e.g. `talon
// secrets frobnicate`) looks successful to scripts (#378). Bare invocation
// keeps the help behavior; an unrecognized subcommand becomes a non-zero
// error. Walking the tree at Execute time covers current and future parents.
func hardenParentCommands(c *cobra.Command) {
	if c.HasSubCommands() && !c.Runnable() {
		c.RunE = func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return cmd.Help()
			}
			return fmt.Errorf("unknown command %q for %q — run %q for available subcommands",
				args[0], cmd.CommandPath(), cmd.CommandPath()+" --help")
		}
	}
	for _, sub := range c.Commands() {
		hardenParentCommands(sub)
	}
}

// RootCommand returns the command tree `talon` executes, with every subcommand
// and flag registered. tests/docs_cli_reference_test.go checks the commands
// and flags shown in the documentation against it.
func RootCommand() *cobra.Command { return rootCmd }

// Execute runs the root command and flushes OTel on exit.
func Execute() error {
	hardenParentCommands(rootCmd)
	err := rootCmd.Execute()
	if otelShutdown != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = otelShutdown(ctx)
	}
	return err
}
