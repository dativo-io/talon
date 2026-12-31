package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/policy"
	"github.com/dativo-io/talon/internal/pricecheck"
	"github.com/dativo-io/talon/internal/trigger"
)

var (
	validateFile   string
	validateDir    string
	validateStrict bool
)

var validateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate agent policy and configuration",
	Long: "Validates agent policy (.talon.yaml) against schema and runs policy compilation checks. " +
		"With --dir (or agents_dir in talon.config.yaml), validates every agent.talon.yaml under the directory (#267). " +
		"Models that the gateway configuration or an agent policy names and the price list has no price for are warnings; --strict makes them errors. " +
		"To check infrastructure config (talon.config.yaml, including cache), run 'talon doctor'.",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx := cmd.Context()

		_, span := tracer.Start(ctx, "validate")
		defer span.End()

		// Resolution order: explicit -f wins → explicit --dir → agents_dir
		// from talon.config.yaml → its default_policy. An operator
		// config-load failure only degrades to single-file mode; a gateway
		// config that is present but invalid fails the validation (its
		// company action policy would be missing from the result).
		osc, err := offlineServeContextFromGateway()
		if err != nil {
			fmt.Fprintf(os.Stderr, "✗ %s\n", err)
			return err
		}
		warnUnenforced(os.Stderr, osc.Path, osc.Unenforced)
		cfg, cfgErr := config.Load()
		if cfgErr == nil {
			osc.Operator = cfg
		}
		// Which tiers no native run can be sent for (#432). A decision that
		// cannot be composed is not this command's failure: run reports it.
		osc.Destinations, _ = newDestinationChecker(ctx, osc.Operator, osc.Gateway, osc.Path)
		file := validateFile
		if file == "" {
			dir := validateDir
			principals := ""
			if dir == "" {
				if cfgErr == nil {
					// The configured principal mapping (#644) names use
					// cases of the configured agents_dir: validated with it.
					dir, principals = cfg.AgentsDir, cfg.PrincipalsFile
				} else {
					log.Warn().Err(cfgErr).Msg("operator config unavailable; validating the default single policy file")
				}
			}
			if dir != "" {
				return runValidateDir(ctx, dir, principals, osc, cfg)
			}
			// The policy file talon serve reads.
			file = config.DefaultPolicy
			if cfgErr == nil && cfg.DefaultPolicy != "" {
				file = cfg.DefaultPolicy
			}
		}

		baseDir := "."
		if filepath.IsAbs(filepath.Clean(file)) {
			baseDir = filepath.Dir(filepath.Clean(file))
		}
		pol, err := policy.LoadPolicy(ctx, file, validateStrict, baseDir)
		if err != nil {
			log.Error().
				Err(err).
				Str("file", file).
				Bool("strict", validateStrict).
				Msg("Policy validation failed")
			fmt.Fprintf(os.Stderr, "✗ Validation failed: %s\n", file)
			return fmt.Errorf("validation failed: %w", err)
		}

		if err := deepValidatePolicy(ctx, pol, osc); err != nil {
			fmt.Fprintf(os.Stderr, "✗ %s: %s\n", file, err)
			return err
		}

		log.Info().
			Str("file", file).
			Str("version", pol.VersionTag).
			Bool("strict", validateStrict).
			Msg("Policy validated successfully")

		fmt.Printf("✓ Policy valid: %s\n", file)
		fmt.Printf("  Agent: %s v%s\n", pol.Agent.Name, pol.Agent.Version)
		fmt.Printf("  Version: %s\n", pol.VersionTag)
		if validateStrict {
			fmt.Println("  Mode: strict")
		}
		warnUnenforced(os.Stderr, file, policy.UnenforcedAgentSettings(pol))
		warnNativeModels(os.Stderr, file, osc.Operator, pol)
		osc.Destinations.warn(ctx, os.Stderr, file, pol)
		warnRetention(os.Stderr, file, osc.Gateway, osc.Path, pol)
		if cfg == nil {
			return nil // no operator configuration: which price list applies is unknown
		}
		return validatePrices(os.Stderr, cfg, osc, []pricecheck.UseCase{{Name: pol.Agent.Name, Path: file, Policy: pol}}, validateStrict)
	},
}

// warnUnenforced prints the warning for accepted-but-unenforced keys a
// loaded file sets (#714, #715) to w, stderr: talon validate for every file
// it checks, talon run and talon plan execute for the policy they run
// under. Advisory: the file stays valid and the exit code is unchanged.
func warnUnenforced(w io.Writer, source string, u *policy.Unenforced) {
	if u != nil {
		fmt.Fprintf(w, "⚠ %s: %s\n", source, u)
	}
}

// deepValidatePolicy runs the compilation-level checks beyond schema load:
// the Rego engine (compiles all policies), the PII scanner built from
// data_classification and the trigger definition rules serve applies at
// startup (#479). Shared by single-file and directory validation so the two
// modes cannot drift.
func deepValidatePolicy(ctx context.Context, pol *policy.Policy, osc offlineServeContext) error {
	if _, err := policy.NewEngine(ctx, pol); err != nil {
		return fmt.Errorf("policy engine initialization failed: %w", err)
	}
	if err := trigger.ValidatePolicyTriggers(pol, osc.Triggers); err != nil {
		return fmt.Errorf("triggers: %w", err)
	}
	if _, err := policy.NewPIIScannerForPolicy(pol, ""); err != nil {
		return fmt.Errorf("PII scanner from policy: %w", err)
	}
	// The action catalog compiles with the same fail-closed rules serve
	// applies (closed 2020-12 schema, exact reviewer projection, trusted
	// destination), so a catalog serve would refuse is refused here first.
	// Trusted MCP sources are not discovered here (validate is offline and
	// makes no network call): their static configuration and mapping are
	// checked, and the undiscovered sources are reported truthfully —
	// `talon actions list --agent <name>` discovers and compiles them.
	if pol.Actions != nil && len(pol.Actions.Definitions) > 0 {
		cat, err := action.CompileCatalog(pol.Actions, nil)
		if err != nil {
			var undiscovered *action.SourceNotDiscoveredError
			if !errors.As(err, &undiscovered) {
				return fmt.Errorf("action catalog: %w", err)
			}
			log.Info().Strs("sources", undiscovered.IDs).Msg("action_sources_not_discovered_offline")
			cat = nil
		}
		// The effective action policy composes the company policy (#425)
		// with this use case's rules exactly as serve does, so a company /
		// use-case conflict serve would refuse is refused here first.
		ap, err := action.CompileEffectiveActionPolicy(pol, osc.Company)
		if err != nil {
			return fmt.Errorf("effective action policy: %w", err)
		}
		// Argument rules resolve against the catalog as at serve (#205).
		// With undiscovered sources the catalog is not available offline;
		// serve performs the check when it builds the generation.
		if err := ap.ValidateAgainstCatalog(cat); err != nil {
			return fmt.Errorf("effective action policy: %w", err)
		}
	}
	return nil
}

// runValidateDir validates every agent.talon.yaml under dir (#267): the same
// recursive scan and strict per-file pipeline serve startup runs, plus the
// deep checks single-file validate applies. One ✓/✗ line per file; any
// failure (or an empty directory) exits non-zero. principals is the
// configured principals_file ("" = none): it is validated against the
// scanned use cases as serve does, without the vault (a credential's secret
// is resolved when a generation is built). cfg is the operator configuration,
// nil when it is unavailable.
func runValidateDir(ctx context.Context, dir, principals string, osc offlineServeContext, cfg *config.Config) error {
	scan, scanErr := agentcatalog.Source{Dir: dir, Principals: principals}.Scan(ctx)
	if scanErr != nil && len(scan.Files) == 0 {
		fmt.Fprintf(os.Stderr, "✗ %s\n", scanErr)
		return scanErr
	}
	if len(scan.Files) == 0 {
		return fmt.Errorf("no %s found under %s — one directory per AI use case, one %s per directory (#267)",
			agentcatalog.AgentConfigFilename, dir, agentcatalog.AgentConfigFilename)
	}

	failures := 0
	for _, f := range scan.Files {
		if f.Err != nil {
			failures++
			fmt.Fprintf(os.Stderr, "✗ %s: %s\n", f.Path, f.Err)
			continue
		}
		pol := f.Agent.Policy
		if validateStrict {
			var strictErr error
			pol, strictErr = policy.LoadPolicy(ctx, filepath.Base(f.Path), true, filepath.Dir(f.Path))
			if strictErr != nil {
				failures++
				fmt.Fprintf(os.Stderr, "✗ %s: strict validation: %s\n", f.Path, strictErr)
				continue
			}
		}
		if err := deepValidatePolicy(ctx, pol, osc); err != nil {
			failures++
			fmt.Fprintf(os.Stderr, "✗ %s: %s\n", f.Path, err)
			continue
		}
		fmt.Printf("✓ %s — agent %s v%s\n", f.Path, pol.Agent.Name, pol.Agent.Version)
		warnUnenforced(os.Stderr, f.Path, policy.UnenforcedAgentSettings(pol))
		warnNativeModels(os.Stderr, f.Path, osc.Operator, pol)
		osc.Destinations.warn(ctx, os.Stderr, f.Path, pol)
		warnRetention(os.Stderr, f.Path, osc.Gateway, osc.Path, pol)
	}

	if failures > 0 {
		return fmt.Errorf("agents_dir validation failed: %d of %d file(s) invalid under %s", failures, len(scan.Files), dir)
	}
	if principals != "" {
		fmt.Printf("✓ %s — %d principal(s)\n", principals, len(scan.Principals))
	}
	fmt.Printf("✓ %d agent(s) valid under %s\n", len(scan.Agents), dir)
	if cfg == nil {
		return nil // no operator configuration: which price list applies is unknown
	}
	return validatePrices(os.Stderr, cfg, osc, pricecheck.UseCases(scan.Agents), validateStrict)
}

func init() {
	rootCmd.AddCommand(validateCmd)

	validateCmd.Flags().StringVarP(&validateFile, "file", "f", "", "policy file to validate (default: default_policy of talon.config.yaml, else agent.talon.yaml)")
	validateCmd.Flags().StringVar(&validateDir, "dir", "", "validate every agent.talon.yaml under a directory (defaults to agents_dir from talon.config.yaml when set)")
	validateCmd.Flags().BoolVar(&validateStrict, "strict", false, "enable strict validation: more policy rules, and a configured model without a price fails")
}
