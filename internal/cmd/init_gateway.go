package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/dativo-io/talon/internal/config"
)

// `talon init --gateway` (#575): prepares, in the current directory, what
// the documented path for connecting an existing application needs before
// the first `talon agents add` — agents/, the installation's keys
// (talon.env) and talon.config.yaml — and keeps what exists.
//
//   - Nothing is overwritten or edited: a file is a synced temporary file
//     linked into place, and os.Link refuses an existing name.
//   - Nothing is written on refusal: every existing artifact is inspected
//     first. A key file the loader would refuse, an agents entry that is not
//     a directory, or keys to be generated for a data directory that already
//     holds a vault or evidence (new keys could not open them) stop init.
//   - The order is agents/, talon.env, talon.config.yaml: an interrupted run
//     leaves only artifacts the next run keeps and completes.
//   - No key is printed.

const (
	gatewayInitEnvFile    = "talon.env"
	gatewayInitConfigFile = "talon.config.yaml"
	gatewayInitAgentsDir  = "agents"
)

// gatewayInitEnvHeader starts the generated talon.env.
const gatewayInitEnvHeader = `# Keys of this Talon installation, written by 'talon init --gateway'.
# Only the owner can read this file (mode 0600). Keep it out of source control
# and keep a copy in your secret manager: without TALON_SECRETS_KEY the vault
# cannot be decrypted, without TALON_SIGNING_KEY existing evidence cannot be
# verified. TALON_ADMIN_KEY is the operator credential.
`

// gatewayInitConfig is the generated talon.config.yaml. The onboarding guide
// shows it verbatim and the onboarding acceptance compares the two.
const gatewayInitConfig = `# Talon installation configuration, written by 'talon init --gateway'.
# Every AI use case registered with 'talon agents add' runs under the company
# policy below. 'talon serve' reads this file when it starts: restart it after
# a change.

# The installation's keys: every talon command run with this file loads them
# from talon.env (owner-only), so nothing has to be sourced into a shell.
credentials_file: talon.env

agents_dir: ./agents     # one directory per use case; talon agents add creates them

serve:
  host: 127.0.0.1        # talon serve listens on this machine only (--host overrides)

gateway:
  enabled: true
  providers:
    openai:
      enabled: true
      secret_name: "openai-api-key"     # the provider key, in Talon's vault
      base_url: "https://api.openai.com"
  organization_policy:
    defaults:            # each use case may replace these where the precedence allows
      pii_action: block
      daily_cost: 50
      monthly_cost: 500
    constraints:         # always bind; no use case can lift them
      forbidden_tools: ["delete_*"]
`

const (
	gatewayInitCreated = "created"
	gatewayInitKept    = "kept"
)

// gatewayInitResult is what init did with each artifact (created or kept),
// and the data directory the new keys are for ("" when none was generated).
type gatewayInitResult struct {
	Dir                          string
	Agents, Env, Config, DataDir string
}

func runGatewayInit(cmd *cobra.Command, out io.Writer) error {
	// Every other init flag selects another path or changes what is written;
	// a --force or --dry-run that --gateway silently ignored would mislead.
	var others []string
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Changed && f.Name != "gateway" {
			others = append(others, "--"+f.Name)
		}
	})
	if len(others) > 0 {
		return fmt.Errorf("--gateway takes no other init flag (got %s): it creates one fixed layout and never overwrites or edits a file", strings.Join(others, ", "))
	}
	dir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("talon init --gateway: %w", err)
	}
	// The data directory every later command resolves (TALON_DATA_DIR,
	// data_dir of an existing talon.config.yaml, else ~/.talon).
	res, err := initGatewayInstallation(dir, config.ResolveDataDir)
	if err != nil {
		return err
	}
	printGatewayInit(out, res)
	return nil
}

// initGatewayInstallation inspects dir, refuses (writing nothing) when an
// existing artifact cannot serve the documented path, and otherwise creates
// what is missing. dataDir is called only when keys are to be generated.
func initGatewayInstallation(dir string, dataDir func() (string, error)) (*gatewayInitResult, error) {
	agents := filepath.Join(dir, gatewayInitAgentsDir)
	env := filepath.Join(dir, gatewayInitEnvFile)
	cfg := filepath.Join(dir, gatewayInitConfigFile)
	res := &gatewayInitResult{Dir: dir, Agents: gatewayInitKept, Env: gatewayInitKept, Config: gatewayInitKept}
	var problems []string

	// A link to a directory is accepted; a link to nothing reads as absent
	// and then fails at os.Mkdir, the first write, so nothing is written.
	switch info, err := os.Stat(agents); {
	case errors.Is(err, fs.ErrNotExist):
		res.Agents = gatewayInitCreated
	case err != nil:
		problems = append(problems, fmt.Sprintf("%s/ cannot be inspected: %v", gatewayInitAgentsDir, err))
	case !info.IsDir():
		problems = append(problems, fmt.Sprintf("%s exists and is not a directory: talon.config.yaml's agents_dir names it. Fix: move it aside", gatewayInitAgentsDir))
	}
	switch _, err := config.ReadCredentialsFile(env); {
	case errors.Is(err, fs.ErrNotExist):
		res.Env = gatewayInitCreated
		dd, problem := gatewayInitDataDir(dataDir)
		if res.DataDir = dd; problem != "" {
			problems = append(problems, problem)
		}
	case err != nil:
		problems = append(problems, fmt.Sprintf("%s exists but is not a key file talon can load: %v. Init never edits an existing key file: fix it (exactly TALON_SECRETS_KEY, TALON_SIGNING_KEY and TALON_ADMIN_KEY as NAME=value lines, mode 0600), or move it aside to have init generate all three keys", gatewayInitEnvFile, err))
	}
	switch _, err := os.Lstat(cfg); {
	case errors.Is(err, fs.ErrNotExist):
		res.Config = gatewayInitCreated
	case err != nil:
		problems = append(problems, fmt.Sprintf("%s cannot be inspected: %v", gatewayInitConfigFile, err))
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("talon init --gateway wrote nothing:\n  - %s", strings.Join(problems, "\n  - "))
	}
	if err := createGatewayArtifacts(res, agents, env, cfg); err != nil {
		return nil, err
	}
	return res, nil
}

// createGatewayArtifacts creates, in order, what inspection found missing.
func createGatewayArtifacts(res *gatewayInitResult, agents, env, cfg string) error {
	if res.Agents == gatewayInitCreated {
		if err := os.Mkdir(agents, 0o700); err != nil {
			return fmt.Errorf("creating %s/: %w", gatewayInitAgentsDir, err)
		}
	}
	if res.Env == gatewayInitCreated {
		content, err := newGatewayEnvFile()
		if err == nil {
			err = createNoReplace(env, content, 0o600)
		}
		if err != nil {
			return fmt.Errorf("creating %s: %w", gatewayInitEnvFile, err)
		}
	}
	if res.Config == gatewayInitCreated {
		if err := createNoReplace(cfg, []byte(gatewayInitConfig), 0o600); err != nil {
			return fmt.Errorf("creating %s: %w", gatewayInitConfigFile, err)
		}
	}
	return nil
}

// gatewayInitDataDir resolves the data directory keys are about to be
// generated for, and a problem when it already holds a vault or evidence:
// new keys would not decrypt the one or verify the other.
func gatewayInitDataDir(resolve func() (string, error)) (dataDir, problem string) {
	dd, err := resolve()
	if err != nil {
		return "", fmt.Sprintf("the data directory the keys are for cannot be resolved (%v). Fix the cause, then run init again", err)
	}
	probe := &config.Config{DataDir: dd}
	var held []string
	for _, store := range []string{probe.SecretsDBPath(), probe.EvidenceDBPath()} {
		switch _, err := os.Lstat(store); {
		case err == nil:
			held = append(held, filepath.Base(store))
		case !errors.Is(err, fs.ErrNotExist):
			return dd, fmt.Sprintf("%s cannot be inspected (%v), so it is not known whether new keys could open it", store, err)
		}
	}
	if len(held) > 0 {
		return dd, fmt.Sprintf("the data directory %s already holds %s of an installation. New keys would not decrypt its secrets or verify its evidence, so none was generated. Fix: if it is this installation's, write the keys it was created with to %s yourself (mode 0600) and run init again; otherwise give this installation its own data directory (TALON_DATA_DIR, set for every talon command) and run init again", dd, strings.Join(held, " and "), gatewayInitEnvFile)
	}
	return dd, ""
}

// newGatewayEnvFile renders talon.env with three new random 256-bit keys.
func newGatewayEnvFile() ([]byte, error) {
	var b strings.Builder
	b.WriteString(gatewayInitEnvHeader)
	for _, name := range config.CredentialNames() {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, fmt.Errorf("generating %s: %w", name, err)
		}
		b.WriteString(name + "=" + hex.EncodeToString(key) + "\n")
	}
	return []byte(b.String()), nil
}

// createNoReplace creates path with content and mode, complete or not at
// all, and never in place of an existing file: the content is written to a
// temporary file in the same directory, synced, and linked into place
// (os.Link refuses an existing target, reported as fs.ErrExist).
func createNoReplace(path string, content []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	err = writeSynced(tmp, content, mode)
	if err == nil {
		err = os.Link(tmpName, path)
	}
	if rerr := os.Remove(tmpName); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) && err == nil {
		err = fmt.Errorf("the temporary file %s could not be removed (%v); it holds the same content: remove it", tmpName, rerr)
	}
	if err == nil {
		_ = syncDir(dir) // the file is complete; durability of the name is best effort
	}
	return err
}

func writeSynced(f *os.File, content []byte, mode os.FileMode) error {
	err := f.Chmod(mode)
	if err == nil {
		_, err = f.Write(content)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// printGatewayInit says what init did and what to do next. It never prints
// a key.
func printGatewayInit(out io.Writer, res *gatewayInitResult) {
	if res.Agents == gatewayInitCreated || res.Env == gatewayInitCreated || res.Config == gatewayInitCreated {
		fmt.Fprintf(out, "Prepared a Talon installation in %s\n", res.Dir)
	} else {
		fmt.Fprintf(out, "Talon installation in %s: everything exists, nothing was changed\n", res.Dir)
	}
	row := func(name, state, created string) {
		if state == gatewayInitKept {
			created = "exists, not changed"
		}
		fmt.Fprintf(out, "  %-18s %-8s %s\n", name, state, created)
	}
	row("agents/", res.Agents, "one directory per AI use case; talon agents add fills it")
	row("talon.env", res.Env, "TALON_SECRETS_KEY, TALON_SIGNING_KEY, TALON_ADMIN_KEY: random 256-bit keys, mode 0600, values not shown")
	row("talon.config.yaml", res.Config, "names talon.env, listens on 127.0.0.1, the OpenAI provider and the company policy")
	fmt.Fprintln(out)
	if res.DataDir != "" {
		fmt.Fprintf(out, "The vault and the signed evidence of this installation will be in %s (TALON_DATA_DIR moves them).\n", res.DataDir)
	}
	if res.Env == gatewayInitCreated {
		fmt.Fprintln(out, "Keep talon.env out of source control and keep a copy of its values in your secret manager:\nwithout TALON_SECRETS_KEY the vault cannot be decrypted, without TALON_SIGNING_KEY existing evidence cannot be verified.")
	}
	if res.Config == gatewayInitCreated {
		fmt.Fprintln(out, "Every talon command in this directory loads the keys from talon.env: nothing to source.")
		fmt.Fprintln(out, "Review the company policy (gateway.organization_policy in talon.config.yaml) before you register an application.")
	} else {
		fmt.Fprintln(out, "talon.config.yaml existed and was not changed: the steps below assume the file init generates (it names talon.env\nand listens on 127.0.0.1); check yours with talon doctor.")
	}
	_, _ = io.WriteString(out, `
Next, from this directory:
  1. Store the provider key in the vault (the value comes from stdin, never an argument):
       printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key
  2. Register your application:
       talon agents add <name> --owner <team>
  3. Start Talon:
       talon serve --gateway
  4. In a second terminal in this directory, check the installation and the running server:
       talon doctor
Guide: docs/guides/add-talon-to-existing-app.md
`)
}
