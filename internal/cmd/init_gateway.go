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
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/config"
)

// `talon init --gateway` (#575): prepares, in the current directory, what
// the documented path for connecting an existing application needs before
// the first `talon agents add` — the installation's keys (talon.env), the
// gateway configuration with the provider and the company policy
// (talon.config.yaml) and the agents directory — and keeps what exists.
//
// Guarantees:
//
//   - Nothing is overwritten or edited. A file is created only under a name
//     that does not exist (a synced temporary file linked into place;
//     os.Link refuses an existing target), so a repeated or concurrent init
//     keeps every key, policy and identity that exists.
//   - Nothing is half-done on refusal. Every existing artifact is inspected
//     before anything is written; when one cannot serve the path (a key file
//     other users can read or that lacks a key, an agents path that is not a
//     directory, keys to be generated for a data directory that already holds
//     a vault or evidence), init writes nothing and says why.
//   - No state is touched. The data directory is only looked at: new keys
//     would not decrypt an existing vault or verify existing evidence, so
//     init refuses to generate them there.
//   - No secret is printed. Keys exist in memory and in talon.env only.
//
// The order of creation is agents/, talon.env, talon.config.yaml: the
// configuration is the last artifact, so an interrupted init leaves only
// artifacts a re-run keeps and completes.

const (
	gatewayInitEnvFile    = "talon.env"
	gatewayInitConfigFile = "talon.config.yaml"
	gatewayInitAgentsDir  = "agents"
)

// gatewayInitKeys are the installation keys talon.env holds, in file order.
var gatewayInitKeys = []string{"TALON_SECRETS_KEY", "TALON_SIGNING_KEY", "TALON_ADMIN_KEY"}

// gatewayInitEnvHeader starts the generated talon.env.
const gatewayInitEnvHeader = `# Keys of this Talon installation, written by 'talon init --gateway'.
# Only the owner can read this file (mode 0600). Keep it out of source control
# and keep a copy in your secret manager: without TALON_SECRETS_KEY the vault
# cannot be decrypted, without TALON_SIGNING_KEY existing evidence cannot be
# verified. TALON_ADMIN_KEY is the operator credential.
`

// gatewayInitConfig is the generated talon.config.yaml. The onboarding guide
// shows it verbatim and the onboarding acceptance compares the two, so a
// change here is a change of the guide (docs/guides/add-talon-to-existing-app.md).
const gatewayInitConfig = `# Talon installation configuration, written by 'talon init --gateway'.
# Every AI use case registered with 'talon agents add' runs under the company
# policy below. 'talon serve' reads this file when it starts: restart it after
# a change.

# The installation's keys: every talon command run with this file loads them
# from talon.env (owner-only), so nothing has to be sourced into a shell.
credentials_file: talon.env

agents_dir: ./agents     # one directory per use case; talon agents add creates them

serve:                   # where talon serve listens when --host/--port are not given
  host: 127.0.0.1        # this machine only; other machines go through a TLS proxy
  port: 8080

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

// gatewayInitOtherFlags are every other init flag. Each selects another init
// path or changes what is written, while --gateway writes one fixed layout
// and never overwrites (a --force or --dry-run that is silently ignored would
// mislead), so --gateway takes none of them.
var gatewayInitOtherFlags = []string{
	"name", "owner", "minimal", "pack", "scaffold", "dry-run", "force", "verify", "skip-verify",
	"list-providers", "list-packs", "list-features", "list-compliance",
	"agent-output", "infra-output", "provider", "region", "data-sovereignty", "features", "compliance",
}

// What init did with each artifact.
const (
	gatewayInitCreated = "created"
	gatewayInitKept    = "kept"
	// gatewayInitSkipped: agents/ is created together with the configuration
	// that names it; next to an existing configuration it is left to
	// `talon agents add`, which creates the agents_dir that file names.
	gatewayInitSkipped = "skipped"
)

// gatewayInitResult is what init did, per artifact.
type gatewayInitResult struct {
	Dir                 string
	Agents, Env, Config string
	// ConfigAsGenerated: talon.config.yaml is the file init generates (now or
	// in an earlier run), so the next steps it prints name its provider and
	// rely on its serve block.
	ConfigAsGenerated bool
	// LoadsKeys: talon.config.yaml names talon.env as its credentials file,
	// so every command run with it loads the keys (nothing to source).
	LoadsKeys bool
	// DataDir is where the generated keys' vault and evidence will be ("" when
	// talon.env was kept and no key was generated).
	DataDir string
}

// gatewayInitRefusal is why init wrote nothing: every problem found, each
// with its fix.
type gatewayInitRefusal struct{ problems []string }

func (r *gatewayInitRefusal) Error() string {
	return "talon init --gateway wrote nothing:\n  - " + strings.Join(r.problems, "\n  - ")
}

func runGatewayInit(cmd *cobra.Command, out io.Writer) error {
	var others []string
	for _, name := range gatewayInitOtherFlags {
		if cmd.Flags().Changed(name) {
			others = append(others, "--"+name)
		}
	}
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

// initGatewayInstallation inspects dir, refuses when an existing artifact
// cannot serve the documented path, and otherwise creates what is missing.
// dataDir resolves the data directory; it is called only when keys are to
// be generated.
func initGatewayInstallation(dir string, dataDir func() (string, error)) (*gatewayInitResult, error) {
	plan, err := inspectGatewayInstallation(dir, dataDir)
	if err != nil {
		return nil, err
	}
	res := &gatewayInitResult{Dir: dir, Agents: gatewayInitKept, Env: gatewayInitKept, Config: gatewayInitKept, DataDir: plan.dataDir}
	switch {
	case plan.agentsPresent:
	case plan.configPresent:
		res.Agents = gatewayInitSkipped
	default:
		created, err := createGatewayAgentsDir(plan.agentsPath)
		if err != nil {
			return nil, err
		}
		if created {
			res.Agents = gatewayInitCreated
		}
	}
	if !plan.envPresent {
		created, err := createGatewayEnvFile(plan.envPath)
		if err != nil {
			return nil, err
		}
		if created {
			res.Env = gatewayInitCreated
		} else {
			res.DataDir = "" // another init's keys were kept; none of ours was written
		}
	}
	if !plan.configPresent {
		switch err := createNoReplace(plan.configPath, []byte(gatewayInitConfig), 0o600); {
		case err == nil:
			res.Config = gatewayInitCreated
		case errors.Is(err, fs.ErrExist):
			// Created meanwhile: kept, as every existing configuration is.
		default:
			return nil, fmt.Errorf("creating %s: %w", gatewayInitConfigFile, err)
		}
	}
	// Read only to choose the words of the next steps; an edited file is never
	// judged here (talon doctor and talon agents add say what it lacks).
	raw, err := os.ReadFile(plan.configPath)
	res.ConfigAsGenerated = err == nil && string(raw) == gatewayInitConfig
	res.LoadsKeys = err == nil && namesKeyFile(raw)
	return res, nil
}

// namesKeyFile reports whether a talon.config.yaml names talon.env as its
// credentials file.
func namesKeyFile(raw []byte) bool {
	var doc map[string]any
	if yaml.Unmarshal(raw, &doc) != nil {
		return false
	}
	name, _ := doc[config.KeyCredentialsFile].(string)
	return name == gatewayInitEnvFile
}

// gatewayInitPlan is what the inspection found: which artifacts exist and,
// when keys are to be generated, the data directory they are for.
type gatewayInitPlan struct {
	agentsPath, envPath, configPath          string
	agentsPresent, envPresent, configPresent bool
	dataDir                                  string
}

// inspectGatewayInstallation reads dir (and the data directory, when keys
// are to be generated) and returns every problem at once as a refusal.
func inspectGatewayInstallation(dir string, dataDir func() (string, error)) (*gatewayInitPlan, error) {
	p := &gatewayInitPlan{
		agentsPath: filepath.Join(dir, gatewayInitAgentsDir),
		envPath:    filepath.Join(dir, gatewayInitEnvFile),
		configPath: filepath.Join(dir, gatewayInitConfigFile),
	}
	var problems []string
	note := func(problem string) {
		if problem != "" {
			problems = append(problems, problem)
		}
	}
	var problem string
	p.agentsPresent, problem = inspectGatewayAgentsDir(p.agentsPath)
	note(problem)
	p.envPresent, problem = inspectGatewayEnvFile(p.envPath)
	note(problem)
	var err error
	if p.configPresent, err = entryExists(p.configPath); err != nil {
		note(fmt.Sprintf("%s cannot be inspected: %v", gatewayInitConfigFile, err))
	}
	if !p.envPresent {
		p.dataDir, problem = gatewayInitDataDir(dataDir)
		note(problem)
	}
	if len(problems) > 0 {
		return nil, &gatewayInitRefusal{problems: problems}
	}
	return p, nil
}

// createGatewayEnvFile writes talon.env with new keys; created is false when
// another process created the file meanwhile and it is usable (its keys are
// the installation's; ours are discarded unseen).
func createGatewayEnvFile(path string) (created bool, err error) {
	content, err := newGatewayEnvFile()
	if err != nil {
		return false, err
	}
	switch err := createNoReplace(path, content, 0o600); {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrExist):
		if _, problem := inspectGatewayEnvFile(path); problem != "" {
			return false, fmt.Errorf("%s was created by another process while init ran, and it cannot be used: %s", gatewayInitEnvFile, problem)
		}
		return false, nil
	default:
		return false, fmt.Errorf("creating %s: %w", gatewayInitEnvFile, err)
	}
}

// inspectGatewayAgentsDir reports whether agents/ exists, and a problem when
// it exists but is not a directory (a symbolic link to a directory is
// accepted). The entry is classified from one Lstat and a link is followed
// only when it is one: a Stat that finds nothing followed by an Lstat that
// finds something is not a dangling link when a concurrent init created the
// directory in between (init itself never creates a link).
func inspectGatewayAgentsDir(path string) (present bool, problem string) {
	linfo, err := os.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, ""
	case err != nil:
		return true, fmt.Sprintf("%s/ cannot be inspected: %v", gatewayInitAgentsDir, err)
	case linfo.Mode()&fs.ModeSymlink == 0:
		if !linfo.IsDir() {
			return true, fmt.Sprintf("%s exists and is not a directory: talon.config.yaml's agents_dir names it. Fix: move it aside", gatewayInitAgentsDir)
		}
		return true, ""
	}
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return true, fmt.Sprintf("%s/ is a symbolic link to nothing. Fix: remove it or point it at a directory", gatewayInitAgentsDir)
	case err != nil:
		return true, fmt.Sprintf("%s/ cannot be inspected: %v", gatewayInitAgentsDir, err)
	case !info.IsDir():
		return true, fmt.Sprintf("%s exists and is not a directory: talon.config.yaml's agents_dir names it. Fix: move it aside", gatewayInitAgentsDir)
	}
	return true, ""
}

// inspectGatewayEnvFile reports whether talon.env exists, and a problem when
// it exists but is not a key file every command can load: the checks and
// the format of config.ReadCredentialsFile (owner-only regular file, not a
// symbolic link, exactly the three keys). Init never edits the file.
func inspectGatewayEnvFile(path string) (present bool, problem string) {
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return false, ""
	}
	if _, err := config.ReadCredentialsFile(path); err != nil {
		return true, fmt.Sprintf("%s exists but is not a key file talon can load: %v. Init never edits an existing key file: fix it (it holds exactly TALON_SECRETS_KEY, TALON_SIGNING_KEY and TALON_ADMIN_KEY as NAME=value lines, mode 0600), or move it aside to have init generate all three keys", gatewayInitEnvFile, err)
	}
	return true, ""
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
		present, err := entryExists(store)
		if err != nil {
			return dd, fmt.Sprintf("%s cannot be inspected (%v), so it is not known whether new keys could open it", store, err)
		}
		if present {
			held = append(held, filepath.Base(store))
		}
	}
	if len(held) > 0 {
		return dd, fmt.Sprintf("the data directory %s already holds %s of an installation. New keys would not decrypt its secrets or verify its evidence, so none was generated. Fix: if it is this installation's, write the keys it was created with to %s yourself (mode 0600) and run init again; otherwise give this installation its own data directory (TALON_DATA_DIR, set for every talon command) and run init again", dd, strings.Join(held, " and "), gatewayInitEnvFile)
	}
	return dd, ""
}

// createGatewayAgentsDir creates agents/, owner-only like the rest of what
// init writes; created is false when it appeared meanwhile.
func createGatewayAgentsDir(path string) (created bool, err error) {
	err = os.Mkdir(path, 0o700)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, fs.ErrExist) {
		if info, serr := os.Stat(path); serr == nil && info.IsDir() {
			return false, nil
		}
	}
	return false, fmt.Errorf("creating %s/: %w", gatewayInitAgentsDir, err)
}

// newGatewayEnvFile renders talon.env with three new random 256-bit keys.
func newGatewayEnvFile() ([]byte, error) {
	var b strings.Builder
	b.WriteString(gatewayInitEnvHeader)
	for _, name := range gatewayInitKeys {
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
	if rerr := os.Remove(tmpName); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
		if err == nil {
			return fmt.Errorf("%s was created, but its temporary second name %s could not be removed (%v); it holds the same content: remove it", filepath.Base(path), tmpName, rerr)
		}
		return fmt.Errorf("%w; the temporary file %s could not be removed (%v); it holds the content that was to be written: remove it", err, tmpName, rerr)
	}
	if err != nil {
		return err
	}
	// The new name is durable once the directory is synced; a failure here
	// leaves a complete file and is not worth failing the command for.
	_ = syncDir(dir)
	return nil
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

// entryExists reports whether a directory entry of the name exists (a
// symbolic link counts, whatever it points to).
func entryExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// printGatewayInitRows says what init did with each artifact.
func printGatewayInitRows(out io.Writer, res *gatewayInitResult) {
	if res.Agents == gatewayInitCreated || res.Env == gatewayInitCreated || res.Config == gatewayInitCreated {
		fmt.Fprintf(out, "Prepared a Talon installation in %s\n", res.Dir)
	} else {
		fmt.Fprintf(out, "Talon installation in %s: everything exists, nothing was changed\n", res.Dir)
	}
	row := func(name, state, what string) { fmt.Fprintf(out, "  %-18s %-8s %s\n", name, state, what) }
	switch res.Agents {
	case gatewayInitCreated:
		row("agents/", res.Agents, "one directory per AI use case; talon agents add fills it")
	case gatewayInitSkipped:
		row("agents/", "-", "not created next to an existing talon.config.yaml: talon agents add creates the agents_dir it names")
	default:
		row("agents/", res.Agents, "exists, not changed")
	}
	if res.Env == gatewayInitCreated {
		row("talon.env", res.Env, "TALON_SECRETS_KEY, TALON_SIGNING_KEY, TALON_ADMIN_KEY: random 256-bit keys, mode 0600, values not shown")
	} else {
		row("talon.env", res.Env, "exists, not changed (only the owner can read it; it sets the three keys)")
	}
	if res.Config == gatewayInitCreated {
		row("talon.config.yaml", res.Config, "the keys file, agents_dir, the loopback listener, the OpenAI provider and the company policy")
	} else {
		row("talon.config.yaml", res.Config, "exists, not changed")
	}
}

// printGatewayInit says what init did and exactly what to do next. It never
// prints a key.
func printGatewayInit(out io.Writer, res *gatewayInitResult) {
	printGatewayInitRows(out, res)
	var notes []string
	if res.Env == gatewayInitCreated {
		if res.DataDir != "" {
			notes = append(notes, fmt.Sprintf("The vault and the signed evidence of this installation will be in %s (TALON_DATA_DIR moves them).", res.DataDir))
		}
		notes = append(notes, "Keep talon.env out of source control and keep a copy of its values in your secret manager:\nwithout TALON_SECRETS_KEY the vault cannot be decrypted, without TALON_SIGNING_KEY existing evidence cannot be verified.")
	}
	switch {
	case res.Config == gatewayInitCreated:
		notes = append(notes, "Review the company policy (gateway.organization_policy in talon.config.yaml) before you register an application.")
	case !res.ConfigAsGenerated:
		notes = append(notes, "talon.config.yaml is not the file init generates. The provider step below stores the key the generated file names (openai-api-key):\nstore the key of each provider yours names instead (gateway.providers.<name>.secret_name), and check it with: talon doctor")
	}
	if len(notes) > 0 {
		fmt.Fprintf(out, "\n%s\n", strings.Join(notes, "\n"))
	}
	var steps [][2]string
	if res.LoadsKeys {
		fmt.Fprintf(out, "\nEvery talon command run in this directory loads the keys from talon.env: nothing to source.\n")
	} else {
		steps = append(steps, [2]string{"Load the keys, in every new shell that runs talon (talon.config.yaml does not name talon.env):", "set -a; . ./talon.env; set +a"})
	}
	steps = append(steps,
		[2]string{"Store the provider key in the vault (the value comes from stdin, never an argument):", `printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key`},
		[2]string{"Register your application:", "talon agents add <name> --owner <team>"})
	if res.ConfigAsGenerated {
		steps = append(steps, [2]string{"Start Talon (it listens on 127.0.0.1:8080, the serve block of talon.config.yaml):", "talon serve --gateway"})
	} else {
		steps = append(steps, [2]string{"Start Talon, bound to this machine:", "talon serve --host 127.0.0.1 --port 8080 --gateway"})
	}
	steps = append(steps, [2]string{"In a second terminal in this directory, check the installation and the running gateway:", "talon doctor"})
	fmt.Fprintf(out, "\nNext, from this directory:\n")
	for i, st := range steps {
		fmt.Fprintf(out, "  %d. %s\n       %s\n", i+1, st[0], st[1])
	}
	fmt.Fprintf(out, "Guide: docs/guides/add-talon-to-existing-app.md\n")
}
