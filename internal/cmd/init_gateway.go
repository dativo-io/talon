package cmd

import (
	"bytes"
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
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/pack"
	"github.com/dativo-io/talon/internal/pricing"
)

// `talon init --gateway` (#575): prepares, in the current directory, what
// the documented path for connecting an existing application needs before
// the first `talon agents add` — agents/, the installation's keys
// (talon.env), the price list (pricing/models.yaml, #760) and
// talon.config.yaml — and keeps what exists.
//
//   - Nothing is overwritten or edited: a file is a synced temporary file
//     linked into place, and os.Link refuses an existing name.
//   - Nothing is written on refusal: every existing artifact is inspected
//     first. A key file the loader would refuse, an agents entry that is not
//     a directory, or keys to be generated for a data directory that already
//     holds a vault or evidence (new keys could not open them) stop init.
//   - The order is agents/, talon.env, pricing/models.yaml, talon.config.yaml:
//     an interrupted run leaves only artifacts the next run keeps and
//     completes.
//   - No key is printed.

const (
	gatewayInitEnvFile    = "talon.env"
	gatewayInitConfigFile = "talon.config.yaml"
	gatewayInitAgentsDir  = "agents"
	gatewayInitPriceList  = config.DefaultPricingFile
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

llm:
  pricing_file: pricing/models.yaml     # the price of every model; one without a price is refused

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

// installationLayout is what an installation init creates besides agents/,
// talon.env and the price list: the configuration and, for a starter pack,
// further files next to it. `talon init --gateway` is the layout without
// further files.
type installationLayout struct {
	// Command names the invocation in messages.
	Command string
	// Config is the generated talon.config.yaml; ConfigNote describes it in
	// the result ("" for the gateway installation's).
	Config     []byte
	ConfigNote string
	// DataDir is the data_dir Config pins ("" when it pins none). An
	// installation that pins one is a project of its own: its vault and
	// evidence are in that directory, and a TALON_DATA_DIR of the caller's
	// shell, which names another installation's, is not what init inspects
	// or generates keys for.
	DataDir string
	// Marker, when set, is the first line of Config. An existing
	// talon.config.yaml is then kept only when it starts with that line:
	// any other one is another installation, whose provider, policy and
	// data the pack's files must not be put next to.
	Marker string
	// Files are created after the configuration, in order. An existing file
	// is kept when its bytes are the ones init would write; otherwise init
	// refuses.
	Files []installationFile
	// Next is printed after the result; "" prints the steps of the gateway
	// installation.
	Next string
}

type installationFile struct {
	Name, Note string
	Content    []byte
	Mode       os.FileMode
}

// gatewayInitResult is what init did with each artifact (created or kept),
// and the data directory the new keys are for ("" when none was generated).
type gatewayInitResult struct {
	Dir                          string
	Agents, Env, Config, DataDir string
	// Prices is what init did with the price list, and PriceList the file: the
	// one an existing configuration names, else pricing/models.yaml.
	Prices, PriceList string
	// ShellDataDir is the TALON_DATA_DIR of the caller's shell when the
	// layout pins another data directory: init did not use it, and says so.
	ShellDataDir string
	// Files holds the state of each further file of the layout, in order.
	Files  []string
	layout installationLayout
}

// otherInitFlags lists the init flags given besides keep. An installation
// init creates one fixed layout: every other init flag selects another path
// or changes what is written, and a --force or --dry-run it silently ignored
// would mislead.
func otherInitFlags(cmd *cobra.Command, keep string) []string {
	var others []string
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) {
		if f.Changed && f.Name != keep {
			others = append(others, "--"+f.Name)
		}
	})
	return others
}

func runGatewayInit(cmd *cobra.Command, out io.Writer) error {
	if others := otherInitFlags(cmd, "gateway"); len(others) > 0 {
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

// runInstallationPackInit is `talon init --pack <id>` for a pack marked
// Installation: the gateway installation path with the pack's configuration
// and files.
func runInstallationPackInit(cmd *cobra.Command, out io.Writer, p *pack.PackDescriptor) error {
	command := "talon init --pack " + p.ID
	if others := otherInitFlags(cmd, "pack"); len(others) > 0 {
		return fmt.Errorf("--pack %s takes no other init flag (got %s): it creates one fixed layout and never overwrites or edits a file", p.ID, strings.Join(others, ", "))
	}
	layout, err := packInstallationLayout(p, command)
	if err != nil {
		return err
	}
	dir, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("%s: %w", command, err)
	}
	res, err := initInstallation(dir, layoutDataDir(dir, layout), layout)
	if err != nil {
		return err
	}
	res.ShellDataDir = shellDataDirNotUsed(dir, layout)
	printGatewayInit(out, res)
	return nil
}

// packInstallationLayout reads an installation pack's templates: the file
// written as talon.config.yaml is the configuration, whose first line marks
// it as the pack's own; every other file is created next to it.
func packInstallationLayout(p *pack.PackDescriptor, command string) (installationLayout, error) {
	layout := installationLayout{Command: command, Next: p.PostMessage}
	templates := pack.TemplateFS()
	for _, f := range p.Files {
		content, err := templates.ReadFile(f.TemplatePath)
		if err != nil {
			return layout, fmt.Errorf("reading pack template %s: %w", f.TemplatePath, err)
		}
		if f.OutputPath == gatewayInitConfigFile {
			layout.Config, layout.ConfigNote = content, f.Description
			layout.Marker, _, _ = strings.Cut(string(content), "\n")
			var doc struct {
				DataDir string `yaml:"data_dir"`
			}
			if err := yaml.Unmarshal(content, &doc); err != nil {
				return layout, fmt.Errorf("pack %s: the generated configuration does not parse: %w", p.ID, err)
			}
			layout.DataDir = strings.TrimSpace(doc.DataDir)
			continue
		}
		if filepath.Base(f.OutputPath) != f.OutputPath || f.OutputPath == gatewayInitEnvFile || f.OutputPath == gatewayInitAgentsDir {
			return layout, fmt.Errorf("pack %s: %q cannot be a file of an installation layout", p.ID, f.OutputPath)
		}
		mode := os.FileMode(0o600)
		if strings.HasSuffix(f.OutputPath, ".sh") {
			mode = 0o700
		}
		layout.Files = append(layout.Files, installationFile{Name: f.OutputPath, Note: f.Description, Content: content, Mode: mode})
	}
	if len(layout.Config) == 0 || !strings.HasPrefix(layout.Marker, "#") {
		return layout, fmt.Errorf("pack %s: an installation pack needs a %s template that starts with a comment line", p.ID, gatewayInitConfigFile)
	}
	return layout, nil
}

// layoutDataDir resolves the data directory of an installation with this
// layout, before its configuration exists on disk. A layout that pins
// data_dir keeps its data there, relative to the installation directory
// (its commands run there), whatever TALON_DATA_DIR the caller's shell
// carries: that variable names another installation's data, the layout's
// own helper does not use it either, and inspecting it instead would refuse
// or bless the wrong directory. A layout that pins none uses what every
// command resolves.
func layoutDataDir(dir string, layout installationLayout) func() (string, error) {
	return func() (string, error) {
		switch {
		case layout.DataDir == "":
			return config.ResolveDataDir()
		case filepath.IsAbs(layout.DataDir):
			return filepath.Clean(layout.DataDir), nil
		}
		return filepath.Join(dir, layout.DataDir), nil
	}
}

// shellDataDirNotUsed returns the TALON_DATA_DIR of the caller's shell when
// the layout pins a data directory and the variable names another one ("" in
// every other case). Init did not use it, but a talon command typed in that
// shell follows the variable, not the file: the person has to be told.
func shellDataDirNotUsed(dir string, layout installationLayout) string {
	env := strings.TrimSpace(os.Getenv("TALON_DATA_DIR"))
	if env == "" || layout.DataDir == "" {
		return ""
	}
	pinned, err := layoutDataDir(dir, layout)()
	if err != nil {
		return ""
	}
	abs, err := filepath.Abs(env)
	if err != nil || filepath.Clean(abs) == pinned {
		return ""
	}
	return env
}

// initGatewayInstallation is the installation `talon init --gateway`
// creates.
func initGatewayInstallation(dir string, dataDir func() (string, error)) (*gatewayInitResult, error) {
	return initInstallation(dir, dataDir, installationLayout{Command: "talon init --gateway", Config: []byte(gatewayInitConfig)})
}

// inspectLayoutFiles decides, without writing, what init does with the
// configuration and the further files of a layout that has them or a marker.
func inspectLayoutFiles(dir string, layout *installationLayout, res *gatewayInitResult) (problems []string) {
	cfg := filepath.Join(dir, gatewayInitConfigFile)
	if layout.Marker != "" && res.Config == gatewayInitKept {
		raw, err := os.ReadFile(cfg) //nolint:gosec // G304: the installation's own configuration in the current directory
		switch first, _, _ := strings.Cut(string(raw), "\n"); {
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s cannot be read: %v", gatewayInitConfigFile, err))
		case first != layout.Marker:
			problems = append(problems, fmt.Sprintf("%s exists and was not written by '%s': this directory holds another Talon installation, and its configuration, keys and data are left as they are. Fix: run the command in a new, empty directory", gatewayInitConfigFile, layout.Command))
		}
	}
	for _, f := range layout.Files {
		state := gatewayInitKept
		raw, err := os.ReadFile(filepath.Join(dir, f.Name)) //nolint:gosec // G304: a fixed file name of the layout in the current directory
		switch {
		case errors.Is(err, fs.ErrNotExist):
			state = gatewayInitCreated
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s cannot be read: %v", f.Name, err))
		case !bytes.Equal(raw, f.Content):
			problems = append(problems, fmt.Sprintf("%s exists with other content than '%s' writes (another file of that name, an edited one, or one written by another Talon version). Init never replaces a file. Fix: move it aside, or run the command in a new, empty directory", f.Name, layout.Command))
		}
		res.Files = append(res.Files, state)
	}
	return problems
}

// initInstallation inspects dir, refuses (writing nothing) when an existing
// artifact cannot serve the layout's path, and otherwise creates what is
// missing. dataDir is called only when keys are to be generated.
func initInstallation(dir string, dataDir func() (string, error), layout installationLayout) (*gatewayInitResult, error) {
	agents := filepath.Join(dir, gatewayInitAgentsDir)
	env := filepath.Join(dir, gatewayInitEnvFile)
	cfg := filepath.Join(dir, gatewayInitConfigFile)
	res := &gatewayInitResult{Dir: dir, Agents: gatewayInitKept, Env: gatewayInitKept, Config: gatewayInitKept, layout: layout}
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
		dd, problem := gatewayInitDataDir(dataDir, layout.DataDir != "")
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
	if problem := inspectPriceList(dir, cfg, res); problem != "" {
		problems = append(problems, problem)
	}
	problems = append(problems, inspectLayoutFiles(dir, &layout, res)...)
	if len(problems) > 0 {
		return nil, fmt.Errorf("%s wrote nothing:\n  - %s", layout.Command, strings.Join(problems, "\n  - "))
	}
	if err := createGatewayArtifacts(res, agents, env, cfg); err != nil {
		return nil, err
	}
	for i, f := range layout.Files {
		if res.Files[i] != gatewayInitCreated {
			continue
		}
		if err := createNoReplace(filepath.Join(dir, f.Name), f.Content, f.Mode); err != nil {
			return nil, fmt.Errorf("creating %s: %w", f.Name, err)
		}
	}
	return res, nil
}

// inspectPriceList decides, without writing, what init does with the price
// list. An existing one is the operator's and is kept whatever it holds. A
// configuration that names another file keeps it: a list next to it that no
// process reads would only mislead.
func inspectPriceList(dir, cfg string, res *gatewayInitResult) (problem string) {
	path := filepath.Join(dir, gatewayInitPriceList)
	res.Prices, res.PriceList = gatewayInitKept, gatewayInitPriceList
	if res.Config == gatewayInitKept {
		// A configuration that does not parse is reported by every command
		// that reads it; init keeps it as it is.
		if named, err := pricingPathFromConfig(cfg); err == nil && named != path {
			res.PriceList = named
			if rel, err := filepath.Rel(dir, named); err == nil && filepath.IsLocal(rel) {
				res.PriceList = rel
			}
			return ""
		}
	}
	parent := filepath.Dir(gatewayInitPriceList)
	switch info, err := os.Stat(filepath.Join(dir, parent)); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fmt.Sprintf("%s/ cannot be inspected: %v", parent, err)
	case !info.IsDir():
		return fmt.Sprintf("%s exists and is not a directory: the price list is written to %s. Fix: move it aside", parent, gatewayInitPriceList)
	}
	switch _, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
		res.Prices = gatewayInitCreated
	case err != nil:
		return fmt.Sprintf("%s cannot be inspected: %v", gatewayInitPriceList, err)
	}
	return ""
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
	if res.Prices == gatewayInitCreated {
		path := filepath.Join(res.Dir, gatewayInitPriceList)
		//nolint:gosec // G301: prices are not secret
		err := os.MkdirAll(filepath.Dir(path), 0o755)
		if err == nil {
			err = createNoReplace(path, pricing.DefaultModelsYAML(), 0o644)
		}
		if err != nil {
			return fmt.Errorf("creating %s: %w", gatewayInitPriceList, err)
		}
	}
	if res.Config == gatewayInitCreated {
		if err := createNoReplace(cfg, res.layout.Config, 0o600); err != nil {
			return fmt.Errorf("creating %s: %w", gatewayInitConfigFile, err)
		}
	}
	return nil
}

// gatewayInitDataDir resolves the data directory keys are about to be
// generated for, and a problem when it already holds a vault or evidence:
// new keys would not decrypt the one or verify the other. pinned says the
// layout's configuration names the data directory: TALON_DATA_DIR then gives
// the installation no other one, a new directory does.
func gatewayInitDataDir(resolve func() (string, error), pinned bool) (dataDir, problem string) {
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
		otherwise := "give this installation its own data directory (TALON_DATA_DIR, set for every talon command) and run init again"
		if pinned {
			otherwise = "run the command in a new, empty directory"
		}
		return dd, fmt.Sprintf("the data directory %s already holds %s of an installation. New keys would not decrypt its secrets or verify its evidence, so none was generated. Fix: if it is this installation's, write the keys it was created with to %s yourself (mode 0600) and run init again; otherwise %s", dd, strings.Join(held, " and "), gatewayInitEnvFile, otherwise)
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

// printInitDataDir says where the installation's vault and evidence will be,
// and that a TALON_DATA_DIR init did not use still steers typed commands.
func printInitDataDir(out io.Writer, res *gatewayInitResult) {
	switch {
	case res.DataDir != "" && res.layout.DataDir != "":
		fmt.Fprintf(out, "The vault and the signed evidence of this installation will be in %s (data_dir of talon.config.yaml).\n", res.DataDir)
	case res.DataDir != "":
		fmt.Fprintf(out, "The vault and the signed evidence of this installation will be in %s (TALON_DATA_DIR moves them).\n", res.DataDir)
	}
	if res.ShellDataDir != "" {
		fmt.Fprintf(out, "TALON_DATA_DIR is set in this shell (%s) and names another data directory. Init did not use it:\nthis installation's data directory is the data_dir of its talon.config.yaml. A talon command you type in this\nshell follows the variable, not the file: for this installation's commands unset it, for example\n       (unset TALON_DATA_DIR && talon audit list)\n", res.ShellDataDir)
	}
}

// printGatewayInit says what init did and what to do next. It never prints
// a key.
func printGatewayInit(out io.Writer, res *gatewayInitResult) {
	created := res.Agents == gatewayInitCreated || res.Env == gatewayInitCreated || res.Prices == gatewayInitCreated || res.Config == gatewayInitCreated
	for _, state := range res.Files {
		created = created || state == gatewayInitCreated
	}
	if created {
		fmt.Fprintf(out, "Prepared a Talon installation in %s\n", res.Dir)
	} else {
		fmt.Fprintf(out, "Talon installation in %s: everything exists, nothing was changed\n", res.Dir)
	}
	row := func(name, state, created string) {
		if state == gatewayInitKept {
			created = "exists, not changed"
		}
		fmt.Fprintf(out, "  %-19s %-8s %s\n", name, state, created)
	}
	row("agents/", res.Agents, "one directory per AI use case; talon agents add fills it")
	row("talon.env", res.Env, "TALON_SECRETS_KEY, TALON_SIGNING_KEY, TALON_ADMIN_KEY: random 256-bit keys, mode 0600, values not shown")
	row(res.PriceList, res.Prices, "the price of every model Talon knows; costs and spending caps use it, and a model without a price is refused")
	configNote := "names talon.env and the price list, listens on 127.0.0.1, the OpenAI provider and the company policy"
	if res.layout.ConfigNote != "" {
		configNote = res.layout.ConfigNote
	}
	row("talon.config.yaml", res.Config, configNote)
	for i, f := range res.layout.Files {
		row(f.Name, res.Files[i], f.Note)
	}
	fmt.Fprintln(out)
	printInitDataDir(out, res)
	if res.Env == gatewayInitCreated {
		fmt.Fprintln(out, "Keep talon.env out of source control and keep a copy of its values in your secret manager:\nwithout TALON_SECRETS_KEY the vault cannot be decrypted, without TALON_SIGNING_KEY existing evidence cannot be verified.")
	}
	if res.layout.Next != "" {
		fmt.Fprintf(out, "\n%s\n", strings.TrimSpace(res.layout.Next))
		return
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
