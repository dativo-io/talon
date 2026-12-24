package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/pack"
)

// `talon init --pack fleet-quickstart` (#575): the starter pack is created on
// the gateway installation path. It generates the keys the same way, keeps
// its data inside the directory, never replaces a file, refuses a directory
// that holds another installation, and completes an interrupted init.

const fleetPackCommand = "talon init --pack fleet-quickstart"

func fleetLayout(t *testing.T) installationLayout {
	t.Helper()
	p, ok := pack.FindByID("fleet-quickstart")
	require.True(t, ok)
	require.True(t, p.Installation)
	layout, err := packInstallationLayout(&p, fleetPackCommand)
	require.NoError(t, err)
	return layout
}

// initFleetIn runs the pack's init in dir with no data directory named by the
// environment: the pack's own data_dir decides.
func initFleetIn(t *testing.T, dir string) (*gatewayInitResult, error) {
	t.Helper()
	t.Setenv("TALON_DATA_DIR", "")
	layout := fleetLayout(t)
	return initInstallation(dir, layoutDataDir(dir, layout), layout)
}

func TestInitFleetQuickstart_CreatesTheInstallation(t *testing.T) {
	dir, _ := gatewayInitDirs(t)
	res, err := initFleetIn(t, dir)
	require.NoError(t, err)

	// Exactly these: no agent.talon.yaml, no data yet.
	require.Equal(t, []string{"agents", "pricing", "quickstart.sh", "talon.config.yaml", "talon.env"}, entries(t, dir))
	requireMode(t, filepath.Join(dir, "agents"), 0o700)
	requireMode(t, filepath.Join(dir, "talon.env"), 0o600)
	requireMode(t, filepath.Join(dir, "talon.config.yaml"), 0o600)
	requireMode(t, filepath.Join(dir, "quickstart.sh"), 0o700)
	require.Empty(t, entries(t, filepath.Join(dir, "agents")), "use cases are registered with talon agents add, not pre-created")

	// Three random keys, by the generator of `talon init --gateway`.
	keys := gatewayEnvEntries(t, dir)
	require.Len(t, keys, 3)
	seen := map[string]bool{}
	for _, name := range config.CredentialNames() {
		require.Regexp(t, hexKeyRe, keys[name], name)
		require.False(t, seen[keys[name]], "every key is its own random value")
		seen[keys[name]] = true
	}

	// The keys are for the data directory inside the installation.
	require.Equal(t, filepath.Join(dir, ".talon"), res.DataDir)
	require.Equal(t, []string{gatewayInitCreated}, res.Files)

	out := new(bytes.Buffer)
	printGatewayInit(out, res)
	require.Contains(t, out.String(), "Prepared a Talon installation in "+dir)
	require.Contains(t, out.String(), "quickstart.sh")
	require.Contains(t, out.String(), "bash ./quickstart.sh")
	require.NotContains(t, out.String(), "talon secrets set openai-api-key", "the gateway installation's next steps are not this pack's")
	for _, key := range keys {
		require.NotContains(t, out.String(), key)
	}
}

// The generated configuration: every key is read by a loader, it validates
// against the published schema, the listener is this machine only, the data
// stays in the directory, and the only provider address is the synthetic
// provider's port on 127.0.0.1.
func TestInitFleetQuickstart_GeneratedConfig(t *testing.T) {
	layout := fleetLayout(t)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(layout.Config, &doc))
	consumed := config.ConsumedTopLevelKeys()
	for key := range doc {
		require.True(t, consumed[key], "the generated talon.config.yaml writes %q, which no loader reads", key)
	}
	require.Equal(t, "talon.env", doc[config.KeyCredentialsFile])
	require.Equal(t, ".talon", doc[config.KeyDataDir])
	require.Equal(t, "./agents", doc[config.KeyAgentsDir])
	require.Equal(t, map[string]any{"host": "127.0.0.1"}, doc["serve"])

	gw := doc["gateway"].(map[string]any)
	providers := gw["providers"].(map[string]any)
	require.Len(t, providers, 1)
	openai := providers["openai"].(map[string]any)
	require.Regexp(t, `^http://127\.0\.0\.1:[0-9]+$`, openai["base_url"])
	require.Equal(t, []any{"gpt-4o-mini", "gpt-4o"}, openai["allowed_models"])
	org := gw["organization_policy"].(map[string]any)
	require.Equal(t, "block", org["defaults"].(map[string]any)["pii_action"])
	require.NotEmpty(t, org["constraints"].(map[string]any)["forbidden_tools"])
	require.NotContains(t, string(layout.Config), "api.openai.com\"\n      allowed", "the generated provider address is never a real provider's")

	schema, err := os.ReadFile(filepath.Join("..", "..", "schemas", "talon.config.schema.json"))
	require.NoError(t, err)
	js, err := json.Marshal(doc)
	require.NoError(t, err)
	res, err := gojsonschema.Validate(gojsonschema.NewBytesLoader(schema), gojsonschema.NewBytesLoader(js))
	require.NoError(t, err)
	require.True(t, res.Valid(), "%v", res.Errors())
}

// The helper refuses a configuration that is not the pack's by comparing its
// first line; init keeps an existing configuration by the same line. They are
// one string in three places: the template, the helper and this pin.
func TestInitFleetQuickstart_MarkerIsSharedWithTheHelper(t *testing.T) {
	layout := fleetLayout(t)
	require.Equal(t, "# Talon fleet quickstart, written by 'talon init --pack fleet-quickstart'.", layout.Marker)
	require.Len(t, layout.Files, 1)
	script := string(layout.Files[0].Content)
	require.Equal(t, "quickstart.sh", layout.Files[0].Name)
	require.Contains(t, script, "MARKER=\""+layout.Marker+"\"\n")
	// The helper appends the stricter rule to the policies block that ends
	// the file `talon agents add` writes.
	require.True(t, strings.HasSuffix(agentsAddTemplate, "\npolicies:\n  cost_limits: {}   # inherit organization_policy.defaults daily_cost / monthly_cost\n"),
		"quickstart.sh appends to the policies block at the end of the registered file; keep them in step")
	require.Contains(t, script, `= "  cost_limits:" ]`)
}

func TestInitFleetQuickstart_RepeatedRunChangesNothing(t *testing.T) {
	dir, _ := gatewayInitDirs(t)
	_, err := initFleetIn(t, dir)
	require.NoError(t, err)
	before := treeState(t, dir)

	res, err := initFleetIn(t, dir)
	require.NoError(t, err)
	require.Equal(t, before, treeState(t, dir))
	require.Equal(t, []string{gatewayInitKept, gatewayInitKept, gatewayInitKept}, []string{res.Agents, res.Env, res.Config})
	require.Equal(t, []string{gatewayInitKept}, res.Files)
	out := new(bytes.Buffer)
	printGatewayInit(out, res)
	require.Contains(t, out.String(), "everything exists, nothing was changed")
}

// The configuration is the operator's to edit: an edited one that still
// starts with the pack's line is kept as it is.
func TestInitFleetQuickstart_KeepsAnEditedConfiguration(t *testing.T) {
	dir, _ := gatewayInitDirs(t)
	_, err := initFleetIn(t, dir)
	require.NoError(t, err)
	cfg := filepath.Join(dir, "talon.config.yaml")
	raw, err := os.ReadFile(cfg)
	require.NoError(t, err)
	edited := strings.Replace(string(raw), "daily_cost: 10", "daily_cost: 3", 1)
	require.NotEqual(t, string(raw), edited)
	require.NoError(t, os.WriteFile(cfg, []byte(edited), 0o600))
	before := treeState(t, dir)

	res, err := initFleetIn(t, dir)
	require.NoError(t, err)
	require.Equal(t, gatewayInitKept, res.Config)
	require.Equal(t, before, treeState(t, dir))
}

// An init that stopped part-way left only artifacts the next run keeps: it
// creates what is missing and changes nothing that exists.
func TestInitFleetQuickstart_CompletesAnInterruptedInit(t *testing.T) {
	ownEnv := "# kept\nTALON_SECRETS_KEY=" + strings.Repeat("1", 64) + "\nTALON_SIGNING_KEY=" + strings.Repeat("2", 64) + "\nTALON_ADMIN_KEY=" + strings.Repeat("3", 64) + "\n"
	layout := fleetLayout(t)
	for _, tc := range []struct {
		name                string
		agents, env, config bool
	}{
		{name: "after agents", agents: true},
		{name: "after the key file", agents: true, env: true},
		{name: "after the configuration", agents: true, env: true, config: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := gatewayInitDirs(t)
			if tc.agents {
				require.NoError(t, os.Mkdir(filepath.Join(dir, "agents"), 0o700))
			}
			if tc.env {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.env"), []byte(ownEnv), 0o600))
			}
			if tc.config {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.config.yaml"), layout.Config, 0o600))
			}
			before := treeState(t, dir)

			res, err := initFleetIn(t, dir)
			require.NoError(t, err)
			require.Equal(t, []string{"agents", "pricing", "quickstart.sh", "talon.config.yaml", "talon.env"}, entries(t, dir))
			after := treeState(t, dir)
			for name, state := range before {
				if name == "." {
					continue // the directory itself gained entries
				}
				require.Equal(t, state, after[name], "%s existed and must be unchanged", name)
			}
			require.Equal(t, []string{gatewayInitCreated}, res.Files)
			if tc.env {
				require.Equal(t, strings.Repeat("1", 64), gatewayEnvEntries(t, dir)["TALON_SECRETS_KEY"], "an existing key file is kept, never regenerated")
			}
		})
	}
}

// Init refuses, writing nothing, whatever it cannot put the quickstart next
// to: another installation's configuration, another file under the helper's
// name, or a data directory that already holds a vault or evidence.
func TestInitFleetQuickstart_RefusesAndWritesNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, dir string)
		want    string
	}{
		{
			name: "the configuration of talon init --gateway",
			prepare: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte(gatewayInitConfig), 0o600))
			},
			want: "talon.config.yaml exists and was not written by 'talon init --pack fleet-quickstart': this directory holds another Talon installation",
		},
		{
			name: "a whole gateway installation",
			prepare: func(t *testing.T, dir string) {
				_, err := initGatewayInstallation(dir, func() (string, error) { return filepath.Join(dir, "elsewhere"), nil })
				require.NoError(t, err)
			},
			want: "this directory holds another Talon installation",
		},
		{
			name: "an unrelated quickstart.sh",
			prepare: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "quickstart.sh"), []byte("#!/bin/sh\necho mine\n"), 0o755))
			},
			want: "quickstart.sh exists with other content",
		},
		{
			name: "a vault in the project's data directory",
			prepare: func(t *testing.T, dir string) {
				require.NoError(t, os.Mkdir(filepath.Join(dir, ".talon"), 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dir, ".talon", "secrets.db"), []byte("vault"), 0o600))
			},
			want: "already holds secrets.db of an installation",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := gatewayInitDirs(t)
			tc.prepare(t, dir)
			before := treeState(t, dir)
			_, err := initFleetIn(t, dir)
			require.Error(t, err)
			require.Contains(t, err.Error(), fleetPackCommand+" wrote nothing:")
			require.Contains(t, err.Error(), tc.want)
			require.Equal(t, before, treeState(t, dir), "a refused init writes nothing")
		})
	}
}

// The pack pins its data directory inside the project, and its helper ignores
// the TALON_* variables of the caller's shell. Init agrees with both: a
// TALON_DATA_DIR that names another installation's data neither stops the
// init nor moves the project's data, nothing is written there, and the person
// is told that a talon command typed in that shell still follows the variable.
func TestInitFleetQuickstart_ShellDataDirectoryIsNotThisInstallations(t *testing.T) {
	dir, other := gatewayInitDirs(t)
	require.NoError(t, os.Mkdir(other, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(other, "evidence.db"), []byte("evidence"), 0o600))
	before := treeState(t, other)
	t.Setenv("TALON_DATA_DIR", other)
	layout := fleetLayout(t)
	require.Equal(t, ".talon", layout.DataDir, "the pack pins its data directory")

	res, err := initInstallation(dir, layoutDataDir(dir, layout), layout)
	require.NoError(t, err)
	require.Equal(t, filepath.Join(dir, ".talon"), res.DataDir, "the keys are for the project's own data directory")
	require.Equal(t, []string{"agents", "pricing", "quickstart.sh", "talon.config.yaml", "talon.env"}, entries(t, dir))
	require.Equal(t, before, treeState(t, other), "the other installation's data directory is not touched")

	res.ShellDataDir = shellDataDirNotUsed(dir, layout)
	require.Equal(t, other, res.ShellDataDir)
	out := new(bytes.Buffer)
	printGatewayInit(out, res)
	require.Contains(t, out.String(), "will be in "+filepath.Join(dir, ".talon")+" (data_dir of talon.config.yaml)")
	require.Contains(t, out.String(), "TALON_DATA_DIR is set in this shell ("+other+") and names another data directory. Init did not use it")
	require.Contains(t, out.String(), "(unset TALON_DATA_DIR && talon audit list)")
	require.NotContains(t, out.String(), "TALON_DATA_DIR moves them", "for this installation the variable moves nothing")

	// The variable naming the project's own data directory is no conflict.
	t.Setenv("TALON_DATA_DIR", filepath.Join(dir, ".talon"))
	require.Empty(t, shellDataDirNotUsed(dir, layout))
	t.Setenv("TALON_DATA_DIR", "")
	require.Empty(t, shellDataDirNotUsed(dir, layout))
}

// The project's own data directory is the one init inspects, whatever the
// shell names: a vault there, made with other keys, stops the key generation,
// and the remedy is a new directory, not the variable this installation does
// not use.
func TestInitFleetQuickstart_ProjectDataDirectoryIsInspectedWhateverTheShellNames(t *testing.T) {
	dir, other := gatewayInitDirs(t)
	require.NoError(t, os.Mkdir(other, 0o700))
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".talon"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".talon", "secrets.db"), []byte("vault"), 0o600))
	before := treeState(t, dir)
	t.Setenv("TALON_DATA_DIR", other)
	layout := fleetLayout(t)

	_, err := initInstallation(dir, layoutDataDir(dir, layout), layout)
	require.Error(t, err)
	require.Contains(t, err.Error(), "the data directory "+filepath.Join(dir, ".talon")+" already holds secrets.db")
	require.Contains(t, err.Error(), "otherwise run the command in a new, empty directory")
	require.NotContains(t, err.Error(), "TALON_DATA_DIR")
	require.Equal(t, before, treeState(t, dir), "a refused init writes nothing")
	require.Empty(t, entries(t, other))
}

// `talon init --gateway` pins no data directory: its keys are for the one
// every command resolves, and the remedy it names is still TALON_DATA_DIR.
func TestInitGateway_DataDirectoryRemedyIsUnchanged(t *testing.T) {
	dir, other := gatewayInitDirs(t)
	require.NoError(t, os.Mkdir(other, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(other, "evidence.db"), []byte("evidence"), 0o600))
	_, err := initGatewayInstallation(dir, func() (string, error) { return other, nil })
	require.Error(t, err)
	require.Contains(t, err.Error(), "otherwise give this installation its own data directory (TALON_DATA_DIR, set for every talon command) and run init again")
}

// The wizard asks which framework is governed; a whole installation layout is
// not one, so it is not offered there (and the first choice stays OpenClaw).
func TestInitFleetQuickstart_NotOfferedByTheWizard(t *testing.T) {
	out := new(bytes.Buffer)
	state, confirmed, err := RunWizard(WizardIO{In: strings.NewReader("sales-analyst\nAnalyst\ndpo@eu\n1\n1\n1\n1\n\n\n"), Out: out, ErrOut: out})
	require.NoError(t, err)
	require.True(t, confirmed)
	require.Equal(t, "openclaw", state.PackID)
	require.Contains(t, out.String(), "Which agent framework are you governing?")
	require.NotContains(t, out.String(), "Fleet quickstart")
}

// The command: one fixed layout, so every other init flag is refused, with
// nothing written; and the pack is listed.
func TestInitFleetQuickstart_Command(t *testing.T) {
	resetInitGatewayFlags()
	t.Cleanup(resetInitGatewayFlags)
	dir, _ := gatewayInitDirs(t)
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))
	t.Setenv("TALON_DATA_DIR", "")

	for _, args := range [][]string{{"--force"}, {"--dry-run"}, {"--name", "x"}, {"--compliance", "gdpr"}, {"--gateway"}} {
		buf := new(bytes.Buffer)
		rootCmd.SetOut(buf)
		rootCmd.SetErr(buf)
		rootCmd.SetArgs(append([]string{"init", "--pack", "fleet-quickstart"}, args...))
		err := rootCmd.Execute()
		require.Error(t, err, "%v", args)
		require.Contains(t, err.Error(), "takes no other init flag (got ", "%v", args)
		require.Empty(t, entries(t, dir), "a refused combination writes nothing: %v", args)
		resetInitGatewayFlags()
	}

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"init", "--pack", "fleet-quickstart"})
	require.NoError(t, rootCmd.Execute())
	require.Equal(t, []string{"agents", "pricing", "quickstart.sh", "talon.config.yaml", "talon.env"}, entries(t, dir))
	require.Contains(t, buf.String(), "bash ./quickstart.sh")
	for _, key := range gatewayEnvEntries(t, dir) {
		require.NotContains(t, buf.String(), key)
	}
	resetInitGatewayFlags()

	buf.Reset()
	rootCmd.SetArgs([]string{"init", "--list-packs"})
	require.NoError(t, rootCmd.Execute())
	require.Contains(t, buf.String(), "fleet-quickstart")
}
