package cmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/gateway"
)

// `talon init --gateway` (#575): what it creates, that it never overwrites
// or edits what exists, that it completes an interrupted init, that it
// refuses (writing nothing) what cannot serve the documented path, and that
// what it generates is accepted unchanged by `talon agents add`.

// gatewayInitDirs returns an empty installation directory and a data
// directory that does not exist yet.
func gatewayInitDirs(t *testing.T) (dir, dataDir string) {
	t.Helper()
	root := t.TempDir()
	dir = filepath.Join(root, "installation")
	require.NoError(t, os.Mkdir(dir, 0o755))
	return dir, filepath.Join(root, "data")
}

func initGatewayIn(dir, dataDir string) (*gatewayInitResult, error) {
	return initGatewayInstallation(dir, func() (string, error) { return dataDir, nil })
}

var hexKeyRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// gatewayEnvEntries reads talon.env as a shell does and fails on a line that
// is neither a comment nor NAME=value.
func gatewayEnvEntries(t *testing.T, dir string) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, gatewayInitEnvFile))
	require.NoError(t, err)
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		require.True(t, ok, "talon.env has a line that is neither a comment nor NAME=value: %q", line)
		out[name] = value
	}
	return out
}

// treeState records every entry under root: kind, mode, size, content
// digest and modification time. A directory's time changes when an entry
// is created or removed in it, so equal states also prove that no
// temporary file came and went.
func treeState(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
		return out
	}
	require.NoError(t, filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		sum := ""
		if info.Mode().IsRegular() {
			raw, err := os.ReadFile(p)
			switch {
			case errors.Is(err, fs.ErrPermission):
				sum = "unreadable" // mode and time still record a change
			case err != nil:
				return err
			default:
				h := sha256.Sum256(raw)
				sum = hex.EncodeToString(h[:])
			}
		}
		out[rel] = fmt.Sprintf("%v %d %s %d", info.Mode(), info.Size(), sum, info.ModTime().UnixNano())
		return nil
	}))
	return out
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	list, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, e := range list {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func requireMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, want, info.Mode().Perm(), "%s", path)
}

// The documented installation, from an empty directory: three random keys in
// an owner-only file, the configuration the guide shows, the agents
// directory, and nothing else. No key is printed.
func TestInitGateway_CreatesTheDocumentedInstallation(t *testing.T) {
	dir, dataDir := gatewayInitDirs(t)
	res, err := initGatewayIn(dir, dataDir)
	require.NoError(t, err)
	require.Equal(t, []string{gatewayInitCreated, gatewayInitCreated, gatewayInitCreated}, []string{res.Agents, res.Env, res.Config})
	require.True(t, res.ConfigAsGenerated)
	require.Equal(t, dataDir, res.DataDir)

	require.Equal(t, []string{"agents", "talon.config.yaml", "talon.env"}, entries(t, dir), "init creates exactly its three artifacts and leaves no temporary file")
	requireMode(t, filepath.Join(dir, gatewayInitEnvFile), 0o600)
	requireMode(t, filepath.Join(dir, gatewayInitConfigFile), 0o600)
	requireMode(t, filepath.Join(dir, gatewayInitAgentsDir), 0o700)
	require.Empty(t, entries(t, filepath.Join(dir, gatewayInitAgentsDir)))

	keys := gatewayEnvEntries(t, dir)
	require.Len(t, keys, 3, "talon.env holds exactly the three installation keys")
	seen := map[string]bool{}
	for _, name := range gatewayInitKeys {
		require.Regexp(t, hexKeyRe, keys[name], "%s is a generated 256-bit key", name)
		require.False(t, seen[keys[name]], "the three keys are different")
		seen[keys[name]] = true
	}
	raw, err := os.ReadFile(filepath.Join(dir, gatewayInitConfigFile))
	require.NoError(t, err)
	require.Equal(t, gatewayInitConfig, string(raw))
	_, err = os.Stat(dataDir)
	require.True(t, errors.Is(err, fs.ErrNotExist), "init creates no state")

	var out bytes.Buffer
	printGatewayInit(&out, res)
	for _, k := range keys {
		require.NotContains(t, out.String(), k, "init never prints a key")
	}
	for _, want := range []string{"Prepared a Talon installation", "loads the keys from talon.env: nothing to source", `printf '%s' "$OPENAI_API_KEY" | talon secrets set openai-api-key`, "talon agents add <name> --owner <team>", "       talon serve --gateway\n", "       talon doctor\n", dataDir} {
		require.Contains(t, out.String(), want)
	}
	require.True(t, res.LoadsKeys)
	require.NotContains(t, out.String(), "set -a", "the generated configuration names talon.env: nothing to source")
	require.NotContains(t, out.String(), "is not the file init generates")
}

// What init generates is what `talon agents add` needs, unchanged: keys every
// command accepts, the agents_dir, and a company policy (the registration
// refuses without one), all loaded by the product's own loaders.
func TestInitGateway_GeneratedInstallationIsAcceptedByRegistration(t *testing.T) {
	dir, dataDir := gatewayInitDirs(t)
	_, err := initGatewayIn(dir, dataDir)
	require.NoError(t, err)

	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))
	for name, value := range gatewayEnvEntries(t, dir) {
		t.Setenv(name, value)
	}
	t.Setenv("TALON_DATA_DIR", dataDir)
	t.Setenv("TALON_GATEWAY_CONFIG", "")
	t.Setenv("TALON_AGENTS_DIR", "")
	cfg, err := config.Load()
	require.NoError(t, err, "the generated keys are valid for every command")
	require.False(t, cfg.UsingDefaultKeys())

	// talon.config.yaml as every command reads it: agents_dir (viper), the
	// gateway block with the company policy (the gateway loader).
	raw, err := os.ReadFile(gatewayInitConfigFile)
	require.NoError(t, err)
	var doc struct {
		AgentsDir string `yaml:"agents_dir"`
	}
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	require.Equal(t, "./agents", doc.AgentsDir)
	cfg.AgentsDir = doc.AgentsDir
	gw, err := gateway.LoadGatewayConfig(gatewayInitConfigFile)
	require.NoError(t, err)
	require.True(t, gw.Enabled)
	require.True(t, gw.Providers["openai"].Enabled)
	require.Equal(t, "openai-api-key", gw.Providers["openai"].SecretName)
	require.Equal(t, "https://api.openai.com", gw.Providers["openai"].BaseURL)
	org := gw.OrganizationPolicy
	require.Equal(t, "block", org.Defaults.PIIAction)
	require.InDelta(t, 50.0, org.Defaults.DailyCost, 0)
	require.InDelta(t, 500.0, org.Defaults.MonthlyCost, 0)
	require.Equal(t, []string{"delete_*"}, org.Constraints.ForbiddenTools)
	cp, err := readCompanyPolicy(cfg)
	require.NoError(t, err)
	require.Equal(t, companyPolicyConfigured, cp.State, cp.Configured)
	scan, err := agentcatalog.DiscoverAgents(context.Background(), cfg.AgentsDir)
	require.NoError(t, err, "the created agents directory is a valid, empty fleet")
	require.Empty(t, scan.Agents)

	// The registration itself, under the company policy (no
	// --no-company-policy).
	resetAgentsAddFlags(t)
	agentsAddNoCompanyPolicy = false
	agentsAddOwner = "support-engineering"
	var out bytes.Buffer
	require.NoError(t, runAgentsAdd(context.Background(), &out, cfg, "customer-support"))
	require.FileExists(t, filepath.Join(dir, "agents", "customer-support", "agent.talon.yaml"))
	require.Contains(t, out.String(), "Company policy: inherited")
	require.NotContains(t, out.String(), "Created agents_dir", "init created the agents directory")
}

// A repeated init changes nothing: every file keeps its bytes, mode and
// time, no temporary file is created, and no key is generated.
func TestInitGateway_RepeatedRunChangesNothing(t *testing.T) {
	dir, dataDir := gatewayInitDirs(t)
	_, err := initGatewayIn(dir, dataDir)
	require.NoError(t, err)
	before := treeState(t, dir)

	res, err := initGatewayIn(dir, dataDir)
	require.NoError(t, err)
	require.Equal(t, []string{gatewayInitKept, gatewayInitKept, gatewayInitKept}, []string{res.Agents, res.Env, res.Config})
	require.True(t, res.ConfigAsGenerated)
	require.Empty(t, res.DataDir, "no key was generated, so no data directory was judged")
	require.Equal(t, before, treeState(t, dir))

	var out bytes.Buffer
	printGatewayInit(&out, res)
	require.Contains(t, out.String(), "everything exists, nothing was changed")
	require.NotContains(t, out.String(), "is not the file init generates")
}

// An installation made by hand (the guide before v1.18): its keys, its
// configuration, its use cases and its state are kept exactly as they are,
// although its data directory holds a vault and evidence.
func TestInitGateway_KeepsAnExistingInstallation(t *testing.T) {
	dir, dataDir := gatewayInitDirs(t)
	env := "TALON_SECRETS_KEY=" + strings.Repeat("a", 64) + "\nTALON_SIGNING_KEY=" + strings.Repeat("b", 64) + "\nTALON_ADMIN_KEY=" + strings.Repeat("c", 64) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitEnvFile), []byte(env), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitConfigFile), []byte("agents_dir: ./agents\ngateway:\n  enabled: true\n"), 0o600))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "agents", "support"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agents", "support", "agent.talon.yaml"), []byte(supportAgent), 0o644))
	require.NoError(t, os.MkdirAll(dataDir, 0o700))
	for _, store := range []string{"secrets.db", "evidence.db"} {
		require.NoError(t, os.WriteFile(filepath.Join(dataDir, store), []byte("state"), 0o600))
	}
	before, beforeState := treeState(t, dir), treeState(t, dataDir)

	res, err := initGatewayIn(dir, dataDir)
	require.NoError(t, err)
	require.Equal(t, []string{gatewayInitKept, gatewayInitKept, gatewayInitKept}, []string{res.Agents, res.Env, res.Config})
	require.False(t, res.ConfigAsGenerated)
	require.Equal(t, before, treeState(t, dir))
	require.Equal(t, beforeState, treeState(t, dataDir))

	var out bytes.Buffer
	printGatewayInit(&out, res)
	require.Contains(t, out.String(), "is not the file init generates", "an edited configuration may name other providers than step 2")
	require.False(t, res.LoadsKeys, "a configuration that does not name talon.env")
	require.Contains(t, out.String(), "set -a; . ./talon.env; set +a", "its keys must still be loaded in every shell")
	require.Contains(t, out.String(), "talon serve --host 127.0.0.1 --port 8080 --gateway", "it has no serve block")
}

// An init interrupted after any artifact (agents/, then talon.env, then the
// configuration) is completed by the next run, which keeps what exists.
// Next to a configuration it did not create, init leaves agents/ to
// `talon agents add`.
func TestInitGateway_CompletesAnInterruptedInit(t *testing.T) {
	ownEnv := "# kept\nTALON_SECRETS_KEY=" + strings.Repeat("1", 64) + "\nTALON_SIGNING_KEY=" + strings.Repeat("2", 64) + "\nTALON_ADMIN_KEY=" + strings.Repeat("3", 64) + "\n"
	for _, tc := range []struct {
		name                     string
		agents, env, config      bool
		wantAgents, wantEnv, cfg string
	}{
		{name: "after agents", agents: true, wantAgents: gatewayInitKept, wantEnv: gatewayInitCreated, cfg: gatewayInitCreated},
		{name: "after the key file", agents: true, env: true, wantAgents: gatewayInitKept, wantEnv: gatewayInitKept, cfg: gatewayInitCreated},
		{name: "key file only", env: true, wantAgents: gatewayInitCreated, wantEnv: gatewayInitKept, cfg: gatewayInitCreated},
		{name: "configuration only", config: true, wantAgents: gatewayInitSkipped, wantEnv: gatewayInitCreated, cfg: gatewayInitKept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, dataDir := gatewayInitDirs(t)
			if tc.agents {
				require.NoError(t, os.Mkdir(filepath.Join(dir, gatewayInitAgentsDir), 0o755))
			}
			if tc.env {
				require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitEnvFile), []byte(ownEnv), 0o600))
			}
			if tc.config {
				require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitConfigFile), []byte("agents_dir: ./fleet\n"), 0o644))
			}
			existing := treeState(t, dir)

			res, err := initGatewayIn(dir, dataDir)
			require.NoError(t, err)
			require.Equal(t, []string{tc.wantAgents, tc.wantEnv, tc.cfg}, []string{res.Agents, res.Env, res.Config})
			after := treeState(t, dir)
			for name, state := range existing {
				if name == "." {
					continue
				}
				require.Equal(t, state, after[name], "%s existed and is unchanged", name)
			}
			if tc.cfg == gatewayInitCreated {
				raw, err := os.ReadFile(filepath.Join(dir, gatewayInitConfigFile))
				require.NoError(t, err)
				require.Equal(t, gatewayInitConfig, string(raw))
			}
			if tc.wantEnv == gatewayInitCreated {
				require.Len(t, gatewayEnvEntries(t, dir), 3)
				requireMode(t, filepath.Join(dir, gatewayInitEnvFile), 0o600)
			}
			_, err = os.Stat(filepath.Join(dir, gatewayInitAgentsDir))
			require.Equal(t, tc.wantAgents != gatewayInitSkipped, err == nil)
			for _, name := range entries(t, dir) {
				require.False(t, strings.Contains(name, ".tmp-"), "no temporary file is left: %s", name)
			}
		})
	}
}

// When an existing artifact cannot serve the documented path, init writes
// nothing at all (not even a temporary file), names every problem with its
// fix, and touches no state.
func TestInitGateway_RefusesAndWritesNothing(t *testing.T) {
	validEnv := "TALON_SECRETS_KEY=" + strings.Repeat("a", 64) + "\nTALON_SIGNING_KEY=" + strings.Repeat("b", 64) + "\nTALON_ADMIN_KEY=" + strings.Repeat("c", 64) + "\n"
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, dir, dataDir string)
		resolve func(dataDir string) (string, error)
		want    []string
	}{
		{
			name: "key file open to other users",
			prepare: func(t *testing.T, dir, _ string) {
				p := filepath.Join(dir, gatewayInitEnvFile)
				require.NoError(t, os.WriteFile(p, []byte(validEnv), 0o600))
				require.NoError(t, os.Chmod(p, 0o644))
			},
			want: []string{"has mode 0644: other users may read or change it (chmod 0600", "never edits an existing key file"},
		},
		{
			name: "key file without the admin key",
			prepare: func(t *testing.T, dir, _ string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitEnvFile), []byte("TALON_SECRETS_KEY="+strings.Repeat("a", 64)+"\nTALON_SIGNING_KEY="+strings.Repeat("b", 64)+"\n"), 0o600))
			},
			want: []string{"it does not set TALON_ADMIN_KEY", "never edits an existing key file"},
		},
		{
			name: "key file with empty values",
			prepare: func(t *testing.T, dir, _ string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitEnvFile), []byte("TALON_SECRETS_KEY=\nTALON_SIGNING_KEY=''\nTALON_ADMIN_KEY="+strings.Repeat("c", 64)+"\n"), 0o600))
			},
			want: []string{"the value of TALON_SECRETS_KEY is empty"},
		},
		{
			name: "agents is a file",
			prepare: func(t *testing.T, dir, _ string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitAgentsDir), []byte("x"), 0o600))
			},
			want: []string{"agents exists and is not a directory"},
		},
		{
			name: "data directory holds a vault",
			prepare: func(t *testing.T, _, dataDir string) {
				require.NoError(t, os.MkdirAll(dataDir, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dataDir, "secrets.db"), []byte("vault"), 0o600))
			},
			want: []string{"already holds secrets.db", "New keys would not decrypt its secrets or verify its evidence"},
		},
		{
			name: "data directory holds evidence",
			prepare: func(t *testing.T, _, dataDir string) {
				require.NoError(t, os.MkdirAll(dataDir, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dataDir, "evidence.db"), []byte("evidence"), 0o600))
			},
			want: []string{"already holds evidence.db"},
		},
		{
			name: "data directory cannot be resolved",
			resolve: func(string) (string, error) {
				return "", errors.New("the infrastructure config file exists but cannot be used")
			},
			want: []string{"the data directory the keys are for cannot be resolved", "cannot be used"},
		},
		{
			name: "every problem at once",
			prepare: func(t *testing.T, dir, dataDir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitAgentsDir), []byte("x"), 0o600))
				require.NoError(t, os.MkdirAll(dataDir, 0o700))
				require.NoError(t, os.WriteFile(filepath.Join(dataDir, "secrets.db"), []byte("vault"), 0o600))
				require.NoError(t, os.WriteFile(filepath.Join(dataDir, "evidence.db"), []byte("evidence"), 0o600))
			},
			want: []string{"agents exists and is not a directory", "already holds secrets.db and evidence.db"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.Contains(tc.name, "other users") {
				t.Skip("file modes are not enforced on windows")
			}
			dir, dataDir := gatewayInitDirs(t)
			if tc.prepare != nil {
				tc.prepare(t, dir, dataDir)
			}
			before, beforeState := treeState(t, dir), treeState(t, dataDir)
			resolve := func() (string, error) { return dataDir, nil }
			if tc.resolve != nil {
				resolve = func() (string, error) { return tc.resolve(dataDir) }
			}

			res, err := initGatewayInstallation(dir, resolve)
			require.Nil(t, res)
			var refusal *gatewayInitRefusal
			require.ErrorAs(t, err, &refusal)
			require.Contains(t, err.Error(), "wrote nothing")
			for _, want := range tc.want {
				require.Contains(t, err.Error(), want)
			}
			require.Equal(t, before, treeState(t, dir), "nothing was written, not even a temporary file")
			require.Equal(t, beforeState, treeState(t, dataDir), "no state was touched")
		})
	}
}

// Permission errors: a directory init may not write to, a key file it may
// not read. Nothing partial is left behind.
func TestInitGateway_PermissionErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions that apply to the test user")
	}
	t.Run("directory not writable", func(t *testing.T) {
		dir, dataDir := gatewayInitDirs(t)
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		_, err := initGatewayIn(dir, dataDir)
		require.ErrorIs(t, err, fs.ErrPermission)
		require.Empty(t, entries(t, dir))
	})
	t.Run("agents exists, key file cannot be created", func(t *testing.T) {
		dir, dataDir := gatewayInitDirs(t)
		require.NoError(t, os.Mkdir(filepath.Join(dir, gatewayInitAgentsDir), 0o700))
		require.NoError(t, os.Chmod(dir, 0o500))
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
		_, err := initGatewayIn(dir, dataDir)
		require.ErrorIs(t, err, fs.ErrPermission)
		require.Contains(t, err.Error(), "creating talon.env")
		require.Equal(t, []string{"agents"}, entries(t, dir))
	})
	t.Run("key file not readable", func(t *testing.T) {
		dir, dataDir := gatewayInitDirs(t)
		p := filepath.Join(dir, gatewayInitEnvFile)
		require.NoError(t, os.WriteFile(p, []byte("TALON_ADMIN_KEY=x\n"), 0o600))
		require.NoError(t, os.Chmod(p, 0o000))
		t.Cleanup(func() { _ = os.Chmod(p, 0o600) })
		before := treeState(t, dir)
		_, err := initGatewayIn(dir, dataDir)
		var refusal *gatewayInitRefusal
		require.ErrorAs(t, err, &refusal)
		require.Contains(t, err.Error(), "talon.env exists but is not a key file talon can load")
		require.Contains(t, err.Error(), "permission denied")
		require.Equal(t, before, treeState(t, dir))
	})
}

// Concurrent inits of one directory: exactly one creates each artifact, the
// others keep it, every run succeeds, and the installation has one set of
// keys that nobody replaced.
func TestInitGateway_ConcurrentRunsKeepOneSetOfKeys(t *testing.T) {
	dir, dataDir := gatewayInitDirs(t)
	const runs = 8
	start := make(chan struct{})
	results := make([]*gatewayInitResult, runs)
	errs := make([]error, runs)
	var wg sync.WaitGroup
	for i := 0; i < runs; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = initGatewayIn(dir, dataDir)
		}(i)
	}
	close(start)
	wg.Wait()
	created := map[string]int{}
	for i := 0; i < runs; i++ {
		require.NoError(t, errs[i], "run %d", i)
		for artifact, state := range map[string]string{"agents": results[i].Agents, "env": results[i].Env, "config": results[i].Config} {
			if state == gatewayInitCreated {
				created[artifact]++
			}
		}
	}
	require.Equal(t, map[string]int{"agents": 1, "env": 1, "config": 1}, created, "each artifact is created exactly once")
	require.Equal(t, []string{"agents", "talon.config.yaml", "talon.env"}, entries(t, dir))
	keys := gatewayEnvEntries(t, dir)
	require.Len(t, keys, 3)
	for _, name := range gatewayInitKeys {
		require.Regexp(t, hexKeyRe, keys[name])
	}
}

// resetInitGatewayFlags clears what an `init` invocation through rootCmd
// leaves behind: the flag values and cobra's per-flag "changed" state, which
// persists across Execute calls and decides what --gateway refuses.
func resetInitGatewayFlags() {
	resetInitFlags()
	initName = "my-agent"
	initVerify = true
	initGateway = false
	for _, name := range append([]string{"gateway"}, gatewayInitOtherFlags...) {
		initCmd.Flags().Lookup(name).Changed = false
	}
}

// The command: `talon init --gateway` in the current directory, and its
// refusal of every other init flag (a --force or --dry-run it ignored would
// mislead), writing nothing.
func TestInitGateway_Command(t *testing.T) {
	resetInitGatewayFlags()
	t.Cleanup(resetInitGatewayFlags)
	dir, dataDir := gatewayInitDirs(t)
	prevWd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(prevWd) })
	require.NoError(t, os.Chdir(dir))
	t.Setenv("TALON_DATA_DIR", dataDir)

	for _, args := range [][]string{{"--force"}, {"--dry-run"}, {"--pack", "generic"}, {"--scaffold", "--name", "x"}} {
		buf := new(bytes.Buffer)
		rootCmd.SetOut(buf)
		rootCmd.SetErr(buf)
		rootCmd.SetArgs(append([]string{"init", "--gateway"}, args...))
		err := rootCmd.Execute()
		require.Error(t, err, "%v", args)
		require.Contains(t, err.Error(), "--gateway takes no other init flag (got ")
		require.Contains(t, err.Error(), args[0])
		require.Empty(t, entries(t, dir), "a refused combination writes nothing: %v", args)
		resetInitGatewayFlags()
	}

	buf := new(bytes.Buffer)
	rootCmd.SetOut(buf)
	rootCmd.SetErr(buf)
	rootCmd.SetArgs([]string{"init", "--gateway"})
	require.NoError(t, rootCmd.Execute())
	require.Equal(t, []string{"agents", "talon.config.yaml", "talon.env"}, entries(t, dir))
	require.Contains(t, buf.String(), "Prepared a Talon installation in "+dir)
	for _, key := range gatewayEnvEntries(t, dir) {
		require.NotContains(t, buf.String(), key)
	}
}

// Every init flag other than --gateway is refused with it: the list the
// command checks cannot fall behind a flag added later.
func TestInitGateway_RefusesEveryOtherInitFlag(t *testing.T) {
	registered := regexp.MustCompile(`(?m)^\s+(?:-\w, )?--([a-z0-9-]+)`).FindAllStringSubmatch(initCmd.LocalFlags().FlagUsages(), -1)
	var names []string
	for _, m := range registered {
		if m[1] != "gateway" && m[1] != "help" {
			names = append(names, m[1])
		}
	}
	require.NotEmpty(t, names)
	require.ElementsMatch(t, names, gatewayInitOtherFlags)
}

// The creation primitive never replaces: an existing file of the name is
// reported as fs.ErrExist and keeps its bytes and mode, and no temporary
// file is left.
func TestCreateNoReplace_NeverReplacesAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, gatewayInitEnvFile)
	require.NoError(t, os.WriteFile(p, []byte("TALON_ADMIN_KEY=original\n"), 0o600))
	before := treeState(t, dir)
	delete(before, ".")

	err := createNoReplace(p, []byte("TALON_ADMIN_KEY=replacement\n"), 0o600)
	require.ErrorIs(t, err, fs.ErrExist)
	after := treeState(t, dir)
	delete(after, ".")
	require.Equal(t, before, after, "the existing file is untouched and no temporary file remains")
}

// A key file that another process creates after init inspected the
// directory and before init links its own: init keeps the other one's keys
// (its own are discarded, never written), or stops when that file cannot be
// used. The data-directory lookup runs exactly in that window.
func TestInitGateway_KeyFileCreatedMeanwhile(t *testing.T) {
	theirs := "TALON_SECRETS_KEY=" + strings.Repeat("d", 64) + "\nTALON_SIGNING_KEY=" + strings.Repeat("e", 64) + "\nTALON_ADMIN_KEY=" + strings.Repeat("f", 64) + "\n"
	t.Run("usable: kept", func(t *testing.T) {
		dir, dataDir := gatewayInitDirs(t)
		res, err := initGatewayInstallation(dir, func() (string, error) {
			require.NoError(t, os.WriteFile(filepath.Join(dir, gatewayInitEnvFile), []byte(theirs), 0o600))
			return dataDir, nil
		})
		require.NoError(t, err)
		require.Equal(t, gatewayInitKept, res.Env)
		require.Empty(t, res.DataDir, "init generated no key of its own")
		raw, err := os.ReadFile(filepath.Join(dir, gatewayInitEnvFile))
		require.NoError(t, err)
		require.Equal(t, theirs, string(raw))
		require.Equal(t, gatewayInitCreated, res.Config)
	})
	t.Run("not usable: init stops", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("file modes are not enforced on windows")
		}
		dir, dataDir := gatewayInitDirs(t)
		_, err := initGatewayInstallation(dir, func() (string, error) {
			p := filepath.Join(dir, gatewayInitEnvFile)
			require.NoError(t, os.WriteFile(p, []byte(theirs), 0o600))
			require.NoError(t, os.Chmod(p, 0o640))
			return dataDir, nil
		})
		require.Error(t, err)
		require.Contains(t, err.Error(), "created by another process while init ran")
		raw, rerr := os.ReadFile(filepath.Join(dir, gatewayInitEnvFile))
		require.NoError(t, rerr)
		require.Equal(t, theirs, string(raw))
		_, serr := os.Stat(filepath.Join(dir, gatewayInitConfigFile))
		require.True(t, errors.Is(serr, fs.ErrNotExist), "init stopped before the configuration")
	})
}

// Every top-level key of the generated configuration is read by a loader
// (config.ConsumedTopLevelKeys, the set doctor's unrecognized-key check
// uses): none of it is dead configuration.
func TestInitGateway_GeneratedConfigKeysAreConsumed(t *testing.T) {
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(gatewayInitConfig), &doc))
	consumed := config.ConsumedTopLevelKeys()
	for key := range doc {
		require.True(t, consumed[key], "the generated talon.config.yaml writes %q, which no loader reads", key)
	}
	require.Equal(t, "talon.env", doc[config.KeyCredentialsFile])
	require.Equal(t, map[string]any{"host": "127.0.0.1", "port": 8080}, doc[config.KeyServe])
}

// An existing key file init cannot vouch for is refused with the loader's
// own judgment: a symbolic link, or shell syntax (never executed).
func TestInitGateway_RefusesKeyFilesTheLoaderWouldRefuse(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("credentials files are loaded on Linux and macOS")
	}
	marker := filepath.Join(t.TempDir(), "executed")
	valid := "TALON_SECRETS_KEY=" + strings.Repeat("a", 64) + "\nTALON_SIGNING_KEY=" + strings.Repeat("b", 64) + "\n"
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, path string)
		want    string
	}{
		{"symbolic link", func(t *testing.T, path string) {
			target := filepath.Join(t.TempDir(), "keys.env")
			require.NoError(t, os.WriteFile(target, []byte(valid+"TALON_ADMIN_KEY="+strings.Repeat("c", 64)+"\n"), 0o600))
			require.NoError(t, os.Symlink(target, path))
		}, "is a symbolic link; it is not followed"},
		{"shell syntax", func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte(valid+"TALON_ADMIN_KEY=$(touch "+marker+")"+strings.Repeat("c", 64)+"\n"), 0o600))
		}, "the value of TALON_ADMIN_KEY"},
		{"export", func(t *testing.T, path string) {
			require.NoError(t, os.WriteFile(path, []byte(valid+"export TALON_ADMIN_KEY="+strings.Repeat("c", 64)+"\n"), 0o600))
		}, "is not NAME=value"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, dataDir := gatewayInitDirs(t)
			tc.prepare(t, filepath.Join(dir, gatewayInitEnvFile))
			before := treeState(t, dir)
			_, err := initGatewayIn(dir, dataDir)
			var refusal *gatewayInitRefusal
			require.ErrorAs(t, err, &refusal)
			require.Contains(t, err.Error(), tc.want)
			require.Equal(t, before, treeState(t, dir))
		})
	}
	_, err := os.Stat(marker)
	require.True(t, os.IsNotExist(err), "nothing in a key file is executed")
}

// The generated configuration validates against the published schema
// (editor support), and the schema rejects what the loaders reject.
func TestInitGateway_GeneratedConfigMatchesTheSchema(t *testing.T) {
	schema, err := os.ReadFile(filepath.Join("..", "..", "schemas", "talon.config.schema.json"))
	require.NoError(t, err)
	validate := func(doc string) *gojsonschema.Result {
		var raw map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(doc), &raw))
		js, err := json.Marshal(raw)
		require.NoError(t, err)
		res, err := gojsonschema.Validate(gojsonschema.NewBytesLoader(schema), gojsonschema.NewBytesLoader(js))
		require.NoError(t, err)
		return res
	}
	res := validate(gatewayInitConfig)
	require.True(t, res.Valid(), "%v", res.Errors())
	for _, bad := range []string{"credentials_file: ../talon.env\n", "credentials_file: /etc/talon.env\n", "serve:\n  port: 70000\n", "serve:\n  hots: 127.0.0.1\n"} {
		require.False(t, validate(bad).Valid(), "the schema must reject %q", bad)
	}
}

// Each kind of entry at agents/ is classified from what it is, never from two
// observations a concurrent init can separate (#575: a directory created
// between a Stat and an Lstat was reported as a link to nothing).
func TestInspectGatewayAgentsDir_ClassifiesEachEntry(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, make func(path string) error) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if make != nil {
			require.NoError(t, make(path))
		}
		return path
	}
	target := mk("target", func(p string) error { return os.Mkdir(p, 0o700) })
	cases := []struct {
		name        string
		path        string
		present     bool
		problemPart string
	}{
		{"absent", mk("absent", nil), false, ""},
		{"directory", mk("directory", func(p string) error { return os.Mkdir(p, 0o700) }), true, ""},
		{"link to a directory", mk("link-dir", func(p string) error { return os.Symlink(target, p) }), true, ""},
		{"link to nothing", mk("link-none", func(p string) error { return os.Symlink(filepath.Join(dir, "gone"), p) }), true, "symbolic link to nothing"},
		{"regular file", mk("file", func(p string) error { return os.WriteFile(p, nil, 0o600) }), true, "is not a directory"},
		{"link to a file", mk("link-file", func(p string) error {
			f := filepath.Join(dir, "plain")
			if err := os.WriteFile(f, nil, 0o600); err != nil {
				return err
			}
			return os.Symlink(f, p)
		}), true, "is not a directory"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			present, problem := inspectGatewayAgentsDir(tc.path)
			require.Equal(t, tc.present, present)
			if tc.problemPart == "" {
				require.Empty(t, problem)
			} else {
				require.Contains(t, problem, tc.problemPart)
			}
		})
	}
}
