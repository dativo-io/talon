//go:build unix

package doctor

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// The running server's administrative boundary as doctor checks it (#575):
// the listening address and one request without a credential. Doctor sends
// no credential; verdicts fail only for an installation that names its key
// file.

// recordingServer answers /v1/secrets as talon serve does (401) or, with
// devMode, as v1.18.5 and older did without an admin key (200), and
// records every request's headers.
func recordingServer(t *testing.T, devMode bool) (srv *httptest.Server, seen func() []http.Header) {
	t.Helper()
	var mu sync.Mutex
	var headers []http.Header
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		headers = append(headers, r.Header.Clone())
		mu.Unlock()
		if devMode {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []http.Header { mu.Lock(); defer mu.Unlock(); return append([]http.Header(nil), headers...) }
}

// publishRunning writes a fresh runtime record of this installation that
// listens on listen, as talon serve does.
func publishRunning(t *testing.T, cfg *config.Config, listen string) {
	t.Helper()
	now := time.Now().UTC()
	raw, err := json.Marshal(runtimestatus.Record{
		Schema: runtimestatus.SchemaVersion, InstanceID: "doctor-test", PID: 4242, Version: "test",
		Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(cfg.SigningKey)},
		Roles:        []string{runtimestatus.RoleGateway}, StartedAt: now, WrittenAt: now, Sequence: 1,
		IntervalSeconds: 10, State: runtimestatus.StateRunning, Listen: listen,
	})
	require.NoError(t, err)
	dir := filepath.Join(cfg.DataDir, runtimestatus.DirName)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "doctor-test.json"), raw, 0o600))
}

// keyFileInstallation reads a config that names its key file the way the
// CLI does (the key file loaded into the environment) and returns the
// installation's config and keys.
func keyFileInstallation(t *testing.T) (cfg *config.Config, keys []string) {
	t.Helper()
	dir := t.TempDir()
	keys = []string{strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)}
	body := ""
	for i, name := range config.CredentialNames() {
		body += name + "=" + keys[i] + "\n"
		t.Setenv(name, "")
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.env"), []byte(body), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte("credentials_file: talon.env\n"), 0o600))
	t.Setenv("TALON_DATA_DIR", filepath.Join(dir, "data"))
	viper.SetConfigFile(filepath.Join(dir, "talon.config.yaml"))
	config.RecordFileRead(viper.ReadInConfig())
	config.LoadCredentialsFile()
	t.Cleanup(func() {
		viper.Reset()
		viper.SetEnvPrefix("TALON")
		viper.AutomaticEnv()
		viper.SetDefault(config.KeyDefaultPolicy, config.DefaultPolicy)
		viper.SetDefault(config.KeyAgentsReloadEvery, config.DefaultAgentsReloadInterval)
		viper.SetDefault(config.KeyOrphanRetentionDays, config.DefaultOrphanRetentionDays)
		viper.SetDefault(config.KeyMaxAttachmentMB, config.DefaultMaxAttachMB)
		viper.SetDefault(config.KeyOllamaBaseURL, config.DefaultOllamaURL)
		config.RecordFileRead(nil)
		config.LoadCredentialsFile()
	})
	require.NotEmpty(t, config.CredentialsFile())
	cfg, err := config.Load()
	require.NoError(t, err)
	return cfg, keys
}

func plainInstallation(t *testing.T) *config.Config {
	t.Helper()
	t.Setenv("TALON_DATA_DIR", t.TempDir())
	cfg, err := config.Load()
	require.NoError(t, err)
	return cfg
}

func TestCheckRunningGateway_ProtectedServerPassesAndGetsNoCredential(t *testing.T) {
	cfg, keys := keyFileInstallation(t)
	srv, seen := recordingServer(t, false)
	publishRunning(t, cfg, srv.Listener.Addr().String())

	got := byName(checkRunningGateway(context.Background(), cfg))
	assert.Equal(t, "pass", got["running_gateway:listen"].Status, got["running_gateway:listen"].Message)
	assert.Contains(t, got["running_gateway:listen"].Message, "listens on "+srv.Listener.Addr().String())
	assert.Equal(t, "pass", got["running_gateway:admin_auth"].Status, got["running_gateway:admin_auth"].Message)
	requests := seen()
	require.Len(t, requests, 1, "one request without a credential")
	for _, h := range requests {
		assert.Empty(t, h.Get("Authorization"))
		assert.Empty(t, h.Get("X-Talon-Admin-Key"))
		for name, values := range h {
			for _, v := range values {
				for _, k := range keys {
					assert.NotContains(t, v, k, "header %s carries a key", name)
				}
			}
		}
	}
}

// An older server that answers without a credential, and a listener that
// contradicts serve.host, fail where the config names its key file and warn
// elsewhere.
func TestCheckRunningGateway_VerdictsDependOnTheInstallation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		keyFile bool
		want    string
	}{{"names its key file", true, "fail"}, {"configured otherwise", false, "warn"}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := plainInstallation(t)
			if tc.keyFile {
				cfg, _ = keyFileInstallation(t)
			}
			srv, _ := recordingServer(t, true)
			publishRunning(t, cfg, srv.Listener.Addr().String())
			viper.Set("serve.host", "::1")
			t.Cleanup(func() { viper.Set("serve.host", "") })
			got := byName(checkRunningGateway(context.Background(), cfg))
			assert.Equal(t, tc.want, got["running_gateway:admin_auth"].Status)
			assert.Contains(t, got["running_gateway:admin_auth"].Message, "v1.18.5 or older and runs without TALON_ADMIN_KEY")
			assert.Equal(t, tc.want, got["running_gateway:listen"].Status)
			assert.Contains(t, got["running_gateway:listen"].Message, "but serve.host in the config is ::1")
		})
	}
}

// A server on every interface without a serve block (the container default)
// gets no new warning, and is probed on loopback.
func TestCheckRunningGateway_EveryInterfaceIsStatedNotWarned(t *testing.T) {
	cfg := plainInstallation(t)
	srv, seen := recordingServer(t, false)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	publishRunning(t, cfg, ":"+port)
	got := byName(checkRunningGateway(context.Background(), cfg))
	assert.Equal(t, "pass", got["running_gateway:listen"].Status)
	assert.Equal(t, "pass", got["running_gateway:admin_auth"].Status)
	assert.Len(t, seen(), 1)
}

func TestCheckRunningGateway_NothingRunningOrUnreachable(t *testing.T) {
	cfg := plainInstallation(t)
	assert.Empty(t, checkRunningGateway(context.Background(), cfg), "no running process: nothing to state")

	srv, _ := recordingServer(t, false)
	addr := srv.Listener.Addr().String()
	srv.Close()
	publishRunning(t, cfg, addr)
	r := byName(checkRunningGateway(context.Background(), cfg))["running_gateway:admin_auth"]
	assert.Equal(t, "warn", r.Status)
	assert.Contains(t, r.Message, "got no answer")
}

// The rows this change adds pass through the report's escaping like every
// other check, and a key file that cannot be used is the report's one cause.
func TestRun_KeyFileAndRunningServerRowsAreEscaped(t *testing.T) {
	t.Run("running server", func(t *testing.T) {
		cfg := plainInstallation(t)
		srv, _ := recordingServer(t, false)
		publishRunning(t, cfg, srv.Listener.Addr().String())
		viper.Set("serve.host", "esc\x1b[31mRED\nline")
		t.Cleanup(func() { viper.Set("serve.host", "") })
		report := Run(context.Background(), Options{SkipUpstream: true})
		listen := byName(report.Checks)["running_gateway:listen"]
		require.Equal(t, "warn", listen.Status)
		assert.Contains(t, listen.Message, `esc\x1b[31mRED\nline`)
		assert.NotContains(t, listen.Message, "\x1b")
	})
	t.Run("unusable key file", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "inst\x1b[31m")
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "talon.config.yaml"), []byte("credentials_file: talon.env\n"), 0o600))
		for _, name := range config.CredentialNames() {
			t.Setenv(name, "")
		}
		t.Setenv("TALON_DATA_DIR", filepath.Join(dir, "data"))
		viper.SetConfigFile(filepath.Join(dir, "talon.config.yaml"))
		config.RecordFileRead(viper.ReadInConfig())
		config.LoadCredentialsFile()
		t.Cleanup(func() {
			viper.Reset()
			viper.SetEnvPrefix("TALON")
			viper.AutomaticEnv()
			config.RecordFileRead(nil)
			config.LoadCredentialsFile()
		})
		report := Run(context.Background(), Options{SkipUpstream: true})
		require.Len(t, report.Checks, 1, "the key file is the one cause")
		r := report.Checks[0]
		assert.Equal(t, "credentials_file", r.Name)
		assert.Equal(t, "fail", report.Status)
		assert.Contains(t, r.Message, "does not exist")
		assert.NotContains(t, r.Message, "\x1b")
	})
}
