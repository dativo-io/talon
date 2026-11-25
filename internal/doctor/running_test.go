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
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/runtimestatus"
	"github.com/dativo-io/talon/internal/secrets"
)

// The administrative boundary of a running talon serve, checked from
// outside (#575): the documented curl check and more, from the runtime
// record's address, never sending a key to a network address.

const operatorAdminKey = "operator-admin-key-0123456789abcdef0123456789"

// adminServer answers the probe route like a talon serve in the given mode
// and counts the requests it got.
func adminServer(t *testing.T, mode string) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != runningProbePath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		admin := r.Header.Get("X-Talon-Admin-Key")
		bearer := r.Header.Get("Authorization")
		switch mode {
		case "development": // started without TALON_ADMIN_KEY
			w.WriteHeader(http.StatusOK)
		case "other admin key":
			w.WriteHeader(http.StatusUnauthorized)
		case "use-case key opens it":
			if admin == operatorAdminKey || bearer == "Bearer "+keySupport {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		default: // protected
			if admin == operatorAdminKey {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// publishRunning writes a fresh runtime record of this installation that
// listens on listen, as talon serve does.
func publishRunning(t *testing.T, cfg *config.Config, listen string) {
	t.Helper()
	now := time.Now().UTC()
	rec := runtimestatus.Record{
		Schema: runtimestatus.SchemaVersion, InstanceID: "doctor-test", PID: 4242, Version: "test",
		Installation: runtimestatus.Installation{KeyFingerprint: runtimestatus.Fingerprint(cfg.SigningKey)},
		Roles:        []string{runtimestatus.RoleGateway}, StartedAt: now, WrittenAt: now, Sequence: 1,
		IntervalSeconds: 10, State: runtimestatus.StateRunning, Listen: listen,
	}
	raw, err := json.Marshal(rec)
	require.NoError(t, err)
	dir := filepath.Join(cfg.DataDir, runtimestatus.DirName)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "doctor-test.json"), raw, 0o600))
}

// runningInstallation is the two-use-case fleet with the support key stored
// and the operator's admin key in the environment.
func runningInstallation(t *testing.T) *config.Config {
	t.Helper()
	cfg, _ := onboardingFleet(t)
	storeSecret(t, cfg, "customer-support-talon-key", keySupport, secrets.ACL{})
	t.Setenv("TALON_ADMIN_KEY", operatorAdminKey)
	return cfg
}

func TestCheckRunningGateway_ProtectedLoopbackGatewayPasses(t *testing.T) {
	cfg := runningInstallation(t)
	srv, hits := adminServer(t, "protected")
	publishRunning(t, cfg, srv.Listener.Addr().String())

	results := checkRunningGateway(context.Background(), cfg)
	got := byName(results)
	for _, check := range []string{"listen", "admin_auth", "use_case_key", "operator_key"} {
		r := got["running_gateway:"+check]
		assert.Equal(t, "pass", r.Status, "%s: %s", check, r.Message)
	}
	assert.Contains(t, got["running_gateway:use_case_key"].Message, "customer-support")
	assert.Equal(t, int64(4), hits.Load(), "no credential, the use-case key twice, the operator key")
	assertNoSecretValue(t, results, operatorAdminKey, keySupport)
}

func TestCheckRunningGateway_FailsWhatTheCurlCheckWouldCatch(t *testing.T) {
	for _, tc := range []struct{ mode, check, want string }{
		{"development", "admin_auth", "runs without TALON_ADMIN_KEY (development mode)"},
		{"other admin key", "operator_key", "was started with another admin key"},
		{"use-case key opens it", "use_case_key", "an application key must carry no administrative authority"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			cfg := runningInstallation(t)
			srv, _ := adminServer(t, tc.mode)
			publishRunning(t, cfg, srv.Listener.Addr().String())
			results := checkRunningGateway(context.Background(), cfg)
			r := byName(results)["running_gateway:"+tc.check]
			assert.Equal(t, "fail", r.Status, r.Message)
			assert.Contains(t, r.Message, tc.want)
			assertNoSecretValue(t, results, operatorAdminKey, keySupport)
		})
	}
}

// A key is never sent over plain HTTP to a network address; every interface
// is reported and probed on loopback; an address that contradicts serve.host
// fails.
func TestCheckRunningGateway_Interfaces(t *testing.T) {
	t.Run("network address: reported, not probed", func(t *testing.T) {
		cfg := runningInstallation(t)
		srv, hits := adminServer(t, "protected")
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		publishRunning(t, cfg, net.JoinHostPort("192.0.2.10", port))
		results := checkRunningGateway(context.Background(), cfg)
		require.Len(t, results, 1)
		assert.Equal(t, "warn", results[0].Status)
		assert.Contains(t, results[0].Message, "not probed (doctor never sends a key over plain HTTP to a network address)")
		assert.Zero(t, hits.Load())
	})
	t.Run("every interface: reported and probed on loopback", func(t *testing.T) {
		cfg := runningInstallation(t)
		srv, hits := adminServer(t, "protected")
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		publishRunning(t, cfg, ":"+port)
		got := byName(checkRunningGateway(context.Background(), cfg))
		assert.Equal(t, "warn", got["running_gateway:listen"].Status)
		assert.Contains(t, got["running_gateway:listen"].Message, "listens on every network interface")
		assert.Equal(t, "pass", got["running_gateway:admin_auth"].Status)
		assert.Positive(t, hits.Load())
	})
	t.Run("not the configured serve.host", func(t *testing.T) {
		cfg := runningInstallation(t)
		srv, _ := adminServer(t, "protected")
		_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		viper.Set("serve.host", "::1")
		t.Cleanup(func() { viper.Set("serve.host", "") })
		publishRunning(t, cfg, net.JoinHostPort("127.0.0.1", port))
		r := byName(checkRunningGateway(context.Background(), cfg))["running_gateway:listen"]
		assert.Equal(t, "fail", r.Status)
		assert.Contains(t, r.Message, "but serve.host in the config is ::1")
	})
}

func TestCheckRunningGateway_WhatCannotBeChecked(t *testing.T) {
	t.Run("nothing runs", func(t *testing.T) {
		cfg := runningInstallation(t)
		results := checkRunningGateway(context.Background(), cfg)
		require.Len(t, results, 1)
		assert.Equal(t, "pass", results[0].Status)
		assert.Contains(t, results[0].Message, "nothing to check")
	})
	t.Run("an earlier release reports no address", func(t *testing.T) {
		cfg := runningInstallation(t)
		publishRunning(t, cfg, "")
		results := checkRunningGateway(context.Background(), cfg)
		require.Len(t, results, 1)
		assert.Equal(t, "warn", results[0].Status)
		assert.Contains(t, results[0].Message, "does not report its address")
	})
	t.Run("no admin key in this environment", func(t *testing.T) {
		cfg := runningInstallation(t)
		t.Setenv("TALON_ADMIN_KEY", "")
		srv, _ := adminServer(t, "protected")
		publishRunning(t, cfg, srv.Listener.Addr().String())
		r := byName(checkRunningGateway(context.Background(), cfg))["running_gateway:operator_key"]
		assert.Equal(t, "warn", r.Status)
	})
	t.Run("the process stopped answering", func(t *testing.T) {
		cfg := runningInstallation(t)
		srv, _ := adminServer(t, "protected")
		addr := srv.Listener.Addr().String()
		srv.Close()
		publishRunning(t, cfg, addr)
		r := byName(checkRunningGateway(context.Background(), cfg))["running_gateway:admin_auth"]
		assert.Equal(t, "fail", r.Status)
		assert.True(t, strings.Contains(r.Message, "connection refused"), r.Message)
	})
}
