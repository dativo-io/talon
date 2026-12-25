package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// GoogleCredentials points Application Default Credentials at the key file of
// a made-up service account, whose sign-in server is local and hands out
// "google-token". It returns how often it was asked.
func GoogleCredentials(t *testing.T) (signIns *atomic.Int64) {
	t.Helper()
	signIns = &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		signIns.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"google-token","expires_in":3600,"token_type":"Bearer"}`))
	}))
	t.Cleanup(server.Close)
	GoogleCredentialsAt(t, server.URL)
	return signIns
}

// GoogleCredentialsAt is GoogleCredentials with the address of another sign-in
// server. It returns the path of the key file.
func GoogleCredentialsAt(t *testing.T, tokenURL string) (path string) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	file, err := json.Marshal(map[string]string{
		"type": "service_account", "project_id": "my-project", "private_key_id": "test",
		"private_key":  string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email": "talon@my-project.iam.gserviceaccount.com", "token_uri": tokenURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(t.TempDir(), "google.json")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", path)
	return path
}
