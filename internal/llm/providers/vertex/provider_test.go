package vertex

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dativo-io/talon/internal/llm"
	"github.com/dativo-io/talon/internal/llm/testutil"
)

func configured(t *testing.T, configYAML string) llm.Provider {
	t.Helper()
	p, err := llm.NewProvider("vertex", []byte(configYAML))
	require.NoError(t, err)
	return p
}

func TestVertexWithHTTPClient(t *testing.T) {
	prov := &VertexProvider{project: "proj", region: "europe-west1"}
	p2 := prov.WithHTTPClient(&http.Client{})
	require.NotNil(t, p2)
	assert.Equal(t, "vertex", p2.Name())
	copy, ok := p2.(*VertexProvider)
	require.True(t, ok)
	assert.NotSame(t, prov, copy, "WithHTTPClient must return a copy of the provider")
}

func TestVertexMetadata(t *testing.T) {
	p := &VertexProvider{}
	meta := p.Metadata()
	assert.Equal(t, "vertex", meta.ID)
	assert.Len(t, meta.EURegions, 3)
	assert.Equal(t, 70, meta.Wizard.Order)
}

func TestVertexGenerate(t *testing.T) {
	signIns := testutil.GoogleCredentials(t)
	p := configured(t, "project: my-project")
	for i := 0; i < 2; i++ {
		sent := &testutil.Recorder{Answer: `{"candidates":[{"content":{"role":"model","parts":[{"text":"hm","thought":true},{"text":"hel"},{"text":"lo"}]},"finishReason":"STOP"}],
			"usageMetadata":{"promptTokenCount":5,"candidatesTokenCount":2,"thoughtsTokenCount":40,"totalTokenCount":47}}`}
		req := testutil.Prompt("gemini-3.8-flash")
		req.Messages = []llm.Message{{Role: "system", Content: "be brief"}, {Role: "user", Content: "hi"}, {Role: "assistant", Content: "yes?"}, {Role: "user", Content: "go on"}}
		resp, err := p.WithHTTPClient(sent.Client()).Generate(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, &llm.Response{Content: "hello", FinishReason: "STOP", InputTokens: 5, OutputTokens: 42, Model: "gemini-3.8-flash"}, resp, "the thinking is billed as output and not part of the answer")
		assert.Equal(t, "https://europe-west1-aiplatform.googleapis.com/v1/projects/my-project/locations/europe-west1/publishers/google/models/gemini-3.8-flash:generateContent", sent.Request.URL.String())
		assert.Equal(t, "Bearer google-token", sent.Request.Header.Get("Authorization"))
		assert.JSONEq(t, `{"systemInstruction":{"parts":[{"text":"be brief"}]},
			"contents":[{"role":"user","parts":[{"text":"hi"}]},{"role":"model","parts":[{"text":"yes?"}]},{"role":"user","parts":[{"text":"go on"}]}],
			"generationConfig":{"maxOutputTokens":50,"temperature":0.7}}`, sent.Body)
	}
	assert.EqualValues(t, 1, signIns.Load(), "a token serves until it expires")
}

func TestVertexGenerate_Address(t *testing.T) {
	testutil.GoogleCredentials(t)
	for configYAML, want := range map[string]string{
		"{project: p, region: us-central1}":                  "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/",
		"{project: p, region: global}":                       "https://aiplatform.googleapis.com/v1/projects/p/locations/global/",
		"{project: p, region: EU}":                           "https://aiplatform.eu.rep.googleapis.com/v1/projects/p/locations/eu/",
		"{project: p, base_url: 'https://vertex.internal/'}": "https://vertex.internal/v1/projects/p/locations/europe-west1/",
	} {
		sent := &testutil.Recorder{Answer: `{"candidates":[{"content":{"parts":[{"text":"x"}]}}]}`}
		_, err := configured(t, configYAML).WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("gemini-3.8-flash"))
		require.NoError(t, err)
		assert.Equal(t, want+"publishers/google/models/gemini-3.8-flash:generateContent", sent.Request.URL.String())
	}
}

func TestVertexGenerate_Errors(t *testing.T) {
	testutil.GoogleCredentials(t)
	for _, tt := range []struct {
		status       int
		answer, want string
		transient    bool
	}{
		{http.StatusForbidden, `{"error":{"code":403,"message":"no access","status":"PERMISSION_DENIED"}}`, "vertex: auth_failed: HTTP 403: no access", false},
		{http.StatusTooManyRequests, `{"error":{"message":"quota"}}`, "vertex: rate_limit: HTTP 429: quota", true},
		{http.StatusOK, `{"promptFeedback":{"blockReason":"SAFETY"}}`, "vertex: invalid_request: no answer: SAFETY", false},
		{http.StatusOK, `{}`, "no candidates", false},
	} {
		sent := &testutil.Recorder{Status: tt.status, Answer: tt.answer}
		_, err := configured(t, "project: p").WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("gemini-3.8-flash"))
		require.ErrorContains(t, err, tt.want)
		assert.Equal(t, tt.transient, llm.ClassifyGenerateError(err).Transient, tt.want)
	}
}

// Nothing is sent without a project, a sign-in, or a region that is one.
func TestVertexGenerate_IncompleteConfigSendsNothing(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "none.json"))
	for configYAML, want := range map[string]string{
		"":                                     "vertex has no project",
		"{project: p, region: 'evil.com/a#b'}": "is not a region",
		"project: p":                           "signing in to Google Cloud",
	} {
		sent := &testutil.Recorder{}
		_, err := configured(t, configYAML).WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("gemini-3.8-flash"))
		require.ErrorContains(t, err, want)
		assert.Nil(t, sent.Request)
	}
}

func TestVertexGenerate_SignInErrors(t *testing.T) {
	answer := http.StatusBadRequest
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(answer)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"Invalid JWT Signature."}`))
	}))
	testutil.GoogleCredentialsAt(t, server.URL)
	p := configured(t, "project: p")
	try := func(want string, transient bool) {
		t.Helper()
		sent := &testutil.Recorder{}
		_, err := p.WithHTTPClient(sent.Client()).Generate(t.Context(), testutil.Prompt("gemini-3.8-flash"))
		require.ErrorContains(t, err, want)
		assert.Equal(t, transient, llm.ClassifyGenerateError(err).Transient, "%v", err)
		assert.Nil(t, sent.Request, "no prompt goes out without a token")
	}
	try("vertex: invalid_request: HTTP 400: signing in to Google Cloud: Invalid JWT Signature.", false)
	answer = http.StatusServiceUnavailable
	try("vertex: server_error: HTTP 503: signing in to Google Cloud", true)
	server.Close()
	try("vertex: timeout: signing in to Google Cloud: ", true)
}
