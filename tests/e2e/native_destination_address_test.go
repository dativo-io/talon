//go:build e2e

package e2e

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/modelgov/modelgovtest"
)

// tierOneStaysInTheEU is a company egress rule: data of tier 1, which the
// matrix prompt is, goes only to an entry in the EU.
func tierOneStaysInTheEU() map[string]any {
	return map[string]any{"egress": map[string]any{
		"default_action": "deny",
		"rules":          []any{map[string]any{"tier": 1, "allowed_regions": []string{"EU"}}},
	}}
}

// euAccount is a third counting stand-in: the address of an EU account.
func euAccount(t *testing.T) (url string, calls *atomic.Int64) {
	t.Helper()
	calls = &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(chatAnswer("the EU account")))
	}))
	t.Cleanup(server.Close)
	return server.URL, calls
}

// chatVia asks a served gateway entry for the matrix prompt.
func chatVia(t *testing.T, port int, entry, key string) (status int, body string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/proxy/%s/v1/chat/completions", port, entry),
		bytes.NewReader([]byte(fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, modelgovtest.OpenAIModel, modelgovtest.Prompt))))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// runVia asks the run API of a served installation to run the use case.
func runVia(t *testing.T, port int) (status int, body string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/agents/run", port),
		bytes.NewReader([]byte(fmt.Sprintf(`{"agent_name":%q,"prompt":%q}`, twoPathsAgent, modelgovtest.Prompt))))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Talon-Admin-Key", twoPathsAdminKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// providerFlow is where a record says the prompt went.
func providerFlow(t *testing.T, record evidence.Evidence) evidence.FlowDestination {
	t.Helper()
	if record.DataFlow != nil {
		for i := range record.DataFlow.Items {
			if d := record.DataFlow.Items[i].Destination; d.Kind == evidence.FlowDestLLMProvider {
				return d
			}
		}
	}
	t.Fatalf("the record names no provider the prompt went to: %+v", record.DataFlow)
	return evidence.FlowDestination{}
}

// workspaces is one host with two workspaces, each a path of its own, and
// counts what reaches each: /eu/... and /us/...
func workspaces(t *testing.T) (url string, eu, us *atomic.Int64) {
	t.Helper()
	eu, us = &atomic.Int64{}, &atomic.Int64{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/eu/"):
			eu.Add(1)
		case strings.HasPrefix(r.URL.Path, "/us/"):
			us.Add(1)
		default:
			http.NotFound(w, r)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(chatAnswer("a workspace")))
	}))
	t.Cleanup(server.Close)
	return server.URL, eu, us
}

// A native entry takes the region of the gateway entry of its name only when
// it sends to that entry's address (#432 review). Each address has a counter
// of its own, so what is proven is where a request went, not what a refusal
// said.
//
// Two sections that give one name to two addresses: gateway.providers.openai
// is the EU account, and native runs send openai requests somewhere else.
// Taking the EU region for the native entry would send data of a tier that
// must stay in the EU to the other address, under a record that says EU. The
// native run is refused and nothing is sent to either address; the gateway
// entry keeps working.
func TestE2E_NativeRun_EntryIsTheAddressItSendsTo(t *testing.T) {
	for _, tt := range []struct {
		name string
		// addresses gives the address of the gateway entry, the address
		// native runs send to and the counters of the two.
		addresses func(t *testing.T, f *twoPaths) (gateway, native string, euCalls, otherCalls *atomic.Int64)
	}{
		{name: "another workspace of the same host", addresses: func(t *testing.T, _ *twoPaths) (string, string, *atomic.Int64, *atomic.Int64) {
			host, eu, us := workspaces(t)
			return host + "/eu", host + "/us", eu, us
		}},
		{name: "another host", addresses: func(t *testing.T, f *twoPaths) (string, string, *atomic.Int64, *atomic.Int64) {
			eu, euCalls := euAccount(t)
			return eu, f.env["OPENAI_BASE_URL"], euCalls, &f.openAI
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newTwoPaths(t, "global", modelgovtest.OpenAIModel, tierOneStaysInTheEU(), nil)
			gatewayURL, nativeURL, euCalls, otherCalls := tt.addresses(t, f)
			editYAML(t, filepath.Join(f.dir, "talon.config.yaml"), func(doc map[string]any) {
				served := doc["gateway"].(map[string]any)["providers"].(map[string]any)[modelgovtest.OpenAI].(map[string]any)
				served["base_url"], served["region"] = gatewayURL, "EU"
				native := doc["llm"].(map[string]any)["providers"].(map[string]any)[modelgovtest.OpenAI].(map[string]any)
				native["config"].(map[string]any)["base_url"] = nativeURL
			})
			sent := func() string {
				return fmt.Sprintf("EU address: %d, the other address: %d", euCalls.Load(), otherCalls.Load())
			}

			native := f.native(t, modelgovtest.Prompt)
			if native.allowed || euCalls.Load() != 0 || otherCalls.Load() != 0 {
				t.Fatalf("the native run must be refused with nothing sent: %s (%s)", native, sent())
			}
			for _, part := range []string{"provider_not_allowed", "cannot tell which provider entry", "different names"} {
				if !strings.Contains(native.reason, part) {
					t.Errorf("the refusal does not say %q: %s", part, native.reason)
				}
			}
			if native.record.PolicyDecision.Allowed || native.record.Execution.ModelUsed != "" {
				t.Errorf("the record must be a refusal with no model called: %+v", native.record.PolicyDecision)
			}

			// The same installation, served: the gateway entry is the EU
			// account and may be sent to; the run API is the native run and
			// is refused.
			port := freePort(t)
			stop := startServeWithEnv(t, f.dir, port, f.env, "--gateway", "--gateway-config", filepath.Join(f.dir, "talon.config.yaml"))
			defer stop()
			if status, body := chatVia(t, port, modelgovtest.OpenAI, f.key); status != http.StatusOK || euCalls.Load() != 1 || otherCalls.Load() != 0 {
				t.Errorf("the gateway entry must be sent to at its own address, once: HTTP %d (%s)\n%s", status, sent(), body)
			}
			if status, body := runVia(t, port); status != http.StatusForbidden || !strings.Contains(body, "provider_not_allowed") || euCalls.Load() != 1 || otherCalls.Load() != 0 {
				t.Errorf("the run API must be refused with nothing sent: HTTP %d (%s)\n%s", status, sent(), body)
			}
		})
	}

	// A named alias: llm.providers.openai-eu and gateway.providers.openai-eu
	// are one address. The native run is judged as that entry, sends there,
	// and every section of its record names the entry and its region.
	t.Run("a named alias bound to the gateway entry of its address", func(t *testing.T) {
		f := newTwoPaths(t, "global", modelgovtest.OpenAIModel, tierOneStaysInTheEU(), nil)
		eu, euCalls := euAccount(t)
		const alias = "openai-eu"
		editYAML(t, filepath.Join(f.dir, "talon.config.yaml"), func(doc map[string]any) {
			native := doc["llm"].(map[string]any)["providers"].(map[string]any)
			delete(native, modelgovtest.OpenAI)
			native[alias] = map[string]any{"type": "openai", "enabled": true, "config": map[string]any{"key_env": "OPENAI_API_KEY", "base_url": eu}}
			served := doc["gateway"].(map[string]any)["providers"].(map[string]any)
			served[alias] = map[string]any{"enabled": true, "secret_name": "openai-api-key", "base_url": eu, "region": "EU"}
		})

		// The price list has no entry of the alias's name here: a native run
		// is priced by its provider type, as before it was judged by entry.
		native := f.native(t, modelgovtest.Prompt)
		if !native.allowed || native.openAI != 0 || euCalls.Load() != 1 {
			t.Fatalf("the native run must be sent to the alias's address, once: %s (EU account: %d)", native, euCalls.Load())
		}
		egress := native.record.EgressDecision
		if egress == nil || egress.Provider != alias || egress.Region != "EU" || egress.Decision != "allow" {
			t.Errorf("the egress decision must name the alias and its region: %+v", egress)
		}
		if dest := providerFlow(t, native.record); dest.Name != alias || dest.Region != "EU" || dest.Model != modelgovtest.OpenAIModel {
			t.Errorf("the data flow must name the entry the egress decision names: %+v", dest)
		}
		if run := native.record.Execution; !run.PricingKnown || run.Cost <= 0 {
			t.Errorf("the run must be priced by its provider type: pricing_known=%t cost=%v basis=%q", run.PricingKnown, run.Cost, run.PricingBasis)
		}

		// The gateway prices an entry by its name: the alias is priced like
		// the provider it is an account of, in a price list of its own revision.
		editYAML(t, filepath.Join(f.dir, "pricing", "models.yaml"), func(doc map[string]any) {
			doc["revision"] = "e2e-alias-1"
			doc["providers"].(map[string]any)[alias] = map[string]any{"inherit": modelgovtest.OpenAI}
		})
		port := freePort(t)
		stop := startServeWithEnv(t, f.dir, port, f.env, "--gateway", "--gateway-config", filepath.Join(f.dir, "talon.config.yaml"))
		defer stop()
		if status, body := chatVia(t, port, alias, f.key); status != http.StatusOK || euCalls.Load() != 2 {
			t.Errorf("the alias's gateway entry must be sent to: HTTP %d (EU account: %d)\n%s", status, euCalls.Load(), body)
		}
		if status, body := chatVia(t, port, modelgovtest.OpenAI, f.key); status != http.StatusForbidden || !strings.Contains(body, "egress_tier_destination_disallowed") {
			t.Errorf("the entry outside the EU must be refused by the egress rule: HTTP %d\n%s", status, body)
		}
		if f.openAI.Load() != 0 || euCalls.Load() != 2 {
			t.Errorf("nothing may reach the entry outside the EU: openai=%d, EU account=%d", f.openAI.Load(), euCalls.Load())
		}
	})
}

// A region rule is about the address a request goes to, not about the vendor
// whose API the entry speaks (#432 review). Mistral's own service is
// registered as EU; a Mistral entry at another address is not in the EU for
// that reason. Without a gateway entry of its name and address that states a
// region, its region is unknown, a rule that keeps tier 1 in the EU refuses
// it, and nothing is sent. The stand-in counts what reaches that address.
func TestE2E_NativeRun_RegionIsOfTheAddressNotOfTheProviderType(t *testing.T) {
	const entry, model, secret = "mistral-us", "mistral-small-latest", "mistral-us-api-key"
	install := func(t *testing.T, gatewayEntry map[string]any) (*twoPaths, *atomic.Int64) {
		t.Helper()
		f := newTwoPaths(t, "", model, tierOneStaysInTheEU(), nil)
		address, calls := euAccount(t) // a counting stand-in: where it is, nothing says
		f.env["MISTRAL_API_KEY"] = "mistral-test-key"
		editYAML(t, filepath.Join(f.dir, "talon.config.yaml"), func(doc map[string]any) {
			doc["llm"].(map[string]any)["providers"].(map[string]any)[entry] = map[string]any{
				"type": "mistral", "enabled": true, "config": map[string]any{"key_env": "MISTRAL_API_KEY", "base_url": address},
			}
			if gatewayEntry != nil {
				gatewayEntry["base_url"] = address
				doc["gateway"].(map[string]any)["providers"].(map[string]any)[entry] = gatewayEntry
			}
		})
		if gatewayEntry != nil {
			if _, errOut, code := RunTalon(t, f.dir, f.env, "secrets", "set", secret, "mistral-test-key"); code != 0 {
				t.Fatalf("secrets set: %d\n%s", code, errOut)
			}
			// The gateway prices an entry by its name.
			editYAML(t, filepath.Join(f.dir, "pricing", "models.yaml"), func(doc map[string]any) {
				doc["revision"] = "e2e-mistral-us-1"
				doc["providers"].(map[string]any)[entry] = map[string]any{"inherit": "mistral"}
			})
		}
		return f, calls
	}
	refused := func(t *testing.T, path string, o outcome, calls *atomic.Int64) {
		t.Helper()
		if o.allowed || calls.Load() != 0 {
			t.Errorf("%s: an entry whose region nothing states must be refused with nothing sent: %s (its address: %d)", path, o, calls.Load())
		}
		if !strings.Contains(o.reason, "egress_tier_destination_disallowed") {
			t.Errorf("%s: told %q, want egress_tier_destination_disallowed", path, o.reason)
		}
		if eg := o.record.EgressDecision; eg == nil || eg.Provider != entry || eg.Region != "unknown" || eg.Decision != "deny" {
			t.Errorf("%s: the signed egress decision must name %s with an unknown region and deny: %+v", path, entry, eg)
		}
	}

	t.Run("an entry only native runs have", func(t *testing.T) {
		f, calls := install(t, nil)
		refused(t, "talon run", f.native(t, modelgovtest.Prompt), calls)
		refused(t, "talon run --dry-run", f.native(t, "--dry-run", modelgovtest.Prompt), calls)
	})

	t.Run("a gateway entry of its name and address that states no region", func(t *testing.T) {
		f, calls := install(t, map[string]any{"enabled": true, "secret_name": secret})
		refused(t, "talon run", f.native(t, modelgovtest.Prompt), calls)
		chat, api := f.served(t, entry, model)
		refused(t, "Chat Completions", chat, calls)
		refused(t, "run API", api, calls)
	})

	t.Run("a gateway entry of its name and address that states the EU", func(t *testing.T) {
		// The operator's statement about that address: both ways in send.
		f, calls := install(t, map[string]any{"enabled": true, "secret_name": secret, "region": "EU"})
		native := f.native(t, modelgovtest.Prompt)
		if !native.allowed || calls.Load() != 1 {
			t.Fatalf("the native run must be sent to the entry's address, once: %s (its address: %d)", native, calls.Load())
		}
		if eg := native.record.EgressDecision; eg == nil || eg.Provider != entry || eg.Region != "EU" || eg.Decision != "allow" {
			t.Errorf("the signed egress decision must name %s in the EU: %+v", entry, eg)
		}
		if dest := providerFlow(t, native.record); dest.Name != entry || dest.Region != "EU" {
			t.Errorf("the data flow must name the entry and region of the egress decision: %+v", dest)
		}
		chat, api := f.served(t, entry, model)
		if !chat.allowed || !api.allowed || calls.Load() != 3 {
			t.Errorf("both ways in must send to the entry's address: Chat Completions %s, run API %s (its address: %d)", chat, api, calls.Load())
		}
	})
}
