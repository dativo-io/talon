package effective

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/dativo-io/talon/internal/runtimestatus"
)

// The next step is a fixed mapping from facts to one sentence and, where a
// Talon command exists for it, that command. Every reading has a step, a
// step never recommends a deletion, and "nothing to do" is said only when
// the newest request verified under the current policy.
func TestNextStep_IsDeterminedByTheFacts(t *testing.T) {
	running := runtimeFacts{known: true, running: true}
	stopped := runtimeFacts{known: true}
	rejected := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Every: 2 * time.Second, RejectedCauses: []string{"agents/broken/agent.talon.yaml: field typo_field not found"}}}
	// #575: what the serving processes report about re-reading agent files.
	every2s := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Every: 2 * time.Second}}
	noReload := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Disabled: true}}
	// A rejection reported by a process of an earlier release (no interval).
	rejectedEarlier := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Unreported: true, RejectedCauses: []string{"agents/broken/agent.talon.yaml: field typo_field not found"}}}
	loaded := runtimestatus.Loaded{State: runtimestatus.LoadedMatchesFile}
	notLoaded := runtimestatus.Loaded{State: runtimestatus.NotInActiveGeneration}
	endpoints := []string{"/v1/proxy/openai/v1"}
	at := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	v := func(code string, mod ...func(*Verification)) *Verification {
		out := &Verification{Configured: "enabled", Reading: Reading{Code: code}}
		for _, m := range mod {
			m(out)
		}
		return out
	}

	cases := []struct {
		name     string
		v        *Verification
		loaded   runtimestatus.Loaded
		rt       runtimeFacts
		code     string
		contains []string
		commands []string
	}{
		{"verified and served now", v(ReadingTrafficMatches), loaded, running, NextNone, []string{"Nothing to do", "a running Talon process serves this use case"}, nil},
		{"verified earlier, nothing runs now", v(ReadingTrafficMatches), runtimestatus.Loaded{State: runtimestatus.LoadedUnknown}, stopped, NextStartRuntime, []string{"verified, but that was earlier", "no Talon process of this installation is running"}, nil},
		{"verified earlier, the running process dropped it", v(ReadingTrafficMatches), notLoaded, rejected, NextFixReload, []string{"verified, but that was earlier", "rejected the last change to the fleet"}, []string{"talon validate"}},
		// "Nothing to do" also needs the credential facts not to contradict it (#567 review).
		{"verified, but the running process holds an earlier key", v(ReadingTrafficMatches, func(v *Verification) {
			v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimePredatesCurrent}
		}), loaded, running, NextRestartRuntime, []string{"still holds the earlier one", "Restart `talon serve`"}, nil},
		{"verified, but that the running process holds the stored key is not established", v(ReadingTrafficMatches, func(v *Verification) {
			v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimeNotEstablished}
		}), loaded, running, NextRestartRuntime, []string{"not established that the process holds it"}, nil},
		{"verified, but the record does not say which secret authenticated it", v(ReadingTrafficMatches, func(v *Verification) {
			v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimeHoldsCurrent}
			v.Traffic = []TrafficObservation{{Boundary: BoundaryLLMGateway, State: TrafficObserved, IdentityProven: true, Timestamp: &at, Credential: CredentialUnknown, CredentialNote: "recorded under another version of the agent file"}}
		}), loaded, running, NextSendNewRequest, []string{"does not establish which key it used", "another version of the agent file"}, []string{"talon agents show app --effective"}},
		{"verified; the vault holds no history of the key: said, not guessed", v(ReadingTrafficMatches, func(v *Verification) {
			v.Credential = &Credential{State: CredentialUnversioned, Runtime: RuntimeCredentialUnknown}
			v.Traffic = []TrafficObservation{{Boundary: BoundaryLLMGateway, State: TrafficObserved, IdentityProven: true, Timestamp: &at, Credential: CredentialUnknown, CredentialNote: "the vault holds no record of when its value was written"}}
		}), loaded, running, NextNone, []string{"Nothing to do", "Not established here: which key that request used", "no record of when its value was written"}, nil},
		{"a Talon process runs, but none that serves the LLM gateway", v(ReadingTrafficMatches), runtimestatus.Loaded{State: runtimestatus.LoadedUnknown}, runtimeFacts{known: true, others: true}, NextStartRuntime, []string{"verified, but that was earlier", "none that serves the LLM gateway", "talon serve --gateway"}, nil},
		{"disabled wins over everything", v(ReadingTrafficMatches, func(v *Verification) { v.Configured = "disabled" }), loaded, running, NextEnable, []string{"disabled in its file"}, []string{"talon agents enable app"}},
		{"registered, nothing running", v(ReadingNotLoaded), notLoaded, stopped, NextStartRuntime, []string{"No Talon process of this installation is running"}, nil},
		{"registered, the running process rejected the fleet", v(ReadingNotLoaded), notLoaded, rejected, NextFixReload, []string{"rejected the last change to the fleet", "Blocking: agents/broken/agent.talon.yaml: field typo_field not found.", "the next re-scan (every 2s, agents_reload_interval) loads changed files, and a fix that leaves them unchanged, such as a key stored in the vault, is picked up within 30s."}, []string{"talon validate"}},
		{"registered, the running process has not reloaded yet", v(ReadingNotLoaded), notLoaded, running, NextWaitReload, []string{"has not loaded the current version of this use case yet", "periodically (agents_reload_interval)"}, []string{"talon validate"}},
		{"registered, the running process re-scans every 2s", v(ReadingNotLoaded), notLoaded, every2s, NextWaitReload, []string{"has not loaded the current version of this use case yet", "re-scans agents_dir periodically (every 2s, agents_reload_interval)", "without a restart"}, []string{"talon validate"}},
		{"registered, an earlier-release process rejected the fleet", v(ReadingNotLoaded), notLoaded, rejectedEarlier, NextFixReload, []string{"Blocking: agents/broken/agent.talon.yaml", "Fix that; the next re-scan (agents_reload_interval) loads the current files."}, []string{"talon validate"}},
		{"registered, the running process does not reload", v(ReadingNotLoaded), notLoaded, noReload, NextRestartRuntime, []string{"does not re-scan agents_dir", `agents_reload_interval is "0"`, "only when it starts", "Restart `talon serve`"}, nil},
		{"runtime records unreadable", v(ReadingLoadUnknown), runtimestatus.Loaded{State: runtimestatus.LoadedUnknown}, runtimeFacts{}, NextCheckRuntime, []string{"is not known here"}, nil},
		{"loaded, no traffic", v(ReadingLoadedNoTraffic), loaded, running, NextSendRequest, []string{"<talon-url>/v1/proxy/openai/v1", "answered 401 and leaves no record"}, nil},
		{"policy differs", v(ReadingTrafficDiffers), loaded, running, NextSendNewRequest, []string{"another policy"}, []string{"talon agents show app --effective"}},
		{"policy not proven", v(ReadingTrafficNotProven), loaded, running, NextCheckPolicy, []string{"does not carry the policy"}, []string{"talon agents show app --effective"}},
		{"only earlier-key traffic", v(ReadingTrafficHistorical, func(v *Verification) {
			v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimeHoldsCurrent}
		}), loaded, running, NextUseCurrentKey, []string{"earlier key"}, nil},
		{"key replaced, process not restarted", v(ReadingTrafficHistorical, func(v *Verification) {
			v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimePredatesCurrent}
		}), loaded, running, NextRestartRuntime, []string{"still holds the earlier one", "Restart `talon serve`"}, nil},
		{"key removed", v(ReadingTrafficHistorical, func(v *Verification) {
			v.Credential = &Credential{State: CredentialAbsent, SecretName: "app-talon-key"}
		}), loaded, running, NextStoreKey, []string{"No key is stored"}, []string{`printf '%s' "$NEW_KEY" | talon secrets set app-talon-key --tenant acme --agent app`}},
		{"current key not established", v(ReadingTrafficCredentialUnproven), loaded, running, NextRestartRuntime, []string{"restart `talon serve`, send one request"}, nil},
		{"record does not verify", v(ReadingTrafficUnverified, func(v *Verification) {
			v.Traffic = []TrafficObservation{{Boundary: BoundaryLLMGateway, State: TrafficObserved, EvidenceID: "gw_1"}}
		}), loaded, running, NextVerifyEvidence, []string{"does not verify", "TALON_SIGNING_KEY"}, nil},
		{"evidence unreadable", v(ReadingEvidenceUnknown), loaded, running, NextCheckEvidence, []string{"could not be read"}, []string{"talon doctor"}},
		{"only unauthenticated boundaries", v(ReadingTrafficIdentityUnknown), loaded, running, NextUseAuthenticatedBy, []string{"none establishes that its own key was presented"}, nil},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextStepOf(tc.v, Serving{Loaded: tc.loaded}, tc.rt, activation{}, "app", "acme", endpoints)
			assert.Equal(t, tc.code, got.Code)
			for _, want := range tc.contains {
				assert.Contains(t, got.Text, want)
			}
			// #575: the interval is the one a process reports, never an
			// assumed default.
			assert.NotRegexp(t, `default \d`, got.Text)
			if tc.commands != nil {
				assert.Equal(t, tc.commands, got.Commands)
			}
			for _, bad := range []string{"rm ", "secrets delete", "rmdir"} {
				assert.NotContains(t, got.Text+strings.Join(got.Commands, " "), bad, "a next step never recommends a deletion")
			}
			if got.Code == NextNone {
				assert.Equal(t, ReadingTrafficMatches, tc.v.Reading.Code, "'nothing to do' needs verified traffic")
				assert.Equal(t, runtimestatus.LoadedMatchesFile, tc.loaded.State, "and a running process that serves the use case now")
			}
		})
		seen[tc.v.Reading.Code] = true
	}
	for _, code := range []string{
		ReadingDisabled, ReadingEvidenceUnknown, ReadingNotLoaded, ReadingLoadUnknown, ReadingLoadedNoTraffic, ReadingTrafficMatches,
		ReadingTrafficDiffers, ReadingTrafficNotProven, ReadingTrafficUnverified, ReadingTrafficIdentityUnknown, ReadingTrafficHistorical, ReadingTrafficCredentialUnproven,
	} {
		if code == ReadingDisabled {
			continue // reached through Configured, covered above
		}
		assert.True(t, seen[code], "no next step is tested for reading %s", code)
	}
}

// Waiting for the first request (#575, Phase 0 finding 10): a request with a
// wrong key matches no use case, so nothing can attribute it to this one and
// it still reads Waiting. The step does not claim that no request arrived; it
// says what is recorded, what the application receives instead, and names
// the key as the customer knows it: the use-case key.
func TestNextStep_WaitingSaysWhatAWrongKeyLeaves(t *testing.T) {
	serving := Serving{Loaded: runtimestatus.Loaded{State: runtimestatus.LoadedMatchesFile}}
	running := runtimeFacts{known: true, running: true}
	got := nextStepOf(&Verification{Configured: "enabled", Reading: Reading{Code: ReadingLoadedNoTraffic}}, serving, running, activation{}, "app", "acme", []string{"/v1/proxy/openai/v1"})
	assert.Equal(t, NextSendRequest, got.Code)
	assert.NotContains(t, got.Text, "no request has arrived", "a request with a wrong key may have arrived; it matches no use case")
	assert.Contains(t, got.Text, "no request with its use-case key is recorded yet")
	assert.Contains(t, got.Text, "Point the application at <talon-url>/v1/proxy/openai/v1 with its use-case key and send one request.")
	assert.Contains(t, got.Text, "answered 401 and leaves no record here")
	assert.Contains(t, got.Text, "invalid_agent_key")

	got = nextStepOf(&Verification{Configured: "enabled", Reading: Reading{Code: ReadingTrafficIdentityUnknown}}, serving, running, activation{}, "app", "acme", nil)
	assert.Contains(t, got.Text, "with its use-case key through the LLM gateway or the Action Gateway")
	assert.NotContains(t, got.Text, "Talon key")
}

// A request evaluated under another policy than the current files (#674):
// the differing digest decides nothing. What decides is whether a running
// process serves the current files, whether the boundary's proof holds, and
// whether the request was recorded before or after the proving processes
// activated their generation. Every case that cannot be ordered keeps the
// step that names both explanations.
func TestNextStep_ADifferingPolicyIsReadWithActivationAndOrder(t *testing.T) {
	running := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Every: 2 * time.Second}}
	loaded := runtimestatus.Loaded{State: runtimestatus.LoadedMatchesFile}
	requested := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	before, after := requested.Add(-time.Hour), requested.Add(time.Hour)
	proven := func(earliest, latest time.Time) activation {
		return activation{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryProven}, timed: true, earliest: earliest, latest: latest}
	}
	differs := func(mod ...func(*Verification, *TrafficObservation)) *Verification {
		o := TrafficObservation{Boundary: BoundaryLLMGateway, State: TrafficObserved, IdentityProven: true, EvidenceID: "gw_old", Timestamp: &requested, Verification: "valid", Policy: PolicyDiffers, agentFile: "different", effectivePolicy: "differs_from_current"}
		v := &Verification{Configured: "enabled", Reading: Reading{Code: ReadingTrafficDiffers}}
		for _, m := range mod {
			m(v, &o)
		}
		v.Traffic = []TrafficObservation{o}
		return v
	}
	cases := []struct {
		name     string
		v        *Verification
		loaded   runtimestatus.Loaded
		rt       runtimeFacts
		act      activation
		code     string
		contains []string
		absent   []string
	}{
		{
			"activated after the request", differs(), loaded, running, proven(after, after), NextSendCheckRequest,
			[]string{"gw_old, 2026-11-20T10:00:00Z", "activated the current files at 2026-11-20T11:00:00Z", "differs from the current one", "no restart is needed", "one safe test request from app"},
			[]string{"Restart"},
		},
		{
			"activated after the request, the effective policy is the same", differs(func(_ *Verification, o *TrafficObservation) { o.effectivePolicy = "matches_current:openai" }), loaded, running, proven(after, after), NextSendCheckRequest,
			[]string{"an earlier version of the agent file", "equals the current one"},
			[]string{"differs from the current one"},
		},
		{
			"activated before the request", differs(), loaded, running, proven(before, before), NextCheckPolicy,
			[]string{"recorded after the running Talon process activated the current files at 2026-11-20T09:00:00Z", "not explained by a change that waits for traffic"},
			[]string{"no restart is needed"},
		},
		{
			"two processes activated on either side of the request", differs(), loaded, running, proven(before, after), NextSendNewRequest,
			[]string{"If a policy file changed since, send a new request"},
			[]string{"no restart is needed", "not explained"},
		},
		{
			"the activation time is not reported", differs(), loaded, running,
			activation{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryProven}},
			NextSendNewRequest,
			[]string{"If a policy file changed since, send a new request"},
			[]string{"no restart is needed"},
		},
		{
			"the boundary proof is unknown", differs(), loaded, running,
			activation{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown}},
			NextSendNewRequest,
			[]string{"If a policy file changed since, send a new request"},
			[]string{"no restart is needed"},
		},
		{
			"the gateway config on disk is not the loaded one", differs(), loaded, running,
			activation{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryDiffers, Reason: "the running gateway gw1 loaded a different version of the gateway config (edited since the process started)"}},
			NextRestartRuntime,
			[]string{"gw1 loaded a different version of the gateway config", "read only when the process starts", "restart `talon serve`", "restore the file"},
			[]string{"no restart is needed"},
		},
		{
			"the running process has not loaded the agent file", differs(),
			runtimestatus.Loaded{State: runtimestatus.LoadedDiffersFromFile},
			running, proven(before, before), NextWaitReload,
			[]string{"and that was earlier. Now: a Talon process is running and has not loaded the current version", "every 2s"},
			[]string{"send a new request"},
		},
		{
			"nothing runs", differs(),
			runtimestatus.Loaded{State: runtimestatus.LoadedUnknown},
			runtimeFacts{known: true},
			activation{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryNotRunning}},
			NextStartRuntime,
			[]string{"and that was earlier. Now: no Talon process of this installation is running"},
			[]string{"send a new request"},
		},
		{
			"runtime records unreadable", differs(),
			runtimestatus.Loaded{State: runtimestatus.LoadedUnknown},
			runtimeFacts{},
			activation{},
			NextCheckRuntime,
			[]string{"is not known here"},
			[]string{"no restart is needed"},
		},
		// The key facts still decide: a process that holds an earlier key
		// needs a restart, whatever the order of activation and request.
		{"activated after the request, but the process holds an earlier key", differs(func(v *Verification, _ *TrafficObservation) {
			v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimePredatesCurrent}
		}), loaded, running, proven(after, after), NextRestartRuntime, []string{"still holds the earlier one"}, []string{"no restart is needed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextStepOf(tc.v, Serving{Loaded: tc.loaded}, tc.rt, tc.act, "app", "acme", []string{"/v1/proxy/openai/v1"})
			assert.Equal(t, tc.code, got.Code)
			for _, want := range tc.contains {
				assert.Contains(t, got.Text, want)
			}
			for _, not := range tc.absent {
				assert.NotContains(t, got.Text, not)
			}
			assert.NotEqual(t, NextNone, got.Code, "an earlier request never reads as nothing to do")
		})
	}
}

// The activation facts are read from the processes the boundary proof names,
// and only from them: a stopped earlier run does not set the time, and one
// proving process that does not report it leaves the order unknown.
func TestActivationOf_UsesOnlyTheProvingProcesses(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	v := &Verification{Traffic: []TrafficObservation{{Boundary: BoundaryLLMGateway, State: TrafficObserved, IdentityProven: true, Timestamp: &at}}}
	proc := func(id string, activated time.Time, state string) runtimestatus.Process {
		return runtimestatus.Process{Record: runtimestatus.Record{InstanceID: id, Catalog: &runtimestatus.Catalog{ActivatedAt: activated}}, Assessed: state}
	}
	in := verificationInputs{
		gatewayProof: runtimestatus.Loaded{State: runtimestatus.BoundaryProven, InstanceIDs: []string{"a", "b"}},
		runtime: &runtimestatus.View{Processes: []runtimestatus.Process{
			proc("old", at.Add(-48*time.Hour), "stopped"), proc("a", at.Add(time.Hour), runtimestatus.Running), proc("b", at.Add(2*time.Hour), runtimestatus.Running),
		}},
	}
	act := activationOf(v, in)
	assert.True(t, act.timed)
	assert.Equal(t, at.Add(time.Hour), act.earliest)
	assert.Equal(t, at.Add(2*time.Hour), act.latest)

	in.runtime.Processes[2].Catalog.ActivatedAt = time.Time{}
	assert.False(t, activationOf(v, in).timed, "one unreported activation time leaves the order unknown")

	in.gatewayProof.State = runtimestatus.BoundaryDiffers
	assert.False(t, activationOf(v, in).timed)
	assert.Equal(t, runtimestatus.BoundaryDiffers, activationOf(v, in).proof.State)

	assert.Equal(t, activation{}, activationOf(&Verification{}, in), "no authenticated record, nothing to order")
}
