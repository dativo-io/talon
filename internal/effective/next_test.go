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
			got := nextStepOf(tc.v, Serving{Loaded: tc.loaded}, tc.rt, boundaryFacts{}, "app", "acme", endpoints)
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
	got := nextStepOf(&Verification{Configured: "enabled", Reading: Reading{Code: ReadingLoadedNoTraffic}}, serving, running, boundaryFacts{}, "app", "acme", []string{"/v1/proxy/openai/v1"})
	assert.Equal(t, NextSendRequest, got.Code)
	assert.NotContains(t, got.Text, "no request has arrived", "a request with a wrong key may have arrived; it matches no use case")
	assert.Contains(t, got.Text, "no request with its use-case key is recorded yet")
	assert.Contains(t, got.Text, "Point the application at <talon-url>/v1/proxy/openai/v1 with its use-case key and send one request.")
	assert.Contains(t, got.Text, "answered 401 and leaves no record here")
	assert.Contains(t, got.Text, "invalid_agent_key")

	got = nextStepOf(&Verification{Configured: "enabled", Reading: Reading{Code: ReadingTrafficIdentityUnknown}}, serving, running, boundaryFacts{}, "app", "acme", nil)
	assert.Contains(t, got.Text, "with its use-case key through the LLM gateway or the Action Gateway")
	assert.NotContains(t, got.Text, "Talon key")
}

// A request whose recorded policy is not the current files' (#674): the
// differing digest decides nothing. What decides is whether a running
// process serves the current files, what the boundary's proof establishes,
// and whether the request was recorded strictly before or strictly after the
// proving processes activated their generation. What cannot be ordered says
// why, and how to find out.
func TestNextStep_ADifferingPolicyIsReadWithActivationAndOrder(t *testing.T) {
	running := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Every: 2 * time.Second}}
	loaded := runtimestatus.Loaded{State: runtimestatus.LoadedMatchesFile}
	requested := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	before, after := requested.Add(-time.Hour), requested.Add(time.Hour)
	proven := func(earliest, latest time.Time) boundaryFacts {
		return boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryProven}, act: activation{timed: true, earliest: earliest, latest: latest}}
	}
	withDifferences := func(d ...runtimestatus.Difference) boundaryFacts {
		return boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryDiffers, Reason: "a sentence nobody parses"}, differs: d}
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
	earlierKey := func(v *Verification, _ *TrafficObservation) {
		v.Credential = &Credential{State: CredentialKnown, Runtime: RuntimePredatesCurrent}
	}
	const noRestart, unordered = "no restart is needed", "came before the current files were activated is not established"
	cases := []struct {
		name     string
		v        *Verification
		loaded   runtimestatus.Loaded
		rt       runtimeFacts
		bf       boundaryFacts
		code     string
		contains []string
		absent   []string
	}{
		{
			"activated after the request", differs(), loaded, running, proven(after, after), NextSendCheckRequest,
			[]string{"gw_old, 2026-11-20T10:00:00Z, LLM gateway", "activated its generation at 2026-11-20T11:00:00Z", "both differ from the current ones", noRestart, "latest activation of any change"},
			[]string{"Restart", "Nothing is wrong"},
		},
		{
			"activated after the request, the effective policy is the same", differs(func(_ *Verification, o *TrafficObservation) { o.effectivePolicy = "matches_current:openai" }), loaded, running, proven(after, after), NextSendCheckRequest,
			[]string{"the agent file digest on the record differs from the current file's, and its effective policy digest equals the current one"},
			[]string{"both differ"},
		},
		{
			"activated after the request, no effective digest on the record", differs(func(_ *Verification, o *TrafficObservation) { o.effectivePolicy = "not_recorded" }), loaded, running, proven(after, after), NextSendCheckRequest,
			[]string{"carries no effective policy digest, so whether the effective policy differs is not known"},
			[]string{"both differ", "equals the current one"},
		},
		{
			"activated before the request", differs(), loaded, running, proven(before, before), NextCheckPolicy,
			[]string{"was recorded after the running process activated its current files at 2026-11-20T09:00:00Z", "A change that waits for traffic does not explain that"},
			[]string{noRestart},
		},
		{
			"activated a moment before the request: both in full precision", differs(func(_ *Verification, o *TrafficObservation) { at := requested.Add(time.Millisecond); o.Timestamp = &at }), loaded, running, proven(requested, requested), NextCheckPolicy,
			[]string{"gw_old, 2026-11-20T10:00:00.001Z", "activated its current files at 2026-11-20T10:00:00Z"},
			[]string{noRestart},
		},
		{
			"activated a moment after the request: both in full precision", differs(), loaded, running, proven(requested.Add(time.Millisecond), requested.Add(time.Millisecond)), NextSendCheckRequest,
			[]string{"gw_old, 2026-11-20T10:00:00Z", "activated its generation at 2026-11-20T10:00:00.001Z"},
			nil,
		},
		{
			"activated at the time of the request", differs(), loaded, running, proven(requested, requested), NextSendNewRequest,
			[]string{unordered, "both carry the same time, 2026-11-20T10:00:00Z", "if the new record differs too"},
			[]string{noRestart, "was recorded after"},
		},
		{
			"two processes, the later one activated at the time of the request", differs(), loaded, running, proven(before, requested), NextSendNewRequest,
			[]string{unordered, "between 2026-11-20T09:00:00Z and 2026-11-20T10:00:00Z"},
			[]string{noRestart, "was recorded after"},
		},
		{
			"two processes activated on either side of the request", differs(), loaded, running, proven(before, after), NextSendNewRequest,
			[]string{unordered, "between 2026-11-20T09:00:00Z and 2026-11-20T11:00:00Z"},
			[]string{noRestart, "was recorded after"},
		},
		{
			"the activation time is not reported", differs(), loaded, running,
			boundaryFacts{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryProven}},
			NextSendNewRequest,
			[]string{unordered, "a time is missing"},
			[]string{noRestart},
		},
		{
			"the record carries no time", differs(func(_ *Verification, o *TrafficObservation) { o.Timestamp = &time.Time{} }), loaded, running, proven(after, after),
			NextSendNewRequest,
			[]string{unordered, "a time is missing", "gw_old, no recorded time"},
			[]string{noRestart, "0001-01-01"},
		},
		{
			"the boundary proof is unknown", differs(), loaded, running,
			boundaryFacts{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown, Reason: "runtime records unavailable"}},
			NextSendNewRequest,
			[]string{unordered, "runtime records unavailable"},
			[]string{noRestart},
		},
		{
			"the gateway config on disk is not the loaded one", differs(), loaded, running, withDifferences(runtimestatus.Difference{InstanceID: "gw1", Cause: runtimestatus.DiffersGatewayConfig}),
			NextRestartRuntime,
			[]string{"the running gateway gw1 loaded another version", "read only when the process starts", "restart `talon serve`", "restore the file"},
			[]string{noRestart, "Send one safe test request"},
		},
		{
			"one gateway does not have the use case", differs(), loaded, running, withDifferences(runtimestatus.Difference{InstanceID: "gw2", Cause: runtimestatus.DiffersNotServed}),
			NextCheckPolicy,
			[]string{"gw2 does not have this use case in its active generation", "every 2s"},
			[]string{noRestart, "restart `talon serve`", "gateway config on disk"},
		},
		{
			"the running process has not loaded the agent file", differs(),
			runtimestatus.Loaded{State: runtimestatus.LoadedDiffersFromFile},
			running, proven(before, before), NextWaitReload,
			[]string{"That was earlier. Now: a Talon process is running and has not loaded the current version", "every 2s"},
			[]string{"Send one safe test request"},
		},
		{
			"nothing runs", differs(),
			runtimestatus.Loaded{State: runtimestatus.LoadedUnknown},
			runtimeFacts{known: true},
			boundaryFacts{proof: runtimestatus.Loaded{State: runtimestatus.BoundaryNotRunning}},
			NextStartRuntime,
			[]string{"That was earlier. Now: no Talon process of this installation is running"},
			[]string{"Send one safe test request"},
		},
		{
			"runtime records unreadable", differs(),
			runtimestatus.Loaded{State: runtimestatus.LoadedUnknown},
			runtimeFacts{},
			boundaryFacts{},
			NextCheckRuntime,
			[]string{"is not known here"},
			[]string{noRestart},
		},
		// The key facts still decide: a process that holds an earlier key
		// needs a restart, whatever the order of activation and request.
		{"activated after the request, but the process holds an earlier key", differs(earlierKey), loaded, running, proven(after, after), NextRestartRuntime, []string{"still holds the earlier one"}, []string{noRestart}},
		{
			"an earlier key and a pending gateway config: the key leads, the restart it asks for is qualified", differs(earlierKey), loaded, running,
			withDifferences(runtimestatus.Difference{InstanceID: "gw1", Cause: runtimestatus.DiffersGatewayConfig}), NextRestartRuntime,
			[]string{"still holds the earlier one", "First settle the gateway config: the one on disk is not the one gw1 loaded"},
			nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextStepOf(tc.v, Serving{Loaded: tc.loaded}, tc.rt, tc.bf, "app", "acme", []string{"/v1/proxy/openai/v1"})
			assert.Equal(t, tc.code, got.Code)
			for _, want := range tc.contains {
				assert.Contains(t, got.Text, want)
			}
			for _, not := range tc.absent {
				assert.NotContains(t, got.Text, not)
			}
			assert.NotContains(t, got.Text, "a sentence nobody parses", "the proof's sentence is not what the step is derived from")
			assert.NotEqual(t, NextNone, got.Code, "an earlier request never reads as nothing to do")
		})
	}
}

// A served use case is settled at the boundary that decides its requests,
// whatever its record says. The steps before that (disabled, not served,
// rejected, pending, a record that does not verify) keep their place.
func TestNextStep_TheBoundaryIsSettledBeforeAllIsWell(t *testing.T) {
	running := runtimeFacts{known: true, running: true, reload: runtimestatus.ReloadFacts{Known: true, Every: 2 * time.Second}}
	loaded := runtimestatus.Loaded{State: runtimestatus.LoadedMatchesFile}
	pending := boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryDiffers}, differs: []runtimestatus.Difference{{InstanceID: "gw1", Cause: runtimestatus.DiffersGatewayConfig}}}
	invalid, absent := pending, pending
	invalid.configError, absent.configAbsent = "line 3: unknown key", true
	missing := boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryDiffers}, differs: []runtimestatus.Difference{{InstanceID: "gw2", Cause: runtimestatus.DiffersNotServed}}}
	unknown := boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryUnknown, Reason: "gw1 did not report the digest"}}
	notGiven := boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryDiffers}, configNotGiven: true}
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	reads := func(code string) *Verification {
		v := &Verification{Configured: "enabled", Reading: Reading{Code: code}}
		if code == ReadingTrafficMatches {
			v.Traffic = []TrafficObservation{{Boundary: BoundaryLLMGateway, State: TrafficObserved, IdentityProven: true, EvidenceID: "gw_1", Timestamp: &at, Credential: CredentialCurrent, agentFile: "same"}}
		}
		return v
	}
	disabled := reads(ReadingTrafficMatches)
	disabled.Configured = "disabled"
	rejected := running
	rejected.reload.RejectedCauses = []string{"agents/x: bad"}
	notLoaded := runtimestatus.Loaded{State: runtimestatus.LoadedDiffersFromFile}

	cases := []struct {
		name     string
		v        *Verification
		loaded   runtimestatus.Loaded
		rt       runtimeFacts
		bf       boundaryFacts
		code     string
		contains []string
		absent   []string
	}{
		{"a match, a pending config", reads(ReadingTrafficMatches), loaded, running, pending, NextRestartRuntime, []string{"the next request is decided by the loaded version", "restart `talon serve`", "restore the file"}, []string{"Nothing to do", "No request"}},
		{"a match, the config on disk does not load", reads(ReadingTrafficMatches), loaded, running, invalid, NextCheckPolicy, []string{"line 3: unknown key", "Do not restart yet"}, []string{"Nothing to do", "restart `talon serve`"}},
		{"a match, the config on disk is gone", reads(ReadingTrafficMatches), loaded, running, absent, NextRestartRuntime, []string{"the file no longer exists", "restore the file"}, []string{"Nothing to do"}},
		{"a match, one gateway without the use case", reads(ReadingTrafficMatches), loaded, running, missing, NextCheckPolicy, []string{"gw2 does not have this use case"}, []string{"Nothing to do", "gateway config"}},
		{"one gateway without the use case, which rejected its re-scan", reads(ReadingTrafficMatches), loaded, rejected, missing, NextCheckPolicy, []string{"gw2", "agents/x: bad"}, nil},
		{"a match, the proof is unknown: said, not guessed", reads(ReadingTrafficMatches), loaded, running, unknown, NextNone, []string{"Not established here: which gateway config decides the next request (gw1 did not report the digest)"}, nil},
		{"a match, this reader was given no config", reads(ReadingTrafficMatches), loaded, running, notGiven, NextNone, []string{"no gateway config was given"}, []string{"restart"}},
		{"no request yet, a pending config", reads(ReadingLoadedNoTraffic), loaded, running, pending, NextRestartRuntime, []string{"No request with its use-case key is recorded yet: settle this before the first one"}, []string{"Point the application"}},
		{"no request yet, nothing pending", reads(ReadingLoadedNoTraffic), loaded, running, boundaryFacts{boundary: BoundaryLLMGateway, proof: runtimestatus.Loaded{State: runtimestatus.BoundaryProven}}, NextSendRequest, []string{"Point the application at"}, nil},
		{"an earlier key", reads(ReadingTrafficHistorical), loaded, running, pending, NextUseCurrentKey, []string{"earlier key", "First settle the gateway config"}, nil},
		{"disabled", disabled, loaded, running, pending, NextEnable, nil, []string{"gateway config"}},
		{"stopped", reads(ReadingTrafficMatches), runtimestatus.Loaded{State: runtimestatus.LoadedUnknown}, runtimeFacts{known: true}, pending, NextStartRuntime, nil, []string{"gateway config"}},
		{"rejected", reads(ReadingTrafficMatches), notLoaded, rejected, pending, NextFixReload, []string{"agents/x: bad"}, []string{"gateway config"}},
		{"not re-scanned yet", reads(ReadingTrafficMatches), notLoaded, running, pending, NextWaitReload, nil, []string{"gateway config"}},
		{"the record does not verify", reads(ReadingTrafficUnverified), loaded, running, pending, NextVerifyEvidence, nil, []string{"gateway config"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextStepOf(tc.v, Serving{Loaded: tc.loaded}, tc.rt, tc.bf, "app", "acme", []string{"/v1/proxy/openai/v1"})
			assert.Equal(t, tc.code, got.Code, got.Text)
			for _, want := range tc.contains {
				assert.Contains(t, got.Text, want)
			}
			for _, not := range tc.absent {
				assert.NotContains(t, got.Text, not)
			}
		})
	}
}

// One boundary decides, and its own proof is the one that counts: the LLM
// gateway's never speaks for the Action Gateway, nor the reverse. Without an
// authenticated record the gateway counts only where servingOf identified it.
func TestBoundaryFactsOf_OneBoundaryItsOwnProof(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	record := func(boundary string) *Verification {
		return &Verification{Traffic: []TrafficObservation{{Boundary: boundary, State: TrafficObserved, IdentityProven: true, Timestamp: &at}}}
	}
	proc := func(id, cfg string, roles ...string) runtimestatus.Process {
		return runtimestatus.Process{Assessed: runtimestatus.Running, Record: runtimestatus.Record{
			InstanceID: id, Roles: roles, GatewayConfig: &runtimestatus.ConfigRef{Digest: cfg},
			Catalog: &runtimestatus.Catalog{Agents: []runtimestatus.Agent{{Name: "app", TenantID: "acme", PolicyDigest: "d"}}},
		}}
	}
	// The gateway runs the current config, a native serve an earlier one.
	view := &runtimestatus.View{Processes: []runtimestatus.Process{proc("gw", "now", runtimestatus.RoleGateway), proc("native", "earlier", "native", "mcp")}}
	in := verificationInputs{
		name: "app", digest: "d", runtime: view, runtimeReadable: true, gatewayConfig: &File{Present: true, Digest: "now"},
		gatewayProof: runtimestatus.ProveGateway(*view, true, "app", "acme", "d", "now"),
		action:       &ActionBoundary{Proof: runtimestatus.ProveActionPolicy(*view, true, "app", "acme", "d", "now")},
	}
	bf := boundaryFactsOf(record(BoundaryLLMGateway), in, "acme")
	assert.Equal(t, runtimestatus.BoundaryProven, bf.proof.State)
	assert.Empty(t, bf.differs, "the native process decides no LLM gateway request")

	bf = boundaryFactsOf(record(BoundaryActionGateway), in, "acme")
	assert.Equal(t, runtimestatus.BoundaryDiffers, bf.proof.State)
	assert.Equal(t, []string{"native"}, bf.instances(runtimestatus.DiffersGatewayConfig), "every serve decides Action Gateway requests")

	noRecord := &Verification{Serving: Serving{Role: runtimestatus.RoleGateway}}
	assert.Equal(t, BoundaryLLMGateway, boundaryFactsOf(noRecord, in, "acme").boundary)
	noRecord.Serving.Role = ""
	assert.Equal(t, BoundaryActionGateway, boundaryFactsOf(noRecord, in, "acme").boundary)
	in.action = nil
	bf = boundaryFactsOf(noRecord, in, "acme")
	assert.Empty(t, bf.boundary, "no gateway endpoint and no action policy: which boundary decides is not known")
	assert.Empty(t, bf.proof.State)

	// A reader that was given no gateway config has nothing to compare: the
	// loaded one is then no pending change.
	in.gatewayConfig, in.gatewayProof = nil, runtimestatus.ProveGateway(*view, true, "app", "acme", "d", "")
	bf = boundaryFactsOf(record(BoundaryLLMGateway), in, "acme")
	assert.Equal(t, runtimestatus.BoundaryDiffers, bf.proof.State)
	assert.Empty(t, bf.differs)
	assert.NotEmpty(t, bf.notProven())
}

// Two running processes decide the boundary's requests: one does not report
// which gateway config it loaded, the other reports an earlier one. The proof
// stops at the first that fails and is unknown when that is the silent one;
// what the other established holds in either order.
func TestBoundaryFactsOf_AnUnreportedConfigHidesNoDifference(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	app := []runtimestatus.Agent{{Name: "app", TenantID: "acme", PolicyDigest: "d"}}
	proc := func(id, cfg string, agents []runtimestatus.Agent) runtimestatus.Process {
		return runtimestatus.Process{Assessed: runtimestatus.Running, Record: runtimestatus.Record{
			InstanceID: id, Roles: []string{runtimestatus.RoleGateway}, GatewayConfig: &runtimestatus.ConfigRef{Digest: cfg}, Catalog: &runtimestatus.Catalog{Agents: agents},
		}}
	}
	silent := proc("silent", "", app)
	facts := func(boundary string, readable bool, procs ...runtimestatus.Process) boundaryFacts {
		view := &runtimestatus.View{Processes: procs}
		v := &Verification{Traffic: []TrafficObservation{{Boundary: boundary, State: TrafficObserved, IdentityProven: true, Timestamp: &at}}}
		return boundaryFactsOf(v, verificationInputs{
			name: "app", digest: "d", runtime: view, runtimeReadable: readable, gatewayConfig: &File{Present: true, Digest: "now"},
			gatewayProof: runtimestatus.ProveGateway(*view, readable, "app", "acme", "d", "now"),
			action:       &ActionBoundary{Proof: runtimestatus.ProveActionPolicy(*view, readable, "app", "acme", "d", "now")},
		}, "acme")
	}
	for _, boundary := range []string{BoundaryLLMGateway, BoundaryActionGateway} {
		for _, tc := range []struct {
			name  string
			other runtimestatus.Process
			want  []runtimestatus.Difference
		}{
			{"an earlier gateway config", proc("other", "earlier", app), []runtimestatus.Difference{{InstanceID: "other", Cause: runtimestatus.DiffersGatewayConfig}}},
			{"without the use case", proc("other", "now", nil), []runtimestatus.Difference{{InstanceID: "other", Cause: runtimestatus.DiffersNotServed}}},
			{"the current files: nothing differs", proc("other", "now", app), nil},
		} {
			t.Run(boundary+"/"+tc.name, func(t *testing.T) {
				first, last := facts(boundary, true, silent, tc.other), facts(boundary, true, tc.other, silent)
				assert.Equal(t, runtimestatus.BoundaryUnknown, first.proof.State, "the proof itself is as it was")
				assert.Equal(t, tc.want, first.differs, "the silent process first")
				assert.Equal(t, tc.want, last.differs, "the silent process last")
			})
		}
		assert.Empty(t, facts(boundary, false, silent, proc("other", "earlier", app)).differs, "records that cannot be read establish no difference")
	}
}

// The activation facts are read from the processes the boundary proof names,
// and only from them: a stopped earlier run does not set the time, and one
// proving process that does not report it leaves the order unknown.
func TestActivationOf_UsesOnlyTheProvingProcesses(t *testing.T) {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	proc := func(id string, activated time.Time, state string) runtimestatus.Process {
		return runtimestatus.Process{Record: runtimestatus.Record{InstanceID: id, Catalog: &runtimestatus.Catalog{ActivatedAt: activated}}, Assessed: state}
	}
	proof := runtimestatus.Loaded{State: runtimestatus.BoundaryProven, InstanceIDs: []string{"a", "b"}}
	view := &runtimestatus.View{Processes: []runtimestatus.Process{
		proc("old", at.Add(-48*time.Hour), "stopped"), proc("a", at.Add(time.Hour), runtimestatus.Running), proc("b", at.Add(2*time.Hour), runtimestatus.Running),
	}}
	assert.Equal(t, activation{timed: true, earliest: at.Add(time.Hour), latest: at.Add(2 * time.Hour)}, activationOf(proof, view))

	view.Processes[2].Catalog.ActivatedAt = time.Time{}
	assert.Equal(t, activation{}, activationOf(proof, view), "one unreported activation time leaves the order unknown")

	proof.State = runtimestatus.BoundaryDiffers
	assert.Equal(t, activation{}, activationOf(proof, view))
	assert.Equal(t, activation{}, activationOf(runtimestatus.Loaded{State: runtimestatus.BoundaryProven}, nil))
}
