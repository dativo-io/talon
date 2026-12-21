package effective

import (
	"strings"
	"time"

	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/runtimestatus"
)

// NextStep is the one thing an operator would do next for this use case, or
// that nothing needs doing. It is a fixed mapping from facts the report
// already holds (the reading, what the running processes report, the
// credential) to a sentence and, where one exists, a command. It decides
// nothing, stores nothing and recommends only commands that exist; when the
// facts allow several explanations it names the first one to check.
type NextStep struct {
	// Code is stable: none | enable | start_runtime | check_runtime |
	// fix_reload | wait_reload | send_request | send_new_request |
	// send_check_request | check_policy | restart_runtime | use_current_key | store_key |
	// verify_evidence | check_evidence | use_authenticated_boundary; and
	// blocked, which only StatusOf produces (from the fleet row's health,
	// never from the verification).
	Code string `json:"code"`
	Text string `json:"text"`
	// Commands are complete Talon commands that carry out or check the
	// step, in the order to run them. Empty when the step is not a Talon
	// command (starting the server, sending a request).
	Commands []string `json:"commands,omitempty"`
}

// Next step codes.
const (
	NextNone           = "none"
	NextEnable         = "enable"
	NextStartRuntime   = "start_runtime"
	NextCheckRuntime   = "check_runtime"
	NextFixReload      = "fix_reload"
	NextWaitReload     = "wait_reload"
	NextSendRequest    = "send_request"
	NextSendNewRequest = "send_new_request"
	// NextSendCheckRequest: the current policy is proved active and the
	// newest verified request was recorded before the running process
	// activated it. Nothing is wrong; one safe request shows the current
	// policy deciding.
	NextSendCheckRequest   = "send_check_request"
	NextCheckPolicy        = "check_policy"
	NextRestartRuntime     = "restart_runtime"
	NextUseCurrentKey      = "use_current_key"
	NextStoreKey           = "store_key"
	NextVerifyEvidence     = "verify_evidence"
	NextCheckEvidence      = "check_evidence"
	NextUseAuthenticatedBy = "use_authenticated_boundary"
	// NextBlocked is the step of a use case whose fleet health is blocked
	// (StatusOf); Verification.Next never carries it.
	NextBlocked = "blocked"
)

// Serving is whether a running process that serves this use case's requests
// has loaded the current agent file: the loaded proof restricted to the
// processes with Role ("" = any Talon process).
type Serving struct {
	// Role is the process role that serves the use case's requests:
	// "gateway" when they arrive at the LLM gateway, "" when any Talon
	// process serves them.
	Role string `json:"role,omitempty"`
	runtimestatus.Loaded
}

// runtimeFacts is what the runtime records say that a next step depends on.
type runtimeFacts struct {
	known   bool // runtime records were read
	running bool // a Talon process that serves the use case's requests is running
	others  bool // another Talon process of this installation is running
	// reload is how those serving processes re-read agent files (interval,
	// disabled) and what their newest re-scan rejected (#575).
	reload runtimestatus.ReloadFacts
}

func runtimeFactsOf(view *runtimestatus.View, readable bool, role string) runtimeFacts {
	f := runtimeFacts{known: view != nil && readable}
	if !f.known {
		return f
	}
	for i := range view.Processes {
		p := &view.Processes[i]
		if p.Assessed != runtimestatus.Running {
			continue
		}
		if !p.Serves(role) {
			f.others = true
			continue
		}
		f.running = true
	}
	f.reload = runtimestatus.ReloadFactsOf(*view, role)
	return f
}

// nextStepOf maps the report's facts to the next step. name is the use
// case; endpoints are the gateway paths the configuration enables.
func nextStepOf(v *Verification, serving Serving, rt runtimeFacts, act activation, name, tenant string, endpoints []string) NextStep {
	loaded := serving.Loaded
	effectiveCmd := "talon agents show " + name + " --effective"
	if v.Configured == "disabled" {
		return NextStep{NextEnable, "This use case is disabled in its file: new requests are refused once the running process has loaded that. To serve it again, enable it; the change is active when the running process has reloaded the file.", []string{"talon agents enable " + name}}
	}
	switch v.Reading.Code {
	case ReadingTrafficMatches:
		// A verified request is about the past. "Nothing to do" also needs
		// a running process that serves the use case now.
		if loaded.State != runtimestatus.LoadedMatchesFile {
			step := notServingStep(loaded, rt, name, endpoints)
			step.Text = "The newest request verified, but that was earlier. Now: " + lowerFirst(step.Text)
			return step
		}
		return verifiedStep(v, name)
	case ReadingNotLoaded, ReadingLoadUnknown, ReadingLoadedNoTraffic:
		return notServingStep(loaded, rt, name, endpoints)
	case ReadingTrafficDiffers:
		return differsStep(v, loaded, rt, act, name, endpoints)
	case ReadingTrafficNotProven:
		return NextStep{NextCheckPolicy, "A request arrived, but its record does not carry the policy it was evaluated under, so that cannot be compared with the current files. The full report says which record and why.", []string{effectiveCmd}}
	case ReadingTrafficHistorical:
		return historicalStep(v, name, tenant)
	case ReadingTrafficCredentialUnproven:
		return unprovenStep(v, loaded, rt, name, endpoints)
	case ReadingTrafficUnverified:
		step := NextStep{Code: NextVerifyEvidence, Text: "The newest record's signature does not verify, so nothing on it is established. Check that this shell has the installation's TALON_SIGNING_KEY, then verify the record."}
		if o := v.newestObserved(); o != nil {
			step.Commands = []string{"talon audit verify " + o.EvidenceID}
		}
		return step
	case ReadingEvidenceUnknown:
		return NextStep{NextCheckEvidence, "The evidence store could not be read, so whether a request arrived is not known. Check the installation.", []string{"talon doctor"}}
	case ReadingTrafficIdentityUnknown:
		return NextStep{Code: NextUseAuthenticatedBy, Text: "Records are attributed to this use case, but none establishes that its own key was presented (MCP proxy and quickstart records do not). To verify the application's connection, send a request with its use-case key through the LLM gateway or the Action Gateway."}
	}
	return NextStep{Code: NextNone, Text: "See the full report.", Commands: []string{effectiveCmd}}
}

// activation is what the runtime records establish about the policy that
// decides a request at the boundary of the newest authenticated record: the
// boundary's proof (every running process of the enforcing role runs the
// current files, or one does not), and when the proving processes activated
// their active generation. A process that does not report that time leaves
// the order of activation and request unknown; it is never assumed.
type activation struct {
	proof            runtimestatus.Loaded
	timed            bool
	earliest, latest time.Time
}

// activationOf collects those facts for the boundary of the newest
// authenticated record. The LLM gateway's proof is Report.Effective.Proof,
// the Action Gateway's Report.ActionBoundary.Proof; the MCP proxy records
// no policy digest, so nothing is compared there.
func activationOf(v *Verification, in verificationInputs) activation {
	n := v.newestProven(nil)
	if n == nil {
		return activation{}
	}
	act := activation{proof: boundaryProofOf(n.Boundary, in)}
	if act.proof.State != runtimestatus.BoundaryProven || in.runtime == nil || len(act.proof.InstanceIDs) == 0 {
		return act
	}
	act.earliest, act.latest, act.timed = activationSpan(in.runtime.Processes, act.proof.InstanceIDs)
	return act
}

// boundaryProofOf is the runtime proof of the boundary that recorded the
// newest authenticated request.
func boundaryProofOf(boundary string, in verificationInputs) runtimestatus.Loaded {
	switch boundary {
	case BoundaryLLMGateway:
		return in.gatewayProof
	case BoundaryActionGateway:
		if in.action != nil {
			return in.action.Proof
		}
	}
	return runtimestatus.Loaded{}
}

// activationSpan is the earliest and latest activation time among the
// running processes that prove the boundary. It is timed only when every
// one of them reports that time.
func activationSpan(processes []runtimestatus.Process, instanceIDs []string) (earliest, latest time.Time, timed bool) {
	proving := map[string]bool{}
	for _, id := range instanceIDs {
		proving[id] = true
	}
	seen := 0
	for i := range processes {
		p := &processes[i]
		if !proving[p.InstanceID] || p.Assessed != runtimestatus.Running {
			continue
		}
		if p.Catalog == nil || p.Catalog.ActivatedAt.IsZero() {
			return time.Time{}, time.Time{}, false
		}
		at := p.Catalog.ActivatedAt
		if seen == 0 || at.Before(earliest) {
			earliest = at
		}
		if seen == 0 || at.After(latest) {
			latest = at
		}
		seen++
	}
	return earliest, latest, seen == len(proving)
}

// differsStep is the step when the newest authenticated request verifies and
// was evaluated under another policy than the current files compile to
// (#674). The differing digest alone says neither that something is wrong
// nor what to do; four independent facts do, in this order:
//
//   - no running process serves the current agent file: the runtime step
//     (start it, wait for the re-scan, fix the rejected change), as for a
//     request that verified earlier;
//   - a running process serves the agent file but not the gateway config on
//     disk: that file is read at start, so the change needs a restart;
//   - the current files are proved active and the request was recorded
//     before every proving process activated its generation: the change
//     waits for traffic, and nothing is wrong;
//   - they are proved active and the request was recorded after that: the
//     change does not explain the difference.
//
// When the order cannot be established (a process that does not report its
// activation time, or several that activated on either side of the request)
// the step says both readings, as before.
func differsStep(v *Verification, loaded runtimestatus.Loaded, rt runtimeFacts, act activation, name string, endpoints []string) NextStep {
	effectiveCmd := "talon agents show " + name + " --effective"
	if loaded.State != runtimestatus.LoadedMatchesFile {
		step := notServingStep(loaded, rt, name, endpoints)
		step.Text = "The newest request was evaluated under another policy than the current files compile to, and that was earlier. Now: " + lowerFirst(step.Text)
		return step
	}
	unordered := NextStep{NextSendNewRequest, "The newest request was evaluated under another policy than the current files compile to. If a policy file changed since, send a new request. If none did, the running process serves other files than the ones on disk: compare sections 2 and 3 of the full report.", []string{effectiveCmd}}
	o := v.newestProven(nil)
	if o == nil || o.Timestamp == nil {
		return unordered
	}
	if act.proof.State == runtimestatus.BoundaryDiffers {
		return NextStep{NextRestartRuntime, "The running Talon process serves this use case's agent file, but not the gateway config on disk: " + act.proof.Reason + ". That file is read only when the process starts, so the change is not active and a new request would be decided by the earlier one. If the change is intended, restart `talon serve`, send one request and look again; if it is not, restore the file.", []string{effectiveCmd}}
	}
	if act.proof.State != runtimestatus.BoundaryProven || !act.timed {
		return unordered
	}
	request := o.EvidenceID + ", " + rfc(*o.Timestamp)
	switch {
	case o.Timestamp.Before(act.earliest):
		if step, restart := credentialRestartStep(v); restart {
			return step
		}
		under := "under the policy of that time, which differs from the current one"
		if o.agentFile == "different" && strings.HasPrefix(o.effectivePolicy, "matches_current") {
			under = "under an earlier version of the agent file; the effective policy recorded on it equals the current one"
		}
		return NextStep{NextSendCheckRequest, "The running Talon process activated the current files at " + rfc(act.latest) + ". The last verified request (" + request + ") was recorded before that, " + under + ". Nothing is wrong with the runtime and no restart is needed; that request shows what applied then, not what applies now. To see the current policy decide, send one safe test request from " + name + " with its use-case key and look again.", []string{effectiveCmd}}
	case !o.Timestamp.Before(act.latest):
		return NextStep{NextCheckPolicy, "The last verified request (" + request + ") was recorded after the running Talon process activated the current files at " + rfc(act.latest) + ", and still under another policy. That is not explained by a change that waits for traffic: another Talon process may have served it, or it was in flight during the change. Compare sections 2, 3 and 5 of the full report with the record.", []string{effectiveCmd, "talon audit show " + o.EvidenceID}}
	}
	return unordered
}

// credentialRestartStep is the restart a running process needs when what is
// known about the key it holds contradicts "nothing to do".
func credentialRestartStep(v *Verification) (NextStep, bool) {
	c := v.Credential
	if c != nil && c.Runtime == RuntimePredatesCurrent {
		return NextStep{Code: NextRestartRuntime, Text: "The key was replaced, and the running Talon process still holds the earlier one: a request with the key stored now is refused. Restart `talon serve`, give the new key to the application, send one request and look again."}, true
	}
	if c != nil && c.Runtime == RuntimeNotEstablished {
		return NextStep{Code: NextRestartRuntime, Text: "The key stored now was written while the running Talon process was already running, and it is not established that the process holds it. Restart `talon serve`, send one request and look again."}, true
	}
	return NextStep{}, false
}

// verifiedStep is the step when a serving process has loaded the use case
// and the newest authenticated request verifies under the current policy.
// "Nothing to do" also needs what is known about the credential not to
// contradict it: a running process that still holds an earlier key, or a
// request whose secret binding is not recorded, is not nothing.
func verifiedStep(v *Verification, name string) NextStep {
	const done = "Nothing to do: a running Talon process serves this use case, and the newest request was authenticated, verifies and was evaluated under the policy the current files compile to."
	if step, restart := credentialRestartStep(v); restart {
		return step
	}
	c := v.Credential
	o := v.newestProven(nil)
	if o == nil || o.Credential != CredentialUnknown {
		return NextStep{Code: NextNone, Text: done}
	}
	if o.Boundary == BoundaryLLMGateway && o.agentFile != "same" && c != nil && c.State == CredentialKnown {
		// The key's history is known, but this record does not say which
		// secret authenticated it.
		return NextStep{NextSendNewRequest, "The newest request verifies, but it does not establish which key it used: " + o.CredentialNote + ". Send one request from the application and look again.", []string{"talon agents show " + name + " --effective"}}
	}
	return NextStep{Code: NextNone, Text: done + " Not established here: which key that request used (" + o.CredentialNote + ")."}
}

// unprovenStep is the step when a request arrived after the key stored now
// was written and it is not established that it used that key. What to do
// depends on why: a running process that may hold an earlier key needs a
// restart; otherwise a fresh request, served by a process that is on record,
// settles it.
func unprovenStep(v *Verification, loaded runtimestatus.Loaded, rt runtimeFacts, name string, endpoints []string) NextStep {
	if c := v.Credential; c == nil || c.Runtime == RuntimePredatesCurrent || c.Runtime == RuntimeNotEstablished || c.Runtime == RuntimeCredentialUnknown {
		return NextStep{Code: NextRestartRuntime, Text: "A request arrived after the key was stored, served by a Talon process that was already running before that. To establish that the application uses the key stored now: restart `talon serve`, send one request, and look again."}
	}
	if loaded.State != runtimestatus.LoadedMatchesFile {
		step := notServingStep(loaded, rt, name, endpoints)
		step.Text = "It is not established that the newest request used the key stored now. Now: " + lowerFirst(step.Text)
		return step
	}
	return NextStep{NextSendNewRequest, "It is not established that the newest request used the key stored now: the process that served it is no longer on record. The running Talon process holds the key stored now: send one request from the application and look again.", []string{"talon agents show " + name + " --effective"}}
}

// notServingStep covers a use case with no observed traffic: is it the
// runtime (not running, rejected the fleet, has not reloaded yet) or the
// application that has not sent a request?
func notServingStep(loaded runtimestatus.Loaded, rt runtimeFacts, name string, endpoints []string) NextStep {
	_ = name
	switch {
	case loaded.State == runtimestatus.LoadedMatchesFile:
		where := "the gateway endpoint of your Talon server"
		if len(endpoints) > 0 {
			where = "<talon-url>" + strings.Join(endpoints, " or <talon-url>")
		}
		// A request whose key matches no use case is refused before it is
		// attributed to one (an existing security boundary), so this use
		// case cannot tell whether one arrived: the step says what is
		// recorded and what the application receives instead.
		return NextStep{Code: NextSendRequest, Text: "The running Talon process serves this use case; no request with its use-case key is recorded yet. Point the application at " + where + " with its use-case key and send one request. A request with a wrong key is answered 401 and leaves no record here: it matches no use case, so look in the application's log for invalid_agent_key."}
	case rt.known && !rt.running && rt.others:
		return NextStep{Code: NextStartRuntime, Text: "A Talon process of this installation is running, but none that serves the LLM gateway, so nothing serves this use case's requests. Start `talon serve --gateway` with this installation's keys; it loads the use case when it starts."}
	case rt.known && !rt.running:
		return NextStep{Code: NextStartRuntime, Text: "No Talon process of this installation is running, so nothing serves this use case. Start `talon serve` with this installation's keys; it loads the use case when it starts."}
	case len(rt.reload.RejectedCauses) > 0:
		// Activation stays blocked for the whole fleet until a re-scan
		// validates: name what blocks it, as the process recorded it.
		return NextStep{NextFixReload, "The running Talon process rejected the last change to the fleet and keeps serving the previous one. Blocking: " + strings.Join(rt.reload.RejectedCauses, "; ") + ". Fix that; " + RescanAfterFix(rt.reload) + ".", []string{"talon validate"}}
	case rt.known && rt.running && rt.reload.Disabled:
		return NextStep{Code: NextRestartRuntime, Text: "A Talon process is running, but it does not re-scan agents_dir (agents_reload_interval is \"0\"): it loads this use case only when it starts. Restart `talon serve`, then look again."}
	case rt.known && rt.running:
		return NextStep{NextWaitReload, "A Talon process is running and has not loaded the current version of this use case yet. It re-scans agents_dir periodically (" + rt.reload.Setting() + ") and loads it then, without a restart: look again in a moment. If it stays like this, check the fleet.", []string{"talon validate"}}
	}
	return NextStep{Code: NextCheckRuntime, Text: "Whether a Talon process serves this use case is not known here: this installation's runtime records could not be read. Look from the host that runs `talon serve`, with the installation's keys."}
}

// RescanAfterFix says when a running process loads the fix of a rejected
// re-scan, from what it reports (#575): a changed file at its next re-scan;
// a fix that leaves the files unchanged, such as a key stored in the vault,
// when it next re-checks the rejected bytes, which a process that reports
// its interval does within agentcatalog.RejectedRescanCeiling.
func RescanAfterFix(f runtimestatus.ReloadFacts) string {
	if f.Every <= 0 || f.Unreported {
		return "the next re-scan (" + f.Setting() + ") loads the current files"
	}
	return "the next re-scan (" + f.Setting() + ") loads changed files, and a fix that leaves them unchanged, such as a key stored in the vault, is picked up within " + agentcatalog.RejectedRescanCeiling(f.Every).String()
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// historicalStep covers traffic that was authenticated with a credential
// that is not the one stored now.
func historicalStep(v *Verification, name, tenant string) NextStep {
	c := v.Credential
	switch {
	case c != nil && c.State == CredentialAbsent:
		return NextStep{NextStoreKey, "No key is stored for this use case (it was removed), so the application cannot authenticate. Store a new key through stdin, restart `talon serve` and give the key to the application.", []string{`printf '%s' "$NEW_KEY" | talon secrets set ` + c.SecretName + " --tenant " + tenant + " --agent " + name}}
	case c != nil && c.Runtime == RuntimePredatesCurrent:
		return NextStep{Code: NextRestartRuntime, Text: "The key was replaced, and the running Talon process still holds the earlier one. Restart `talon serve`, give the new key to the application, send one request and look again."}
	}
	return NextStep{Code: NextUseCurrentKey, Text: "Every request so far used an earlier key of this use case (it was registered again, or its key was replaced). Give the current key to the application, send one request and look again."}
}
