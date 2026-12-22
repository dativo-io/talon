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
//
// The step of the reading comes first: it covers a use case that is
// disabled, not served, or whose credential or record needs work. What it
// says about a use case that IS served then has to hold at the boundary that
// decides its requests as well (boundaryFacts.settle).
func nextStepOf(v *Verification, serving Serving, rt runtimeFacts, bf boundaryFacts, name, tenant string, endpoints []string) NextStep {
	step := readingStep(v, serving, rt, bf, name, tenant, endpoints)
	if v.Configured == "disabled" || serving.State != runtimestatus.LoadedMatchesFile {
		return step
	}
	return bf.settle(step, v, rt, name)
}

// readingStep is the step the reading alone asks for.
func readingStep(v *Verification, serving Serving, rt runtimeFacts, bf boundaryFacts, name, tenant string, endpoints []string) NextStep {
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
		return differsStep(v, loaded, rt, bf, name, endpoints)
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

// boundaryFacts is what the runtime records establish about the one
// interception boundary that decides this use case's requests. Every
// boundary is proved on its own (runtimestatus.ProveGateway,
// ProveActionPolicy): a proof is never carried over to another one.
type boundaryFacts struct {
	boundary string // "" when it is not known which boundary decides
	proof    runtimestatus.Loaded
	// differs is what is established to differ, per running process, also
	// when another process leaves the proof unknown. The causes have
	// different remedies: a gateway config is read when the process starts,
	// an agent file at the next re-scan.
	differs []runtimestatus.Difference
	// configError is why the gateway config on disk cannot be loaded, and
	// configAbsent whether it no longer exists.
	configError  string
	configAbsent bool
	// configNotGiven: the caller gave no gateway config to compare with.
	configNotGiven bool
	act            activation
}

// activation is when the processes that prove the boundary activated their
// active generation. The time is the process's, not the use case's: any
// later reload moves it. A process that does not report it leaves the order
// of activation and request unknown; it is never assumed.
type activation struct {
	timed            bool
	earliest, latest time.Time
}

// boundaryFactsOf resolves the boundary once: the one that recorded the
// newest authenticated request; without one, the LLM gateway when servingOf
// identified it as what serves this use case, else the Action Gateway when
// the use case has an action policy. The MCP proxy records no policy digest
// and has no proof.
func boundaryFactsOf(v *Verification, in verificationInputs, tenant string) boundaryFacts {
	var bf boundaryFacts
	switch n := v.newestProven(nil); {
	case n != nil:
		bf.boundary = n.Boundary
	case v.Serving.Role == runtimestatus.RoleGateway:
		bf.boundary = BoundaryLLMGateway
	case in.action != nil:
		bf.boundary = BoundaryActionGateway
	}
	role := ""
	switch {
	case bf.boundary == BoundaryLLMGateway:
		bf.proof, role = in.gatewayProof, runtimestatus.RoleGateway
	case bf.boundary == BoundaryActionGateway && in.action != nil:
		bf.proof = in.action.Proof
	}
	digest := ""
	switch f := in.gatewayConfig; {
	case f == nil:
		bf.configNotGiven = true
	case !f.Present:
		bf.configAbsent = true
	default:
		digest, bf.configError = f.Digest, f.Error
	}
	// Whatever the proof says: it stops at the first process that fails, and
	// when that one does not report its gateway config the proof is unknown
	// although a later process is established to run other files. A proven
	// boundary has no difference to list.
	if bf.proof.State == "" || in.runtime == nil || !in.runtimeReadable {
		return bf
	}
	for _, d := range runtimestatus.Differences(*in.runtime, role, in.name, tenant, in.digest, digest) {
		if d.Cause == runtimestatus.DiffersGatewayConfig && bf.configNotGiven {
			continue // compared with nothing
		}
		bf.differs = append(bf.differs, d)
	}
	return bf
}

func (bf *boundaryFacts) instances(cause runtimestatus.DifferenceCause) []string {
	var out []string
	for _, d := range bf.differs {
		if d.Cause == cause {
			out = append(out, d.InstanceID)
		}
	}
	return out
}

// notProven is why the proof neither holds nor names a difference; "" when
// it does either, or when there is no proof to speak about.
func (bf *boundaryFacts) notProven() string {
	switch {
	case bf.proof.State == runtimestatus.BoundaryUnknown:
		return bf.proof.Reason
	case bf.proof.State == runtimestatus.BoundaryDiffers && len(bf.differs) == 0 && bf.configNotGiven:
		return "no gateway config was given to compare the running process with"
	}
	return ""
}

// settle makes the step of a served use case hold at its boundary. A step
// that says all is well, or that asks for a request, does not hold while the
// process that would decide that request enforces other files: what
// separates them comes first. Any other step (a credential, a record without
// its policy) keeps its place and names the pending gateway config, because
// a restart activates it.
func (bf *boundaryFacts) settle(step NextStep, v *Verification, rt runtimeFacts, name string) NextStep {
	pending := bf.instances(runtimestatus.DiffersGatewayConfig)
	switch step.Code {
	case NextNone, NextSendRequest, NextSendNewRequest, NextSendCheckRequest:
		switch {
		case len(pending) > 0:
			return bf.pendingConfigStep(pending, v, name)
		case len(bf.differs) > 0:
			return NextStep{NextCheckPolicy, bf.inconsistentText(rt), []string{"talon agents show " + name + " --effective", "talon validate"}}
		}
		if why := bf.notProven(); why != "" && step.Code == NextNone {
			step.Text += " Not established here: which gateway config decides the next request (" + why + ")."
		}
	case NextUseCurrentKey, NextRestartRuntime, NextStoreKey, NextUseAuthenticatedBy, NextCheckPolicy:
		if len(pending) > 0 {
			step.Text += " First settle the gateway config: the one on disk is not the one " + strings.Join(pending, ", ") + " loaded, and a restart activates it. Restore the file if that change is not intended."
		}
	}
	return step
}

// processes names the running processes of the boundary.
func (bf *boundaryFacts) processes(ids []string) string {
	one, many := "Talon process ", "Talon processes "
	if bf.boundary == BoundaryLLMGateway {
		one, many = "gateway ", "gateways "
	}
	if len(ids) == 1 {
		return "the running " + one + ids[0]
	}
	return "the running " + many + strings.Join(ids, ", ")
}

// pendingConfigStep: the gateway config on disk is established to differ
// from the one a deciding process loaded when it started.
func (bf *boundaryFacts) pendingConfigStep(pending []string, v *Verification, name string) NextStep {
	step := NextStep{Code: NextRestartRuntime, Commands: []string{"talon agents show " + name + " --effective"}}
	var b strings.Builder
	b.WriteString("The gateway config on disk is not the one in force: " + bf.processes(pending) + " loaded another version")
	switch {
	case bf.configAbsent:
		b.WriteString(", and the file no longer exists")
	case bf.configError != "":
		b.WriteString(", and the file cannot be loaded (" + bf.configError + ")")
	}
	b.WriteString(". It is read only when the process starts, so the next request is decided by the loaded version. ")
	if v.newestProven(nil) == nil {
		b.WriteString("No request with its use-case key is recorded yet: settle this before the first one. ")
	}
	if bf.configError != "" {
		// A restart from a file that does not load starts nothing.
		step.Code, step.Commands = NextCheckPolicy, append(step.Commands, "talon validate")
		b.WriteString("Do not restart yet: fix the file, or restore the file the process loaded.")
	} else {
		b.WriteString("If the change is intended, restart `talon serve`; if it is not, restore the file the process loaded. Then look again.")
	}
	if rest := bf.otherCauses(); rest != "" {
		b.WriteString(" Also: " + rest + ".")
	}
	step.Text = b.String()
	return step
}

// inconsistentText: one deciding process serves the current files and
// another does not, with no difference in the gateway config. Nothing about
// the company file is wrong, and a request that reaches the other process is
// not decided under this policy.
func (bf *boundaryFacts) inconsistentText(rt runtimeFacts) string {
	text := "The running processes do not agree on this use case: one has loaded the current agent file, but " + bf.otherCauses() + ". A request that reaches that process is not decided under the policy shown here. "
	if len(rt.reload.RejectedCauses) > 0 {
		return text + "A running process rejected the last change to the fleet: " + strings.Join(rt.reload.RejectedCauses, "; ") + ". Fix that; " + RescanAfterFix(rt.reload) + "."
	}
	if rt.reload.Disabled {
		return text + "A running process does not re-scan agents_dir (agents_reload_interval is \"0\"): it loads a use case only when it starts. Check that the process named here was started with this installation's agents_dir, and after the current files were written."
	}
	return text + "It re-scans agents_dir (" + rt.reload.Setting() + "): look again in a moment. If it stays like this, check that the process named here runs with this installation's agents_dir and that the files validate."
}

// otherCauses words every difference that is not the gateway config.
func (bf *boundaryFacts) otherCauses() string {
	var out []string
	for _, c := range []struct {
		cause runtimestatus.DifferenceCause
		text  string
	}{
		{runtimestatus.DiffersNotServed, "does not have this use case in its active generation"},
		{runtimestatus.DiffersAgentFile, "loaded another version of the agent file"},
		{runtimestatus.DiffersUnreported, "does not report which use cases it loaded"},
	} {
		for _, id := range bf.instances(c.cause) {
			out = append(out, id+" "+c.text)
		}
	}
	return strings.Join(out, "; ")
}

// activationOf is the earliest and latest activation time among the running
// processes that prove a boundary. It is timed only when the boundary is
// proven and every one of them reports that time.
func activationOf(proof runtimestatus.Loaded, runtime *runtimestatus.View) activation {
	if proof.State != runtimestatus.BoundaryProven || runtime == nil || len(proof.InstanceIDs) == 0 {
		return activation{}
	}
	proving := map[string]bool{}
	for _, id := range proof.InstanceIDs {
		proving[id] = true
	}
	var act activation
	seen := 0
	for i := range runtime.Processes {
		p := &runtime.Processes[i]
		if !proving[p.InstanceID] || p.Assessed != runtimestatus.Running {
			continue
		}
		if p.Catalog == nil || p.Catalog.ActivatedAt.IsZero() {
			return activation{}
		}
		at := p.Catalog.ActivatedAt
		if seen == 0 || at.Before(act.earliest) {
			act.earliest = at
		}
		if seen == 0 || at.After(act.latest) {
			act.latest = at
		}
		seen++
	}
	if seen != len(proving) {
		return activation{}
	}
	act.timed = true
	return act
}

// differsStep is the step when the newest authenticated request verifies and
// the policy digests on it are not the current files' (#674). The difference
// alone says neither that something is wrong nor what to do. In this order:
//
//   - no running process serves the current agent file: the runtime step
//     (start it, wait for the re-scan, fix the rejected change), as for a
//     request that verified earlier;
//   - the current files are proved active at the boundary and the request was
//     recorded strictly before every proving process activated its
//     generation: the files wait for traffic;
//   - they are proved active and it was recorded strictly after that: the
//     activation does not explain the difference;
//   - otherwise the order is not established (no proof, no reported time, a
//     request between two activations or at the very moment of one), and the
//     step says so and how to find out.
//
// A gateway config that is not the loaded one is settled after this
// (boundaryFacts.settle).
func differsStep(v *Verification, loaded runtimestatus.Loaded, rt runtimeFacts, bf boundaryFacts, name string, endpoints []string) NextStep {
	effectiveCmd := "talon agents show " + name + " --effective"
	o := v.newestProven(nil)
	if o == nil {
		return NextStep{NextSendNewRequest, "The newest request was evaluated under another policy than the current files. " + sendOne(name, "") + " and look again.", []string{effectiveCmd}}
	}
	if loaded.State != runtimestatus.LoadedMatchesFile {
		step := notServingStep(loaded, rt, name, endpoints)
		step.Text = "The newest request was recorded under other policy files than the current ones: " + o.PolicyDifference() + ". That was earlier. Now: " + lowerFirst(step.Text)
		return step
	}
	at, act := *o.Timestamp, bf.act
	t := stamps(at, act.earliest, act.latest)
	request := o.EvidenceID + ", " + t[0] + ", " + boundaryLabel(o.Boundary)
	ordered := act.timed && !at.IsZero()
	if ordered && at.After(act.latest) {
		return NextStep{NextCheckPolicy, "The last verified request (" + request + ") was recorded after the running process activated its current files at " + t[2] + ". Even so, " + o.PolicyDifference() + ". A change that waits for traffic does not explain that: another Talon process may have served it, or it was in flight during the change. Compare the record with sections 2, 3 and 5 of the full report.", []string{effectiveCmd, "talon audit show " + o.EvidenceID}}
	}
	if step, restart := credentialRestartStep(v); restart {
		return step
	}
	if ordered && at.Before(act.earliest) {
		return NextStep{NextSendCheckRequest, sendOne(name, o.Boundary) + ", then look again. The running process activated its generation at " + t[2] + " (its latest activation of any change), so no restart is needed. The last verified request (" + request + ") was recorded before that: " + o.PolicyDifference() + ".", []string{effectiveCmd}}
	}
	why := bf.notProven()
	switch {
	case why != "":
	case !act.timed || at.IsZero():
		why = "a time is missing: the running process or the record does not report it"
	case act.earliest.Equal(act.latest):
		why = "both carry the same time, " + t[0]
	default:
		why = "the running processes activated their files between " + t[1] + " and " + t[2]
	}
	return NextStep{NextSendNewRequest, "Whether the last verified request (" + request + ") came before the current files were activated is not established: " + why + ". On that request, " + o.PolicyDifference() + ". " + sendOne(name, o.Boundary) + ", then look again: if the new record differs too, the running process serves other files than the ones on disk; compare sections 2 and 3 of the full report.", []string{effectiveCmd}}
}

// sendOne asks for one harmless request at the boundary that has to be
// observed again.
func sendOne(name, boundary string) string {
	s := "Send one safe test request with synthetic data from " + name + " with its use-case key"
	if boundary != "" {
		s += " through the " + boundaryLabel(boundary)
	}
	return s
}

// stamps words the times in RFC 3339 seconds, and all of them in full
// precision when two different ones would otherwise read the same.
func stamps(times ...time.Time) []string {
	out := make([]string, len(times))
	seen := map[string]time.Time{}
	layout := time.RFC3339
	for _, t := range times {
		s := rfc(t)
		if earlier, ok := seen[s]; ok && !earlier.Equal(t) {
			layout = time.RFC3339Nano
		}
		seen[s] = t
	}
	for i, t := range times {
		if t.IsZero() {
			out[i] = "no recorded time"
			continue
		}
		out[i] = t.UTC().Format(layout)
	}
	return out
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
