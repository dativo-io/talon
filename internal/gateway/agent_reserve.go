package gateway

import (
	"sync"
	"time"
)

// agentInflight is the in-memory half of agent daily/monthly cap admission.
// Agent spend is read from signed evidence, and the evidence record of a
// request is written AFTER the provider answered — so without this ledger a
// burst of concurrent requests (different sessions, or no session at all)
// all read the same pre-burst spend and all pass a cap that had headroom for
// one of them. Each admitted request claims its pre-request estimate here
// until its record (settled cost, or a deny with zero cost) has committed;
// every admission reads settled spend + the claims of the requests admitted
// before it that are still in flight.
//
// A request is counted exactly once (#704): its claim ends in the same
// critical section that commits its record (settle), and an admission takes
// its snapshot of the claims and reads settled spend in one critical section
// of the same agent (readSettled). An admission therefore sees a request
// either as a claim (record not committed) or in settled spend (claim
// released), never as both. Before, the claim outlived the commit until the
// handler returned, and an admission in that window counted the request
// twice and could refuse a request the cap had room for.
//
// Process-local by design: Talon runs as one process over one evidence
// database, and a crash loses the in-flight estimates together with the
// requests they belonged to — an unrecorded request charges nothing, so
// there is nothing to recover. Delegated requests awaiting their response
// settlement are covered durably by the settlement ledger instead
// (settlementRepo.pendingEstimate), which commits together with the
// decision record inside settle.
type agentInflight struct {
	mu sync.Mutex
	// m holds each agent's live claims in admission order.
	m   map[string][]*agentReservation
	seq uint64
	// handoff serializes, per agent, a record's commit together with the
	// release of its claim (write side) against an admission's claim
	// snapshot together with its settled-spend read (read side). Entries
	// are never removed: one per configured agent that was ever capped.
	handoff map[string]*sync.RWMutex
	// unrecorded holds settled charges whose record failed to commit after
	// dispatch (see noteUnrecorded).
	unrecorded map[string][]unrecordedCharge
}

// agentReservation is one request's claim on an agent's cap headroom.
// release is idempotent; the owning request path defers it.
type agentReservation struct {
	key      string
	estimate float64
	seq      uint64 // admission order: a claim counts against later admissions only
	done     bool
}

func agentInflightKey(agent *ResolvedIdentity) string {
	return agent.TenantID + "\x00" + agent.Name
}

// reserve claims estimate on the agent's cap headroom. The caller then reads
// settled spend through readSettled, which adds the claims admitted before
// this one: claiming first makes concurrent admissions serialize against
// each other instead of all reading the same pre-burst total.
func (a *agentInflight) reserve(key string, estimate float64) *agentReservation {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reserveLocked(key, estimate)
}

func (a *agentInflight) reserveLocked(key string, estimate float64) *agentReservation {
	if a.m == nil {
		a.m = map[string][]*agentReservation{}
	}
	a.seq++
	r := &agentReservation{key: key, estimate: estimate, seq: a.seq}
	a.m[key] = append(a.m[key], r)
	return r
}

func (a *agentInflight) release(r *agentReservation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.releaseLocked(r)
}

func (a *agentInflight) releaseLocked(r *agentReservation) {
	if r == nil || r.done {
		return
	}
	r.done = true
	claims := a.m[r.key]
	for i, c := range claims {
		if c == r {
			claims = append(claims[:i], claims[i+1:]...)
			break
		}
	}
	if len(claims) == 0 {
		delete(a.m, r.key)
		return
	}
	a.m[r.key] = claims
}

// pending reports the agent's current in-flight total (tests).
func (a *agentInflight) pending(key string) float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	var sum float64
	for _, c := range a.m[key] {
		sum += c.estimate
	}
	return sum
}

// adjust re-prices an existing claim (a fallback candidate's estimate
// replaces the primary's); a nil or released claim is created anew. The
// caller re-reads settled spend through readSettled with allOthers, exactly
// as after reserve.
func (a *agentInflight) adjust(r *agentReservation, key string, estimate float64) *agentReservation {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r == nil || r.done {
		return a.reserveLocked(key, estimate)
	}
	r.estimate = estimate
	return r
}

func (a *agentInflight) handoffLock(key string) *sync.RWMutex {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.handoff == nil {
		a.handoff = map[string]*sync.RWMutex{}
	}
	l, ok := a.handoff[key]
	if !ok {
		l = &sync.RWMutex{}
		a.handoff[key] = l
	}
	return l
}

// readSettled runs read (the admission's settled-spend read) while no
// record of r's agent can commit with its claim's release, and returns the
// in-flight claims the admission adds to what read saw: the claims admitted
// before r, or with allOthers every claim but r (a fallback candidate is
// re-admitted against every other request's current claim). A claim that
// read may already see in settled spend has been released by then (settle),
// so no request is counted twice.
func (a *agentInflight) readSettled(r *agentReservation, allOthers bool, read func()) (others float64) {
	if r == nil {
		read()
		return 0
	}
	l := a.handoffLock(r.key)
	l.RLock()
	defer l.RUnlock()
	a.mu.Lock()
	for _, c := range a.m[r.key] {
		if c != r && (allOthers || c.seq < r.seq) {
			others += c.estimate
		}
	}
	a.mu.Unlock()
	read()
	return others
}

// settle runs commit (the write of the request's record) and releases r in
// one critical section against readSettled of the same agent: no admission
// sees the record committed while the claim is still held. A record that
// failed to commit is noted as unrecorded inside commit (writeOrKeep), so
// that charge, too, moves from the claim to settled spend at once. A nil or
// released claim just runs commit.
func (a *agentInflight) settle(r *agentReservation, commit func()) {
	if r == nil || r.done {
		commit()
		return
	}
	l := a.handoffLock(r.key)
	l.Lock()
	defer l.Unlock()
	commit()
	a.release(r)
}

// unrecordedCharge is a settled cost whose evidence record failed to commit
// AFTER the provider answered: it never reaches CostByAgent, so without this
// the next admission would read the agent's spend short by that amount.
type unrecordedCharge struct {
	at     time.Time
	amount float64
}

// noteUnrecorded remembers a charge the evidence store refused until its
// kept record is written (withdrawUnrecorded). Process-local and bounded to
// the current month: a restart forgets it (see LIMITATIONS §7).
func (a *agentInflight) noteUnrecorded(key string, amount float64, at time.Time) {
	if amount <= 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.unrecorded == nil {
		a.unrecorded = map[string][]unrecordedCharge{}
	}
	a.unrecorded[key] = append(a.unrecorded[key], unrecordedCharge{at: at, amount: amount})
}

// withdrawUnrecorded forgets one remembered charge whose record has been
// written after all (evidenceOutage): from then on the store counts it.
func (a *agentInflight) withdrawUnrecorded(key string, amount float64, at time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	list := a.unrecorded[key]
	for i, c := range list {
		if c.amount == amount && c.at.Equal(at) {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(a.unrecorded, key)
		return
	}
	a.unrecorded[key] = list
}

// unrecordedSince sums the remembered charges at or after since, pruning
// everything older than keep (the month window) as it goes.
func (a *agentInflight) unrecordedSince(key string, since, keep time.Time) float64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept := a.unrecorded[key][:0]
	var sum float64
	for _, c := range a.unrecorded[key] {
		if c.at.Before(keep) {
			continue
		}
		kept = append(kept, c)
		if !c.at.Before(since) {
			sum += c.amount
		}
	}
	if len(kept) == 0 {
		delete(a.unrecorded, key)
	} else {
		a.unrecorded[key] = kept
	}
	return sum
}
