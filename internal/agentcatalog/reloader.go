package agentcatalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	"github.com/dativo-io/talon/internal/action"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/secrets"
)

// ReloadOutcome is the result of one reload pass — every branch is explicit
// and unit-testable (#269).
type ReloadOutcome int

const (
	// ReloadUnchanged: the files' bytes match the active generation; with no
	// source refresh due nothing is parsed (#575), and there is no vault
	// I/O and no evidence.
	ReloadUnchanged ReloadOutcome = iota
	// ReloadActivated: a new generation validated, swapped, and recorded.
	ReloadActivated
	// ReloadRejected: the scanned set is invalid; last-known-good keeps
	// serving and ONE signed rejection record names the causes.
	ReloadRejected
	// ReloadRejectedDuplicate: the same broken state as the previous pass —
	// no new evidence row (one record per distinct broken state, not per tick).
	// Also the outcome of a tick that finds the same broken bytes, or the
	// bytes of a rolled-back activation, before their re-scan is due (#575).
	ReloadRejectedDuplicate
	// ReloadRecovered: the bytes reverted to the last-known-good generation
	// while a rejection was active — the rejection clears without a swap.
	ReloadRecovered
	// ReloadRolledBack: the new generation was swapped in but its activation
	// record could not be written — the pointer was rolled back (a signed
	// activation record must describe an activation that occurred, #267).
	// The activation is retried on the re-scan backoff (#575, paceRescan).
	ReloadRolledBack
)

// EvidenceSink persists one signed reload record. *evidence.Store satisfies
// it; the reloader depends only on this narrow surface so tests can inject
// failures (#269 review — rollback and rejection-retry paths).
type EvidenceSink interface {
	Store(ctx context.Context, ev *evidence.Evidence) error
}

// ScanSource is the agent-config input the reloader reads. Source satisfies
// it; tests inject a counting source to prove what a tick reads (#575).
type ScanSource interface {
	// Digest is ScanResult.Digest for the files as they are now, from their
	// raw bytes alone: nothing is parsed or validated.
	Digest(ctx context.Context) (string, error)
	// Scan is the full strict scan: every file parsed and validated.
	Scan(ctx context.Context) (*ScanResult, error)
}

// RegistryBuilder constructs the identity registry for a reloaded generation,
// given the scan and the PREVIOUS generation (for key reuse). It is
// mode-aware — plain (native-only) serve allows a nil/keyless registry while
// gateway mode requires keyed agents — and reuses unchanged key material so a
// reload never depends on re-reading the vault binding it is changing (#269
// review). May return (nil, nil) for a keyless native-only generation.
type RegistryBuilder func(ctx context.Context, scan *ScanResult, previous *RuntimeSnapshot) (*gateway.IdentityRegistry, error)

// ReloadConfig wires the periodic safe reload (#269).
type ReloadConfig struct {
	// Source is what the reload re-reads (a Source; nil reads as the empty
	// Source, which rejects every pass).
	Source ScanSource
	// Deps are the SHARED process dependencies bundles compile over — the
	// same providers/config serve built at startup, so a reloaded generation
	// is constructed exactly like the boot generation.
	Deps BundleDeps
	// BuildRegistry constructs the generation's identity registry. serve
	// injects a mode-aware builder; when nil, a vault-backed gateway builder
	// is derived from Vault/AdminKey below (tests and simple callers).
	BuildRegistry RegistryBuilder
	Vault         *secrets.SecretStore
	AdminKey      string
	Holder        *RuntimeHolder
	// Evidence sinks the signed config_reload records. *evidence.Store
	// satisfies it; tests inject failing/blocking writers to exercise the
	// rollback and retry paths.
	Evidence EvidenceSink
	// RequireNonEmpty mirrors gateway startup: a scan yielding zero KEYED
	// agents is a REJECTION (keep last-known-good), never an activation of an
	// empty registry that would deny everything by accident. Native-only
	// serve leaves this false (a keyless generation is legitimate).
	RequireNonEmpty bool
	// ValidateScan runs serve's startup-only definition rules against a
	// valid scan before anything is built (#479: trigger definitions that
	// startup refuses). A non-nil error REJECTS the generation with that
	// cause, so an edit serve would refuse to boot with never activates
	// silently as a reload. Optional.
	ValidateScan func(scan *ScanResult) error
	// OnActivated runs after a reload activated scan and its record is
	// written: serve names configured models without a price there (#760).
	// Advisory, it cannot reject the generation. Optional.
	OnActivated func(scan *ScanResult)
	// Clock is the reloader's time source (tests); nil = time.Now UTC.
	Clock func() time.Time
}

// ReloadState is the runtime-status seam (#270 / GET /v1/agents/fleet): the
// active generation, the last activation, and the most recent rejection with
// its per-path causes.
type ReloadState struct {
	ActiveGeneration string       `json:"active_generation"`
	ActivatedAt      time.Time    `json:"activated_at"`
	Rejected         bool         `json:"rejected"`
	RejectedDigest   string       `json:"rejected_digest,omitempty"`
	RejectedAt       time.Time    `json:"rejected_at,omitempty"`
	RejectedCauses   []string     `json:"rejected_causes,omitempty"`
	Issues           []FleetIssue `json:"fleet_issues,omitempty"`
	// SourcesRejected marks a rejection whose config bytes are unchanged:
	// a trusted action source (#427) could not be re-discovered or no
	// longer compiles; last-known-good keeps serving its catalog.
	SourcesRejected bool `json:"action_sources_rejected,omitempty"`
	// NextSourceRefresh is when discovered action sources are next
	// re-read (absent when no agent binds to one).
	NextSourceRefresh *time.Time `json:"next_action_source_refresh,omitempty"`
}

// Reloader re-reads the agent-config source on an interval and activates
// valid changes as ONE atomic generation swap. Invalid edits never take a
// working fleet offline: last-known-good keeps serving and the rejection is
// loudly visible (log + signed evidence + ReloadState).
// maxRecordedDigests caps the dedup set of already-recorded rejection
// digests. Distinct broken states are operator-driven and rare, so this is
// generous; on overflow the set is cleared (a harmless re-record at worst).
const maxRecordedDigests = 256

type Reloader struct {
	cfg ReloadConfig
	now func() time.Time

	mu          sync.Mutex // serializes ReloadOnce: one activation at a time
	lastGood    string     // generation id of the active snapshot
	lastScan    string     // scan digest of the active snapshot (config change detector)
	activatedAt time.Time
	// interval is the cadence Run ticks at, the first wait before the bytes
	// of a config rejection are scanned again (#575). Zero until Run starts.
	interval time.Duration
	// refreshKnown/refreshAt pace the re-discovery of trusted action
	// sources (#427): due when the earliest upstream freshness hint of the
	// active generation expires (floored/capped), or after a bounded
	// backoff following a failed refresh.
	refreshKnown bool
	refreshAt    time.Time
	rejection    *rejectionState // CURRENT observed broken state (for View); nil when healthy
	// unrecorded holds every DISTINCT broken state observed whose signed
	// rejection could not yet be persisted (#269 review round 4): each is
	// retried on every tick until it lands, so a temporary evidence-store
	// outage never permanently loses a record — even when a second broken
	// edit replaces the first during the outage window.
	unrecorded map[string]*rejectionState
	// recorded is the dedup set of digests whose rejection evidence persisted.
	recorded map[string]struct{}
}

type rejectionState struct {
	// key dedups distinct broken states; digest is the scanned config
	// generation the evidence names (they differ only for a source-only
	// rejection, where the config bytes are unchanged but the causes are
	// what distinguishes one broken state from another).
	key        string
	digest     string
	at         time.Time
	causes     []string
	issues     []FleetIssue
	sourceOnly bool
	// rolledBack marks the state left by an activation whose record could
	// not be written (no rejection record of its own is owed).
	rolledBack bool
	// scanDigest, backoff and rescanAt pace the full re-scan of the bytes a
	// config rejection or a rolled-back activation was decided on (#575,
	// paceRescan). Empty scanDigest (a source-only rejection, a scan that
	// failed before it hashed anything) is never waited out.
	scanDigest string
	backoff    time.Duration
	rescanAt   time.Time
}

// Source refresh pacing.
const (
	minSourceRefresh   = time.Second
	maxSourceRefresh   = action.MaxSourceTTL
	sourceRetryBackoff = 30 * time.Second
)

// Re-scan pacing of a persisting config rejection (#575): the first wait
// when the tick interval is not known, and the longest wait unless the
// interval is longer (RejectedRescanCeiling).
const (
	minRejectedRescan = time.Second
	maxRejectedRescan = 30 * time.Second
)

// RejectedRescanCeiling is the longest a running reloader ticking at
// interval waits before it scans unchanged rejected bytes again (#575):
// a fix that leaves the files unchanged, such as a key stored in the vault,
// is picked up within it.
func RejectedRescanCeiling(interval time.Duration) time.Duration {
	return max(maxRejectedRescan, interval)
}

// NewReloader seeds the last-known-good generation from the holder's current
// snapshot (the boot generation).
func NewReloader(cfg ReloadConfig) *Reloader {
	if cfg.Source == nil {
		cfg.Source = Source{}
	}
	if cfg.BuildRegistry == nil {
		// Default: vault-backed gateway builder with key reuse (keeps simple
		// callers and tests working; serve injects a mode-aware builder).
		vault, adminKey := cfg.Vault, cfg.AdminKey
		cfg.BuildRegistry = func(ctx context.Context, scan *ScanResult, previous *RuntimeSnapshot) (*gateway.IdentityRegistry, error) {
			var prior gateway.PriorKeyLookup
			if previous != nil {
				prior = previous.Registry.PriorKeys()
			}
			return gateway.BuildIdentityRegistryWith(ctx, scan.LoadedAgents(), vault, adminKey, gateway.BuildOptions{PriorKeys: prior})
		}
	}
	r := &Reloader{
		cfg:        cfg,
		now:        cfg.Clock,
		unrecorded: make(map[string]*rejectionState),
		recorded:   make(map[string]struct{}),
	}
	if r.now == nil {
		r.now = func() time.Time { return time.Now().UTC() }
	}
	if snap := cfg.Holder.Current(); snap != nil {
		r.lastGood = snap.Generation
		r.lastScan = snap.ScanDigest
		r.activatedAt = snap.BuiltAt
		r.scheduleRefresh(snap)
	}
	return r
}

// scheduleRefresh derives the next action-source refresh from the
// generation's own freshness hints, floored so a zero ttl cannot turn every
// tick into a discovery storm and capped so a huge ttl cannot freeze the
// catalog for the life of the process.
func (r *Reloader) scheduleRefresh(snap *RuntimeSnapshot) {
	at, ok := snap.ActionRefreshAt()
	r.refreshKnown = ok
	if !ok {
		r.refreshAt = time.Time{}
		return
	}
	now := r.now()
	if at.Before(now.Add(minSourceRefresh)) {
		at = now.Add(minSourceRefresh)
	}
	if at.After(now.Add(maxSourceRefresh)) {
		at = now.Add(maxSourceRefresh)
	}
	r.refreshAt = at
}

// Run ticks ReloadOnce every interval until ctx is done.
func (r *Reloader) Run(ctx context.Context, interval time.Duration) {
	r.mu.Lock()
	r.interval = interval
	r.mu.Unlock()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.ReloadOnce(ctx)
		case <-ctx.Done():
			return
		}
	}
}

// State returns a copy of the current reload status.
func (r *Reloader) State() ReloadState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stateLocked()
}

func (r *Reloader) stateLocked() ReloadState {
	s := ReloadState{ActiveGeneration: r.lastGood, ActivatedAt: r.activatedAt}
	if r.refreshKnown {
		t := r.refreshAt
		s.NextSourceRefresh = &t
	}
	if r.rejection != nil {
		s.Rejected = true
		s.RejectedDigest = r.rejection.digest
		s.RejectedAt = r.rejection.at
		s.RejectedCauses = append([]string(nil), r.rejection.causes...)
		s.Issues = append([]FleetIssue(nil), r.rejection.issues...)
		s.SourcesRejected = r.rejection.sourceOnly
	}
	return s
}

// FleetView is a single COHERENT read of the runtime status: the active
// snapshot and the reload state captured under the SAME lock, so the fleet
// endpoint can never report a generation that was rolled back mid-read
// (#269 review). Snapshot is nil in keyless/quickstart mode.
type FleetView struct {
	Snapshot *RuntimeSnapshot
	Reload   ReloadState
}

// View returns the active snapshot and reload state atomically — the holder
// is read under the reloader mutex, so an in-progress activation/rollback
// cannot interleave between the two reads.
func (r *Reloader) View() FleetView {
	r.mu.Lock()
	defer r.mu.Unlock()
	return FleetView{Snapshot: r.cfg.Holder.Current(), Reload: r.stateLocked()}
}

// ReloadOnce runs one pass: scan → validate → activate-or-keep-last-known-good.
// Mutex-serialized; readers never take the mutex — they read the holder's
// atomic pointer, so activation is one pointer store and rollback another.
//
// Two triggers lead to a candidate build: changed agent-file bytes, or a
// due refresh of the trusted action sources (#427) with unchanged bytes.
// Either way the COMPLETE candidate (bundles including discovered catalogs,
// registry) is built off to the side; it activates only when its
// generation differs from the active one.
//
// A tick with no refresh due first compares the raw-bytes digest alone
// (#575): equal bytes end the pass before any file is parsed, so the
// interval costs a walk and a hash, not a strict load of every file. The
// same holds for the very bytes the active config rejection was decided on
// until their re-scan is due (paceRescan). Any other difference, or a
// digest that cannot be computed, runs the full scan, which decides
// everything below exactly as before.
func (r *Reloader) ReloadOnce(ctx context.Context) ReloadOutcome {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Retry any previously-observed broken states whose evidence never
	// persisted — including ones already replaced by a newer edit, so no
	// distinct broken state loses its record after an evidence outage.
	r.flushUnrecorded(ctx)

	now := r.now()
	refreshDue := r.refreshKnown && !now.Before(r.refreshAt)
	if !refreshDue {
		if digest, err := r.cfg.Source.Digest(ctx); err == nil {
			if digest == r.lastScan {
				return r.unchanged()
			}
			if outcome, waiting := r.awaitingRescan(digest, now); waiting {
				return outcome
			}
		}
	}

	scan, scanErr := r.cfg.Source.Scan(ctx)
	// The bytes may have changed back since the digest above: unchanged
	// bytes with no refresh due are an unchanged tick, never a build.
	if scan.Digest == r.lastScan && !refreshDue {
		return r.unchanged()
	}
	sourceOnly := scan.Digest == r.lastScan

	// Rejection paths: invalid scan, empty set under RequireNonEmpty, a
	// definition the serve rules refuse, or a build failure below.
	// Last-known-good keeps serving in every case.
	if causes, srcOnly := r.scanRejection(scan, scanErr, sourceOnly); causes != nil {
		return r.reject(ctx, scan, causes, srcOnly)
	}

	bundles, err := BuildRuntimeAgents(ctx, scan, r.cfg.Deps)
	if err != nil {
		return r.reject(ctx, scan, []string{err.Error()}, sourceOnly)
	}
	registry, err := r.cfg.BuildRegistry(ctx, scan, r.cfg.Holder.Current())
	if err != nil {
		return r.reject(ctx, scan, []string{err.Error()}, sourceOnly)
	}

	next := NewRuntimeSnapshot(scan, bundles, registry, now)
	r.scheduleRefresh(next)
	if next.Generation == r.lastGood {
		// Same files and the same discovered facts: there is nothing to
		// activate; the refresh only renewed the schedule.
		if r.rejection != nil {
			return r.recover()
		}
		return ReloadUnchanged
	}

	// Activate: ONE pointer swap publishes catalog + bundles + registry
	// together, THEN the signed activation record is written. If the record
	// cannot be written, the pointer rolls back — a signed activation must
	// describe an activation that actually occurred (#267 review). A crash
	// between swap and record leaves an UNRECORDED activation; the next tick
	// IN THE SAME PROCESS self-heals (generation != lastGood →
	// re-activation). Across a process RESTART the on-disk generation
	// becomes the boot generation, seeded directly as lastGood, so no
	// config_reload record is emitted for it — boot generations are not
	// reload events by design.
	old := r.cfg.Holder.Current()
	r.cfg.Holder.Swap(next)
	reason := fmt.Sprintf("activated %d agent(s) from %s", len(scan.Agents), scan.Source)
	if sourceOnly {
		reason += " after trusted action sources changed"
	}
	if err := r.writeReloadEvidence(ctx, next.Generation, true, []string{reason}); err != nil {
		r.cfg.Holder.Swap(old)
		r.scheduleRefresh(old)
		log.Error().Err(err).Str("generation", shortDigest(next.Generation)).Msg("config_reload_activation_evidence_failed_rolled_back")
		// Best-effort rollback record; the critical log above is the floor.
		_ = r.writeReloadEvidence(ctx, next.Generation, false, []string{"activation rolled back: evidence write failed: " + err.Error()})
		rej := &rejectionState{key: next.Generation, digest: next.Generation, at: now, causes: []string{"activation evidence write failed: " + err.Error()}, rolledBack: true}
		// Rebuilding the whole generation on every tick of an evidence outage
		// only repeats the rollback: it is retried on the re-scan backoff.
		r.paceRescan(rej, r.rejection, scan.Digest, now)
		r.rejection = rej
		return ReloadRolledBack
	}
	r.lastGood = next.Generation
	r.lastScan = scan.Digest
	r.activatedAt = next.BuiltAt
	r.rejection = nil
	// Activation ENDS any prior broken incident: reset the dedup memory so a
	// broken digest seen before this good generation is recorded afresh if it
	// reoccurs (#300 review round 5, blocker 6). unrecorded is left intact.
	r.recorded = make(map[string]struct{})
	log.Info().Int("agents", len(scan.Agents)).Str("generation", shortDigest(next.Generation)).Str("source", scan.Source).Bool("action_sources_refreshed", sourceOnly).Msg("agent_config_reload_activated")
	r.announce(scan, old)
	return ReloadActivated
}

// announce tells the operator what the generation just activated brought in:
// settings without an effect, and what OnActivated reports.
func (r *Reloader) announce(scan *ScanResult, old *RuntimeSnapshot) {
	LogUnenforced(scan, old)
	if r.cfg.OnActivated != nil {
		r.cfg.OnActivated(scan)
	}
}

// scanRejection returns the causes that reject a freshly scanned set before
// anything is built — an invalid scan, an empty set under RequireNonEmpty,
// or a definition the serve rules refuse (ValidateScan, #479) — and whether
// the rejection is source-only (config bytes unchanged). nil causes = build.
func (r *Reloader) scanRejection(scan *ScanResult, scanErr error, sourceOnly bool) ([]string, bool) {
	if scanErr != nil {
		return causesFrom(scan, scanErr), false
	}
	if r.cfg.RequireNonEmpty && len(scan.Agents) == 0 {
		return []string{fmt.Sprintf("%s: scan found zero agents — an empty set never activates in gateway mode", scan.Source)}, false
	}
	if r.cfg.ValidateScan != nil {
		if err := r.cfg.ValidateScan(scan); err != nil {
			return []string{err.Error()}, sourceOnly
		}
	}
	if active := r.cfg.Holder.Current(); active != nil {
		if err := principalContinuity(active.Principals, scan.Principals); err != nil {
			return []string{err.Error()}, sourceOnly
		}
	}
	return nil, false
}

// paceRescan schedules the next full scan of the bytes (scanDigest) a config
// rejection or a rolled-back activation was decided on (#575). Scanning them
// on every tick would only repeat the failure, at the cost of a strict load
// of every file and, after a rollback, a rebuild of the whole generation.
// Something other than the bytes can cure it (a key stored in the vault, an
// evidence store that is back), so they are still scanned again: one
// interval after the failure, then at doubling waits up to
// RejectedRescanCeiling, the cadence of the former 30s default. A change of
// the bytes is scanned at the next tick regardless (the digest differs), and
// a due source refresh scans too.
func (r *Reloader) paceRescan(rej, prev *rejectionState, scanDigest string, now time.Time) {
	base := r.interval
	if base <= 0 {
		base = minRejectedRescan
	}
	rej.scanDigest = scanDigest
	rej.backoff = base
	if prev != nil && prev.key == rej.key && prev.backoff > 0 {
		rej.backoff = min(2*prev.backoff, RejectedRescanCeiling(base))
	}
	rej.rescanAt = now.Add(rej.backoff)
	// A source refresh cannot be served from rejected bytes: their candidate
	// is refused before it could refresh anything. It waits for the next
	// re-scan instead of forcing a full scan (and discovery) on every tick.
	if r.refreshKnown && r.refreshAt.Before(rej.rescanAt) {
		r.refreshAt = rej.rescanAt
	}
}

// awaitingRescan answers a tick that finds the very bytes the active config
// rejection or rolled-back activation was decided on, before their re-scan
// is due (#575): nothing is scanned, the state stays as observed, and the
// outcome is the one a scan of a rejection's bytes reports (a duplicate once
// its record persisted; rejected while the record is still owed and retried
// by flushUnrecorded). A rolled-back activation owes no rejection record: it
// is a duplicate of itself until its retry.
func (r *Reloader) awaitingRescan(digest string, now time.Time) (ReloadOutcome, bool) {
	rej := r.rejection
	if rej == nil || rej.scanDigest == "" || digest != rej.scanDigest || !now.Before(rej.rescanAt) {
		return 0, false
	}
	if rej.rolledBack {
		return ReloadRejectedDuplicate, true
	}
	if _, done := r.recorded[rej.key]; done {
		return ReloadRejectedDuplicate, true
	}
	if _, pending := r.unrecorded[rej.key]; pending {
		return ReloadRejected, true
	}
	// Owed a record again (the dedup memory overflowed): the full pass
	// writes it.
	return 0, false
}

// unchanged ends a pass whose bytes equal the active generation's, with no
// source refresh due. It clears an active CONFIG rejection when the bytes it
// was decided on are gone: the operator reverted the broken edit (explicit
// outcome, #267 review). A source-only rejection, and the rollback of a
// refresh whose files never changed (#575: its retry stays on the backoff),
// stay visible until the sources are re-read successfully.
func (r *Reloader) unchanged() ReloadOutcome {
	if rej := r.rejection; rej != nil && !rej.sourceOnly && rej.scanDigest != r.lastScan {
		return r.recover()
	}
	return ReloadUnchanged
}

// recover ends a broken incident without a swap: the observed state is the
// active generation again. The dedup memory resets so the SAME broken
// state, if reintroduced later, is recorded as a NEW incident rather than
// silently deduplicated (#300 review round 5, blocker 6). unrecorded is
// left intact — evidence still owed for any state that never persisted is
// flushed on subsequent ticks.
func (r *Reloader) recover() ReloadOutcome {
	log.Info().Str("generation", shortDigest(r.lastGood)).Bool("action_sources", r.rejection.sourceOnly).Msg("agent_config_recovered_to_last_known_good")
	r.rejection = nil
	r.recorded = make(map[string]struct{})
	return ReloadRecovered
}

// reject keeps last-known-good serving and ensures ONE signed rejection per
// DISTINCT broken state. The current broken state is always tracked for the
// fleet View; a state whose evidence has already persisted is a duplicate,
// and a state whose write fails is queued (unrecorded) for retry on every
// later tick — so no distinct broken state loses its record, even one
// replaced by a newer edit during an evidence outage (#269 review round 4).
//
// A source-only rejection (unchanged config bytes, failed action-source
// refresh) is keyed by its causes — the bytes alone cannot distinguish one
// upstream failure from the next — and schedules a bounded retry.
func (r *Reloader) reject(ctx context.Context, scan *ScanResult, causes []string, sourceOnly bool) ReloadOutcome {
	digest := scan.Digest
	key := digest
	if sourceOnly {
		key = digest + "+sources:" + shortDigest(causesDigest(causes))
		r.refreshAt = r.now().Add(sourceRetryBackoff)
	}
	// Preserve the incident-start time across polls of the SAME continuous broken
	// state: RejectedAt marks WHEN the incident began, not the last poll, so the
	// attention queue can order incidents by onset (#300 review round 6, P2).
	now := r.now()
	at := now
	prev := r.rejection
	if prev != nil && prev.key == key {
		at = prev.at
	}
	rej := &rejectionState{key: key, digest: digest, at: at, causes: causes, issues: append([]FleetIssue(nil), scan.Issues...), sourceOnly: sourceOnly}
	if !sourceOnly && digest != "" {
		r.paceRescan(rej, prev, digest, now)
	}
	r.rejection = rej // current observed state (for View)

	if _, done := r.recorded[key]; done {
		log.Debug().Str("rejected_digest", shortDigest(digest)).Msg("agent_config_reload_still_rejected")
		return ReloadRejectedDuplicate
	}
	if _, pending := r.unrecorded[key]; pending {
		// Observed before; its retry ran in flushUnrecorded at tick start.
		return ReloadRejected
	}
	// A newly-observed distinct broken state.
	log.Warn().Strs("causes", causes).Str("generation", shortDigest(r.lastGood)).Bool("action_sources", sourceOnly).Msg("agent_config_reload_rejected_keeping_last_known_good")
	if err := r.writeReloadEvidence(ctx, digest, false, causes); err != nil {
		log.Error().Err(err).Msg("config_reload_rejection_evidence_failed_will_retry")
		r.unrecorded[key] = rej
		return ReloadRejected
	}
	r.markRecorded(key)
	return ReloadRejected
}

func causesDigest(causes []string) string {
	h := sha256.New()
	for _, c := range causes {
		fmt.Fprintf(h, "%s\n", c)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// flushUnrecorded retries the signed rejection write for every distinct
// broken state still awaiting persistence; successes move to the recorded
// set. Called at the start of every ReloadOnce.
func (r *Reloader) flushUnrecorded(ctx context.Context) {
	for key, rej := range r.unrecorded {
		if err := r.writeReloadEvidence(ctx, rej.digest, false, rej.causes); err == nil {
			delete(r.unrecorded, key)
			r.markRecorded(key)
		}
	}
}

func (r *Reloader) markRecorded(digest string) {
	if len(r.recorded) >= maxRecordedDigests {
		r.recorded = make(map[string]struct{})
	}
	r.recorded[digest] = struct{}{}
}

// writeReloadEvidence records one config_reload fact. PolicyVersion names the
// exact scanned generation (the dedupe key and the audit reference).
func (r *Reloader) writeReloadEvidence(ctx context.Context, digest string, activated bool, reasons []string) error {
	if r.cfg.Evidence == nil {
		return nil
	}
	id := "cr_" + uuid.New().String()[:12]
	ev := &evidence.Evidence{
		ID:              id,
		CorrelationID:   id,
		Timestamp:       time.Now().UTC(),
		TenantID:        evidence.InstallationTenantID,
		AgentID:         "talon-serve",
		InvocationType:  evidence.InvocationTypeConfigReload,
		RequestSourceID: "reload_loop",
		PolicyDecision: evidence.PolicyDecision{
			Allowed:       activated,
			Action:        map[bool]string{true: "allow", false: "deny"}[activated],
			Reasons:       reasons,
			PolicyVersion: digest,
		},
	}
	if !activated {
		ev.Execution = evidence.Execution{Error: "config_reload_rejected"}
	}
	return r.cfg.Evidence.Store(ctx, ev)
}

// causesFrom flattens per-file issues (capped) or the scan error itself.
func causesFrom(scan *ScanResult, scanErr error) []string {
	const maxCauses = 10
	if len(scan.Issues) == 0 {
		return []string{scanErr.Error()}
	}
	causes := make([]string, 0, maxCauses+1)
	for i, issue := range scan.Issues {
		if i == maxCauses {
			causes = append(causes, fmt.Sprintf("…and %d more", len(scan.Issues)-maxCauses))
			break
		}
		causes = append(causes, issue.Path+": "+issue.Reason)
	}
	return causes
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}
