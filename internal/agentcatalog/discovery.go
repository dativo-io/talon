package agentcatalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/policy"
)

// AgentConfigFilename is the exact filename one AI use case's config must
// carry. Discovery matches it exactly — `foo.talon.yaml` is not an agent.
const AgentConfigFilename = "agent.talon.yaml"

// FileResult is the per-file outcome of one scan. This is the seam the fleet
// view (#270) consumes: "invalid config discovered" needs the cause per path.
type FileResult struct {
	Path  string
	Agent *CatalogAgent // nil when Err != nil
	Err   error         // read/schema/unknown-field/duplicate error for THIS file
}

// ScanResult is one complete pass over the agent-config source. Files, Issues
// and Digest are populated regardless of validity; Agents is authoritative
// only when the scan-level error is nil (fail closed: one invalid file or
// duplicate name rejects the whole scan).
type ScanResult struct {
	// Source names what was scanned (the directory or the single file).
	Source string
	// Files holds every agent.talon.yaml found, sorted by path.
	Files []FileResult
	// Agents is the loadable set, in Files order.
	Agents []CatalogAgent
	// Issues lists rejected files by path (never synthesized identities).
	Issues []FleetIssue
	// Digest is sha256 over the sorted (path, sha256(raw bytes)) pairs —
	// the generation identity and the reload change detector (#269). Invalid
	// files' bytes are included, so fixing a broken file changes the digest.
	// A configured principal mapping (#644) is folded in the same way; with
	// none configured the digest is exactly the agent files' digest.
	Digest string
	// Principals is the validated principal mapping of this scan (#644);
	// empty when no principals_file is configured.
	Principals []Principal

	// consumers holds each use case's principal-bound credentials, by agent
	// name, joined from the mapping.
	consumers map[string][]gateway.ConsumerCredential
}

// LoadedAgents adapts the scanned set for gateway registry construction.
func (s *ScanResult) LoadedAgents() []gateway.LoadedAgent {
	out := make([]gateway.LoadedAgent, 0, len(s.Agents))
	for i := range s.Agents {
		la := s.Agents[i].LoadedAgent()
		la.ConsumerCredentials = append([]gateway.ConsumerCredential(nil), s.consumers[la.Name]...)
		out = append(out, la)
	}
	return out
}

// DiscoverAgents recursively walks dir; every file named exactly
// agent.talon.yaml is one AI use case. Fail closed: ANY invalid file or
// duplicate agent.name rejects the whole scan (non-nil error) while the
// per-file causes travel in the returned ScanResult regardless — the caller
// (startup: terminal; reload: keep last-known-good, #269) decides what a
// rejection means. Hidden directories (dot-prefixed) are skipped; symlinked
// directories are not followed (filepath.WalkDir semantics).
func DiscoverAgents(ctx context.Context, dir string) (*ScanResult, error) {
	paths, err := agentConfigPaths(ctx, dir)
	if err != nil {
		return &ScanResult{Source: dir}, err
	}
	result := scanFiles(ctx, dir, paths, "")
	return result, result.scanError()
}

// agentConfigPaths returns every agent.talon.yaml under dir, sorted: the
// walk both the full scan and the reloader's unchanged check (digestFiles)
// run, so they always cover the same files.
func agentConfigPaths(ctx context.Context, dir string) ([]string, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("agents_dir %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("agents_dir %s is not a directory", dir)
	}

	var paths []string
	walkErr := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if d.IsDir() {
			if path != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == AgentConfigFilename {
			paths = append(paths, path)
		}
		return nil
	})
	if walkErr != nil {
		return nil, fmt.Errorf("scanning agents_dir %s: %w", dir, walkErr)
	}
	sort.Strings(paths)
	return paths, nil
}

// rawDigest is the generation digest over the sorted (path, sha256(raw
// bytes)) pairs (#269): the ONE definition behind ScanResult.Digest and the
// reloader's unchanged check, so the two can never disagree. An unreadable
// file is folded in as such, so it can never compare equal to readable
// bytes.
type rawDigest struct{ h hash.Hash }

func newRawDigest(files int) *rawDigest {
	d := &rawDigest{h: sha256.New()}
	fmt.Fprintf(d.h, "src\x00%d\n", files)
	return d
}

func (d *rawDigest) add(entry string, raw []byte, readErr error) {
	if readErr != nil {
		fmt.Fprintf(d.h, "%s\x00!unreadable\n", entry)
		return
	}
	sum := sha256.Sum256(raw)
	fmt.Fprintf(d.h, "%s\x00%s\n", entry, hex.EncodeToString(sum[:]))
}

func (d *rawDigest) sum() string { return hex.EncodeToString(d.h.Sum(nil)) }

// digestFiles computes the scan digest of paths from their raw bytes alone:
// nothing is parsed or validated (#575). It equals the Digest scanFiles
// returns for the same bytes.
func digestFiles(ctx context.Context, relBase string, paths []string, principals string) (string, error) {
	d := newRawDigest(len(paths))
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		raw, readErr := os.ReadFile(path)
		d.add(digestEntryName(relBase, path), raw, readErr)
	}
	if principals != "" {
		raw, readErr := readPrincipalsFile(principals)
		d.add(principalsDigestEntry, raw, readErr)
	}
	return d.sum(), nil
}

// scanFiles loads every path through the strict gateway-agent pipeline and
// assembles the ScanResult (per-file outcomes, duplicate detection, digest).
// relBase anchors digest entries so the generation identity does not depend
// on where the tree is mounted.
//
// Duplicate agent names FAIL CLOSED for the whole name (#267 review): if two
// files declare the same agent.name, BOTH are recorded as duplicate issues
// and NEITHER produces a valid CatalogAgent — an ambiguous identity must
// never be silently resolved to whichever file sorted first (the CLI toggle
// and the gateway registry both depend on this).
//
// principals, when set, is the principal mapping file (#644): scanned last,
// against the agents this scan established (scanPrincipals).
func scanFiles(ctx context.Context, relBase string, paths []string, principals string) *ScanResult {
	result := &ScanResult{Source: relBase}
	digest := newRawDigest(len(paths))

	type loaded struct {
		path  string
		agent *CatalogAgent
		err   error
	}
	var records []loaded
	nameCount := make(map[string]int, len(paths))
	namePaths := make(map[string][]string, len(paths))

	for _, path := range paths {
		raw, readErr := os.ReadFile(path)
		digest.add(digestEntryName(relBase, path), raw, readErr)
		if readErr != nil {
			records = append(records, loaded{path: path, err: fmt.Errorf("reading agent config: %w", readErr)})
			continue
		}

		agent, loadErr := loadCatalogAgent(ctx, path)
		if loadErr != nil {
			records = append(records, loaded{path: path, err: loadErr})
			continue
		}
		records = append(records, loaded{path: path, agent: agent})
		nameCount[agent.Name]++
		namePaths[agent.Name] = append(namePaths[agent.Name], path)
	}
	for _, rec := range records {
		switch {
		case rec.err != nil:
			result.addFailure(rec.path, IssueInvalidConfig, rec.err)
		case nameCount[rec.agent.Name] > 1:
			// Fail closed for EVERY file sharing this name — no valid agent.
			others := otherPaths(namePaths[rec.agent.Name], rec.path)
			result.addFailure(rec.path, IssueDuplicateName,
				fmt.Errorf("duplicate agent name %q: also defined in %s — agent names are unique per installation", rec.agent.Name, others))
			result.Issues[len(result.Issues)-1].Agent = rec.agent.Name // the name both files claim (additive, omitempty)
		default:
			result.Files = append(result.Files, FileResult{Path: rec.path, Agent: rec.agent})
			result.Agents = append(result.Agents, *rec.agent)
		}
	}
	result.scanPrincipals(digest, principals)
	result.Digest = digest.sum()
	return result
}

// otherPaths joins the paths sharing a name, excluding self.
func otherPaths(paths []string, self string) string {
	var others []string
	for _, p := range paths {
		if p != self {
			others = append(others, p)
		}
	}
	return strings.Join(others, ", ")
}

// loadCatalogAgent runs one file through the SAME strict pipeline gateway
// startup applies to the single default agent: full load + schema validation,
// then the unknown-key gate (a typo like `montly:` must fail loudly, #266
// review round 4 — every discovered agent is gateway-loadable, so all get
// the strict treatment).
func loadCatalogAgent(ctx context.Context, path string) (*CatalogAgent, error) {
	baseDir := filepath.Dir(path)
	pol, err := policy.LoadPolicy(ctx, filepath.Base(path), false, baseDir)
	if err != nil {
		return nil, err
	}
	if err := policy.ValidateNoUnknownFields(path); err != nil {
		return nil, err
	}
	return &CatalogAgent{
		Name:         pol.Agent.Name,
		TenantID:     pol.Agent.TenantID,
		Path:         path,
		PolicyDigest: pol.Hash,
		Enabled:      pol.Agent.IsEnabled(), // agent.enabled (#268); unset = true
		Policy:       pol,
	}, nil
}

// addFailure records a rejected file as both a FileResult and a FleetIssue.
// No agent identity is attached: a file that did not fully validate has no
// trustworthy name (last-known-good attribution is the reloader's job, #269).
func (s *ScanResult) addFailure(path, status string, err error) {
	s.Files = append(s.Files, FileResult{Path: path, Err: err})
	s.Issues = append(s.Issues, FleetIssue{Path: path, Status: status, Reason: err.Error()})
}

// scanError aggregates per-file failures into the scan-level rejection.
// Zero files found is NOT a scan error — callers enforce their own minimums
// (gateway mode requires ≥1 keyed agent).
func (s *ScanResult) scanError() error {
	if len(s.Issues) == 0 {
		return nil
	}
	return fmt.Errorf("agent config scan of %s rejected: %d of %d file(s) invalid — first: %s: %s (fail closed: an invalid set never activates; fix or remove the files)",
		s.Source, len(s.Issues), len(s.Files), s.Issues[0].Path, s.Issues[0].Reason)
}

// digestEntryName returns the path key used in the generation digest:
// relative to the scan base when possible, so the digest is stable across
// mounts of the same tree.
func digestEntryName(base, path string) string {
	if rel, err := filepath.Rel(base, path); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return filepath.ToSlash(path)
}
