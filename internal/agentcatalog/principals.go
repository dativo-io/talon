package agentcatalog

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dativo-io/talon/internal/gateway"
	"github.com/dativo-io/talon/internal/requestctx"
)

// Principal mapping (#644): the ONE authoritative local file that says which
// further Talon credentials of a use case authenticate which consumer
// principal, and which department/team that principal's consumption is
// attributed to. It is trusted operator configuration, scanned and activated
// with the agent files as one generation (Source.Principals): the same
// digest, the same fail-closed validation, the same atomic swap.
//
// It is not an identity store. A principal exists only as an entry here and
// as the facts recorded on the events it caused; nothing else persists it.

// maxPrincipalsFileBytes bounds the mapping file. It holds identifiers and
// secret names, never key material.
const maxPrincipalsFileBytes = 1 << 20

// principalsDigestEntry names the mapping in the generation digest. It
// contains a NUL, so it can never equal the relative path of an agent file.
const principalsDigestEntry = "\x00principals_file"

var (
	// principalIDPattern keeps IDs opaque: lower-case letters, digits, "-"
	// and "_" only, so an email address or a display name is not a valid ID.
	principalIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	// orgUnitPattern is a flat department/team identifier: no separators
	// that would suggest a hierarchy.
	orgUnitPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 _.-]{0,63}$`)
)

// Principal is one validated entry of the mapping, without its credentials.
type Principal struct {
	ID       string
	TenantID string
	// Type is human or service; it may be empty on a retired entry.
	Type string
	// Retired marks a tombstone: the ID stays reserved and binds nothing.
	Retired bool
}

type principalsDoc struct {
	Principals []principalEntry `yaml:"principals"`
}

type principalEntry struct {
	ID          string                `yaml:"id"`
	TenantID    string                `yaml:"tenant_id"`
	Type        string                `yaml:"type"`
	Department  string                `yaml:"department"`
	Team        string                `yaml:"team"`
	Retired     bool                  `yaml:"retired"`
	Credentials []principalCredential `yaml:"credentials"`
}

type principalCredential struct {
	UseCase    string `yaml:"use_case"`
	SecretName string `yaml:"secret_name"`
}

// readPrincipalsFile reads the mapping, bounded.
func readPrincipalsFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPrincipalsFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxPrincipalsFileBytes {
		return nil, fmt.Errorf("exceeds %d bytes", maxPrincipalsFileBytes)
	}
	return raw, nil
}

// parsePrincipals validates the mapping against the scanned use cases and
// returns the principal set plus each use case's consumer credentials.
// Everything is checked here that does not need the vault; key resolution
// and key-material collisions are the registry's (gateway.BuildIdentityRegistryWith).
func parsePrincipals(raw []byte, agents []CatalogAgent) ([]Principal, map[string][]gateway.ConsumerCredential, error) {
	var doc principalsDoc
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && err != io.EOF {
		return nil, nil, fmt.Errorf("parsing: %w", err)
	}

	useCases := make(map[string]principalUseCase, len(agents))
	for i := range agents {
		useCases[agents[i].Name] = principalUseCase{
			tenant: normalizeTenant(agents[i].TenantID),
			keyed:  agents[i].Policy != nil && agents[i].Policy.Agent.Key != nil && agents[i].Policy.Agent.Key.SecretName != "",
		}
	}

	principals := make([]Principal, 0, len(doc.Principals))
	credentials := make(map[string][]gateway.ConsumerCredential)
	seen := make(map[string]bool, len(doc.Principals))
	secrets := make(map[string]string)
	for i := range doc.Principals {
		e := &doc.Principals[i]
		if !principalIDPattern.MatchString(e.ID) {
			return nil, nil, fmt.Errorf("principals[%d]: id %q must match %s — an opaque identifier, not an email address or a name", i, e.ID, principalIDPattern)
		}
		at := fmt.Sprintf("principal %q", e.ID)
		tenant := normalizeTenant(e.TenantID)
		if seen[tenant+"\x00"+e.ID] {
			return nil, nil, fmt.Errorf("%s is defined twice in tenant %q — a principal id names one consumer", at, tenant)
		}
		seen[tenant+"\x00"+e.ID] = true
		if err := e.validate(at); err != nil {
			return nil, nil, err
		}
		principals = append(principals, Principal{ID: e.ID, TenantID: tenant, Type: e.Type, Retired: e.Retired})
		for j, c := range e.Credentials {
			cat := fmt.Sprintf("%s: credentials[%d]", at, j)
			useCase, secret := strings.TrimSpace(c.UseCase), strings.TrimSpace(c.SecretName)
			if useCase == "" || secret == "" {
				return nil, nil, fmt.Errorf("%s: use_case and secret_name are required", cat)
			}
			if err := useCases[useCase].bindable(cat, useCase, tenant); err != nil {
				return nil, nil, err
			}
			if prev, dup := secrets[secret]; dup {
				return nil, nil, fmt.Errorf("%s: vault secret %q is already bound by %s — one secret is one credential", cat, secret, prev)
			}
			secrets[secret] = at
			credentials[useCase] = append(credentials[useCase], gateway.ConsumerCredential{
				SecretName: secret,
				Consumer: requestctx.Consumer{
					PrincipalID: e.ID, PrincipalType: e.Type,
					Department: e.Department, Team: e.Team,
				},
			})
		}
	}
	return principals, credentials, nil
}

// validate checks what one entry says about its principal, apart from its id
// and its credentials.
func (e *principalEntry) validate(at string) error {
	switch e.Type {
	case requestctx.ConsumerHuman, requestctx.ConsumerService:
	case "":
		if !e.Retired {
			return fmt.Errorf("%s: type is required (human or service)", at)
		}
	default:
		return fmt.Errorf("%s: type must be human or service, got %q", at, e.Type)
	}
	for _, unit := range [][2]string{{"department", e.Department}, {"team", e.Team}} {
		if unit[1] != "" && !orgUnitPattern.MatchString(unit[1]) {
			return fmt.Errorf("%s: %s %q must match %s — one flat identifier", at, unit[0], unit[1], orgUnitPattern)
		}
	}
	if e.Retired && len(e.Credentials) > 0 {
		return fmt.Errorf("%s is retired and must not list credentials — a retired id stays reserved and authenticates nothing", at)
	}
	return nil
}

// principalUseCase is what the mapping needs to know of a scanned use case.
// The zero value is a use case the scan did not load.
type principalUseCase struct {
	tenant string
	keyed  bool
}

// bindable reports whether a principal of tenant may hold a credential for
// this use case.
func (u principalUseCase) bindable(cat, useCase, tenant string) error {
	switch {
	case u.tenant == "":
		return fmt.Errorf("%s: use case %q is not a loaded AI use case — a credential binds to exactly one existing use case", cat, useCase)
	case u.tenant != tenant:
		return fmt.Errorf("%s: use case %q belongs to tenant %q, the principal to tenant %q — a principal consumes use cases of its own tenant only", cat, useCase, u.tenant, tenant)
	case !u.keyed:
		return fmt.Errorf("%s: use case %q has no agent.key.secret_name — principal credentials extend a keyed use case", cat, useCase)
	}
	return nil
}

func normalizeTenant(t string) string {
	if t = strings.TrimSpace(t); t == "" {
		return "default"
	}
	return t
}

// scanPrincipals folds the mapping file into a finished agent scan: its raw
// bytes into the digest (always, so a fix changes the generation), and, when
// the agent set itself is valid, its validated content into the result. A
// mapping that does not validate is a scan issue like an invalid agent
// file: the whole generation is rejected.
func (s *ScanResult) scanPrincipals(digest *rawDigest, path string) {
	if path == "" {
		return
	}
	raw, readErr := readPrincipalsFile(path)
	digest.add(principalsDigestEntry, raw, readErr)
	if readErr != nil {
		s.addFailure(path, IssueInvalidConfig, fmt.Errorf("reading principals_file: %w", readErr))
		return
	}
	if len(s.Issues) > 0 {
		return // the use cases it binds to are not established
	}
	principals, credentials, err := parsePrincipals(raw, s.Agents)
	if err != nil {
		s.addFailure(path, IssueInvalidConfig, fmt.Errorf("principals_file: %w", err))
		return
	}
	s.Principals, s.consumers = principals, credentials
}

// principalContinuity refuses the changes to a principal that the ACTIVE
// generation can detect as a reassignment of its id (#644): a retired id
// brought back, or an id whose type changed. A principal id is stable and
// never reused; what the running process cannot see (an entry deleted and
// later re-added, a mapping replaced across a restart) stays the
// operator's responsibility and is documented as such.
func principalContinuity(active, next []Principal) error {
	prev := make(map[string]Principal, len(active))
	for _, p := range active {
		prev[p.TenantID+"\x00"+p.ID] = p
	}
	for _, p := range next {
		was, ok := prev[p.TenantID+"\x00"+p.ID]
		if !ok {
			continue
		}
		if was.Retired && !p.Retired {
			return fmt.Errorf("principals_file: principal %q (tenant %q) is retired in the active configuration — a retired id stays reserved and is never reused; give the consumer a new id", p.ID, p.TenantID)
		}
		if was.Type != "" && p.Type != "" && was.Type != p.Type {
			return fmt.Errorf("principals_file: principal %q (tenant %q) changes type from %s to %s — an id names one consumer; retire it and use a new id", p.ID, p.TenantID, was.Type, p.Type)
		}
	}
	return nil
}
