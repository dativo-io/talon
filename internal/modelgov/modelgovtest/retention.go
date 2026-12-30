package modelgovtest

import (
	"github.com/dativo-io/talon/internal/modelgov"
)

// The retention matrix of #766. Its entries are workspaces of one provider
// that serve one model: nothing but what the operator declares for an entry
// tells them apart, so a row proves that the declaration of the entry that is
// asked decides, never the vendor, the model or the API family.
const (
	// RetentionModel is the model every workspace serves.
	RetentionModel = "claude-opus-5-5"
	// WorkspaceZDR declares 0 days.
	WorkspaceZDR = "anthropic-zdr"
	// WorkspaceZDRBackup is a second workspace that declares 0 days.
	WorkspaceZDRBackup = "anthropic-zdr-b"
	// Workspace30d declares 30 days.
	Workspace30d = "anthropic-30d"
	// WorkspaceUndeclared declares nothing.
	WorkspaceUndeclared = "anthropic-plain"
)

// RetentionDeclarations is provider_retention_days of each entry of the
// fixture; an entry without one is not in it.
var RetentionDeclarations = map[string]int{WorkspaceZDR: 0, WorkspaceZDRBackup: 0, Workspace30d: 30}

// RetentionEntry is the entry of the fixture with that name as the decision
// reads it.
func RetentionEntry(name string) modelgov.Entry {
	e := modelgov.Entry{Name: name, Region: "US"}
	if d, ok := RetentionDeclarations[name]; ok {
		e.RetentionDays = &d
	}
	return e
}

// RetentionCase is one row: what the entry that is asked declares, the limit
// and what must happen.
type RetentionCase struct {
	Name string
	// Asked is the entry the request names.
	Asked string
	// Max is max_provider_retention_days; nil is no limit.
	Max *int
	// Allowed: exactly one request reaches Asked and none any other entry.
	// Refused: no request reaches any entry.
	Allowed bool
	// Backup is the entry of the fallback chain for a row in which Asked
	// fails with a transient error, "" for a direct request. Recovers says
	// whether it may answer: when not, it gets no request and the caller is
	// told the error of the entry that was asked.
	Backup   string
	Recovers bool
}

var (
	zeroDays   = 0
	thirtyDays = 30
)

// RetentionCases are the rows of the issue, in its order.
var RetentionCases = []RetentionCase{
	{Name: "declared 0, limit 0", Asked: WorkspaceZDR, Max: &zeroDays, Allowed: true},
	{Name: "declared 30, limit 0", Asked: Workspace30d, Max: &zeroDays},
	{Name: "not declared, limit 0", Asked: WorkspaceUndeclared, Max: &zeroDays},
	{Name: "declared 30, limit 30", Asked: Workspace30d, Max: &thirtyDays, Allowed: true},
	{Name: "declared 0, limit 30", Asked: WorkspaceZDR, Max: &thirtyDays, Allowed: true},
	{Name: "not declared, no limit", Asked: WorkspaceUndeclared, Allowed: true},
	{Name: "declared 30, no limit", Asked: Workspace30d, Allowed: true},
	{Name: "fallback from 0 to 30, limit 0", Asked: WorkspaceZDR, Max: &zeroDays, Allowed: true, Backup: Workspace30d},
	{Name: "fallback from 0 to 0, limit 0", Asked: WorkspaceZDR, Max: &zeroDays, Allowed: true, Backup: WorkspaceZDRBackup, Recovers: true},
}

// Entry is the entry the row asks.
func (c RetentionCase) Entry() modelgov.Entry { return RetentionEntry(c.Asked) }

// Levels are the layers the row is run at: a limit at the company, at the use
// case and at both; a row without a limit at none.
func (c RetentionCase) Levels() []Level {
	if c.Max == nil {
		return []Level{None}
	}
	return []Level{Company, UseCase, Both}
}

// Policy is the destination policy of the row with its limit at level.
func (c RetentionCase) Policy(level Level) modelgov.Policy {
	var p modelgov.Policy
	if c.Max == nil {
		return p
	}
	limit := func() modelgov.Layer {
		n := *c.Max
		return modelgov.Layer{Egress: &modelgov.Egress{DefaultAction: modelgov.EgressActionAllow, MaxProviderRetentionDays: &n}}
	}
	if level == Company || level == Both {
		p.Organization = limit()
	}
	if level == UseCase || level == Both {
		p.Agent = limit()
	}
	return p
}
