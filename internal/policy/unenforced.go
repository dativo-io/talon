package policy

import (
	"fmt"
	"strings"

	"github.com/rs/zerolog/log"
)

// Unenforced is the load-time warning for configuration keys Talon accepts
// and applies on no request path (#714, #715). Files that set them keep
// loading: every surface that loads one reports it (talon validate, talon
// doctor, talon serve at startup and on reload) and changes nothing else.
// Rejecting, removing or implementing the keys is a later, owner-approved
// compatibility change.
type Unenforced struct {
	// Keys are the keys the configuration sets, in a fixed order.
	Keys []string
	// Instead names what applies, or how to get the intended control.
	Instead string
	// Limitation names the LIMITATIONS.md section that states the gap.
	Limitation string
}

// String is the operator-facing warning.
func (u *Unenforced) String() string {
	return fmt.Sprintf("%s: accepted and has no effect (deprecated); %s. See LIMITATIONS.md %s",
		strings.Join(u.Keys, ", "), u.Instead, u.Limitation)
}

// Log writes the warning once as a structured warning naming the file it
// was read from and, for an agent policy, the use case. A nil warning logs
// nothing.
func (u *Unenforced) Log(source, agent string) {
	if u == nil {
		return
	}
	ev := log.Warn().Str("source", source).Strs("keys", u.Keys)
	if agent != "" {
		ev = ev.Str("agent", agent)
	}
	ev.Msg(u.String())
}

// UnenforcedAgentSettings returns the warning for the accepted-but-unenforced
// keys pol sets (tool_policies, tool_governance, copaw), or nil when it sets
// none. A key is set when it is present with a mapping, also an empty one.
func UnenforcedAgentSettings(pol *Policy) *Unenforced {
	if pol == nil {
		return nil
	}
	var keys, instead []string
	if pol.ToolPolicies != nil {
		keys = append(keys, "tool_policies")
	}
	if pol.ToolGovernance != nil {
		keys = append(keys, "tool_governance")
	}
	if len(keys) > 0 {
		instead = append(instead, "tool_policies and tool_governance are not applied on the LLM gateway, governed MCP or native runs "+
			"(row-count, dry-run and forbidden-value rules apply only to graph tool_call events)")
	}
	if pol.Copaw != nil {
		// copaw.skills and copaw.memory are read by no request path: the
		// copaw_skills.rego module is not among the engine's policies and
		// nothing passes the forbidden phrases to the CoPaw memory governor.
		keys = append(keys, "copaw")
		instead = append(instead, "copaw skills and memory settings are read by no request path")
	}
	if len(keys) == 0 {
		return nil
	}
	return &Unenforced{
		Keys:       keys,
		Instead:    strings.Join(instead, "; ") + "; use forbidden_tools / allowed_tools for model traffic and Action Gateway argument rules for actions",
		Limitation: "§3",
	}
}
