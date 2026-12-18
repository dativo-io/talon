package agentcatalog

import "github.com/dativo-io/talon/internal/policy"

// LogUnenforced warns once per use case of scan whose policy sets keys Talon
// accepts and applies on no request path (#714). previous is the generation
// a reload replaces (nil at startup): a use case whose policy it already
// held unchanged was warned about when that policy was loaded, so only new
// and changed use cases are warned again. A nil scan logs nothing.
func LogUnenforced(scan *ScanResult, previous *RuntimeSnapshot) {
	if scan == nil {
		return
	}
	for i := range scan.Agents {
		a := &scan.Agents[i]
		if prior, ok := previous.Get(a.Name); ok && prior.PolicyDigest == a.PolicyDigest {
			continue
		}
		policy.UnenforcedAgentSettings(a.Policy).Log(a.Path, a.Name)
	}
}
