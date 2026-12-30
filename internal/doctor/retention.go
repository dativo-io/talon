package doctor

import (
	"fmt"
	"sort"

	"github.com/dativo-io/talon/internal/agentbridge"
	"github.com/dativo-io/talon/internal/agentcatalog"
	"github.com/dativo-io/talon/internal/gateway"
)

// checkRetention names the use cases a retention limit leaves no provider
// entry of the gateway (#766): each of their gateway requests is refused,
// which fails the check. An installation that sets no limit gets no result;
// one whose limited use cases all have an entry gets one pass. The check
// reads the configuration with the rule the gateway enforces
// (gateway.RetentionReach) and asks no provider: what an entry declares is
// the operator's statement, which Talon cannot verify.
//
// A use case that the provider lists leave no enabled entry at all is in
// neither group: the limit refuses nothing of it and it can reach nothing.
// The pass names it and says so, and counts only the use cases that have an
// entry.
func checkRetention(gwCfg *gateway.GatewayConfig, gatewayConfigPath string, agents []agentcatalog.CatalogAgent) []CheckResult {
	var out []CheckResult
	withEntry := 0
	var noEntry []string
	for i := range agents {
		a := &agents[i]
		if a.Policy == nil {
			continue
		}
		reach := gwCfg.RetentionReach(agentbridge.LoadedAgentFromPolicy(a.Policy, a.Path).Override)
		switch {
		case reach == nil:
		case reach.Blocked():
			out = append(out, CheckResult{
				Name: "gateway_retention", Category: "gateway", Status: "fail",
				Message: fmt.Sprintf("Use case %s: %s", a.Name, reach.Problem()),
				Fix:     reach.Fix(gatewayConfigPath),
			})
		case reach.NoEntry():
			noEntry = append(noEntry, a.Name)
		default:
			withEntry++
		}
	}
	if len(out) > 0 || withEntry+len(noEntry) == 0 {
		return out
	}
	sort.Strings(noEntry)
	const lists = "the provider lists (allowed_providers of the company and of the use case) leave"
	var message string
	switch {
	case len(noEntry) == 0:
		message = fmt.Sprintf("%d use case(s) under a retention limit can each use a provider entry declared within it (the declarations are yours; Talon does not verify a provider's retention)", withEntry)
	case withEntry == 0:
		message = fmt.Sprintf("The retention limit refuses no provider entry and has nothing to decide for the %d use case(s) under it: %s each no enabled provider entry to ask: %s", len(noEntry), lists, firstNames(noEntry))
	default:
		message = fmt.Sprintf("%d use case(s) under a retention limit can each use a provider entry declared within it (the declarations are yours; Talon does not verify a provider's retention). %d more under a limit are not counted: %s each no enabled provider entry to ask, which the limit does not decide: %s", withEntry, len(noEntry), lists, firstNames(noEntry))
	}
	return append(out, CheckResult{Name: "gateway_retention", Category: "gateway", Status: "pass", Message: message})
}
