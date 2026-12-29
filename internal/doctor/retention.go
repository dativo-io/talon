package doctor

import (
	"fmt"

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
func checkRetention(gwCfg *gateway.GatewayConfig, gatewayConfigPath string, agents []agentcatalog.CatalogAgent) []CheckResult {
	var out []CheckResult
	limited := 0
	for i := range agents {
		a := &agents[i]
		if a.Policy == nil {
			continue
		}
		reach := gwCfg.RetentionReach(agentbridge.LoadedAgentFromPolicy(a.Policy, a.Path).Override)
		if reach == nil {
			continue
		}
		limited++
		if reach.Blocked() {
			out = append(out, CheckResult{
				Name: "gateway_retention", Category: "gateway", Status: "fail",
				Message: fmt.Sprintf("Use case %s: %s", a.Name, reach.Problem()),
				Fix:     reach.Fix(gatewayConfigPath),
			})
		}
	}
	if limited > 0 && len(out) == 0 {
		out = append(out, CheckResult{
			Name: "gateway_retention", Category: "gateway", Status: "pass",
			Message: fmt.Sprintf("%d use case(s) under a retention limit can each use a provider entry declared within it (the declarations are yours; Talon does not verify a provider's retention)", limited),
		})
	}
	return out
}
