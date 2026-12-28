package gateway

import (
	"fmt"

	"github.com/dativo-io/talon/internal/config"
)

const sovereigntyDenyReason = "sovereignty: provider not EU/LOCAL"

// sovereigntyDenyMessage is the client-facing refusal when eu_strict excludes
// the routed provider, for a model request and for model discovery alike.
const sovereigntyDenyMessage = "provider blocked by sovereignty.mode=eu_strict (non-EU/LOCAL region)"

// sovereigntyRefusal says why eu_strict keeps a request for model from the
// provider, for the record and for the client; both are empty when it does not.
// It is a hard platform boundary evaluated before policy.
func (g *Gateway) sovereigntyRefusal(provider, model string) (reason, message string) {
	if g.config.EffectiveSovereigntyMode != config.DataSovereigntyEUStrict {
		return "", ""
	}
	inEU := func(model string) (string, bool) {
		region := g.providerRegion(provider, model)
		return region, region == "EU" || region == "LOCAL"
	}
	if _, ok := inEU(""); !ok {
		return sovereigntyDenyReason, sovereigntyDenyMessage
	}
	if region, ok := inEU(model); !ok {
		return fmt.Sprintf("sovereignty: model %s is processed in %s, not EU/LOCAL", model, region),
			fmt.Sprintf("model %s blocked by sovereignty.mode=eu_strict (processed in %s, not EU/LOCAL)", model, region)
	}
	return "", ""
}
