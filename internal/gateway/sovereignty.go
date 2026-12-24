package gateway

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/dativo-io/talon/internal/config"
	"github.com/dativo-io/talon/internal/policy"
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

// bedrockProfile matches the ID of an inference profile at Amazon Bedrock:
// geography, vendor and model. AWS adds geographies and vendors, so any
// two-letter code counts.
var bedrockProfile = regexp.MustCompile(`^(?:[a-z]{2}(?:-gov)?|apac|global)\.[a-z0-9-]+\.`)

// bedrockGeography returns the geography in the ID of an inference profile at
// Amazon Bedrock, such as "us" in "us.anthropic.claude-haiku-5-5": the area
// whose Regions may process a request. The ID may be the end of an ARN or stand
// behind a proxy's prefix. It is empty for any other model name.
func bedrockGeography(model string) string {
	profile := strings.ToLower(strings.TrimSpace(model[strings.LastIndexByte(model, '/')+1:]))
	geography, id, _ := strings.Cut(profile, ".")
	knownVendor := func(prefix string) bool { return strings.HasPrefix(id, prefix) }
	if bedrockProfile.MatchString(profile) || slices.ContainsFunc(policy.BedrockModelPrefixes(), knownVendor) {
		return geography
	}
	return ""
}
