package gateway

const sovereigntyDenyReason = "sovereignty: provider not EU/LOCAL"

// sovereigntyDenyMessage is the client-facing refusal when eu_strict excludes
// the routed provider, for a model request and for model discovery alike.
const sovereigntyDenyMessage = "provider blocked by sovereignty.mode=eu_strict (non-EU/LOCAL region)"
