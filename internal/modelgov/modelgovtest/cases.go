// Package modelgovtest is the one table of cases that holds the destination
// decision (#432) to its promise: the unit tests of the decision, the tests of
// both adapters and the test of the built binary run these rows, so each of
// them proves the same thing about the same destinations.
package modelgovtest

import (
	"github.com/dativo-io/talon/internal/modelgov"
)

// Prompt is what both callers send. Its e-mail address is made up and makes
// the request tier 1; nothing else in it is personal data.
const Prompt = "Draft a short reply to anna.schmidt@example.org about the invoice"

// Tier is the classification of Prompt.
const Tier = 1

// The two provider entries of the fixture, and the model each caller asks of
// them. Each entry has a counting stand-in of its own.
const (
	OpenAI      = "openai"
	Ollama      = "ollama"
	OpenAIModel = "gpt-4o"
	OllamaModel = "llama3.2"
)

// Level is where a restriction stands.
type Level string

const (
	// None: no layer restricts destinations.
	None Level = "unrestricted"
	// Company: gateway.organization_policy.constraints.
	Company Level = "company"
	// UseCase: policies of the use case's agent file.
	UseCase Level = "use case"
	// Both: the same restriction at both layers.
	Both Level = "both layers"
)

// Case is one row: a restriction, the destination both callers ask for and
// what must happen whichever way the request comes in.
type Case struct {
	Name string
	// Restriction is what the restricting layer says.
	Restriction modelgov.Layer
	// Levels are the layers the row is run at, one at a time.
	Levels []Level
	// Entry and Model are the destination.
	Entry, Model string
	// Allowed: exactly one request reaches Entry and none the other entry.
	// Refused: no request reaches either.
	Allowed bool
	// Code is the machine code of the refusal the caller is told.
	Code string
	// Signed is what the signed record gives as the reason; Code when empty.
	// The provider lists have had a wording of their own in the gateway's
	// records, which stays.
	Signed string
}

// SignedReason is what the signed record of a refusal must hold.
func (c Case) SignedReason() string {
	if c.Signed != "" {
		return c.Signed
	}
	return c.Code
}

var restrictive = []Level{Company, UseCase}

// tierZero is a max_data_tier of 0: the fixture's tier 1 prompt is above it.
var tierZero = 0

// Cases is the matrix of #432.
var Cases = []Case{
	{
		Name:    "no applicable restriction",
		Levels:  []Level{None},
		Entry:   OpenAI,
		Model:   OpenAIModel,
		Allowed: true,
	},
	{
		Name: "tier 1 may reach only ollama",
		Restriction: modelgov.Layer{Egress: &modelgov.Egress{
			DefaultAction: modelgov.EgressActionAllow,
			Rules:         []modelgov.EgressRule{{Tier: Tier, AllowedProviders: []string{Ollama}}},
		}},
		Levels: restrictive,
		Entry:  OpenAI,
		Model:  OpenAIModel,
		Code:   modelgov.EgressReasonTierDestination,
	},
	{
		Name:        "only ollama allowed",
		Restriction: modelgov.Layer{AllowedProviders: []string{Ollama}},
		Levels:      restrictive,
		Entry:       OpenAI,
		Model:       OpenAIModel,
		Code:        "provider_not_allowed",
		Signed:      "provider not allowed: ",
	},
	{
		Name:        "only llama3.2 allowed",
		Restriction: modelgov.Layer{AllowedModels: []string{OllamaModel}},
		Levels:      restrictive,
		Entry:       OpenAI,
		Model:       OpenAIModel,
		Code:        "model_not_allowed",
	},
	{
		Name:        "gpt-4o blocked",
		Restriction: modelgov.Layer{BlockedModels: []string{OpenAIModel}},
		Levels:      restrictive,
		Entry:       OpenAI,
		Model:       OpenAIModel,
		Code:        "model_not_allowed",
	},
	{
		// A cap is about the data, not the destination: no entry takes it.
		Name:        "data above tier 0 is sent nowhere",
		Restriction: modelgov.Layer{MaxDataTier: &tierZero},
		Levels:      restrictive,
		Entry:       OpenAI,
		Model:       OpenAIModel,
		Code:        "data_tier_exceeded",
	},
	{
		Name:        "both layers allow ollama and both callers ask it for llama3.2",
		Restriction: modelgov.Layer{AllowedProviders: []string{Ollama}},
		Levels:      []Level{Both},
		Entry:       Ollama,
		Model:       OllamaModel,
		Allowed:     true,
	},
}

// Policy is the destination policy of the row at level.
func (c Case) Policy(level Level) modelgov.Policy {
	var p modelgov.Policy
	if level == Company || level == Both {
		p.Organization = c.Restriction
	}
	if level == UseCase || level == Both {
		p.Agent = c.Restriction
	}
	return p
}

// Constraints is the row's restriction as the body of
// gateway.organization_policy.constraints; empty when level does not put it
// there.
func (c Case) Constraints(level Level) map[string]any {
	out := map[string]any{}
	if level != Company && level != Both {
		return out
	}
	l := c.Restriction
	set(out, "allowed_providers", l.AllowedProviders)
	set(out, "allowed_models", l.AllowedModels)
	set(out, "blocked_models", l.BlockedModels)
	if l.Egress != nil {
		out["egress"] = egress(l.Egress)
	}
	if l.MaxDataTier != nil {
		out["max_data_tier"] = *l.MaxDataTier
	}
	return out
}

// Policies is the row's restriction as keys of policies in the use case's
// agent file; empty when level does not put it there. A tier cap is a key of
// data_classification, which a fixture merges into its own.
func (c Case) Policies(level Level) map[string]any {
	out := map[string]any{}
	if level != UseCase && level != Both {
		return out
	}
	l := c.Restriction
	set(out, "allowed_providers", l.AllowedProviders)
	models := map[string]any{}
	set(models, "allowed", l.AllowedModels)
	set(models, "blocked", l.BlockedModels)
	if len(models) > 0 {
		out["models"] = models
	}
	if l.Egress != nil {
		out["egress"] = egress(l.Egress)
	}
	if l.MaxDataTier != nil {
		out["data_classification"] = map[string]any{"max_data_tier": *l.MaxDataTier}
	}
	return out
}

func set(m map[string]any, key string, list []string) {
	if len(list) > 0 {
		m[key] = list
	}
}

func egress(e *modelgov.Egress) map[string]any {
	rules := make([]any, 0, len(e.Rules))
	for _, r := range e.Rules {
		rule := map[string]any{"tier": r.Tier}
		set(rule, "allowed_providers", r.AllowedProviders)
		set(rule, "allowed_regions", r.AllowedRegions)
		rules = append(rules, rule)
	}
	return map[string]any{"default_action": e.DefaultAction, "rules": rules}
}
