package modelgov

import (
	"context"
	"errors"
	"fmt"

	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/govcode"
)

// Engine is the compiled model policy: the provider, model and egress rules,
// and the budget rules of the gateway that an adapter feeds with facts of its
// own. *policy.GatewayEngine implements it.
type Engine interface {
	EvaluateGateway(ctx context.Context, input map[string]interface{}) (allowed bool, reasons []string, err error)
}

// Company is what a Talon process read at start about destinations: the
// organization's layer and the provider entries its native runs send to. It
// does not change while the process runs; an edited company policy is active
// after a restart.
type Company struct {
	Organization Layer
	// Native are the entries of native runs, by the provider type the router
	// names. A native run has one entry for each type (#762).
	Native map[string]Entry
	// Source is the gateway config the organization layer was read from, ""
	// when the installation has none.
	Source string
}

// Service is the destination decision of one Talon process. Its adapters
// share the instance, so they share the compiled policy and the company
// snapshot.
type Service struct {
	engine  Engine
	company Company
}

// New returns the service of a process. engine is required: a destination
// that no policy judged is never sent to.
func New(engine Engine, company Company) (*Service, error) {
	if engine == nil {
		return nil, errors.New("model governance: the compiled model policy is required")
	}
	return &Service{engine: engine, company: company}, nil
}

// Company returns the snapshot the process started with.
func (s *Service) Company() Company { return s.company }

// PolicyFor is the destination policy of a use case under this process's
// company layer. useCase is the layer of the generation the request was
// resolved in.
func (s *Service) PolicyFor(useCase Layer) Policy {
	return Policy{Organization: s.company.Organization, Agent: useCase}
}

// NativeEntry is the entry a native run reaches through the provider type the
// router chose. A type the configuration has no entry for cannot be named.
func (s *Service) NativeEntry(providerType string) Entry {
	if e, ok := s.company.Native[providerType]; ok {
		return e
	}
	return Entry{Name: providerType, Region: unknownRegion, Unresolved: fmt.Sprintf("the configuration names no entry for provider %q", providerType)}
}

// Query is one candidate to judge.
type Query struct {
	Policy      Policy
	Destination Destination
	// Tier is the classification of what would be sent, before redaction.
	Tier int
	// Facts are further inputs of the compiled policy that only one adapter
	// has, such as the gateway's budget state. They never replace what the
	// query states about the destination and the rules about it.
	Facts map[string]interface{}
}

// Input is the input the compiled policy judges the candidate by. Each key is
// part of the policy's contract (rego/gateway_access.rego,
// rego/gateway_egress.rego). A fact under a key that describes the destination
// is dropped: only the query says where a request goes.
func (q Query) Input() map[string]interface{} {
	d := q.Destination
	input := map[string]interface{}{
		"provider":           d.Name,
		"model":              d.Model,
		"data_tier":          q.Tier,
		"destination_region": d.Region,
	}
	if e := q.Policy.Organization.Egress; e != nil {
		input["egress_rules"] = egressRulesInput(e)
		input["egress_default_action"] = e.DefaultAction
	}
	// The use case's egress is a second boundary: the policy denies when
	// either layer denies.
	if e := q.Policy.Agent.Egress; e != nil {
		input["agent_egress_rules"] = egressRulesInput(e)
		input["agent_egress_default_action"] = e.DefaultAction
	}
	setList(input, "agent_allowed_models", q.Policy.Agent.AllowedModels)
	setList(input, "agent_blocked_models", q.Policy.Agent.BlockedModels)
	// The organization's and the entry's lists have keys of their own, so no
	// list of a use case can satisfy them away.
	setList(input, "org_allowed_models", q.Policy.Organization.AllowedModels)
	setList(input, "org_blocked_models", q.Policy.Organization.BlockedModels)
	setList(input, "provider_allowed_models", d.AllowedModels)
	setList(input, "provider_blocked_models", d.BlockedModels)
	// Each layer's tier cap has a key of its own, so the refusal names the
	// layer whose cap was exceeded; the stricter one always refuses.
	if t := q.Policy.Organization.MaxDataTier; t != nil {
		input["org_max_data_tier"] = *t
	}
	if t := q.Policy.Agent.MaxDataTier; t != nil {
		input["agent_max_data_tier"] = *t
	}
	// Retention (#766): what the operator declares for the entry, and each
	// layer's limit under a key of its own. An entry that declares nothing
	// gets no key: the policy takes a missing declaration for unknown, never
	// for zero.
	if r := d.RetentionDays; r != nil {
		input["provider_retention_days"] = *r
	}
	if l := q.Policy.Organization.Egress.retentionLimit(); l != nil {
		input["org_max_provider_retention_days"] = *l
	}
	if l := q.Policy.Agent.Egress.retentionLimit(); l != nil {
		input["agent_max_provider_retention_days"] = *l
	}
	for k, v := range q.Facts {
		if !destinationKeys[k] {
			input[k] = v
		}
	}
	return input
}

// destinationKeys are the input keys that describe the destination and the
// rules about it.
var destinationKeys = map[string]bool{
	"provider": true, "model": true, "data_tier": true, "destination_region": true,
	"egress_rules": true, "egress_default_action": true,
	"agent_egress_rules": true, "agent_egress_default_action": true,
	"agent_allowed_models": true, "agent_blocked_models": true,
	"org_allowed_models": true, "org_blocked_models": true,
	"provider_allowed_models": true, "provider_blocked_models": true,
	"org_max_data_tier": true, "agent_max_data_tier": true,
	"provider_retention_days":         true,
	"org_max_provider_retention_days": true, "agent_max_provider_retention_days": true,
}

func setList(input map[string]interface{}, key string, list []string) {
	if len(list) > 0 {
		input[key] = list
	}
}

func egressRulesInput(e *Egress) []map[string]interface{} {
	rules := make([]map[string]interface{}, 0, len(e.Rules))
	for i := range e.Rules {
		rule := &e.Rules[i]
		m := map[string]interface{}{"tier": rule.Tier}
		if len(rule.AllowedProviders) > 0 {
			m["allowed_providers"] = toInterfaces(rule.AllowedProviders)
		}
		if len(rule.AllowedRegions) > 0 {
			m["allowed_regions"] = toInterfaces(rule.AllowedRegions)
		}
		rules = append(rules, m)
	}
	return rules
}

func toInterfaces(in []string) []interface{} {
	out := make([]interface{}, len(in))
	for i, v := range in {
		out[i] = v
	}
	return out
}

// Engine returns the compiled policy the service judges by, for wiring a
// second service over the same policy. A candidate is judged through the
// stages below, never through the engine directly.
func (s *Service) Engine() Engine { return s.engine }

// Decision is the outcome for one candidate.
type Decision struct {
	Allowed bool
	// Reasons are the refusals as the signed record states them.
	Reasons []string
	// Message is the refusal the caller is told: "code: text", the code a
	// machine code of the error contract. An egress refusal comes before any
	// other, as the gateway has always answered.
	Message string
	// Source names the layer whose provider list refused, "" otherwise.
	Source string
	// Unresolved repeats why the destination could not be named, when that
	// is why the candidate was refused.
	Unresolved string
	// Egress explains the egress rules' part in the outcome; nil when no
	// layer has egress rules or another rule refused first.
	Egress *evidence.EgressDecision
}

// ProviderNotAllowedMessage is what a caller is told when the provider list
// of a layer refuses the destination; it names the layer.
func ProviderNotAllowedMessage(source string) string {
	if source == DenySourceOrgProviderAllowlist {
		return govcode.ProviderNotAllowed + ": Provider not allowed by organization policy"
	}
	return govcode.ProviderNotAllowed + ": Provider not allowed for this agent (agent allowlist)"
}

// ProviderNotAllowedReason is the same refusal as the signed record states it.
func ProviderNotAllowedReason(source string) string {
	return "provider not allowed: " + source
}

// preferredMessage picks the refusal a caller is told from the reasons of the
// compiled policy.
func preferredMessage(reasons []string) string {
	if r := EgressRefusal(reasons); r != "" {
		return r
	}
	if len(reasons) > 0 {
		return reasons[0]
	}
	return ""
}

// The decision has three stages. An adapter runs them in this order for every
// candidate it may send to: the destination a request asks for, a fallback
// candidate, another model the request names. It may do work of its own
// between them (the gateway scans for personal data and holds a budget
// reservation before the second); it judges no destination outside them.
//
//  1. Admit: the entry. Is it known which configured entry the candidate is,
//     and do the provider lists of both layers allow it. No policy is
//     evaluated, so an adapter asks as soon as it knows the destination.
//  2. Judge: the compiled policy over the candidate and the adapter's facts,
//     evaluated once. It holds the model lists and the egress rules.
//  3. Policy.EgressOutcome: what the signed record states the egress rules
//     made of the destination.
//
// Decide runs the three for an adapter with nothing to do in between.

// Admit is the first stage. admitted is false for a destination the
// configuration cannot name once a rule asks which one it is, and for a
// provider a layer's list leaves out; refusal then says which.
func (s *Service) Admit(q Query) (refusal Decision, admitted bool) {
	d := q.Destination
	if d.Unresolved != "" {
		if rule := q.Policy.needsEntry(q.Tier); rule != "" {
			msg := fmt.Sprintf("%s: %s restricts where requests go, and Talon cannot tell which provider entry model %s is sent to: %s", govcode.ProviderNotAllowed, rule, d.Model, d.Unresolved)
			return Decision{Reasons: []string{msg}, Message: msg, Unresolved: d.Unresolved}, false
		}
	}
	if src := q.Policy.ProviderDenySource(d.Name); src != "" {
		return Decision{
			Reasons: []string{ProviderNotAllowedReason(src)},
			Message: ProviderNotAllowedMessage(src),
			Source:  src,
		}, false
	}
	return Decision{}, true
}

// Judge is the second stage: one evaluation of the compiled policy over the
// candidate and the facts of the adapter that asks.
func (s *Service) Judge(ctx context.Context, q Query) (Decision, error) {
	allowed, reasons, err := s.engine.EvaluateGateway(ctx, q.Input())
	if err != nil {
		return Decision{}, fmt.Errorf("model governance: evaluating the destination policy: %w", err)
	}
	dec := Decision{Allowed: allowed, Reasons: reasons}
	if !allowed {
		dec.Message = preferredMessage(reasons)
	}
	return dec, nil
}

// Decide judges one candidate before anything is sent to it: the three
// stages, one after the other.
func (s *Service) Decide(ctx context.Context, q Query) (Decision, error) {
	if refusal, admitted := s.Admit(q); !admitted {
		return refusal, nil
	}
	dec, err := s.Judge(ctx, q)
	if err != nil {
		return Decision{}, err
	}
	dec.Egress = q.Policy.EgressOutcome(q.Destination, q.Tier, dec.Allowed, dec.Reasons)
	return dec, nil
}
