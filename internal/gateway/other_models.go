package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/dativo-io/talon/internal/modelgov"
)

// A request can name models beside its own: the ones the provider may answer
// with instead of it, and the one a tool calls on the way. Any of them may be
// the one that runs, so each is held to what the request's model is held to:
// the model lists and, under a spending cap, a price.

// NamedModel is a model a request names beside its own.
type NamedModel struct {
	Model string
	// Field is where the request names it, as a refusal says it.
	Field string
	// Tool is what the tool that names it goes by; empty for a model that may
	// answer instead.
	Tool string
}

// maxOtherModels bounds the models a request may name beside its own: each
// takes one policy evaluation. The longest list a provider documents has three.
const maxOtherModels = 16

// maxModelName bounds a model name that is not the request's own.
const maxModelName = 200

// otherModels collects the models a request names beside its own, model.
// unlisted says why that list is not complete: the provider chooses a model
// itself, or a field that names one cannot be read.
type otherModels struct {
	model    string
	named    []NamedModel
	unlisted string
}

// take adds the model that value names, unless it is the request's own. It
// reports false when value is no model name.
func (o *otherModels) take(value json.RawMessage, field string) bool {
	var name string
	return json.Unmarshal(value, &name) == nil && o.add(name, field, "")
}

func (o *otherModels) add(name, field, tool string) bool {
	n := NamedModel{Model: strings.TrimSpace(name), Field: field, Tool: tool}
	if n.Model == o.model && n.Model != "" {
		return true
	}
	if n.Model == "" || len(n.Model) > maxModelName {
		return false
	}
	if len(o.named) <= maxOtherModels && !slices.Contains(o.named, n) {
		o.named = append(o.named, n)
	}
	return true
}

func (o *otherModels) incomplete(why string) {
	if o.unlisted == "" {
		o.unlisted = why
	}
}

// readOtherModels reads them from the fields of a request. A field counts each
// time it appears and in any letter case: which one a server goes by is not
// known. The models of tools are read with the tools; see readTools.
func readOtherModels(fields []jsonField, model string) *otherModels {
	o := &otherModels{model: model}
	for _, f := range fields {
		switch {
		case isNull(f.value):
		case strings.EqualFold(f.key, "model"):
			if !o.take(f.value, f.key) {
				o.incomplete(f.key + " cannot be read")
			}
		case strings.EqualFold(f.key, "fallbacks"), strings.EqualFold(f.key, "models"):
			o.readFallbacks(f.key, f.value)
		}
	}
	return o
}

// readFallbacks reads a field that lists what the provider may answer with:
// names, or objects that hold one under "model".
func (o *otherModels) readFallbacks(key string, value json.RawMessage) {
	var entries []json.RawMessage
	if json.Unmarshal(value, &entries) != nil {
		var mode string
		if json.Unmarshal(value, &mode) == nil && mode == "default" {
			o.incomplete(key + ` "default" lets the provider choose the model`)
			return
		}
		o.incomplete(key + " cannot be read")
		return
	}
	for _, e := range entries {
		names := modelFields(e)
		if len(names) == 0 {
			names = []json.RawMessage{e}
		}
		for _, name := range names {
			if !o.take(name, key) {
				o.incomplete(key + " cannot be read")
			}
		}
	}
}

// readTool reads the model that a tool calls; label is what the tool goes by.
func (o *otherModels) readTool(label string, tool map[string]interface{}) {
	for _, key := range sortedKeys(tool) {
		if !strings.EqualFold(key, "model") || tool[key] == nil {
			continue
		}
		name, _ := tool[key].(string)
		if !o.add(name, "tool "+label, label) {
			o.incomplete("the model of tool " + label + " cannot be read")
		}
	}
}

// modelFields returns what an object holds under "model".
func modelFields(obj json.RawMessage) (values []json.RawMessage) {
	for _, f := range jsonFields(obj) {
		if strings.EqualFold(f.key, "model") && !isNull(f.value) {
			values = append(values, f.value)
		}
	}
	return values
}

// jsonField is one member of a JSON object.
type jsonField struct {
	key   string
	value json.RawMessage
}

// jsonFields lists the members of an object in order. Unlike a map it keeps
// every occurrence of a repeated key. A value that is no object has none.
func jsonFields(obj []byte) (fields []jsonField) {
	dec := json.NewDecoder(bytes.NewReader(obj))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return fields
		}
		var f jsonField
		f.key, _ = key.(string)
		if dec.Decode(&f.value) != nil {
			return fields
		}
		fields = append(fields, f)
	}
	return fields
}

func isNull(value json.RawMessage) bool { return bytes.Equal(value, []byte("null")) }

// forwardedModels is the subset of others that is sent on: a tool that
// governance takes out of the request takes its model with it. names are the
// tools the request still has when eff is applied.
func forwardedModels(others []NamedModel, names []string, eff *EffectivePolicy) []NamedModel {
	if len(others) == 0 || len(names) == 0 || !hasToolGovernance(eff) {
		return others
	}
	tr := evaluateToolPolicyFor(names, eff)
	if len(tr.Removed) == 0 {
		return others
	}
	kept := makeSet(tr.Kept)
	return slices.DeleteFunc(slices.Clone(others), func(o NamedModel) bool { return o.Tool != "" && !kept[o.Tool] })
}

// unpricedModel is a model of a request that has no price.
type unpricedModel struct {
	Model string
	// RuledOut says that a model list refuses it. The policy says so, and a
	// price is demanded only if the policy lets the model pass.
	RuledOut bool
}

// requestEstimate is the admission estimate of a request that may run on more
// than one model: that of the dearest. Its price is known when each of them
// has one. unpriced is the first without a price that the model lists let
// pass, or else the first without a price that a list rules out: that one is
// left to the policy, which says so, and needs a price only if the policy lets
// it pass. The request's own model comes first, and without a price the others
// are not looked at. The model of an OpenAI-format tool is billed as a tool
// call, which Talon does not price.
func (g *Gateway) requestEstimate(provider, model string, others []NamedModel, eff *EffectivePolicy) (estimate CostResult, unpriced *unpricedModel) {
	estimate = g.admissionEstimate(provider, model)
	if !estimate.PricingKnown {
		return estimate, &unpricedModel{Model: model, RuledOut: !eff.PermitsModel(model)}
	}
	toolsPriced := g.config.providerAPIFamily(provider) == "anthropic"
	for _, o := range others {
		if o.Tool != "" && !toolsPriced {
			continue
		}
		e, permitted := g.admissionEstimate(provider, o.Model), eff.PermitsModel(o.Model)
		switch {
		case !e.PricingKnown && permitted:
			estimate.PricingKnown = false
			return estimate, &unpricedModel{Model: o.Model}
		case !e.PricingKnown && unpriced == nil:
			unpriced = &unpricedModel{Model: o.Model, RuledOut: true}
		case permitted && e.Amount > estimate.Amount:
			estimate = e
		}
	}
	return estimate, unpriced
}

// refuseOtherModels judges each other model of a request through the stage
// the request's own model was allowed by, with the query it was allowed on:
// only the model and where it is processed differ, so a rule binds a fallback
// exactly as it binds the model itself. It returns why the request is refused,
// nil when it is not. What the provider chooses itself is judged as a request
// without a model, which the policy refuses as soon as a model list applies.
func (g *Gateway) refuseOtherModels(ctx context.Context, allowed modelgov.Query, others []NamedModel, unlisted string) (reasons []string, err error) {
	if len(others) > maxOtherModels {
		return []string{fmt.Sprintf("model_not_allowed: the request names more than %d models", maxOtherModels)}, nil
	}
	provider := allowed.Destination.Name
	evaluate := func(model string) (bool, []string, error) {
		if reason, _ := g.sovereigntyRefusal(provider, model); reason != "" {
			return false, []string{reason}, nil
		}
		other := allowed
		other.Destination.Model, other.Destination.Region = model, g.providerRegion(provider, model)
		judged, judgeErr := g.models.Judge(ctx, other)
		return judged.Allowed, judged.Reasons, judgeErr
	}
	for _, o := range others {
		allowed, why, evalErr := evaluate(o.Model)
		if evalErr != nil {
			return nil, evalErr
		}
		if allowed {
			continue
		}
		for _, w := range why {
			reasons = append(reasons, fmt.Sprintf("%s (named in %s)", w, o.Field))
		}
	}
	if unlisted != "" {
		allowed, _, evalErr := evaluate("")
		if evalErr != nil {
			return nil, evalErr
		}
		if !allowed {
			reasons = append(reasons, "model_not_allowed: "+unlisted+", but a list of allowed or blocked models applies: name each model in the request")
		}
	}
	return reasons, nil
}
