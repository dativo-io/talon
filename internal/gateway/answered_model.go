package gateway

import (
	"regexp"

	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/pricing"
)

// answerFacts is what a response says beside the counts of its answer: which
// model gave it, and the attempts those counts leave out.
type answerFacts struct {
	// model is the model the response names, "" when it names none that can
	// be recorded.
	model string
	// openedBy is the model a stream started with. When another one took
	// over partway, the input counts of the start are still the first one's.
	openedBy string
	// fallbackRan: the provider reports that another model than the
	// requested one answered (a fallback block or a fallback_message entry).
	fallbackRan bool
	// extra are the attempts the provider lists beside the answer, each
	// billed at its own model's price: a model that declined, an advisor, a
	// compaction.
	extra []attemptUsage
	// turns are the counts of each time the answering model ran, when the
	// provider lists more than one: a server tool or an advisor sends the
	// grown conversation again. The counts of the answer are their sum.
	turns []Usage
}

// attemptUsage is one attempt a response reports; Model is "" when the entry
// names none.
type attemptUsage struct {
	Model string
	Usage Usage
}

// recordableModel bounds a model name a provider reports: it becomes part of
// the signed record, of logs and of metric labels.
var recordableModel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}$`)

func (a *answerFacts) name(v interface{}) {
	if s, _ := v.(string); s != a.model && recordableModel.MatchString(s) {
		a.model = s
	}
}

// readAnswer reads the facts of a whole response, or of one event of a stream.
func (u *TokenUsage) readAnswer(m map[string]interface{}) {
	a := &u.answer
	usage, _ := m["usage"].(map[string]interface{})
	switch typ, _ := m["type"].(string); typ {
	case "message_start":
		msg, _ := m["message"].(map[string]interface{})
		a.name(msg["model"])
		a.openedBy = a.model
	case "content_block_start":
		a.readFallback(m["content_block"])
	case "message_delta":
		a.readFallbackMessage(usage)
		u.splitIterations(usage)
	case "message": // Anthropic, one body: its model is the one that answered
		content, _ := m["content"].([]interface{})
		for _, block := range content {
			a.readFallback(block)
		}
		a.readFallbackMessage(usage)
		a.name(m["model"])
		u.splitIterations(usage)
	case "response.completed", "response.incomplete":
		resp, _ := m["response"].(map[string]interface{})
		a.name(resp["model"])
	default: // OpenAI format: one body, or one chunk of a stream
		a.name(m["model"])
	}
}

// readFallback reads the content block that marks where one model handed over
// to another.
func (a *answerFacts) readFallback(block interface{}) {
	b, _ := block.(map[string]interface{})
	if typ, _ := b["type"].(string); typ != "fallback" {
		return
	}
	to, _ := b["to"].(map[string]interface{})
	a.name(to["model"])
	a.fallbackRan = true
}

// readFallbackMessage reads the usage entry of a fallback that answered. It is
// the only sign of one when the provider went straight to the fallback model
// of an earlier turn.
func (a *answerFacts) readFallbackMessage(usage map[string]interface{}) {
	entries, _ := usage["iterations"].([]interface{})
	for _, e := range entries {
		entry, _ := e.(map[string]interface{})
		if typ, _ := entry["type"].(string); typ == "fallback_message" {
			a.name(entry["model"])
			a.fallbackRan = true
		}
	}
}

// splitIterations reads Anthropic's usage.iterations: every attempt of the
// request with its own counts. The counts of the usage object are those of the
// attempt that answered, so the other entries become extra attempts.
func (u *TokenUsage) splitIterations(usage map[string]interface{}) {
	entries, _ := usage["iterations"].([]interface{})
	if len(entries) == 0 || u.Invalid {
		return
	}
	var answer *TokenUsage
	var extra []attemptUsage
	var turns []Usage
	for _, e := range entries {
		entry, _ := e.(map[string]interface{})
		part := &TokenUsage{}
		applyAnthropicUsage(entry, part)
		model, _ := entry["model"].(string)
		switch beside := u.answer.leavesOut(entry["type"], model); {
		case part.Invalid:
			u.invalidate()
			return
		case beside && part.reported():
			if !recordableModel.MatchString(model) {
				model = ""
			}
			extra = append(extra, attemptUsage{Model: model, Usage: part.usage()})
		case beside:
		case answer == nil:
			answer, turns = part, append(turns, part.usage())
		default:
			turns = append(turns, part.usage())
			answer.add(part)
		}
	}
	u.answer.extra, u.answer.turns = extra, turns
	if answer != nil && u.takesRunsFor(answer, usage) {
		answer.answer, answer.OpenAICacheWrites = u.answer, u.OpenAICacheWrites
		*u = *answer
		if !u.inRange() {
			u.invalidate()
		}
	}
}

// takesRunsFor says whether the runs an answer lists, added up as sum, tell
// more about it than the counts read so far.
func (u *TokenUsage) takesRunsFor(sum *TokenUsage, usage map[string]interface{}) bool {
	streamed := u.answer.openedBy != ""
	switch {
	case streamed && !sameModel(u.answer.openedBy, u.answer.model):
		// The stream started with a model that declined partway: the input
		// counts of its start are that model's, which has an entry of its own.
		return true
	case streamed && usage["input_tokens"] == nil:
		// The input counts are still those of the first run.
		return sum.Output == u.Output
	default:
		// The same counts, and only the runs say in which class was written.
		return u.WriteClassUnknown && !sum.WriteClassUnknown &&
			sum.Input == u.Input && sum.Output == u.Output && sum.CacheRead == u.CacheRead && sum.CacheWrite == u.CacheWrite
	}
}

// leavesOut says whether the counts of the answer leave out an iteration of
// this type and model.
func (a *answerFacts) leavesOut(typ interface{}, model string) bool {
	if typ == "compaction" || typ == "advisor_message" {
		return true
	}
	return model != "" && a.model != "" && !sameModel(model, a.model)
}

// inRange says that each count, here a sum, may still be priced.
func (u *TokenUsage) inRange() bool {
	return pricing.ValidTokenCount(u.Input) && pricing.ValidTokenCount(u.Output) && pricing.ValidTokenCount(u.CacheRead) && pricing.ValidTokenCount(u.CacheWrite)
}

// add sums the counts of a further iteration of the same attempt.
func (u *TokenUsage) add(o *TokenUsage) {
	u.Input += o.Input
	u.Output += o.Output
	u.CacheRead += o.CacheRead
	u.CacheWrite += o.CacheWrite
	u.CacheWriteExtended += o.CacheWriteExtended
	u.WriteClassUnknown = u.WriteClassUnknown || o.WriteClassUnknown
	u.CacheReported = u.CacheReported && o.CacheReported
	u.CacheIncomplete = u.CacheIncomplete || o.CacheIncomplete
}

// modelSnapshot is the end of a name under which a provider serves one
// snapshot of a model: gpt-4o answers as gpt-4o-2024-08-06.
var modelSnapshot = regexp.MustCompile(`-(?:20\d{2}-?\d{2}-?\d{2}|\d{4}|latest|v\d+(?::\d+)?)$`)

// sameModel reports whether one name is the other, or a snapshot of it.
func sameModel(a, b string) bool {
	return a == b || modelSnapshot.ReplaceAllString(a, "") == b || modelSnapshot.ReplaceAllString(b, "") == a
}

// answeredModel is the model that gave an answer: sent, unless the provider
// reports that a fallback ran, or answers a request that allowed other models
// under another name than sent. For any other request a different name says
// nothing: an alias or a deployment is answered under the name of the model
// behind it.
func answeredModel(sent string, others []NamedModel, unlisted string, u *TokenUsage) string {
	named := u.answer.model
	if named == "" || sent == "" || sameModel(sent, named) {
		return sent
	}
	allowed := u.answer.fallbackRan || unlisted != ""
	for _, o := range others {
		if o.Tool != "" {
			continue // a tool's model never gives the answer
		}
		if sameModel(o.Model, named) {
			return o.Model
		}
		allowed = true
	}
	if !allowed {
		return sent
	}
	return named
}

// promptTurns returns the parts of the answer that each had a prompt of its
// own. Counts that do not add up to the answer's say nothing about it, and the
// answer is then one part.
func (u *TokenUsage) promptTurns() []Usage {
	whole := u.usage()
	var sum Usage
	for _, t := range u.answer.turns {
		sum.Input += t.Input
		sum.CacheRead += t.CacheRead
		sum.CacheWrite += t.CacheWrite
		sum.CacheWriteExtended += t.CacheWriteExtended
		sum.Output += t.Output
		sum.WriteClassUnknown = sum.WriteClassUnknown || t.WriteClassUnknown
	}
	if len(u.answer.turns) < 2 || sum != whole {
		return []Usage{whole}
	}
	return u.answer.turns
}

// plus adds the cost of another part of the same response. One set of rates
// is still that of the sum only when both parts had it.
func (c CostResult) plus(o CostResult) CostResult {
	c.Amount += o.Amount
	if c.Rates == nil || o.Rates == nil || !c.Rates.Equal(*o.Rates) {
		c.Rates = nil
	}
	switch {
	case !c.PricingKnown:
	case !o.PricingKnown:
		c.PricingKnown, c.PricingBasis = false, o.PricingBasis
	default:
		c.PricingBasis = pricedBasis(
			economics.CacheAtInputRate(c.PricingBasis) || economics.CacheAtInputRate(o.PricingBasis),
			economics.CacheWriteEstimated(c.PricingBasis) || economics.CacheWriteEstimated(o.PricingBasis))
	}
	return c
}

// usageCost prices what a response reports: the answer at the price of the
// model that gave it, and every attempt beside it at its own model's. price
// looks one part up. A model without a price, which only a provider that chose
// it itself can bring in, is priced as the one that was sent, and the result
// says that the amount is an estimate.
func usageCost(sent, answered string, u *TokenUsage, price func(model string, usage Usage) CostResult) CostResult {
	priceOf := func(model string, usage Usage) CostResult {
		c := price(model, usage)
		if !c.PricingKnown && model != sent {
			if s := price(sent, usage); s.PricingKnown {
				c.Amount = s.Amount
			}
		}
		return c
	}
	total := priceOf(answered, u.usage())
	// A provider that prices by prompt length prices each prompt by its own.
	if turns := u.promptTurns(); len(turns) > 1 && total.Listed != nil && len(total.Listed.PromptTiers) > 0 {
		total = priceOf(answered, turns[0])
		for _, turn := range turns[1:] {
			total = total.plus(priceOf(answered, turn))
		}
	}
	for _, e := range u.answer.extra {
		model := e.Model
		if model == "" {
			model = sent // a compaction runs on the request's own model
		}
		total = total.plus(priceOf(model, e.Usage))
		total.Rates = nil // no one set of rates gives the sum
	}
	return total
}
