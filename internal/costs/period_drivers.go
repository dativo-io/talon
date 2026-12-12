package costs

import (
	"github.com/dativo-io/talon/internal/economics"
	"github.com/dativo-io/talon/internal/evidence"
	"github.com/dativo-io/talon/internal/pricing"
)

// Drivers splits the change in recorded spend between the previous and the
// current period into measured contributions that add up to it (D77). They
// are arithmetic over recorded requests, models, token counts and applied
// rates: an account of where the difference sits, not of why it happened,
// and none of them is a saving.
//
// With N admitted model requests, n(m) of them on model m and c(m) the
// recorded request cost per request of model m, previous period marked 0:
//
//	request_volume      (N − N0) × average cost per request of period 0
//	model_mix           Σ n(m) × c0(m) − N × that average
//	within a model      Σ n(m) × (c(m) − c0(m)), which is, per model,
//	  recorded_prices     the period's tokens at their recorded rates minus
//	                      the same tokens at the model's rates of period 0
//	  tokens_per_request  tokens per request against period 0, at its rates
//	  not separated       the rest, and all of it for a model without
//	                      recorded rates on both sides
//	other_activity      cost on tool, action and other records
//	not_explained       request cost on a model with no admitted request in
//	                    its period (an attempt on another model, a
//	                    settlement of an earlier request)
//
// A model new in the current period has no cost of its own to compare with:
// its requests enter model_mix at their own cost per request.
type Drivers struct {
	Currency string `json:"currency,omitempty"`
	// Total is the current period's recorded spend minus the previous one's.
	Total         *float64 `json:"total,omitempty"`
	RequestVolume *float64 `json:"request_volume,omitempty"`
	ModelMix      *float64 `json:"model_mix,omitempty"`
	// RecordedPrices and TokensPerRequest are absent when no model had its
	// applied rates recorded on both sides: a rate effect that cannot be
	// identified is never counted as a change in usage.
	RecordedPrices          *float64 `json:"recorded_prices,omitempty"`
	TokensPerRequest        *float64 `json:"tokens_per_request,omitempty"`
	WithinModelNotSeparated *float64 `json:"within_model_not_separated,omitempty"`
	OtherActivity           *float64 `json:"other_activity,omitempty"`
	NotExplained            *float64 `json:"not_explained,omitempty"`
	// ModelsSeparated and ModelsNotSeparated count the models with requests
	// in both periods by whether their change was split into prices and
	// tokens per request.
	ModelsSeparated    int `json:"models_separated"`
	ModelsNotSeparated int `json:"models_not_separated"`
	// Unavailable says why there is no decomposition. The amounts of both
	// periods are in the report either way.
	Unavailable []economics.Unavailable `json:"unavailable,omitempty"`
}

// requestClass says what a group is to the request figures: whether its
// cost is request cost, and how many requests it admitted or refused. A
// settlement record carries the cost of a request its decision record
// already counted; a provider attempt is part of a request, not one.
func requestClass(g *evidence.ReceiptGroup, kind economics.RecordKind) (requestCost bool, admitted, refused int) {
	switch kind {
	case economics.KindModelRequest:
		switch {
		case g.InvocationType == evidence.InvocationTypeSettlement:
		case g.Allowed:
			admitted = g.Records
		default:
			refused = g.Records
		}
		return true, admitted, refused
	case economics.KindProviderAttempt:
		return true, 0, 0
	}
	return false, 0, 0
}

// modelSide is one model's request cohort in one period.
type modelSide struct {
	requests int
	cost     float64
	tokens   TokenCounts
	// rated holds the groups that consumed or cost something, to reprice;
	// unrated is set when one of them has no recorded rates.
	rated   []*evidence.EconomicsGroup
	unrated bool
}

func modelSides(groups []evidence.EconomicsGroup) (sides map[[2]string]*modelSide, requests int) {
	sides = map[[2]string]*modelSide{}
	for i := range groups {
		g := &groups[i]
		inCohort, admitted, _ := requestClass(&g.ReceiptGroup, g.Facts().Kind)
		if !inCohort {
			continue
		}
		key := [2]string{g.Provider, g.Model}
		s := sides[key]
		if s == nil {
			s = &modelSide{}
			sides[key] = s
		}
		s.requests += admitted
		requests += admitted
		s.cost += g.Cost
		s.tokens.Input += g.Input
		s.tokens.Output += g.Output
		s.tokens.CacheRead += g.CacheRead
		s.tokens.CacheWrite += g.CacheWrite
		s.tokens.CacheWriteExtended += g.CacheWriteExtended
		if g.Cost != 0 || g.HasUsage {
			s.rated = append(s.rated, g)
			// A cache-write amount that is an estimate is not its tokens at
			// the recorded rates, so it cannot be separated either (#584).
			s.unrated = s.unrated || g.Rates == economics.RatesNotRecorded || g.PricingBasis == economics.BasisCacheWriteEstimate
		}
	}
	return sides, requests
}

// atRates is tokens at recorded rates, with the calculation that priced them.
func atRates(rates evidence.PricingRates, t tokenMix) float64 {
	// The calculation takes whole tokens; a scaled baseline is not whole, so
	// it is priced per million here and the rates applied to one million.
	m := pricing.ModelPricing{InputPer1M: rates.InputPer1M, OutputPer1M: rates.OutputPer1M, CacheReadPer1M: rates.CacheReadPer1M, CacheWritePer1M: rates.CacheWritePer1M, CacheWriteExtendedPer1M: rates.CacheWriteExtendedPer1M}
	const million = 1_000_000
	unit := func(tokens pricing.Tokens) float64 {
		cost, _, _ := m.Price(tokens)
		return cost
	}
	return t.input/million*unit(pricing.Tokens{Input: million}) + t.cacheRead/million*unit(pricing.Tokens{CacheRead: million}) +
		(t.cacheWrite-t.cacheWriteExtended)/million*unit(pricing.Tokens{CacheWrite: million}) +
		t.cacheWriteExtended/million*unit(pricing.Tokens{CacheWrite: million, CacheWriteExtended: million}) +
		t.output/million*unit(pricing.Tokens{Output: million})
}

// tokenMix is a token breakdown that need not be whole (a scaled baseline).
type tokenMix struct{ input, cacheRead, cacheWrite, cacheWriteExtended, output float64 }

func mixOf(input, cacheRead, cacheWrite, cacheWriteExtended, output int64) tokenMix {
	return tokenMix{float64(input), float64(cacheRead), float64(cacheWrite), float64(cacheWriteExtended), float64(output)}
}

func (t tokenMix) scaled(by float64) tokenMix {
	return tokenMix{t.input * by, t.cacheRead * by, t.cacheWrite * by, t.cacheWriteExtended * by, t.output * by}
}

// baselineRates is the one set of rates recorded on a side's records.
func (s *modelSide) baselineRates() (evidence.PricingRates, bool) {
	if s.unrated || len(s.rated) == 0 {
		return evidence.PricingRates{}, false
	}
	rates := s.rated[0].AppliedRates
	for _, g := range s.rated[1:] {
		if g.AppliedRates != rates {
			return evidence.PricingRates{}, false
		}
	}
	return rates, true
}

// separate splits one model's within-model change into recorded prices and
// tokens per request. ok is false when rates are missing on a side or the
// previous period has more than one set of them.
func separate(cur, prev *modelSide) (prices, usage float64, ok bool) {
	base, ok := prev.baselineRates()
	if !ok || cur.unrated {
		return 0, 0, false
	}
	for _, g := range cur.rated {
		mix := mixOf(g.Input, g.CacheRead, g.CacheWrite, g.CacheWriteExtended, g.Output)
		prices += atRates(g.AppliedRates, mix) - atRates(base, mix)
	}
	scale := float64(cur.requests) / float64(prev.requests)
	c, p := cur.tokens, prev.tokens
	usage = atRates(base, mixOf(c.Input, c.CacheRead, c.CacheWrite, c.CacheWriteExtended, c.Output)) -
		atRates(base, mixOf(p.Input, p.CacheRead, p.CacheWrite, p.CacheWriteExtended, p.Output).scaled(scale))
	return prices, usage, true
}

// driversUnavailable says why the change of the two cohorts cannot be
// decomposed: no comparable amounts, settlement across an end of either
// period (every contribution is built on cost per request), more than one
// currency, or no request in the previous period to compare with.
func (b *periodBuilder) driversUnavailable(cur, prev *cohort) (why []economics.Unavailable, currency string) {
	add := func(u economics.Unavailable) {
		for _, have := range why {
			if have == u {
				return
			}
		}
		why = append(why, u)
	}
	for _, r := range b.blockers(cur, prev) {
		switch r {
		case economics.ReasonUnpricedUsage:
			add(economics.UnavailableUnpricedUsage)
		case economics.ReasonPendingSettlement: // named below, with carried-in settlement
		default:
			add(economics.UnavailableNotComparable)
		}
	}
	if b.crossed[0] || b.crossed[1] {
		add(economics.UnavailableSettlementCrosses)
	}
	currency, _, curOK := cur.spend.single(b.rep.Currency)
	prevCurrency, _, prevOK := prev.spend.single(currency)
	if !curOK || !prevOK || currency != prevCurrency {
		add(economics.UnavailableNoSingleCurrency)
	}
	if prev.modelRequests == 0 {
		add(economics.UnavailableNoBaselineRequests)
	}
	return why, currency
}

func (b *periodBuilder) drivers(cur, prev *cohort) Drivers {
	why, currency := b.driversUnavailable(cur, prev)
	if len(why) > 0 {
		return Drivers{Unavailable: why}
	}
	curTotal, prevTotal := cur.spend.amounts[currency], prev.spend.amounts[currency]

	curSides, n1 := modelSides(b.cur)
	prevSides, n0 := modelSides(b.prev)
	var attributable0, orphan0, orphan1 float64
	for _, s := range prevSides {
		if s.requests > 0 {
			attributable0 += s.cost
		} else {
			orphan0 += s.cost
		}
	}
	average0 := attributable0 / float64(n0)

	out := Drivers{Currency: currency, Total: ptr(curTotal - prevTotal)}
	var atReference, prices, usage, notSeparated float64
	for key, s := range curSides {
		if s.requests == 0 {
			orphan1 += s.cost
			continue
		}
		p := prevSides[key]
		if p == nil || p.requests == 0 {
			atReference += s.cost // a new model: its own cost per request
			continue
		}
		atReference += float64(s.requests) * p.cost / float64(p.requests)
		change := s.cost - float64(s.requests)*p.cost/float64(p.requests)
		if dp, du, ok := separate(s, p); ok {
			out.ModelsSeparated++
			prices += dp
			usage += du
			notSeparated += change - dp - du
		} else {
			out.ModelsNotSeparated++
			notSeparated += change
		}
	}
	out.RequestVolume = ptr(float64(n1-n0) * average0)
	out.ModelMix = ptr(atReference - float64(n1)*average0)
	if out.ModelsSeparated > 0 {
		out.RecordedPrices, out.TokensPerRequest = ptr(prices), ptr(usage)
	}
	out.WithinModelNotSeparated = ptr(notSeparated)
	_, other1, _ := cur.otherCost.single(currency)
	_, other0, _ := prev.otherCost.single(currency)
	out.OtherActivity = ptr(other1 - other0)
	out.NotExplained = ptr(orphan1 - orphan0)
	return out
}
