import { describe, expect, it } from "vitest";
import type { BreakdownRow, PeriodReport } from "../api/types";
import { amountText, axisTop, cacheCoverageLeftOut, cacheCoverageQualified, cacheCoverageQualifiers, cacheCoverageText, changeView, currencyOf, dimensionOf, driverLines, peopleView, presetOf, ratioText, reasonText, recordedCurrencies, rowName, shownCurrency, sortOf, sortRows, trendDrawing, trendValue, warningLines, windowsText } from "./economics";
import { integer, money } from "./format";

const usd = (n: number) => money(n, "USD");

// report builds the part of a period report these helpers read.
function report(over: Partial<PeriodReport> = {}, receipt: Partial<PeriodReport["current"]["receipt"]> = {}): PeriodReport {
  const base = {
    currency: "USD",
    current: {
      receipt: { currency: "USD", amounts: { USD: 24.85 }, records: 8, completeness: [], ...receipt },
      settlement: { pending: 0, carried_in: 0, carried_in_amount: { amounts: {} } },
    },
    drivers: { models_separated: 0, models_not_separated: 0 },
    budget_denials: { total: 0 },
  };
  return { ...base, ...over } as unknown as PeriodReport;
}

describe("period and dimension parameters", () => {
  it("fall back to the default for anything the API would refuse", () => {
    expect(presetOf(null)).toBe("7d");
    expect(presetOf("quarter")).toBe("7d");
    expect(presetOf("month")).toBe("month");
    expect(dimensionOf("leaderboard")).toBe("application");
    expect(dimensionOf("consumer_team")).toBe("consumer_team");
  });
});

describe("amountText", () => {
  it("lists each recorded currency in its own unit and never adds them", () => {
    expect(amountText({ amounts: { USD: 24.85, EUR: 7 } })).toBe("€7.00 · $24.85");
  });
  it("shows an amount without a recorded currency without a symbol", () => {
    const text = amountText({ amounts: {}, unknown_currency: { records: 1, amount: 0.75 } });
    expect(text).toContain("0.75");
    expect(text).toContain("(no currency)");
    expect(text).not.toContain("$");
  });
  it("keeps a tiny positive amount visible", () => {
    expect(amountText({ amounts: { USD: 0.00003225 } })).not.toBe("$0.00");
  });
  it("says so when nothing was recorded", () => {
    expect(amountText({ amounts: {} })).toBe("none recorded");
  });
});

describe("changeView", () => {
  it("shows the absolute and the relative change with their sign", () => {
    expect(changeView({ absolute: 18.35, relative: 2.823 }, usd)).toEqual({ text: "+$18.35 (+282%)", direction: "up" });
    expect(changeView({ absolute: -3, relative: -1 }, usd)).toEqual({ text: "−$3.00 (−100%)", direction: "down" });
    expect(changeView({ absolute: 2, relative: 0.0667 }, integer).text).toBe("+2 (+6.7%)");
  });
  it("gives no percentage over a zero baseline and says why", () => {
    const v = changeView({ absolute: 10, reasons: ["zero_baseline"] }, usd);
    expect(v.text).toBe("+$10.00, no prior activity");
    expect(v.text).not.toContain("%");
  });
  it("does not compare when the report did not", () => {
    expect(changeView({ reasons: ["unequal_period_length"] }, usd)).toEqual({ text: "Not compared: previous month is shorter", direction: "none" });
    expect(changeView({ reasons: ["zero_baseline"] }, usd).text).toBe("No prior activity");
    expect(changeView({ reasons: ["unpriced_usage", "pending_settlement"] }, usd).text).toBe("Not compared: unpriced usage; settlement pending");
    expect(changeView({ reasons: ["settlement_crosses_period"] }, usd).text).toBe("Not compared: settlement crosses the period");
    expect(changeView({ reasons: ["consumer_unidentified"] }, integer).text).toBe("Not compared: consumers not identified");
    expect(changeView(undefined, usd).direction).toBe("none");
  });
  it("reads an unchanged figure as no change, not as +0", () => {
    expect(changeView({ absolute: 0, reasons: ["zero_baseline"] }, integer)).toEqual({ text: "no change", direction: "flat" });
  });
});

describe("ratioText", () => {
  it("never shows an absent ratio as a number", () => {
    expect(ratioText({ unavailable: ["zero_denominator"] }, usd)).toEqual({ text: "No requests", available: false });
    expect(ratioText({ unavailable: ["no_single_currency", "unpriced_usage"] }, usd).text).toBe("More than one currency; unpriced usage");
    expect(ratioText({ unavailable: ["settlement_crosses_period"] }, usd)).toEqual({ text: "Settlement crosses the period", available: false });
    expect(ratioText({ unavailable: ["non_positive_amount"] }, usd).text).toBe("Adjusted below zero");
    expect(ratioText({ value: 4.92, currency: "USD" }, usd)).toEqual({ text: "$4.92", available: true });
  });
  it("keeps an unknown code readable", () => {
    expect(reasonText(["some_new_code"])).toBe("some new code");
  });
});

describe("rowName", () => {
  const row = (over: Partial<BreakdownRow>) => ({ key: "", ...over }) as BreakdownRow;
  it("keeps unknown consumption apart from a recorded absence", () => {
    expect(rowName(row({ unknown_consumer: true }), "consumer_department")).toBe("Unknown consumer");
    expect(rowName(row({}), "consumer_department")).toBe("No department");
    expect(rowName(row({}), "application_team")).toBe("No team");
    expect(rowName(row({ key: "support" }), "application")).toBe("support");
  });
});

describe("trendValue", () => {
  const bucket = { start: "2026-03-11T00:00:00Z", amounts: { USD: 10, EUR: 7 }, model_requests: 2, tokens: { input: 3, output: 1, cache_read: 2, cache_write: 0 }, active_humans: 2, active_services: 1 };
  it("reads spend in the report's currency only", () => {
    expect(trendValue(bucket, "spend", "USD")).toBe(10);
    expect(trendValue(bucket, "spend", "GBP")).toBe(0);
  });
  it("reads requests, tokens and people from the bucket", () => {
    expect(trendValue(bucket, "requests", "USD")).toBe(2);
    expect(trendValue(bucket, "tokens", "USD")).toBe(6);
    expect(trendValue(bucket, "people", "USD")).toBe(2);
  });
  it("has no count of people where the bucket's requests identify no consumer", () => {
    const shared = { ...bucket, active_humans: 0, active_services: 0, consumers_unidentified: true };
    expect(trendValue(shared, "people", "USD")).toBeUndefined();
    expect(trendValue(shared, "requests", "USD")).toBe(2);
    expect(trendValue({ ...bucket, active_humans: 0 }, "people", "USD")).toBe(0);
  });
});

// Closure review: the report keeps an adjustment below zero in its bucket;
// bars from zero cannot show it, and "no spend recorded" would be false.
describe("trendDrawing", () => {
  it("leaves a series with an amount below zero to the table", () => {
    expect(trendDrawing([10, -6, 4])).toBe("signed");
    expect(trendDrawing([0, -6, 0, undefined])).toBe("signed");
  });
  it("an entirely negative period is not an empty one", () => {
    expect(trendDrawing([-6, -0.5])).toBe("signed");
    expect(trendDrawing([-6, -0.5])).not.toBe("empty");
  });
  it("draws what is at or above zero, and has nothing to draw of zeros or unmeasured buckets", () => {
    expect(trendDrawing([0, 2, undefined])).toBe("bars");
    expect(trendDrawing([0, 0])).toBe("empty");
    expect(trendDrawing([undefined, undefined])).toBe("empty");
    expect(trendDrawing([])).toBe("empty");
  });
});

describe("cacheCoverageText", () => {
  const none = { records_with_usage: 10, records_included: 10, records_rates_not_recorded: 0, records_cache_write_estimated: 0, records_settlement_adjustment: 0, records_cache_count_unknown: 0, records_cache_at_input_rate: 0, records_prompt_tier_estimated: 0 };
  it("states the calls behind the figures, also when all are included", () => {
    expect(cacheCoverageText(none)).toBe("10 of 10 calls with usage in input cost");
    expect(cacheCoverageQualified(none)).toBe(false);
    expect(cacheCoverageQualified({ ...none, records_included: 9, records_rates_not_recorded: 1 })).toBe(true);
    expect(cacheCoverageQualified({ ...none, records_prompt_tier_estimated: 1 })).toBe(true);
  });
  it("does not let one call of ten read like ten of ten", () => {
    expect(cacheCoverageText({ ...none, records_included: 1, records_rates_not_recorded: 6, records_cache_write_estimated: 3 })).toBe(
      "1 of 10 calls with usage in input cost; 6 left out, no recorded rates; 3 left out, cache-write amount estimated",
    );
  });
  it("names a settlement adjustment as left out", () => {
    const late = { ...none, records_with_usage: 1, records_included: 0, records_settlement_adjustment: 1 };
    expect(cacheCoverageText(late)).toBe("0 of 1 calls with usage in input cost; 1 left out, settlement adjustment of an earlier estimate");
    expect(cacheCoverageQualified(late)).toBe(true);
    expect(cacheCoverageLeftOut(late)).toEqual(["1 settlement adjustments of an earlier estimate"]);
  });
  it("lists left-out and qualifying calls apart, the unpriced as a part of those without rates", () => {
    const c = { ...none, records_included: 4, records_rates_not_recorded: 6, records_cache_count_unknown: 2, records_cache_at_input_rate: 1 };
    expect(cacheCoverageLeftOut(c, 1)).toEqual(["6 without recorded rates, of which 1 unpriced"]);
    expect(cacheCoverageLeftOut(c)).toEqual(["6 without recorded rates"]);
    expect(cacheCoverageQualifiers(c)).toEqual(["2 without a complete cache count", "1 with cache tokens at the input rate"]);
    expect(cacheCoverageLeftOut(none)).toEqual([]);
    expect(cacheCoverageQualifiers(none)).toEqual([]);
  });
  it("names what qualifies the included calls", () => {
    expect(cacheCoverageText({ ...none, records_cache_count_unknown: 2, records_cache_at_input_rate: 1, records_prompt_tier_estimated: 4 })).toBe(
      "10 of 10 calls with usage in input cost; 2 without a complete cache count; 1 with cache tokens priced at the input rate; 4 at highest-tier rates, an upper estimate",
    );
  });
});

describe("warningLines", () => {
  it("is empty when nothing qualifies the figures", () => {
    expect(warningLines(report())).toEqual([]);
  });
  it("names each condition once, with the evidence for a budget denial", () => {
    const r = report(
      {
        budget_denials: { total: 2, newest_evidence_id: "ev_1" },
        budgets: { day_start: "", month_start: "", daily: { used_eur: 0.5, limit_eur: 2, percent: 25, source: "x", status: "OK" }, monthly: { used_eur: 81.35, limit_eur: 100, percent: 81.35, source: "x", status: "WARNING" } },
      } as Partial<PeriodReport>,
      { amounts: { USD: 24.85, EUR: 7 }, unknown_currency: { records: 1, amount: 0.75 }, completeness: [{ code: "unpriced_usage", records: 3, detail: "" }] },
    );
    r.current.settlement.pending = 1;
    const lines = warningLines(r);
    expect(lines.map((l) => l.key)).toEqual(["unpriced", "currencies", "unknown-currency", "pending", "budget-Monthly", "denials"]);
    expect(lines[0]!.text).toBe("3 unpriced requests: spend is understated.");
    expect(lines[1]!.text).toBe("Recorded in EUR and USD: totals stay apart, nothing is converted.");
    expect(lines[3]!.text).toBe("Settlement pending for 1 request: their cost is not in this period yet.");
    expect(lines[4]!.text).toBe("Monthly budget warning: $81.35 of $100.00 used.");
    expect(lines[5]!.evidenceId).toBe("ev_1");
  });
  it("says that amounts at a model's highest prompt-length tier are an upper estimate", () => {
    const r = report({}, { completeness: [{ code: "prompt_tier_estimated", records: 4, detail: "" }] });
    expect(warningLines(r)).toEqual([{ key: "prompt-tier", tone: "info", text: "4 requests priced at the model's highest prompt-length tier: an upper estimate." }]);
  });
  it("says why a period with an earlier request's settlement has no cost per request", () => {
    const r = report();
    r.current.settlement.carried_in = 2;
    expect(warningLines(r).map((l) => l.text)).toEqual(["2 settlements of earlier requests in this period: no cost per request."]);
  });
});

describe("peopleView", () => {
  const a = (humans: number, services: number, requests: number, unidentified_requests: number) => ({ humans, services, requests, unidentified_requests });
  it("is not a zero when no request identifies its consumer", () => {
    expect(peopleView(a(0, 0, 12, 12))).toEqual({ value: "Not measured", measured: false, note: "no request identifies its consumer" });
  });
  it("counts people and says how much came from unknown consumers", () => {
    expect(peopleView(a(2, 1, 20, 7))).toEqual({ value: "2", measured: true, note: "unknown consumer on 7 of 20 governed requests" });
    expect(peopleView(a(2, 1, 20, 0))).toEqual({ value: "2", measured: true, note: undefined });
  });
  it("is a measured zero when only services were active, and says so when nothing was", () => {
    expect(peopleView(a(0, 1, 5, 0))).toEqual({ value: "0", measured: true, note: undefined });
    expect(peopleView(a(0, 0, 0, 0))).toEqual({ value: "0", measured: true, note: "no activity" });
  });
  it("lists today, 7 and 30 days in one line, without a zero for an unmeasured window", () => {
    expect(windowsText([{ window: "1d", ...a(0, 0, 3, 3) }, { window: "7d", ...a(2, 1, 20, 7) }, { window: "30d", ...a(3, 1, 40, 9) }])).toEqual(["today —", "7 days 2", "30 days 3"]);
    expect(windowsText(undefined)).toEqual([]);
  });
});

describe("currency selection", () => {
  const r = report({ breakdown: { dimension: "application", currency: "EUR", rows: [] }, previous: { receipt: { amounts: { GBP: 1 } } } } as unknown as Partial<PeriodReport>, { amounts: { USD: 24.85, EUR: 7 } });
  it("offers the recorded currencies of both periods, the installation's first", () => {
    expect(recordedCurrencies(r)).toEqual(["USD", "EUR", "GBP"]);
  });
  it("shows the currency the report ranked in", () => {
    expect(shownCurrency(r)).toBe("EUR");
    expect(shownCurrency(report())).toBe("USD");
  });
  it("sends only a currency code", () => {
    expect(currencyOf("EUR")).toBe("EUR");
    expect(currencyOf("eur")).toBe("");
    expect(currencyOf(null)).toBe("");
  });
});

describe("sortRows", () => {
  const row = (key: string, usd: number | undefined, requests: number, cpr?: number, eur?: number) =>
    ({ key, spend: { amounts: { ...(usd === undefined ? {} : { USD: usd }), ...(eur === undefined ? {} : { EUR: eur }) } }, model_requests: requests, cost_per_request: cpr === undefined ? { unavailable: ["zero_denominator"] } : { value: cpr, currency: "USD" }, spend_change: usd === undefined ? {} : { USD: { absolute: usd - 5 } } }) as unknown as BreakdownRow;
  const rows = [row("support", 20, 4, 5), row("docs", 4.85, 9, 0.5), row("emea", undefined, 2, undefined, 7), row("idle", 0, 0)];
  const keys = (s: string | null, currency = "USD") => sortRows(rows, sortOf(s), currency).map((x) => x.key);
  it("keeps the report's order without a sort", () => {
    expect(keys(null)).toEqual(["support", "docs", "emea", "idle"]);
    expect(keys("leaderboard")).toEqual(["support", "docs", "emea", "idle"]);
  });
  it("sorts by a figure of the rows, a row without it last in either direction", () => {
    expect(keys("requests")).toEqual(["docs", "support", "emea", "idle"]);
    expect(keys("requests:asc")).toEqual(["idle", "emea", "support", "docs"]);
    expect(keys("cost_per_request")).toEqual(["support", "docs", "emea", "idle"]);
    expect(keys("cost_per_request:asc")).toEqual(["docs", "support", "emea", "idle"]);
    expect(keys("spend:asc")).toEqual(["idle", "docs", "support", "emea"]);
    expect(keys("change")).toEqual(["support", "docs", "idle", "emea"]);
  });
  it("a row whose people are not measured is not ranked as a zero", () => {
    const people = [{ ...rows[0]!, key: "two", active_humans: 2 }, { ...rows[1]!, key: "shared", active_humans: 0, consumers_unidentified: true }, { ...rows[3]!, key: "none", active_humans: 0 }];
    expect(sortRows(people, sortOf("people"), "USD").map((x) => x.key)).toEqual(["two", "none", "shared"]);
    expect(sortRows(people, sortOf("people:asc"), "USD").map((x) => x.key)).toEqual(["none", "two", "shared"]);
  });
  it("never ranks an amount of another currency against the selected one", () => {
    expect(keys("spend", "EUR")).toEqual(["emea", "support", "docs", "idle"]);
    expect(keys("cost_per_request", "EUR")).toEqual(["support", "docs", "emea", "idle"]);
  });
});

describe("axisTop", () => {
  it("rounds the axis up to 1, 2 or 5 times a power of ten", () => {
    expect(axisTop(0)).toBe(1);
    expect(axisTop(0.0123)).toBeCloseTo(0.02, 12);
    expect(axisTop(18.4)).toBe(20);
    expect(axisTop(20)).toBe(20);
    expect(axisTop(42)).toBe(50);
    expect(axisTop(730)).toBe(1000);
  });
});

describe("driverLines", () => {
  it("lists only the contributions the report carries", () => {
    const r = report({ drivers: { currency: "USD", total: 0.5, request_volume: 0, model_mix: 0, within_model_not_separated: 0.5, other_activity: 0, not_explained: 0, models_separated: 0, models_not_separated: 1 } });
    const lines = driverLines(r);
    expect(lines.map((l) => l.key)).toEqual(["request_volume", "model_mix", "within_model_not_separated", "other_activity", "not_explained"]);
    expect(lines.reduce((s, l) => s + l.amount, 0)).toBeCloseTo(0.5, 9);
  });
  it("is empty when the report has no decomposition", () => {
    expect(driverLines(report({ drivers: { models_separated: 0, models_not_separated: 0, unavailable: ["no_baseline_requests"] } }))).toEqual([]);
  });
});
