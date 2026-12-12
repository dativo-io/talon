// @ts-check
// Cost and token operations (#580) in a real browser over the seeded
// installation: the whole installation and one AI use case, value parity
// with `talon costs --json` (and --all-tenants), the requests a spending cap
// denied with the signed deny record behind them, an approaching-limit
// warning kept apart from that denial, the provider-reported token
// categories, separate attribution of two use cases under one organization
// baseline, a use case no longer configured kept in the totals, and the
// currency boundary.
const { test, expect } = require("@playwright/test");
const { state, pair, cli } = require("./helpers.js");

test.describe.configure({ mode: "serial" });

const fmt = (v, cur) => new Intl.NumberFormat("en-US", { style: "currency", currency: cur, minimumFractionDigits: 2, maximumFractionDigits: v !== 0 && Math.abs(v) < 1 ? 4 : 2 }).format(v);
const int = (n) => new Intl.NumberFormat("en-US").format(n);
// A cache category as the Console shows it: unknown when no call with usage
// carries a cache count, a lower bound when some do not (#580 review D2).
const cache = (t, field) => (t.records_with_usage > 0 && t.records_without_cache_count === t.records_with_usage ? "unknown" : `${t.records_without_cache_count > 0 ? "≥ " : ""}${int(t[field])}`);

test("Whole installation: spend per (tenant, application) as talon costs --period --all-tenants, a retired application kept, each currency in its own unit, no installation cap", async ({ page }) => {
  const f = state().fixture;
  const c = f.cost_ops;
  const all = cli(["costs", "--period", "7d", "--json", "--all-tenants"]);
  expect(all.scope.tenant_scope).toBe("all_tenants");
  const rowOf = (tenant, name) => all.breakdown.rows.find((r) => r.tenant_id === tenant && r.key === name);
  const retired = rowOf(c.retired_tenant, c.retired_use_case);
  expect(retired.spend.amounts.USD).toBeGreaterThan(0);
  expect(cli(["agents", "--json"]).agents.map((a) => a.name)).not.toContain(c.retired_use_case);

  await pair(page, "/costs");
  await expect(page.getByTestId("period-bounds")).toContainText("all tenants");
  const table = page.getByTestId("breakdown");
  // An application no agent file names any more: in the installation's rows, with the CLI's figure.
  const retiredRow = table.getByRole("row").filter({ has: page.getByRole("link", { name: c.retired_use_case, exact: true }) });
  await expect(retiredRow).toHaveCount(1);
  await expect(retiredRow.getByRole("cell").nth(1)).toHaveText(c.retired_tenant);
  await expect(retiredRow.getByRole("cell").nth(2)).toHaveText(fmt(retired.spend.amounts.USD, "USD"));
  // Two applications under one organization baseline, attributed separately.
  for (const name of [c.support_use_case, c.document_use_case]) {
    const want = rowOf("default", name);
    const own = cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--agent", name]);
    expect(want.spend.amounts.USD).toBeCloseTo(own.current.receipt.amounts.USD, 12);
    expect(want.model_requests).toBe(own.current.model_requests);
    const row = table.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
    await expect(row.getByRole("cell").nth(2)).toHaveText(fmt(want.spend.amounts.USD, "USD"));
    await expect(row.getByRole("cell").nth(4)).toHaveText(int(want.model_requests));
  }
  // The EUR application: its amount in EUR on its own row, and no share of the USD amount.
  const eu = all.breakdown.rows.find((r) => r.key === f.foreign_currency_use_case);
  expect(Object.keys(eu.spend.amounts)).toEqual(["EUR"]);
  const euRow = table.getByRole("row").filter({ has: page.getByRole("link", { name: f.foreign_currency_use_case, exact: true }) });
  await expect(euRow.getByRole("cell").nth(2)).toHaveText(fmt(eu.spend.amounts.EUR, "EUR"));
  await expect(euRow.getByRole("cell").nth(3)).toHaveText("—");
  await expect(euRow.getByRole("cell").nth(2)).not.toContainText("$");
  // The installation's spend is not one sum: one amount per unit, never added.
  expect(all.current.receipt.total).toBeUndefined();
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(`${fmt(all.current.receipt.amounts.EUR, "EUR")} · ${fmt(all.current.receipt.amounts.USD, "USD")}`);
  // The retired application's unpriced calls understate the spend; the page says so.
  const unpriced = all.current.receipt.completeness.find((g) => g.code === "unpriced_usage");
  await expect(page.getByTestId("warnings")).toContainText(`${int(unpriced.records)} unpriced request`);
  // No cap for the installation: caps are per application and are not summed.
  expect(all.budgets).toBeUndefined();
  const budgets = page.getByTestId("details-budgets");
  await budgets.locator("summary").click();
  await expect(budgets.getByTestId("budget-note")).toContainText("the installation-wide total has none");
  await expect(budgets.getByText("Daily budget")).toHaveCount(0);
  // Tokens: the period as the CLI reports it.
  const t = all.current.receipt.tokens;
  const tokens = page.getByTestId("details-tokens");
  await tokens.locator("summary").click();
  await expect(tokens.locator("dd").nth(0)).toHaveText(int(t.input));
  await expect(tokens.locator("dd").nth(1)).toHaveText(int(t.output));
  await expect(tokens.locator("dd").nth(2)).toHaveText(cache(t, "cache_read"));
  await expect(tokens.locator("dd").nth(3)).toHaveText(cache(t, "cache_write"));
});

test("Cap denial drill-down: the count, the signed deny record, its cap and estimate, not dispatched and not spend", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const all = cli(["costs", "--period", "7d", "--json", "--all-tenants"]);
  expect(all.budget_denials.total).toBe(1);
  expect(all.budget_denials.newest_evidence_id).toBe(c.cap_denied_evidence);
  const shown = cli(["audit", "show", c.cap_denied_evidence, "--json"]);
  expect(shown.record.execution.cost).toBe(0);
  expect(shown.record.execution.estimated_cost).toBeGreaterThan(0);

  await pair(page, "/costs");
  const line = page.getByTestId("warnings").getByRole("listitem").filter({ hasText: "denied by a budget" });
  await expect(line).toContainText("1 request was denied by a budget before being sent.");
  // The same count with its machine codes, one disclosure away.
  const details = page.getByTestId("details-budgets");
  await details.locator("summary").click();
  await expect(details.getByTestId("budget-denials")).toContainText("1 request denied by a budget in this period");
  await line.getByRole("link", { name: "View evidence" }).click();
  await expect(page).toHaveURL(new RegExp(`/evidence/${c.cap_denied_evidence}`));
  await expect(page.getByTestId("outcome-story")).toContainText("not dispatched");
  await expect(page.getByText("Signature valid", { exact: true })).toBeVisible();
  const cap = page.getByTestId("spending-cap-decision");
  await expect(cap).toContainText(fmt(shown.record.cost_budget.limit, "USD"));
  await expect(cap).toContainText(fmt(shown.record.cost_budget.spent, "USD"));
  await expect(cap).toContainText("admission estimate, not spend");
  // The cap's source: the use case's effective policy.
  await page.getByRole("link", { name: `effective policy of ${c.document_use_case}` }).click();
  await expect(page).toHaveURL(new RegExp(`/use-cases/${c.document_use_case}`));
  await expect(page.getByRole("heading", { name: c.document_use_case, level: 1 })).toBeVisible();
});

test("Use case: spend, tokens, budget denials and the approaching-limit warning are separate facts, as talon costs --period and talon agents report them", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const read = (name) => cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--agent", name, "--by", "provider"]);
  const report = read(c.document_use_case);
  const row = cli(["agents", "--json"]).agents.find((a) => a.name === c.document_use_case);
  // 86% of its own daily cap: fleet health warns; the denial is counted apart.
  expect(row.health).toBe("needs-attention");
  expect(row.causes.map((x) => x.kind)).toContain("budget_warning");
  expect(report.budget_denials.total).toBe(1);
  // The caps are the fleet's (talon agents): offline, talon costs resolves a
  // cap only for the default agent file, so its report names none here.
  const share = (100 * row.spend_day) / row.daily_cap;

  await pair(page, `/use-cases/${c.document_use_case}`);
  // fleet health truncates the share (talon agents prints the same); the budget meter rounds it
  await expect(page.getByTestId("fleet-attention")).toContainText(`daily budget ${Math.floor(share)}% of cap`);
  const eco = page.getByRole("region", { name: "Economics", exact: true });
  const budgets = eco.getByTestId("budgets");
  await expect(budgets.getByText(`WARNING · ${share.toFixed(0)}%`)).toBeVisible();
  await expect(budgets.getByText(`${fmt(row.spend_day, row.currency)} of ${fmt(row.daily_cap, row.currency)}`)).toBeVisible();
  await expect(eco.getByTestId("kpi-spend").locator(".value")).toHaveText(fmt(report.current.receipt.amounts.USD, "USD"));
  await expect(eco.getByTestId("kpi-requests").locator(".value")).toHaveText(int(report.current.model_requests));
  // The denial: counted apart from the warning, stated once, with its signed record.
  await expect(budgets.getByTestId("budget-denials")).toContainText("1 request denied by a budget in this period");
  await expect(eco.getByText("denied by a budget", { exact: false })).toHaveCount(1);
  await expect(budgets.getByRole("link", { name: "View evidence" })).toHaveAttribute("href", new RegExp(`/evidence/${c.cap_denied_evidence}`));
  // Tokens of the period, and per provider and model with the cache categories.
  const tokens = eco.getByTestId("details-tokens");
  await tokens.locator("summary").click();
  const t = report.current.receipt.tokens;
  await expect(tokens.locator("dd").nth(0)).toHaveText(int(t.input));
  await expect(tokens.locator("dd").nth(1)).toHaveText(int(t.output));
  await expect(tokens.locator("dd").nth(2)).toHaveText(cache(t, "cache_read"));
  const openai = report.current.receipt.models.find((m) => m.provider === "openai");
  const modelCells = tokens.getByTestId("tokens-by-model").getByRole("row").filter({ hasText: openai.model }).getByRole("cell");
  await expect(modelCells.nth(0)).toHaveText("openai");
  await expect(modelCells.nth(2)).toHaveText(int(openai.tokens.input));
  await expect(modelCells.nth(3)).toHaveText(cache(openai.tokens, "cache_read"));
  await expect(modelCells.nth(4)).toHaveText(cache(openai.tokens, "cache_write"));
  await expect(modelCells.nth(5)).toHaveText(int(openai.tokens.output));
  // The input cost at recorded rates and the estimate for the same tokens
  // uncached are the report's figures (#584); the page computes none.
  const ce = report.current.cache_economics;
  expect(ce.coverage.records_with_usage).toBe(t.records_with_usage);
  const shown = async (testId, ratio) => {
    if (ratio.value === undefined) {
      await expect(tokens.getByTestId(testId)).not.toContainText("$");
    } else {
      await expect(tokens.getByTestId(testId)).toContainText(fmt(Math.abs(ratio.value), ratio.currency));
    }
  };
  await shown("cache-input-cost", ce.input_cost);
  await shown("cache-uncached-estimate", ce.input_cost_uncached_estimate);
  await shown("cache-difference", ce.difference_estimate);
  await shown("cache-effective-rate", ce.effective_input_per_1m);
  // Coverage is always stated, for the scope and for each model.
  await expect(tokens.getByTestId("cache-coverage")).toContainText(`${int(ce.coverage.records_included)} of ${int(ce.coverage.records_with_usage)} calls with usage`);
  const openaiCE = report.current.cache_economics_by_model.find((e) => e.provider === "openai" && e.model === openai.model);
  await expect(modelCells.nth(6)).toHaveText(openaiCE.input_cost.value === undefined ? /\D/ : fmt(openaiCE.input_cost.value, openaiCE.input_cost.currency));
  await expect(modelCells.nth(8)).toHaveText(`${int(openaiCE.coverage.records_included)} of ${int(openaiCE.coverage.records_with_usage)}`);
  // Provider attribution of the spend.
  await eco.getByTestId("dimension").selectOption("provider");
  await expect(page).toHaveURL(/dimension=provider/);
  const provider = report.breakdown.rows.find((r) => r.key === "openai");
  const providerCells = eco.getByTestId("breakdown").getByRole("row").filter({ hasText: "openai" }).getByRole("cell");
  await expect(providerCells.nth(1)).toHaveText(fmt(provider.spend.amounts.USD, "USD"));
  await expect(providerCells.nth(3)).toHaveText(int(provider.model_requests));

  // The other n8n use case keeps the organization baseline cap and has no denial.
  const support = read(c.support_use_case);
  const supportRow = cli(["agents", "--json"]).agents.find((a) => a.name === c.support_use_case);
  expect(supportRow.daily_cap).not.toBe(row.daily_cap);
  expect(support.budget_denials.total).toBe(0);
  await page.goto(`/use-cases/${c.support_use_case}?tenant=default`);
  const supportEco = page.getByRole("region", { name: "Economics", exact: true });
  await expect(supportEco.getByTestId("budgets").getByText(`${fmt(supportRow.spend_day, supportRow.currency)} of ${fmt(supportRow.daily_cap, supportRow.currency)}`)).toBeVisible();
  await expect(supportEco.getByTestId("budget-denials")).toHaveText("No request was denied by a budget in this period.");
  await supportEco.getByTestId("details-tokens").locator("summary").click();
  await expect(supportEco.getByTestId("details-tokens").locator("dd").nth(0)).toHaveText(int(support.current.receipt.tokens.input));
});

// Tenant cache-lab (seed: recordCacheEconomics) holds one application per
// state of the disclosure. Expected amounts are the seed's, computed by hand
// in its comment; the page must show the report's figures and none of its own.
test("Tokens and cache, opened: a positive and a negative difference keep their sign, and partial coverage is stated for the period and each model (#584)", async ({ page }) => {
  const read = (name) => cli(["costs", "--period", "7d", "--json", "--tenant", "cache-lab", "--agent", name]);
  const open = async (name) => {
    await page.goto(`/costs?tenant=cache-lab&agent=${name}`);
    const tokens = page.getByTestId("details-tokens");
    await tokens.locator("summary").click();
    return tokens;
  };
  await pair(page, "/costs?tenant=cache-lab");

  // Reads repay the write: 0.038 against 0.123, +0.085.
  let ce = read("kb-assistant").current.cache_economics;
  expect(ce.input_cost.value).toBeCloseTo(0.038, 9);
  expect(ce.difference_estimate.value).toBeCloseTo(0.085, 9);
  let tokens = await open("kb-assistant");
  await expect(tokens.getByTestId("cache-input-cost")).toHaveText(fmt(ce.input_cost.value, "USD"));
  await expect(tokens.getByTestId("cache-uncached-estimate")).toHaveText(fmt(ce.input_cost_uncached_estimate.value, "USD"));
  await expect(tokens.getByTestId("cache-difference")).toHaveText(`+${fmt(ce.difference_estimate.value, "USD")}`);
  await expect(tokens.getByTestId("cache-coverage")).toHaveText("6 of 6 calls with usage");

  // Writes nothing read: 0.122 against 0.062, shown as a negative difference.
  ce = read("one-shot-summaries").current.cache_economics;
  expect(ce.difference_estimate.value).toBeCloseTo(-0.06, 9);
  tokens = await open("one-shot-summaries");
  await expect(tokens.getByTestId("cache-input-cost")).toHaveText(fmt(ce.input_cost.value, "USD"));
  await expect(tokens.getByTestId("cache-difference")).toHaveText(`−${fmt(Math.abs(ce.difference_estimate.value), "USD")}`);
  await expect(tokens.getByTestId("cache-difference")).not.toContainText("sav");

  // Four of ten calls behind the figures; no estimate, difference or rate.
  const report = read("legacy-batch");
  ce = report.current.cache_economics;
  expect(ce.coverage).toEqual({ records_with_usage: 10, records_included: 4, records_rates_not_recorded: 6, records_cache_write_estimated: 0, records_cache_count_unknown: 2, records_cache_at_input_rate: 1, records_prompt_tier_estimated: 0 });
  expect(ce.input_cost_uncached_estimate.unavailable).toEqual(["cache_counts_unknown", "recorded_rates_insufficient"]);
  expect(ce.effective_input_per_1m.unavailable).toEqual(["cache_counts_unknown", "recorded_rates_insufficient"]);
  tokens = await open("legacy-batch");
  await expect(tokens.getByTestId("cache-input-cost")).toHaveText(fmt(ce.input_cost.value, "USD"));
  await expect(tokens.getByTestId("cache-coverage")).toHaveText("4 of 10 calls with usage; 6 left out, no recorded rates; 2 without a complete cache count; 1 with cache tokens priced at the input rate");
  for (const id of ["cache-uncached-estimate", "cache-difference", "cache-effective-rate"]) {
    await expect(tokens.getByTestId(id)).toHaveText("Cache counts not reported; recorded rates do not support it");
  }
  const rows = tokens.getByTestId("tokens-by-model").getByRole("row");
  // Per model: short cells, and under the table what qualifies each model.
  const haiku = rows.filter({ hasText: "claude-haiku-4-5" }).getByRole("cell");
  await expect(haiku.nth(6)).toHaveText(fmt(ce.input_cost.value, "USD"));
  await expect(haiku.nth(7)).toHaveText("n/a");
  await expect(haiku.nth(8)).toHaveText("4 of 4");
  const sonnet = rows.filter({ hasText: "claude-sonnet-4-6" }).getByRole("cell");
  await expect(sonnet.nth(6)).toHaveText("n/a");
  await expect(sonnet.nth(8)).toHaveText("0 of 5");
  const notes = tokens.getByTestId("cache-coverage-by-model").getByRole("listitem");
  await expect(notes).toHaveCount(3);
  await expect(notes.filter({ hasText: "claude-haiku-4-5" })).toHaveText("claude-haiku-4-5: 4 of 4 calls with usage; 2 without a complete cache count; 1 with cache tokens priced at the input rate");
  await expect(notes.filter({ hasText: "claude-sonnet-4-6" })).toHaveText("claude-sonnet-4-6: 0 of 5 calls with usage; 5 left out, no recorded rates");
  // The table fits its card: no horizontal overflow at this width.
  expect(await tokens.getByTestId("tokens-by-model").evaluate((el) => el.parentElement.scrollWidth <= el.parentElement.clientWidth)).toBe(true);
  await expect(page.getByText("1 unpriced request: spend is understated.")).toBeVisible();
});

test("Daily spend: the days talon costs --period --json reports, currencies side by side; one use case keeps its own series", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const all = cli(["costs", "--period", "7d", "--json", "--all-tenants"]);
  // One bucket per UTC day of the period; the buckets add up to the period's
  // amount in each currency.
  expect(all.trend.length).toBe(7);
  expect(all.trend[0].start).toBe(all.period.from);
  for (const [cur, amount] of Object.entries(all.current.receipt.amounts)) {
    expect(all.trend.reduce((s, b) => s + (b.amounts[cur] ?? 0), 0)).toBeCloseTo(amount, 9);
  }
  const today = all.trend[all.trend.length - 1];
  expect(today.provisional).toBe(true);
  expect(Object.keys(today.amounts).length).toBeGreaterThan(1); // the seed records USD and EUR today

  await pair(page, "/costs");
  // The chart draws one unit and says so; the table lists every currency.
  await expect(page.getByTestId("trend")).toContainText(`${all.currency} per day, UTC · other currencies in the table`);
  await page.getByTestId("trend-table-toggle").click();
  const table = page.getByTestId("trend-table");
  await expect(table.locator("tbody tr")).toHaveCount(7);
  const bucketAmounts = (b) =>
    Object.entries(b.amounts)
      .sort(([a], [z]) => a.localeCompare(z))
      .map(([cur, v]) => fmt(v, cur))
      .join(" · ") || fmt(0, all.currency);
  // Every day of the period is listed, with or without recorded spend.
  for (const b of all.trend) {
    await expect(table.locator(`tr[data-bucket="${b.start}"]`).getByRole("cell").nth(1)).toHaveText(bucketAmounts(b));
  }
  await expect(table.locator(`tr[data-bucket="${today.start}"]`).getByRole("cell").first()).toContainText("(open)");
  // Requests: the same buckets, another measure.
  await page.getByRole("group", { name: "Trend metric" }).getByRole("button", { name: "Requests" }).click();
  await expect(page).toHaveURL(/trend=requests/);
  await expect(table.locator(`tr[data-bucket="${today.start}"]`).getByRole("cell").nth(1)).toHaveText(int(today.model_requests));

  // One use case: its own series, the same figures as talon costs --period --agent.
  const own = cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--agent", c.document_use_case]);
  expect(own.trend.reduce((s, b) => s + (b.amounts[own.currency] ?? 0), 0)).toBeCloseTo(own.current.receipt.amounts[own.currency], 9);
  const ownToday = own.trend[own.trend.length - 1];
  await page.goto(`/use-cases/${c.document_use_case}?tenant=default`);
  const eco = page.getByRole("region", { name: "Economics", exact: true });
  await eco.getByTestId("trend-table-toggle").click();
  await expect(eco.getByTestId("trend-table").locator(`tr[data-bucket="${ownToday.start}"]`).getByRole("cell").nth(1)).toHaveText(bucketAmounts(ownToday));
});

// Review of PR #698 (#645): what the period views say about consumers, the
// currency a reader ranks in, the order of the rows, and the scope a reader
// arrives with. Expected values are the CLI's for the same store.
test("Active people: a count where consumers are identified, Not measured where none is, never a zero for shared keys", async ({ page }) => {
  // Partial attribution: tenant default has people, one service and shared-key traffic.
  const def = cli(["costs", "--period", "7d", "--json", "--tenant", "default"]);
  const a = def.current.active_consumers;
  expect(a.humans).toBeGreaterThan(1);
  expect(a.services).toBe(1);
  expect(a.unidentified_requests).toBeGreaterThan(0);
  expect(a.unidentified_requests).toBeLessThan(a.requests);
  await pair(page, "/costs?tenant=default");
  const kpi = page.getByTestId("kpi-people");
  await expect(kpi.locator(".value")).toHaveText(int(a.humans));
  await expect(kpi.getByTestId("people-attribution")).toHaveText(`1 service · unknown consumer on ${int(a.unidentified_requests)} of ${int(a.requests)} governed requests`);
  // Today, 7 and 30 days stay on the figure: no further cards.
  const windows = Object.fromEntries(def.consumers.active_windows.map((w) => [w.window, w.humans]));
  await expect(kpi.getByTestId("active-windows").locator("span")).toHaveText([`today ${windows["1d"]}`, `7 days ${windows["7d"]}`, `30 days ${windows["30d"]}`]);
  await expect(page.locator(".grid.stats .kpi")).toHaveCount(4);
  // Per application the same distinction holds: an application reached
  // through shared keys only reads Not measured, not 0 people.
  const table = page.getByTestId("breakdown");
  const column = (await table.locator("thead th").allInnerTexts()).findIndex((h) => h.startsWith("Active people"));
  expect(column).toBeGreaterThan(0);
  const kinds = new Set();
  for (const row of def.breakdown.rows) {
    kinds.add(row.consumers_unidentified ? "unmeasured" : row.active_humans > 0 ? "counted" : "zero");
    const cell = table.locator("tbody tr", { has: page.getByRole("link", { name: row.key, exact: true }) }).locator("td").nth(column);
    await expect(cell).toHaveText(row.consumers_unidentified ? "Not measured" : int(row.active_humans));
  }
  expect([...kinds].sort()).toEqual(expect.arrayContaining(["counted", "unmeasured"]));

  // No attribution: tenant acme is served through shared keys only. Nobody
  // could be counted, which is not a count of zero.
  const acme = cli(["costs", "--period", "7d", "--json", "--tenant", "acme"]);
  expect(acme.current.active_consumers.requests).toBeGreaterThan(0);
  expect(acme.current.active_consumers.unidentified_requests).toBe(acme.current.active_consumers.requests);
  expect(acme.current.active_consumers.humans).toBe(0);
  expect(acme.change.active_humans.reasons).toEqual(["consumer_unidentified"]);
  await page.goto("/costs?tenant=acme");
  await expect(page.getByTestId("period-bounds")).toContainText("tenant acme");
  await expect(kpi.locator(".value")).toHaveText("Not measured");
  await expect(kpi.getByTestId("people-attribution")).toHaveText("no request identifies its consumer");
  await expect(kpi.getByTestId("change")).toHaveCount(0);
  await page.getByRole("group", { name: "Trend metric" }).getByRole("button", { name: "Active people" }).click();
  await expect(page.getByTestId("trend-unavailable")).toContainText("Active people not measured");
  await page.goto("/overview?tenant=acme");
  await expect(page.getByTestId("kpi-people").locator(".value")).toHaveText("Not measured");
});

test("Currency: the reader picks the recorded currency to rank, share and chart in; nothing is converted and no other amount is ranked against it", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const usd = cli(["costs", "--period", "7d", "--json", "--tenant", "default"]);
  const eur = cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--currency", "EUR"]);
  expect(usd.breakdown.currency).toBe("USD");
  expect(eur.breakdown.currency).toBe("EUR");
  // The same amounts either way: the choice ranks, it does not convert.
  expect(eur.current.receipt.amounts).toEqual(usd.current.receipt.amounts);
  expect(eur.breakdown.rows[0].spend.amounts.EUR).toBeGreaterThan(0);
  expect(eur.breakdown.rows[0].share).toBeCloseTo(1, 9);

  await pair(page, "/costs?tenant=default");
  const select = page.getByTestId("currency");
  await expect(select).toHaveValue("USD");
  const rows = page.getByTestId("breakdown").locator("tbody tr");
  await expect(rows.first().getByRole("cell").first()).toHaveText(usd.breakdown.rows[0].key);
  await select.selectOption("EUR");
  await expect(page).toHaveURL(/currency=EUR/);
  await expect(page.getByTestId("period-bounds")).toContainText("· EUR ·");
  await expect(page.getByTestId("breakdown").locator("thead")).toContainText("Share of EUR");
  await expect(rows).toHaveCount(eur.breakdown.rows.length);
  for (let i = 0; i < eur.breakdown.rows.length; i++) {
    await expect(rows.nth(i).getByRole("cell").first()).toHaveText(eur.breakdown.rows[i].key);
  }
  await expect(rows.first().locator("td.share")).toContainText("100%");
  // A USD application keeps its amount, has no share of EUR and is listed after.
  const support = eur.breakdown.rows.find((r) => r.key === c.support_use_case);
  expect(support.share).toBeUndefined();
  const supportRow = rows.filter({ has: page.getByRole("link", { name: c.support_use_case, exact: true }) });
  await expect(supportRow.getByRole("cell").nth(1)).toHaveText(fmt(support.spend.amounts.USD, "USD"));
  await expect(supportRow.locator("td.share")).toHaveText("—");
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(`${fmt(eur.current.receipt.amounts.EUR, "EUR")} · ${fmt(eur.current.receipt.amounts.USD, "USD")}`);
  await expect(page.getByTestId("trend")).toContainText("EUR per day, UTC");
  // The choice goes with the reader into an application and comes back.
  await rows.first().getByRole("link", { name: eur.breakdown.rows[0].key, exact: true }).click();
  await expect(page).toHaveURL(/\/use-cases\/.*currency=EUR/);
  await page.goBack();
  await expect(select).toHaveValue("EUR");
  // One currency recorded: nothing to choose.
  await page.goto(`/costs?tenant=default&agent=${c.support_use_case}`);
  await expect(page.getByTestId("kpi-spend")).toBeVisible();
  await expect(page.getByTestId("currency")).toHaveCount(0);
});

test("Breakdown: sortable by its own figures; period, order and dimension survive drill-down and Back", async ({ page }) => {
  const r = cli(["costs", "--period", "30d", "--json", "--tenant", "default"]);
  const desc = [...r.breakdown.rows].sort((x, y) => y.model_requests - x.model_requests);
  const asc = [...r.breakdown.rows].sort((x, y) => x.model_requests - y.model_requests);
  expect(desc[0].key).not.toBe(asc[0].key);
  await pair(page, "/costs?tenant=default&period=30d");
  const table = page.getByTestId("breakdown");
  const first = table.locator("tbody tr").first().getByRole("cell").first();
  // As reported: highest spend first, and the header says so.
  await expect(first).toHaveText(r.breakdown.rows[0].key);
  await expect(table.locator("th[aria-sort='descending']")).toContainText("Spend");
  await table.locator("button[data-sort='requests']").click();
  await expect(page).toHaveURL(/sort=requests/);
  await expect(first).toHaveText(desc[0].key);
  await expect(table.locator("th[aria-sort='descending']")).toContainText("Requests");
  await table.locator("button[data-sort='requests']").click();
  await expect(page).toHaveURL(/sort=requests(%3A|:)asc/);
  await expect(first).toHaveText(asc[0].key);
  await expect(table.locator("th[aria-sort='ascending']")).toContainText("Requests");
  // Into the application and back: the period went along, the order is kept.
  await table.getByRole("link", { name: asc[0].key, exact: true }).click();
  await expect(page).toHaveURL(/\/use-cases\/.*period=30d/);
  await page.goBack();
  await expect(page).toHaveURL(/period=30d/);
  await expect(page).toHaveURL(/sort=requests(%3A|:)asc/);
  await expect(first).toHaveText(asc[0].key);
  await expect(page.getByRole("group", { name: "Period (UTC)" }).getByRole("button", { name: "Last 30 days" })).toHaveAttribute("aria-pressed", "true");
  // Another dimension keeps the period and the order.
  const models = cli(["costs", "--period", "30d", "--json", "--tenant", "default", "--by", "model"]);
  await page.getByTestId("dimension").selectOption("model");
  await expect(page).toHaveURL(/dimension=model/);
  await expect(page).toHaveURL(/period=30d/);
  await expect(table.locator("tbody tr")).toHaveCount(models.breakdown.rows.length);
  await expect(table.locator("th[aria-sort='ascending']")).toContainText("Requests");
});

test("All tenants: the scope a reader arrives with goes along from Costs to Sessions, and one application says which tenant it is read in", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const all = cli(["costs", "--period", "7d", "--sessions", "--all-tenants", "--json"]);
  await pair(page, "/costs");
  await expect(page.getByTestId("period-bounds")).toContainText("all tenants");
  await page.getByTestId("session-line").getByRole("link").click();
  await expect(page).toHaveURL(/\/sessions$/);
  await expect(page.getByTestId("period-bounds")).toContainText("all tenants");
  await expect(page.getByTestId("period-sessions").locator("tbody tr")).toHaveCount(all.sessions.list.length);
  await expect(page.getByTestId("ungrouped-line")).toContainText(`over ${int(all.sessions.ungrouped.records)} record`);
  // The sessions of every period are a tenant's: the list names which one.
  await page.getByTestId("all-sessions").locator("summary").click();
  await expect(page.getByTestId("recorded-scope")).toContainText("Tenant default");
  await expect(page.getByTestId("recorded-scope")).toContainText("pick a tenant in the header");
  // One application without a tenant is read in the default tenant, and the page says so.
  await page.goto(`/sessions?agent=${c.support_use_case}`);
  await expect(page.getByTestId("scope-note")).toContainText("One application is read in tenant default");
});

test("Mobile (390 px): Overview, Costs, Sessions and a session fit the screen; the figures come before the tables", async ({ page }) => {
  const f = state().fixture;
  await page.setViewportSize({ width: 390, height: 844 });
  await pair(page, "/overview");
  for (const url of ["/overview", "/costs", "/costs?tenant=default", "/sessions", `/sessions/${f.session}?tenant=default&agent=${f.use_case}`]) {
    await page.goto(url);
    await page.waitForLoadState("networkidle");
    const size = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
    expect(size.scroll, `${url} overflows horizontally`).toBeLessThanOrEqual(size.client);
  }
  await page.goto("/costs?tenant=default");
  const spend = await page.getByTestId("kpi-spend").boundingBox();
  const table = await page.getByTestId("breakdown").boundingBox();
  expect(spend.y).toBeLessThan(table.y);
  await expect(page.getByTestId("warnings")).toBeVisible();
});
