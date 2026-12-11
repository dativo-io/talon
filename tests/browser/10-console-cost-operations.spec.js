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
  await expect(page.getByTestId("warnings")).toContainText(`Spend is understated: ${int(unpriced.records)} model request`);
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
  await expect(page.getByTestId("trend")).toContainText(`chart in ${all.currency} only, other currencies in the table`);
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
