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

test("Whole installation: spend per (tenant, use case) as talon costs --all-tenants, a retired use case kept, one currency per row, no installation cap", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const all = cli(["costs", "--json", "--all-tenants"]);
  expect(all.tenant_scope).toBe("all_tenants");
  const retired = all.by_use_case.find((r) => r.tenant_id === c.retired_tenant && r.agent_id === c.retired_use_case);
  expect(retired.spend_day).toBeGreaterThan(0);
  expect(cli(["agents", "--json"]).agents.map((a) => a.name)).not.toContain(c.retired_use_case);

  await pair(page, "/costs");
  await expect(page.getByText("Scope: all tenants.")).toBeVisible();
  const table = page.getByRole("region", { name: "By AI use case" });
  // A use case no agent file names any more: in the installation's rows, with the CLI's figure.
  const retiredRow = table.getByRole("row").filter({ has: page.getByRole("link", { name: c.retired_use_case, exact: true }) });
  await expect(retiredRow).toHaveCount(1);
  await expect(retiredRow.getByRole("cell").nth(1)).toHaveText(c.retired_tenant);
  await expect(retiredRow.getByRole("cell").nth(2)).toHaveText(fmt(retired.spend_day, all.currency));
  await expect(retiredRow.getByRole("cell").nth(4)).toHaveText("not configured");
  // Two use cases under one organization baseline, attributed separately.
  for (const name of [c.support_use_case, c.document_use_case]) {
    const want = all.by_use_case.find((r) => r.tenant_id === "default" && r.agent_id === name);
    const own = cli(["costs", "--json", "--tenant", "default", "--agent", name]);
    expect(want.spend_day).toBeCloseTo(own.today_eur, 12);
    const row = table.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
    await expect(row.getByRole("cell").nth(2)).toHaveText(fmt(want.spend_day, all.currency));
  }
  // The EUR use case is unavailable on its own row; the others stay measurements.
  const f = state().fixture;
  const eu = all.by_use_case.find((r) => r.agent_id === f.foreign_currency_use_case);
  expect(eu.unavailable_fields).toEqual(["spend_day", "spend_month"]);
  const euRow = table.getByRole("row").filter({ has: page.getByRole("link", { name: f.foreign_currency_use_case, exact: true }) });
  await expect(euRow.getByRole("cell").nth(2)).toContainText("unavailable");
  await expect(euRow.getByText("€")).toHaveCount(0);
  // The installation's month is not one USD sum: the amounts per unit are listed, never added.
  expect(all.unavailable_fields).toContain("month_eur");
  const month = page.locator(".stat", { hasText: "This calendar month" });
  await expect(month.locator(".value")).toContainText("unavailable");
  await expect(month).toContainText(fmt(all.currency_amounts.month.EUR, "EUR"));
  await expect(month).toContainText("(not added)");
  // No cap for the installation: caps are per use case and are not summed.
  expect(all.daily_budget).toBeUndefined();
  await expect(page.getByTestId("no-installation-cap")).toBeVisible();
  await expect(page.getByRole("region", { name: "Daily budget" })).toHaveCount(0);
  // Tokens: the month as the CLI reports it.
  const tokens = page.getByTestId("token-usage").locator('tr[data-window="month"]');
  await expect(tokens.getByRole("cell").nth(1)).toHaveText(int(all.tokens.month.input));
  await expect(tokens.getByRole("cell").nth(2)).toHaveText(cache(all.tokens.month, "cache_read"));
  await expect(tokens.getByRole("cell").nth(3)).toHaveText(cache(all.tokens.month, "cache_write"));
  await expect(tokens.getByRole("cell").nth(4)).toHaveText(int(all.tokens.month.output));
});

test("Cap denial drill-down: the count, the signed deny record, its cap and estimate, not dispatched and not spend", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const all = cli(["costs", "--json", "--all-tenants"]);
  expect(all.budget_denials.day.total).toBe(1);
  expect(all.budget_denials.day.newest_evidence_id).toBe(c.cap_denied_evidence);
  const shown = cli(["audit", "show", c.cap_denied_evidence, "--json"]);
  expect(shown.record.execution.cost).toBe(0);
  expect(shown.record.execution.estimated_cost).toBeGreaterThan(0);

  await pair(page, "/costs");
  const card = page.getByTestId("budget-denials");
  await expect(card.locator('dd[data-window="day"]')).toContainText("1");
  await expect(card.locator('dd[data-window="day"]')).toContainText("daily or monthly cap");
  await expect(card.getByText("not a ceiling on the provider's invoice", { exact: false })).toBeVisible();
  await expect(card.getByText("A native talon run cost denial records no machine code and is not counted here", { exact: false })).toBeVisible();
  await card.locator('dd[data-window="day"]').getByRole("link", { name: c.cap_denied_evidence }).click();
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

test("Use case: spend, tokens, cap denials and the approaching-limit warning are separate facts, as talon costs and talon agents report them", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const report = cli(["costs", "--json", "--tenant", "default", "--agent", c.document_use_case]);
  const row = cli(["agents", "--json"]).agents.find((a) => a.name === c.document_use_case);
  // 86% of its own daily cap: the attention queue warns; the denial is counted apart.
  expect(row.health).toBe("needs-attention");
  expect(row.causes.map((x) => x.kind)).toContain("budget_warning");
  expect(report.budget_denials.day.total).toBe(1);
  const share = (100 * row.spend_day) / row.daily_cap;

  await pair(page, `/use-cases/${c.document_use_case}`);
  // fleet health truncates the share (talon agents prints the same); the budget meter rounds it
  await expect(page.getByTestId("fleet-attention")).toContainText(`daily budget ${Math.floor(share)}% of cap`);
  const costs = page.getByRole("region", { name: "Costs", exact: true });
  await expect(costs.getByText(`WARNING · ${share.toFixed(0)}%`)).toBeVisible();
  await expect(costs.getByRole("region", { name: "Spend and budgets" }).getByText(fmt(report.today_eur, report.currency)).first()).toBeVisible();
  const denials = costs.getByTestId("budget-denials");
  await expect(denials.locator('dd[data-window="day"]')).toContainText(String(report.budget_denials.day.total));
  await expect(denials.locator('dd[data-window="day"]').getByRole("link", { name: c.cap_denied_evidence })).toBeVisible();
  const day = costs.getByTestId("token-usage").locator('tr[data-window="day"]');
  await expect(day.getByRole("cell").nth(1)).toHaveText(int(report.tokens.day.input));
  await expect(day.getByRole("cell").nth(2)).toHaveText(cache(report.tokens.day, "cache_read"));
  await expect(day.getByRole("cell").nth(4)).toHaveText(int(report.tokens.day.output));
  // Provider attribution with the month's token categories.
  const byProvider = cli(["costs", "--json", "--tenant", "default", "--agent", c.document_use_case, "--by-provider"]);
  const openai = byProvider.tokens_by_provider_month.openai;
  const providerCells = costs.getByRole("region", { name: "By provider" }).getByRole("row").filter({ hasText: "openai" }).getByRole("cell");
  await expect(providerCells.nth(3)).toHaveText(int(openai.input));
  await expect(providerCells.nth(4)).toHaveText(cache(openai, "cache_read"));
  await expect(providerCells.nth(5)).toHaveText(cache(openai, "cache_write"));
  await expect(providerCells.nth(6)).toHaveText(int(openai.output));

  // The other n8n use case keeps the organization baseline cap and has no denial.
  const support = cli(["costs", "--json", "--tenant", "default", "--agent", c.support_use_case]);
  const supportRow = cli(["agents", "--json"]).agents.find((a) => a.name === c.support_use_case);
  expect(supportRow.daily_cap).not.toBe(row.daily_cap);
  expect(support.budget_denials.day.total).toBe(0);
  await page.goto(`/use-cases/${c.support_use_case}?tenant=default`);
  const supportCosts = page.getByRole("region", { name: "Costs", exact: true });
  await expect(supportCosts.getByTestId("budget-denials").locator('dd[data-window="day"]')).toHaveText("0");
  await expect(supportCosts.getByTestId("token-usage").locator('tr[data-window="day"]').getByRole("cell").nth(1)).toHaveText(int(support.tokens.day.input));
});

// A day's amounts as the Console lists them: one per recorded currency, each
// in its own unit (unstamped records in the table currency), never added.
const dayAmounts = (d, tableCurrency) =>
  Object.entries(d.amounts ?? {})
    .map(([cur, amount]) => ({ currency: cur || tableCurrency, amount, unstamped: cur === "" }))
    .sort((a, b) => a.currency.localeCompare(b.currency) || Number(a.unstamped) - Number(b.unstamped))
    .map((a) => `${fmt(a.amount, a.currency)}${a.unstamped ? " (unstamped)" : ""}`)
    .join(" · ") || "no recorded spend";

test("Daily spend: the days talon costs --json reports, for the installation and for one use case, currencies side by side", async ({ page }) => {
  const c = state().fixture.cost_ops;
  const all = cli(["costs", "--json", "--all-tenants"]);
  expect(all.unavailable_fields ?? []).not.toContain("daily");
  // One entry per UTC day from the earlier window start through today; the
  // days of the month add up to the month's amount in each currency.
  const first = [all.window.week_start, all.window.month_start].sort()[0].slice(0, 10);
  expect(all.daily[0].day).toBe(first);
  const today = all.daily[all.daily.length - 1];
  expect(today.day).toBe(all.window.day_start.slice(0, 10));
  for (const [cur, amount] of Object.entries(all.currency_amounts.month)) {
    const fromDays = all.daily.filter((d) => d.day >= all.window.month_start.slice(0, 10)).reduce((s, d) => s + (d.amounts?.[cur] ?? 0), 0);
    expect(fromDays).toBeCloseTo(amount, 9);
  }
  expect(Object.keys(today.amounts).length).toBeGreaterThan(1); // the seed records USD and EUR today

  await pair(page, "/costs");
  const card = page.getByTestId("daily-spend");
  await expect(card.getByRole("heading", { name: "Recorded spend per day" })).toBeVisible();
  const row = card.locator(`tr[data-day="${today.day}"]`);
  await expect(row.getByRole("cell").nth(1)).toHaveText(int(today.records));
  await expect(row.getByRole("cell").nth(2)).toHaveText(dayAmounts(today, all.currency));
  await expect(card.getByText("not the provider's invoice", { exact: false })).toBeVisible();
  // Every day of the last seven is listed, with or without recorded spend.
  for (const d of all.daily.filter((x) => x.day >= all.window.week_start.slice(0, 10))) {
    await expect(card.locator(`tr[data-day="${d.day}"]`).getByRole("cell").nth(2)).toHaveText(dayAmounts(d, all.currency));
  }

  // One use case: its own series, the same figures as talon costs --agent.
  const own = cli(["costs", "--json", "--tenant", "default", "--agent", c.document_use_case]);
  const ownToday = own.daily[own.daily.length - 1];
  expect(ownToday.amounts[own.currency]).toBeCloseTo(own.today_eur, 12);
  await page.goto(`/use-cases/${c.document_use_case}?tenant=default`);
  const ucRow = page.getByRole("region", { name: "Costs", exact: true }).getByTestId("daily-spend").locator(`tr[data-day="${ownToday.day}"]`);
  await expect(ucRow.getByRole("cell").nth(1)).toHaveText(int(ownToday.records));
  await expect(ucRow.getByRole("cell").nth(2)).toHaveText(dayAmounts(ownToday, own.currency));
});
