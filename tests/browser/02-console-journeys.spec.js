// @ts-check
// The operator journeys of #539–#544 on the seeded People Analytics
// installation, in a real browser against the packaged console. Values the
// browser shows are compared with the talon CLI over the same files.
const { test, expect } = require("@playwright/test");
const { state, pair, cli } = require("./helpers.js");

test.describe.configure({ mode: "serial" });

test("Overview: readiness first, canonical health kept, disabled is not a failure, values match talon agents", async ({ page }) => {
  const f = state().fixture;
  await pair(page, "/overview");
  // No data-plane process runs in this suite while both are configured:
  // readiness is degraded, never inferred healthy from the readable store.
  await expect(page.getByTestId("readiness").getByText("Degraded", { exact: true }).first()).toBeVisible();
  // The applications canonical fleet health flags are the one attention list (#575, #645).
  const queue = page.getByRole("region", { name: "Needs attention", exact: true });
  await expect(queue).toBeVisible();
  // support-bot is disabled in its file: Talon reports it stopped; the list says so as information, not as a failure.
  const bot = queue.getByTestId("attention").locator("li", { hasText: f.disabled_use_case });
  await expect(bot).toContainText("stopped (disabled)");
  await expect(bot.getByText("Info", { exact: true })).toBeVisible();
  await expect(bot.getByText(/^(Critical|Warning)$/)).toHaveCount(0);

  const agents = cli(["agents", "--json"]).agents;
  await expect(page.getByTestId("kpi-applications").locator(".value")).toHaveText(String(agents.length));
  const hr = agents.find((a) => a.name === f.use_case);
  await page.getByRole("link", { name: "AI Use Cases" }).click();
  const row = page.getByRole("row", { name: new RegExp(`^${f.use_case}`) });
  await expect(row).toBeVisible();
  const cells = row.getByRole("cell");
  await expect(cells.nth(6)).toHaveText(String(hr.requests)); // Requests (1h) column
  await expect(cells.nth(7)).toHaveText(String(hr.denied)); // Denied column
});

test("Use case detail: identity, costs with caps, effective policy in four layers matching talon agents show --effective, deep link survives refresh", async ({ page }) => {
  const f = state().fixture;
  const report = cli(["agents", "show", f.use_case, "--effective", "--json"]);
  await pair(page, `/use-cases/${f.use_case}`);
  await expect(page.getByRole("heading", { name: f.use_case, level: 1 })).toBeVisible();
  const eff = page.getByRole("region", { name: "Effective policy" });
  for (const layer of ["1. Current files", "2. Loaded by a running process", "3. Effective policy", "4. Last recorded decision"]) {
    await expect(eff.getByRole("heading", { name: layer })).toBeVisible();
  }
  // No talon serve runs in this suite: compiled, never claimed active.
  expect(report.effective.proven_active).toBe(false);
  await expect(eff.locator("p", { hasText: "LLM gateway:" }).getByText("Compiled from current files, not proven active")).toBeVisible();
  // The use case declares an MCP action source (#431): its Action Gateway policy is compiled as well, and is not claimed active without a running serve.
  await expect(eff.getByTestId("action-boundary").getByText("Compiled from current files, not proven active")).toBeVisible();
  await expect(eff.getByText("Not proven", { exact: true })).toBeVisible();
  // The forbidden-tools rule: the union of the organization and use-case lists, as the CLI prints it.
  const ft = report.effective.rules.find((r) => r.rule === "forbidden_tools");
  const ftRow = eff.getByRole("row").filter({ has: page.getByText("forbidden_tools", { exact: true }) });
  await expect(ftRow.getByRole("cell").nth(1)).toHaveText(ft.effective);
  expect(ft.effective).toContain("hr_employee_export");
  expect(ft.effective).toContain("admin_*");
  // The last decision is the same evidence record the CLI names.
  await expect(eff.getByRole("region", { name: "4. Last recorded decision" }).getByRole("link", { name: report.last_decision.evidence_id })).toBeVisible();
  // ... and it is one of the observed records of section 5 (#472).
  await expect(eff.getByTestId("verification").getByRole("link", { name: report.last_decision.evidence_id })).toBeVisible();
  await expect(page.getByRole("region", { name: "Economics", exact: true }).getByText("Cap source")).toHaveCount(2);
  await page.reload();
  await expect(page.getByRole("heading", { name: f.use_case, level: 1 })).toBeVisible();
});

test("Session investigation: allowed, denied-not-dispatched and HR-rejected stay distinct; evidence verifies", async ({ page }) => {
  const f = state().fixture;
  await pair(page, "/sessions");
  const observed = page.getByRole("region", { name: "Observed in evidence" });
  await observed.getByRole("link", { name: f.session }).click();
  await expect(page.getByRole("heading", { name: `Session ${f.session}` })).toBeVisible();
  await expect(page.getByText("Observed in evidence only (no lifecycle tracked)")).toBeVisible();

  const timeline = page.locator("ol.timeline");
  const item = (id) => timeline.locator("li", { has: page.getByRole("link", { name: id }) });
  await expect(item(f.allowed_evidence).getByText("Talon allowed", { exact: true })).toBeVisible();
  await expect(item(f.allowed_evidence).getByText("Destination answered", { exact: true })).toBeVisible();
  await expect(item(f.export_denied_evidence).getByText("Talon denied", { exact: true })).toBeVisible();
  await expect(item(f.export_denied_evidence).getByText("Not dispatched", { exact: true })).toBeVisible();
  await expect(item(f.export_denied_evidence).getByText("hr_employee_export", { exact: true })).toBeVisible();
  // Talon allowed the SQL; the HR backend rejected it. Not a Talon denial.
  await expect(item(f.hr_rejected_evidence).getByText("Talon allowed", { exact: true })).toBeVisible();
  await expect(item(f.hr_rejected_evidence).getByText("Destination rejected", { exact: true })).toBeVisible();
  await expect(item(f.hr_rejected_evidence).getByText("Talon denied", { exact: true })).toHaveCount(0);
  // A cache hit is not a provider dispatch.
  await expect(item(f.cache_hit_evidence).getByText("Not dispatched", { exact: true })).toBeVisible();
  await expect(item(f.cache_hit_evidence).getByText("Answered from Talon's cache", { exact: true })).toBeVisible();
  await expect(item(f.cache_hit_evidence).getByText("Destination answered", { exact: true })).toHaveCount(0);

  await item(f.export_denied_evidence).getByRole("link", { name: f.export_denied_evidence }).click();
  await expect(page.getByText("Signature valid")).toBeVisible();
  await expect(page.getByRole("cell", { name: "POLICY_DENIED_TOOL" })).toBeVisible();
  await page.reload(); // deep link to evidence survives refresh
  await expect(page.getByText("Signature valid")).toBeVisible();
});

test("Tampered and standalone evidence: invalid signature is shown as such; no session is fabricated", async ({ page }) => {
  const f = state().fixture;
  await pair(page, `/evidence/${f.tampered_evidence}`);
  await expect(page.getByText("Signature invalid: record changed after signing")).toBeVisible();
  await page.goto(`/evidence/${f.standalone_evidence}`);
  await expect(page.getByText("Signature valid")).toBeVisible();
  await expect(page.getByText("none: a standalone record, not part of a session")).toBeVisible();
});

test("Shared external session id: each AI use case's records stay separate", async ({ page }) => {
  const f = state().fixture;
  await pair(page, `/sessions/${f.shared_external}`);
  // Unscoped: the page says the id spans two use cases and offers each one.
  await expect(page.getByText("2 AI use cases recorded this session id.")).toBeVisible();
  await page.getByRole("status").getByRole("link", { name: "support-bot" }).click();
  await expect(page).toHaveURL(/agent=support-bot/);
  const timeline = page.locator("ol.timeline");
  await expect(timeline.getByRole("link", { name: "shared-b" })).toBeVisible();
  await expect(timeline.getByRole("link", { name: "shared-a" })).toHaveCount(0);
  await expect(page.getByText("AI use cases recorded this session id.")).toHaveCount(0);
});

test("Costs: the period's figures match talon costs --period --json; currencies are never added and an absent ratio is never a number", async ({ page }) => {
  const f = state().fixture;
  const fmt = (v, cur) => new Intl.NumberFormat("en-US", { style: "currency", currency: cur, minimumFractionDigits: 2, maximumFractionDigits: v !== 0 && Math.abs(v) < 1 ? 4 : 2 }).format(v);
  const int = (n) => new Intl.NumberFormat("en-US").format(n);
  // All tenants and tenant default hold USD and EUR records: two amounts,
  // each in its own unit, and no figure derived from their sum (#645).
  for (const [args, url, scope] of [
    [["--all-tenants"], "/costs", "all tenants"],
    [["--tenant", "default"], "/costs?tenant=default", "tenant default"],
  ]) {
    const r = cli(["costs", "--period", "7d", "--json", ...args]);
    expect(Object.keys(r.current.receipt.amounts).sort()).toEqual(["EUR", "USD"]);
    expect(r.current.cost_per_request.value).toBeUndefined();
    expect(r.current.cost_per_request.unavailable).toContain("no_single_currency");
    if (url === "/costs") await pair(page, url);
    else await page.goto(url);
    await expect(page.getByTestId("period-bounds")).toContainText(scope);
    await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(`${fmt(r.current.receipt.amounts.EUR, "EUR")} · ${fmt(r.current.receipt.amounts.USD, "USD")}`);
    await expect(page.getByTestId("kpi-requests").locator(".value")).toHaveText(int(r.current.model_requests));
    await expect(page.getByTestId("kpi-cost-per-request").locator(".value")).toContainText("more than one currency");
    await expect(page.getByTestId("kpi-cost-per-request").locator(".value")).not.toContainText("$");
    await expect(page.getByTestId("kpi-people").locator(".value")).toHaveText(int(r.current.active_consumers.humans));
    await expect(page.getByTestId("warnings")).toContainText("Amounts in EUR are listed apart, not added to USD.");
    await expect(page.getByTestId("drivers-unavailable")).toContainText("more than one currency");
  }
  // One application with comparable records: the exact CLI figures.
  const uc = cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--agent", f.use_case]);
  expect(Object.keys(uc.current.receipt.amounts)).toEqual(["USD"]);
  await page.goto(`/costs?agent=${f.use_case}`);
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(fmt(uc.current.receipt.amounts.USD, "USD"));
  await expect(page.getByTestId("kpi-requests").locator(".value")).toHaveText(int(uc.current.model_requests));
  await expect(page.getByTestId("kpi-cost-per-request").locator(".value")).toHaveText(fmt(uc.current.cost_per_request.value, "USD"));
  // Nothing was recorded in the previous period: a change without a percentage.
  expect(uc.change.spend.USD.relative).toBeUndefined();
  await expect(page.getByTestId("kpi-spend").getByTestId("change")).toContainText("nothing in the previous period");
  await expect(page.getByTestId("kpi-spend").getByTestId("change")).not.toContainText("%");
  // The period is a URL parameter and one of four presets.
  await page.getByRole("group", { name: "Period (UTC)" }).getByRole("button", { name: "Last 30 days" }).click();
  await expect(page).toHaveURL(/period=30d/);
  const month = cli(["costs", "--period", "30d", "--json", "--tenant", "default", "--agent", f.use_case]);
  await expect(page.getByTestId("kpi-requests").locator(".value")).toHaveText(int(month.current.model_requests));
  await page.goto("/costs");
  await expect(page.getByTestId("breakdown").getByRole("link", { name: f.use_case, exact: true })).toBeVisible();
});

test("Configuration: no MCP proxy section (#431); file contents are not claimed active; links to effective policy", async ({ page }) => {
  await pair(page, "/configuration");
  await expect(page.getByRole("region", { name: "MCP proxy (shared)" })).toHaveCount(0);
  await expect(page.getByText("The effective policy with rule provenance is on each AI use case's page.")).toBeVisible();
  await expect(page.getByRole("link", { name: "Effective policy and provenance" }).first()).toBeVisible();
  await expect(page.getByText("Active configuration not proven.")).toBeVisible();
  await expect(page.getByText("Not proven").first()).toBeVisible();
});

test("System: console responding, store readable with the fixture's record count, runtimes offline with the reason", async ({ page }) => {
  await pair(page, "/system");
  await expect(page.locator(".stat", { hasText: "Console" }).getByText("Responding", { exact: true })).toBeVisible();
  await expect(page.locator(".stat", { hasText: "Evidence store" }).getByText("Readable", { exact: true })).toBeVisible();
  // The fixture runs no data-plane process: both configured runtimes are
  // offline with the reason, never running and never inferred from the store.
  for (const label of ["MCP endpoint", "LLM gateway"]) {
    await expect(page.locator(".stat", { hasText: label }).getByText("Offline", { exact: true })).toBeVisible();
  }
  await expect(page.getByText("configured for this installation, but no process has reported this role").first()).toBeVisible();
  const f = state().fixture;
  await expect(page.getByRole("region", { name: "Evidence store" }).getByText(String(f.records), { exact: true })).toBeVisible();
});

test("Global search finds evidence by id and navigates to it", async ({ page }) => {
  const f = state().fixture;
  await pair(page, "/overview");
  await page.getByRole("searchbox").fill(f.hr_rejected_evidence);
  await page.getByRole("listbox", { name: "Search results" }).getByText(f.hr_rejected_evidence).click();
  await expect(page).toHaveURL(new RegExp(`/evidence/${f.hr_rejected_evidence}`));
  await expect(page.getByText("Destination rejected", { exact: true })).toBeVisible();
});

test("Unknown routes are a truthful 404", async ({ page }) => {
  const res = await page.goto("/decisions");
  expect(res?.status()).toBe(404);
});

test("Fleet spend in another currency: unavailable, budget not evaluated, same as talon agents", async ({ page }) => {
  const f = state().fixture;
  const row = cli(["agents", "--json"]).agents.find((a) => a.name === f.foreign_currency_use_case);
  expect(row.unavailable_fields).toEqual(["spend_day", "spend_month"]);
  expect(row.health).toBe("needs-attention");
  await pair(page, "/use-cases");
  const ui = page.getByRole("row", { name: new RegExp(`^${f.foreign_currency_use_case}`) });
  await expect(ui.getByText("unavailable")).toBeVisible();
  await expect(ui.getByText("€")).toHaveCount(0);
  await expect(ui.getByText(/budget not evaluated/)).toBeVisible();
  // Fleet health keeps its signal in the Attention column (#575), next to the use case's status.
  // "Flagged", never the status word "Needs attention" (one meaning per word).
  await expect(ui.getByTestId("fleet-attention").getByText("Flagged", { exact: true })).toBeVisible();
  await expect(ui.getByTestId("fleet-attention").getByText("Needs attention")).toHaveCount(0);
});

test("Overview: one scope for the whole page — spend, people and the trend are talon costs --period, for all tenants and for one", async ({ page }) => {
  const fmt = (v, cur) => new Intl.NumberFormat("en-US", { style: "currency", currency: cur, minimumFractionDigits: 2, maximumFractionDigits: v !== 0 && Math.abs(v) < 1 ? 4 : 2 }).format(v);
  const spend = (r) => Object.entries(r.current.receipt.amounts).sort(([a], [z]) => a.localeCompare(z)).map(([cur, v]) => fmt(v, cur)).join(" · ");
  // The trend's requests, summed over the table of the same buckets.
  const trendRequests = async () => {
    await page.getByRole("group", { name: "Trend metric" }).getByRole("button", { name: "Requests" }).click();
    await page.getByTestId("trend-table-toggle").click();
    const cells = await page.getByTestId("trend-table").locator("tbody tr td:nth-child(2)").allInnerTexts();
    return cells.reduce((s, c) => s + Number(c.replace(/,/g, "")), 0);
  };
  const all = cli(["costs", "--period", "7d", "--json", "--all-tenants"]);
  await pair(page, "/overview");
  await expect(page.getByTestId("period-bounds")).toContainText("all tenants");
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(spend(all));
  await expect(page.getByTestId("kpi-people").locator(".value")).toHaveText(String(all.current.active_consumers.humans));
  expect(await trendRequests()).toBe(all.current.model_requests);
  const def = cli(["costs", "--period", "7d", "--json", "--tenant", "default"]);
  await page.goto("/overview?tenant=default");
  await expect(page.getByTestId("period-bounds")).toContainText("tenant default");
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(spend(def));
  expect(await trendRequests()).toBe(def.current.model_requests);
  expect(all.current.model_requests).toBeGreaterThan(def.current.model_requests); // the fixture has traffic in tenant acme too
  // The period is the page's: another preset reads another report.
  await page.getByRole("group", { name: "Period (UTC)" }).getByRole("button", { name: "Today" }).click();
  await expect(page).toHaveURL(/period=today/);
  const today = cli(["costs", "--period", "today", "--json", "--tenant", "default"]);
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(spend(today));
});
