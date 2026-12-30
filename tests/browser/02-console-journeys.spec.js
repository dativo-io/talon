// @ts-check
// The operator journeys of #539–#544 on the seeded People Analytics
// installation, in a real browser against the packaged console. Values the
// browser shows are compared with the talon CLI over the same files.
const fs = require("node:fs");
const path = require("node:path");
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
  await expect(bot).toContainText("Stopped: disabled by operator");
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
  // The list is the period report's: `talon costs --period 7d --sessions`.
  // With no tenant selected it is every tenant's, as on Costs: the scope is
  // named and each row says its tenant, never narrowed to one for the reader.
  const report = cli(["costs", "--period", "7d", "--sessions", "--all-tenants", "--json"]);
  await expect(page.getByTestId("period-bounds")).toContainText("all tenants");
  const listed = page.getByTestId("period-sessions");
  await expect(listed.locator("thead th", { hasText: "Tenant" })).toBeVisible();
  await expect(listed.locator("tbody tr")).toHaveCount(report.sessions.list.length);
  const elsewhere = report.sessions.list.find((s) => s.tenant_id !== "default");
  expect(elsewhere).toBeDefined();
  await expect(listed.getByRole("row").filter({ has: page.getByRole("link", { name: elsewhere.session_id, exact: true }) })).toContainText(elsewhere.tenant_id);
  const want = report.sessions.list.find((s) => s.session_id === f.session);
  const row = listed.getByRole("row").filter({ has: page.getByRole("link", { name: f.session, exact: true }) });
  await expect(row.getByText(`${want.requests} requests: ${want.denied} denied, ${want.failed} failed`)).toBeVisible();
  await expect(row.getByText("Unknown consumer")).toBeVisible();
  await expect(page.getByTestId("ungrouped-line")).toContainText(`over ${report.sessions.ungrouped.records} record`);
  // Sessions of every period stay one disclosure away, read when opened.
  await page.getByTestId("all-sessions").locator("summary").click();
  await expect(page.getByRole("region", { name: "Observed in evidence" }).getByRole("link", { name: f.session })).toBeVisible();
  await row.getByRole("link", { name: f.session, exact: true }).click();
  await expect(page.getByRole("heading", { name: `Session ${f.session}` })).toBeVisible();
  // Outcome first: decisions in words, the owner, and what Talon did not observe.
  const outcome = page.getByTestId("session-outcome");
  const read = await (await page.request.get(`/console/v1/sessions/${f.session}?tenant=default&agent=${f.use_case}`)).json();
  const sum = read.detail.summary;
  // A policy denial and a destination failure are counted apart, never as
  // one number of records with an error.
  expect(sum.denied).toBe(1);
  expect(sum.tool_calls_failed).toBe(1);
  await expect(outcome).toContainText(`1 policy denial · 1 destination failure · ${sum.allowed} of ${sum.record_count} records allowed`);
  await expect(outcome.getByText("Unknown consumer")).toBeVisible();
  await expect(page.getByTestId("in-period")).toHaveCount(0);
  await expect(page.getByTestId("observation-limit")).toHaveText("Talon records its own boundary; what the application did with the answer is not observed.");
  await expect(page.getByTestId("session-events").getByText("Denied by Talon, not sent", { exact: false })).toBeVisible();
  // The full fact list is behind one disclosure.
  await expect(page.getByText("Observed in evidence only (no lifecycle tracked)")).toBeHidden();
  await page.getByTestId("session-facts").locator("summary").click();
  await expect(page.getByText("Observed in evidence only (no lifecycle tracked)")).toBeVisible();

  const timeline = page.locator("ol.timeline");
  const item = (id) => timeline.locator("li", { has: page.getByRole("link", { name: id }) });
  // One sentence per record keeps decision, dispatch and the destination's answer apart.
  await expect(item(f.allowed_evidence).getByText("Talon allowed it — dispatched — destination responded", { exact: true })).toBeVisible();
  await expect(item(f.export_denied_evidence).getByText("Talon denied it — not dispatched", { exact: true })).toBeVisible();
  await expect(item(f.export_denied_evidence).getByText("hr_employee_export", { exact: true })).toBeVisible();
  // Talon allowed the SQL; the HR backend rejected it. Not a Talon denial.
  await expect(item(f.hr_rejected_evidence).getByText("Talon allowed it — dispatched — destination rejected it", { exact: true })).toBeVisible();
  await expect(item(f.hr_rejected_evidence).getByText("Talon denied", { exact: false })).toHaveCount(0);
  // A cache hit is not a provider dispatch.
  await expect(item(f.cache_hit_evidence).getByText("Served from Talon's cache", { exact: true })).toBeVisible();
  await expect(item(f.cache_hit_evidence).getByText("dispatched", { exact: false })).toHaveCount(0);
  // Every record links to its evidence.
  await expect(timeline.getByRole("link", { name: /^View evidence / })).toHaveCount(await timeline.locator("li").count());

  await item(f.export_denied_evidence).getByRole("link", { name: f.export_denied_evidence }).click();
  await expect(page.getByText("Signature valid")).toBeVisible();
  await expect(page.getByRole("cell", { name: "POLICY_DENIED_TOOL" })).toBeVisible();
  await page.reload(); // deep link to evidence survives refresh
  await expect(page.getByText("Signature valid")).toBeVisible();
});

test("A session with an owner that began before the period: the list marks it, its page shows both figures", async ({ page }) => {
  const f = state().fixture;
  await pair(page, `/sessions?agent=${f.use_case}&period=30d`);
  const report = cli(["costs", "--period", "30d", "--agent", f.use_case, "--sessions", "--json"]);
  const want = report.sessions.list.find((s) => s.session_id === f.owned_session);
  expect(want.owner_principal_id).toBe(f.owned_principal);
  expect(want.began_earlier).toBe(true);
  expect(want.requests).toBe(1);
  const usd = (n) => new Intl.NumberFormat("en-US", { style: "currency", currency: "USD", minimumFractionDigits: 2, maximumFractionDigits: 4 }).format(n);
  const row = page.getByTestId("period-sessions").getByRole("row").filter({ has: page.getByRole("link", { name: f.owned_session, exact: true }) });
  await expect(row.getByText(f.owned_principal, { exact: true })).toBeVisible();
  await expect(row.getByText("began before this period")).toBeVisible();
  // The row's cost is the period's, not the session's life.
  await expect(row.getByText(usd(want.spend.amounts.USD), { exact: true })).toBeVisible();
  // Every other session here has no consumer on its records.
  await expect(page.getByTestId("period-sessions").getByText("Unknown consumer")).toHaveCount(report.sessions.list.length - 1);
  await row.getByRole("link", { name: f.owned_session, exact: true }).click();
  await expect(page).toHaveURL(/period=30d/);
  const outcome = page.getByTestId("session-outcome");
  await expect(outcome.getByText(f.owned_principal, { exact: true })).toBeVisible();
  const read = await (await page.request.get(`/console/v1/sessions/${f.owned_session}?tenant=default&agent=${f.use_case}`)).json();
  expect(read.owner.principal_id).toBe(f.owned_principal);
  expect(read.detail.summary.total_cost).toBeGreaterThan(want.spend.amounts.USD);
  await expect(outcome.getByText(usd(read.detail.summary.total_cost), { exact: true })).toBeVisible();
  await expect(page.getByTestId("in-period")).toHaveText(`${usd(want.spend.amounts.USD)} of it in last 30 days; the session began earlier.`);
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
    await expect(page.getByTestId("kpi-cost-per-request").locator(".value")).toContainText("More than one currency");
    await expect(page.getByTestId("kpi-cost-per-request").locator(".value")).not.toContainText("$");
    await expect(page.getByTestId("kpi-people").locator(".value")).toHaveText(int(r.current.active_consumers.humans));
    await expect(page.getByTestId("warnings")).toContainText("Recorded in EUR and USD: totals stay apart, nothing is converted.");
    await expect(page.getByTestId("drivers-unavailable")).toContainText("more than one currency");
  }
  // One application with comparable records: the exact CLI figures.
  const uc = cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--agent", f.use_case]);
  expect(Object.keys(uc.current.receipt.amounts)).toEqual(["USD"]);
  await page.goto(`/costs?agent=${f.use_case}`);
  await expect(page.getByTestId("kpi-spend").locator(".value")).toHaveText(fmt(uc.current.receipt.amounts.USD, "USD"));
  await expect(page.getByTestId("kpi-requests").locator(".value")).toHaveText(int(uc.current.model_requests));
  await expect(page.getByTestId("kpi-cost-per-request").locator(".value")).toHaveText(fmt(uc.current.cost_per_request.value, "USD"));
  // The fixture's earlier days give this application a previous period:
  // the change is the report's, amount and percentage.
  expect(uc.change.spend.USD.relative).toBeDefined();
  await expect(page.getByTestId("kpi-spend").getByTestId("change")).toContainText("%");
  // An application first seen today has none: a change without a percentage.
  const fresh = cli(["costs", "--period", "7d", "--json", "--tenant", "default", "--agent", f.cost_ops.document_use_case]);
  expect(fresh.change.spend.USD.relative).toBeUndefined();
  expect(fresh.change.spend.USD.reasons).toEqual(["zero_baseline"]);
  await page.goto(`/costs?agent=${f.cost_ops.document_use_case}`);
  await expect(page.getByTestId("kpi-spend").getByTestId("change")).toContainText("no prior activity");
  await expect(page.getByTestId("kpi-spend").getByTestId("change")).not.toContainText("%");
  await page.goto(`/costs?agent=${f.use_case}`);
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

// #765: what the page says about prompt and response text is a statement
// about gateway evidence, and nothing more. The optional semantic cache
// (`cache.enabled`, off unless the file turns it on) keeps response text in
// cache.db whatever the evidence holds, so the page shows what this file sets
// for it, never that gateway requests store nothing, and never that a process
// runs with it.
test("Configuration: text is said to be absent from gateway evidence only; the semantic cache is shown as this file sets it; keys without effect are named", async ({ page }) => {
  const file = path.join(state().dir, "talon.config.yaml");
  const seeded = fs.readFileSync(file, "utf8");
  const org = page.getByRole("region", { name: "Organization baseline (shared)" });
  const fact = (label) => org.locator("dt", { hasText: label }).locator("xpath=following-sibling::dd[1]");
  try {
    // The seeded file: no cache block, no key without effect.
    await pair(page, "/configuration");
    await expect(fact("Prompt and response text")).toHaveText("not in gateway evidence");
    await expect(page.getByText("not stored for gateway requests")).toHaveCount(0);
    await expect(page.getByTestId("semantic-cache")).toHaveText("off in this file");
    await expect(page.getByTestId("unenforced-settings")).toHaveCount(0);
    await expect(page.getByText("Active configuration not proven.")).toBeVisible();

    // The cache turned on in the file: what it can keep, and still no claim
    // that a process runs with it.
    fs.writeFileSync(file, `${seeded}\ncache:\n  enabled: true\n`);
    await page.reload();
    await expect(page.getByTestId("semantic-cache")).toHaveText("on in this file: can keep response text in cache.db");
    await expect(fact("Prompt and response text")).toHaveText("not in gateway evidence");
    await expect(page.getByText("Active configuration not proven.")).toBeVisible();

    // Turned off explicitly.
    fs.writeFileSync(file, `${seeded}\ncache:\n  enabled: false\n`);
    await page.reload();
    await expect(page.getByTestId("semantic-cache")).toHaveText("off in this file");

    // A value that is neither on nor off is not guessed.
    fs.writeFileSync(file, `${seeded}\ncache:\n  enabled: maybe\n`);
    await page.reload();
    await expect(page.getByTestId("semantic-cache")).toHaveText("unknown: this file's cache block cannot be read as on or off");

    // The legacy logging keys, set to true and to false: named as without
    // effect, with what holds instead for the evidence, the cache and native
    // runs. Their values are shown nowhere as a fact.
    const withKeys = seeded.replace("  organization_policy:\n", "  organization_policy:\n    log_prompts: true\n    log_responses: false\n");
    expect(withKeys).not.toBe(seeded);
    fs.writeFileSync(file, withKeys);
    await page.reload();
    const notice = page.getByTestId("unenforced-settings");
    await expect(notice).toContainText("gateway.organization_policy.log_prompts");
    await expect(notice).toContainText("gateway.organization_policy.log_responses");
    await expect(notice).toContainText("gateway evidence holds no prompt or response text");
    await expect(notice).toContainText("the optional semantic cache (cache.enabled) can store response text");
    await expect(notice).toContainText("audit.include_prompts");
    await expect(notice).not.toContainText("stores no prompt or response text");
    await expect(fact("Prompt and response text")).toHaveText("not in gateway evidence");
    await expect(page.getByTestId("semantic-cache")).toHaveText("off in this file");
  } finally {
    fs.writeFileSync(file, seeded);
  }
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
