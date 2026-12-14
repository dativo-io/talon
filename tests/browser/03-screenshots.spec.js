// @ts-check
// Opt-in page screenshots for review and documentation (CONSOLE_SCREENSHOTS=<dir>).
// Not an assertion suite; skipped unless the variable is set.
const { test } = require("@playwright/test");
const path = require("node:path");
const { state, pair, writeRecords, caseGRecords } = require("./helpers.js");

const dir = process.env.CONSOLE_SCREENSHOTS;
test.skip(!dir, "set CONSOLE_SCREENSHOTS=<dir> to capture page screenshots");

for (const theme of ["light", "dark"]) {
  test(`screenshots (${theme})`, async ({ page }) => {
    const f = state().fixture;
    await page.setViewportSize({ width: 1360, height: 900 });
    await page.emulateMedia({ colorScheme: theme });
    await page.goto("/overview");
    await page.screenshot({ path: path.join(dir, `${theme}-00-pair.png`) });
    await pair(page, "/overview");
    const pages = [
      ["01-overview", "/overview"],
      ["02-use-cases", "/use-cases"],
      ["03-use-case", `/use-cases/${f.use_case}`],
      ["04-sessions", "/sessions"],
      ["05-session", `/sessions/${f.session}`],
      ["06-evidence", `/evidence/${f.export_denied_evidence}`],
      ["07-evidence-tampered", `/evidence/${f.tampered_evidence}`],
      ["08-costs", "/costs"],
      ["09-configuration", "/configuration"],
      ["10-system", "/system"],
      ["15-use-case-costs", `/use-cases/${f.use_case}#uc-economics`],
      ["16-evidence-export-denied", `/evidence/${f.export_denied_evidence}`],
      ["17-costs-all-tenants", "/costs"],
      ["18-session-proof", `/sessions/${f.session}?agent=${f.use_case}`],
      // Action Gateway (#205): records of refund-bot's genuine lifecycle (the
      // refund that needed approval, and the one the company rule denied).
      ["20-action-evidence", `/evidence/${f.action.approval_evidence}`],
      ["21-action-evidence-denied", `/evidence/${f.action.denied_evidence}`],
      // Approvals (#565): the request that waits for a decision, as the
      // operator finds it, and its detail (argument names only).
      ["22-approvals", "/approvals?state=unresolved"],
      ["23-approval-detail", `/approvals/${f.action.approvals.waiting}`],
      // AI economics (#645): one tenant, one application whose change in
      // spend is decomposed, the breakdown ranked in the second recorded
      // currency, and a tenant served through shared keys only.
      ["24-costs-tenant", "/costs?tenant=default"],
      ["25-costs-application", `/costs?tenant=default&agent=${f.cost_ops.support_use_case}`],
      ["26-costs-currency", "/costs?tenant=default&currency=EUR"],
      ["27-costs-no-attribution", `/costs?tenant=${f.cost_ops.retired_tenant}`],
    ];
    for (const [name, url] of pages) {
      await page.goto(url);
      await page.waitForLoadState("networkidle");
      await page.screenshot({ path: path.join(dir, `${theme}-${name}.png`), fullPage: true });
    }
    // Tokens and cache, opened (#584): a positive difference, a negative
    // one, and partial coverage with figures that have no value; the last
    // also at 390 px, below.
    const cacheShot = async (name, agent) => {
      await page.goto(`/costs?tenant=lab&agent=${agent}`);
      await page.waitForLoadState("networkidle");
      await page.getByTestId("details-tokens").locator("summary").first().click();
      await page.getByTestId("details-tokens").scrollIntoViewIfNeeded();
      await page.screenshot({ path: path.join(dir, `${theme}-${name}.png`), fullPage: true });
    };
    await cacheShot("30-cache-positive", "kb-assistant");
    await cacheShot("31-cache-negative", "one-shot-summaries");
    await cacheShot("32-cache-partial", "legacy-batch");
    // The Action Gateway block of refund-bot's effective policy, as rendered.
    await page.goto(`/use-cases/${f.action.use_case}`);
    await page.waitForLoadState("networkidle");
    await page.getByTestId("action-boundary").screenshot({ path: path.join(dir, `${theme}-19-action-policy.png`) });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto(`/sessions/${f.session}`);
    await page.waitForLoadState("networkidle");
    await page.screenshot({ path: path.join(dir, `${theme}-11-session-mobile.png`), fullPage: true });
    await page.goto("/overview");
    await page.waitForLoadState("networkidle");
    await page.screenshot({ path: path.join(dir, `${theme}-12-overview-mobile.png`), fullPage: true });
    for (const [name, url] of [["28-costs-mobile", "/costs?tenant=default"], ["29-sessions-mobile", "/sessions"]]) {
      await page.goto(url);
      await page.waitForLoadState("networkidle");
      await page.screenshot({ path: path.join(dir, `${theme}-${name}.png`), fullPage: true });
    }
    await cacheShot("33-cache-partial-mobile", "legacy-batch");
    // Case G (#533): the People Analytics broken runtime.
    await page.setViewportSize({ width: 1360, height: 900 });
    const cleanup = writeRecords(caseGRecords(f.use_case));
    try {
      for (const [name, url] of [["13-overview-case-g", "/overview?tenant=default"], ["14-system-case-g", "/system"]]) {
        await page.goto(url);
        await page.waitForLoadState("networkidle");
        await page.screenshot({ path: path.join(dir, `${theme}-${name}.png`), fullPage: true });
      }
    } finally {
      cleanup();
    }
  });
}
