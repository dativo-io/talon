// @ts-check
// The fleet quickstart in a real browser (#575): the installation, the
// gateway, the synthetic provider and this console were all started by the
// quickstart.sh that `talon init --pack fleet-quickstart` writes
// (TestE2E_FleetQuickstart_ConsoleParityAndInterrupt runs it and then this
// spec, while it is still running). Nothing here is seeded: every record on
// these pages was written by `talon serve` for one of the script's seven
// requests. The spec pairs the way a person does (a one-time code typed into
// the page), and the rendered pages must show what the CLI says.
//
// TALON_FLEET_SCREENSHOTS=<dir> also writes the screenshots of this run.
const { test, expect } = require("@playwright/test");
const path = require("node:path");
const { state, pair, cli } = require("../helpers.js");

const shots = process.env.TALON_FLEET_SCREENSHOTS;
const shot = async (page, name) => {
  if (shots) await page.screenshot({ path: path.join(shots, name), fullPage: true });
};

test("the console of a running fleet quickstart: pairing in the browser, the three use cases as the CLI reports them, a verified record", async ({ page }) => {
  const f = state().fixture;
  await page.setViewportSize({ width: 1600, height: 900 });

  // Before pairing the page shows the pairing form and no data.
  await page.goto("/use-cases");
  await expect(page.locator("#pair")).toBeVisible();
  for (const name of f.use_cases) await expect(page.getByText(name, { exact: true })).toHaveCount(0);

  await pair(page, "/use-cases");

  // Use cases: one row each, rendered, with the values of `talon agents --json`.
  const agents = cli(["agents", "--json"]).agents;
  expect(agents.map((a) => a.name).sort()).toEqual([...f.use_cases].sort());
  for (const a of agents) {
    const row = page.getByRole("row", { name: new RegExp(`^${a.name}`) });
    await expect(row).toBeVisible();
    await expect(row.getByText("Enabled", { exact: true })).toBeVisible();
    // One allowed and one denied request each: the script's six governed requests.
    expect([a.name, a.state, a.requests, a.denied]).toEqual([a.name, "enabled", 2, 1]);
    const cells = row.getByRole("cell");
    await expect(cells.nth(6)).toHaveText(String(a.requests)); // Requests (1h) column
    await expect(cells.nth(7)).toHaveText(String(a.denied)); // Denied column
  }
  await shot(page, "fleet-quickstart-use-cases.png");

  // Overview: the page renders for this installation (no error state).
  await page.goto("/overview");
  await expect(page.locator("#pair")).toBeHidden();
  await expect(page.getByRole("heading").first()).toBeVisible();
  await shot(page, "fleet-quickstart-overview.png");

  // The stricter rule of one use case, told apart from the company list it
  // narrows. The company allows gpt-4o-mini and gpt-4o for every use case (the
  // provider's list); document-processing's own file allows gpt-4o-mini only.
  // "gpt-4o-mini" appears on every use case's page, so the rendered model rule
  // itself is read: exactly the one model, from the use case's file, on this
  // page, and no list of its own on the page of a use case that has none.
  const effective = (name) => cli(["agents", "show", name, "--effective", "--json"]).effective;
  const companyList = (name) => effective(name).providers.find((p) => p.name === "openai").allowed_models;
  const modelRule = () =>
    page
      .locator('section[aria-labelledby="eff-compiled"]')
      .getByRole("row")
      .filter({ has: page.locator("td:first-child code", { hasText: /^allowed_models$/ }) });

  expect(companyList("customer-support")).toEqual(["gpt-4o-mini", "gpt-4o"]);
  expect(effective("customer-support").allowed_models ?? []).toEqual([]);
  await page.goto("/use-cases/customer-support");
  await expect(modelRule()).toHaveCount(1);
  await expect(modelRule().getByRole("cell").nth(1)).toHaveText("none");

  expect(companyList("document-processing")).toEqual(["gpt-4o-mini", "gpt-4o"]);
  expect(effective("document-processing").allowed_models).toEqual(["gpt-4o-mini"]);
  await page.goto("/use-cases/document-processing");
  await expect(modelRule()).toHaveCount(1);
  await expect(modelRule().getByRole("cell").nth(1)).toHaveText("gpt-4o-mini");
  await expect(modelRule().getByRole("cell").nth(3)).toContainText("policies.models.allowed: gpt-4o-mini");
  await shot(page, "fleet-quickstart-use-case.png");

  // Evidence: an allowed and a denied decision, each verified by the console
  // as `talon audit show` verifies it.
  for (const id of [f.allowed, f.denied]) {
    expect(cli(["audit", "show", id, "--json"]).verification.state).toBe("valid");
    await page.goto(`/evidence/${id}`);
    await expect(page.getByText("Signature valid").first()).toBeVisible();
  }
  await shot(page, "fleet-quickstart-evidence.png");
});
