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

  // One use case: the stricter model list of its own file is on the page.
  await page.goto("/use-cases/document-processing");
  await expect(page.getByText("gpt-4o-mini").first()).toBeVisible();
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
