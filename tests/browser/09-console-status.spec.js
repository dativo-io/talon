// @ts-check
// The use-case status (#575), in a real browser over the seeded
// installation: the AI Use Cases list and each use case's page show the
// Status and Next step `talon agents show <name>` prints, through the states
// an operator meets after registering an application: not active (nothing
// serves it), waiting for its first request (a running Talon process loaded
// it), working (an authenticated request evaluated under the current policy,
// served now). Fleet health "healthy" is never shown as a green verdict.
const { test, expect } = require("@playwright/test");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { state, pair, cli, writeRecords, runtimeRecord } = require("./helpers.js");

test.describe.configure({ mode: "serial" });

const NEW = "first-app";

function cliText(args) {
  const st = state();
  const r = spawnSync(st.bin, args, { env: { ...process.env, ...st.env, TALON_GATEWAY_CONFIG: `${st.dir}/talon.config.yaml` }, cwd: st.dir, encoding: "utf8" });
  if (r.status !== 0) throw new Error(`talon ${args.join(" ")} failed (${r.status}): ${r.stderr}`);
  return r.stdout;
}

// cliStatus is the Status line and the Next block `talon agents show <name>` prints.
function cliStatus(name) {
  const lines = cliText(["agents", "show", name]).split("\n");
  const prefix = "  Status      ";
  const status = (lines.find((l) => l.startsWith(prefix)) ?? "").slice(prefix.length);
  const i = lines.indexOf("Next");
  const next = i >= 0 ? lines[i + 1].slice(2) : "";
  const commands = [];
  for (let j = i + 2; i >= 0 && j < lines.length && lines[j].startsWith("    "); j++) commands.push(lines[j].slice(4));
  return { status, next, commands };
}

// expectStatus checks one use case on the list and on its page against the
// CLI, and against the code the test expects (when given).
async function expectStatus(page, name, tenant, code, beforeEachRead = () => {}) {
  beforeEachRead();
  const want = cliStatus(name);
  expect(want.status, `talon agents show ${name} prints a Status`).not.toBe("");
  await page.goto(`/use-cases?tenant=${encodeURIComponent(tenant)}`);
  const row = page.getByRole("row", { name: new RegExp(`^${name}`) });
  const badge = row.getByTestId("use-case-status");
  await expect(badge).toHaveText(want.status);
  if (code) await expect(badge).toHaveAttribute("data-code", code);
  await expect(row.getByText("Healthy", { exact: true })).toHaveCount(0);

  beforeEachRead();
  await page.goto(`/use-cases/${encodeURIComponent(name)}?tenant=${encodeURIComponent(tenant)}`);
  const card = page.getByRole("region", { name: "Status", exact: true });
  await expect(card.getByTestId("use-case-status")).toHaveText(want.status);
  if (code) await expect(card.getByTestId("use-case-status")).toHaveAttribute("data-code", code);
  const next = card.getByTestId("use-case-next");
  await expect(next).toContainText(want.next);
  for (const c of want.commands) await expect(next.getByText(c, { exact: true })).toBeVisible();
  return want;
}

test("not active, waiting for its first request, working: the list and the page say what talon agents show says", async ({ page }) => {
  const st = state();
  const refund = st.fixture.action.use_case; // its genuine Action Gateway lifecycle verifies under the current policy
  const dir = path.join(st.dir, "agents", NEW);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, "agent.talon.yaml"), `agent:\n  name: ${NEW}\n  version: "1.0.0"\npolicies:\n  cost_limits:\n    monthly: 20\n`);
  let removeRecords = () => {};
  try {
    await pair(page, "/use-cases");

    // 1. No Talon process runs in this suite. The registered use case is
    // not active; so is refund-bot, whose earlier requests verified: a
    // request recorded earlier is not a connection now. Every other use case
    // reads what the CLI prints too (disabled, needs attention).
    expect(cli(["agents", "--json"]).agents.find((a) => a.name === NEW)?.health).toBe("healthy");
    const first = await expectStatus(page, NEW, "default", "not_active");
    // The search dropdown shows its Attention as the list does: no signal
    // reads "—", never a green "Healthy" for a use case nothing serves.
    await page.getByRole("searchbox").fill(NEW);
    const hit = page.getByRole("listbox", { name: "Search results" }).getByRole("link", { name: new RegExp(`^${NEW}`) });
    await expect(hit.getByTestId("fleet-attention")).toHaveText("—");
    await expect(hit.getByTestId("fleet-attention")).toHaveAttribute("data-health", "healthy");
    await expect(hit.getByText("Healthy", { exact: true })).toHaveCount(0);
    await expect(hit.locator(".badge.tone-ok")).toHaveCount(0);
    // The Summary's words match the list's (#575): the fleet signal is
    // Attention, and the last request has no window.
    const stateNow = page.getByRole("region", { name: "State now" });
    await expect(stateNow.getByText("Attention", { exact: true })).toBeVisible();
    await expect(stateNow.getByText("Fleet health", { exact: true })).toHaveCount(0);
    await expect(stateNow.getByText("Last request (any time)", { exact: true })).toBeVisible();
    await page.goto("/use-cases?tenant=default");
    await expect(page.locator("table thead").getByText("Last request (any time)", { exact: true })).toBeVisible();
    expect(first.next).toContain("No Talon process of this installation is running");
    const before = await expectStatus(page, refund, "default", "not_active");
    expect(before.next).toContain("The newest request verified, but that was earlier.");
    for (const a of cli(["agents", "--json"]).agents) {
      if (a.name !== NEW && a.name !== refund) await expectStatus(page, a.name, a.tenant_id);
    }

    // 2. A running `talon serve --gateway` reports both use cases loaded,
    // as talon serve writes it. Records are re-written before each read so
    // the heartbeat stays fresh.
    const reportOf = (n) => cli(["agents", "show", n, "--effective", "--json"]);
    const mine = reportOf(NEW);
    const agents = [NEW, refund].map((n) => ({ name: n, tenant_id: "default", enabled: true, policy_digest: reportOf(n).current_files.policy_digest }));
    const heartbeat = () => {
      const now = new Date().toISOString();
      removeRecords = writeRecords([runtimeRecord({
        instance_id: "browser-gw-status", roles: ["gateway"], started_at: new Date(Date.now() - 3600_000).toISOString(),
        gateway_config: { path: mine.current_files.gateway_config.path, digest: mine.current_files.gateway_config.digest, loaded_at: now },
        catalog: { active_generation: "g-status", scan_digest: "s-status", activated_at: now, reload_enabled: true, reload_rejected: false, agents },
        agent_keys: { declared: 0, loaded: 0 },
      })]);
    };
    const waiting = await expectStatus(page, NEW, "default", "waiting_for_first_request", heartbeat);
    expect(waiting.status).toBe("Waiting for its first request");
    // A request with a wrong key matches no use case: the step does not claim nothing arrived.
    expect(waiting.next).toContain("no request with its use-case key is recorded yet");
    expect(waiting.next).toContain("invalid_agent_key");

    // 3. refund-bot's newest request was authenticated and evaluated under
    // the current policy, and a running process serves it now: working.
    const working = await expectStatus(page, refund, "default", "working", heartbeat);
    expect(working.status).toBe("Working");
    expect(working.next).toContain("Nothing to do");
    // Only "Working" is green, and the page's reading is the CLI's.
    heartbeat();
    await page.goto(`/use-cases/${refund}?tenant=default`);
    const card = page.getByRole("region", { name: "Status", exact: true });
    await expect(card.locator(".badge.tone-ok")).toHaveText("Working");
    const v = reportOf(refund).verification;
    await expect(card.getByTestId("connection-reading").locator("[data-code]")).toHaveAttribute("data-code", v.reading.code);
    heartbeat();
    await page.goto("/use-cases?tenant=default");
    const firstRow = page.getByRole("row", { name: new RegExp(`^${NEW}`) });
    await expect(firstRow.locator(".badge.tone-ok")).toHaveCount(0);
    await expect(firstRow.getByTestId("fleet-attention")).toHaveText("—");
  } finally {
    removeRecords();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// A policy file changed and the application has not sent a request since
// (the operator's question: which policy is active now, and what do I do?).
// Three states that need three different answers, on the same use case and
// the same signed record, each checked against `talon agents show`:
//   - the running process loaded the change: active, awaiting traffic; send
//     one safe request, do not restart;
//   - the running process rejected the change: not active; fix the file;
//   - nothing runs: not active; start the runtime.
// From the Summary the operator reaches the exact record the status names
// through Policy & Runtime, and comes back to the same use case and tenant.
// CONSOLE_SCREENSHOTS=<dir> also writes the views (light, dark, 1360 and 390 px).
test("a policy change before the next request: awaiting traffic, rejected, stopped", async ({ page }) => {
  const st = state();
  const shots = process.env.CONSOLE_SCREENSHOTS;
  const refund = st.fixture.action.use_case;
  const file = path.join(st.dir, "agents", refund, "agent.talon.yaml");
  const original = fs.readFileSync(file, "utf8");
  const reportOf = (n) => cli(["agents", "show", n, "--effective", "--json"]);
  let removeRecords = () => {};
  // serve returns the heartbeat of a running gateway that activated its
  // generation when serve was called; each heartbeat only refreshes the record.
  const serve = (digest, catalog = {}) => {
    const activated = new Date().toISOString();
    return () => beat(digest, activated, catalog);
  };
  const beat = (digest, activated, catalog) => {
    const now = new Date().toISOString();
    const r = reportOf(refund);
    removeRecords = writeRecords([runtimeRecord({
      instance_id: "browser-gw-status", roles: ["gateway"], started_at: new Date(Date.now() - 3600_000).toISOString(),
      gateway_config: { path: r.current_files.gateway_config.path, digest: r.current_files.gateway_config.digest, loaded_at: now },
      catalog: { active_generation: "g-change", scan_digest: "s-change", activated_at: activated, reload_enabled: true, reload_interval_ms: 2000, reload_rejected: false,
        agents: [{ name: refund, tenant_id: "default", enabled: true, policy_digest: digest }], ...catalog },
      agent_keys: { declared: 0, loaded: 0 },
    })]);
  };
  const capture = async (name) => {
    if (!shots) return;
    for (const theme of ["light", "dark"]) {
      for (const [label, width] of [["desktop", 1360], ["mobile", 390]]) {
        await page.emulateMedia({ colorScheme: theme });
        await page.setViewportSize({ width, height: 900 });
        await page.waitForLoadState("networkidle");
        await page.screenshot({ path: path.join(shots, `policy-change-${name}-${theme}-${label}.png`) });
      }
    }
    await page.emulateMedia({ colorScheme: "light" });
    await page.setViewportSize({ width: 1280, height: 720 });
  };
  try {
    await pair(page, "/use-cases");
    const before = reportOf(refund);
    const record = before.last_decision.evidence_id;
    const oldDigest = before.current_files.policy_digest;

    // The rule that asks for a reviewer is tightened: another action policy.
    expect(original).toContain('value: "50.00"');
    fs.writeFileSync(file, original.replace('value: "50.00"', 'value: "40.00"'));
    const newDigest = reportOf(refund).current_files.policy_digest;
    expect(newDigest).not.toBe(oldDigest);

    // 1. Loaded, and the last verified request came before that.
    const loaded = serve(newDigest);
    const waiting = await expectStatus(page, refund, "default", "awaiting_traffic", loaded);
    expect(waiting.status).toBe("Policy active · Awaiting traffic");
    expect(waiting.next).toContain(record);
    expect(waiting.next).toContain("no restart is needed");
    expect(waiting.next).toContain(`send one safe test request from ${refund}`);
    const card = page.getByRole("region", { name: "Status", exact: true });
    await expect(card.locator(".badge.tone-ok")).toHaveCount(0);
    await expect(card.getByTestId("connection-reading").locator("[data-code]")).toHaveAttribute("data-code", "traffic_observed_policy_differs");
    await expect(card.locator(".badge.tone-accent")).toHaveText(waiting.status);
    await expect(card.locator(".badge.tone-warn, .badge.tone-error")).toHaveCount(0);
    // At 320 CSS px the status and its next step stay inside the card.
    await page.setViewportSize({ width: 320, height: 800 });
    const box = await card.boundingBox();
    for (const id of ["use-case-status", "use-case-next"]) {
      const b = await card.getByTestId(id).boundingBox();
      expect(b.x + b.width, `${id} fits the Status card at 320 px`).toBeLessThanOrEqual(box.x + box.width + 1);
    }
    await page.setViewportSize({ width: 1280, height: 720 });
    await capture("awaiting-summary");

    // Summary -> the record the status names, by keyboard-reachable links,
    // and back to the same use case and tenant.
    // Two activations, both links named for where they lead.
    await card.getByRole("link", { name: "View policy and verification" }).click();
    await expect(page).toHaveURL(new RegExp(`/use-cases/${refund}\\?tenant=default#uc-effective$`));
    const report = page.getByTestId("effective-policy");
    await expect(report.getByTestId("report-read-at")).toContainText("UTC");
    const last = report.getByRole("region", { name: "4. Last recorded decision" });
    await expect(last.getByText("Signature valid")).toBeVisible();
    await last.getByRole("link", { name: record }).click();
    await expect(page).toHaveURL(new RegExp(`/evidence/${record}\\?tenant=default`));
    await expect(page.getByText("Signature valid").first()).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`/use-cases/${refund}\\?tenant=default#uc-effective$`));
    await expect(page.getByRole("region", { name: "Status", exact: true }).getByTestId("use-case-status")).toHaveText(waiting.status);

    loaded();
    await page.goto("/use-cases?tenant=default");
    await expect(page.getByRole("row", { name: new RegExp(`^${refund}`) }).getByTestId("use-case-status")).toHaveText(waiting.status);
    await capture("awaiting-list");

    // 2. The running process rejected the change and serves the earlier file.
    const rejected = serve(oldDigest, { reload_rejected: true, rejected_digest: "s-rejected", rejected_at: new Date().toISOString(), rejected_causes: [`agents/${refund}/agent.talon.yaml: synthetic rejection of the fixture`] });
    const failed = await expectStatus(page, refund, "default", "not_active", rejected);
    expect(failed.status).toBe("Not active");
    expect(failed.next).toContain("rejected the last change to the fleet and keeps serving the previous one");
    expect(failed.next).toContain("synthetic rejection of the fixture");
    expect(failed.next).not.toContain("send one safe test request");
    await capture("rejected-summary");

    // 3. Nothing runs: the runtime step, not a request.
    removeRecords();
    removeRecords = () => {};
    const stopped = await expectStatus(page, refund, "default", "not_active");
    expect(stopped.next).toContain("no Talon process of this installation is running");

    // 4. The earlier file is restored and loaded: the same record verifies
    // under the current policy again.
    fs.writeFileSync(file, original);
    const working = await expectStatus(page, refund, "default", "working", serve(oldDigest));
    expect(working.status).toBe("Working");
  } finally {
    fs.writeFileSync(file, original);
    removeRecords();
  }
});

// The Summary and the policy report are two reads. In a page that is already
// open, Refresh reads both again, so an earlier report never sits under a
// newer status as if it confirmed it. While the report is being read again
// the page says so and keeps the time of what it shows; when that read fails
// it says the report is unavailable instead of showing the earlier one.
test("Refresh in an open use-case page re-reads the status and the policy report", async ({ page }) => {
  const st = state();
  const refund = st.fixture.action.use_case;
  const file = path.join(st.dir, "agents", refund, "agent.talon.yaml");
  const original = fs.readFileSync(file, "utf8");
  const reportOf = (n) => cli(["agents", "show", n, "--effective", "--json"]);
  let removeRecords = () => {};
  const beat = (digest, activated) => {
    const now = new Date().toISOString();
    const r = reportOf(refund);
    removeRecords = writeRecords([runtimeRecord({
      instance_id: "browser-gw-status", roles: ["gateway"], started_at: new Date(Date.now() - 3600_000).toISOString(),
      gateway_config: { path: r.current_files.gateway_config.path, digest: r.current_files.gateway_config.digest, loaded_at: now },
      catalog: { active_generation: "g-refresh", scan_digest: "s-refresh", activated_at: activated, reload_enabled: true, reload_interval_ms: 2000, reload_rejected: false,
        agents: [{ name: refund, tenant_id: "default", enabled: true, policy_digest: digest }] },
      agent_keys: { declared: 0, loaded: 0 },
    })]);
  };
  try {
    await pair(page, "/use-cases");
    const oldDigest = reportOf(refund).current_files.policy_digest;
    beat(oldDigest, new Date(Date.now() - 1800_000).toISOString());
    await page.goto(`/use-cases/${refund}?tenant=default`);
    const card = page.getByRole("region", { name: "Status", exact: true });
    const report = page.getByTestId("effective-policy");
    await expect(card.getByTestId("use-case-status")).toHaveText("Working");
    await expect(report.locator(`code[title="${oldDigest}"]`)).toBeVisible();

    // The policy changes and the running process loads it, with the page open.
    fs.writeFileSync(file, original.replace('value: "50.00"', 'value: "40.00"'));
    const newDigest = reportOf(refund).current_files.policy_digest;
    const activated = new Date().toISOString();
    beat(newDigest, activated);

    // A slow policy report: the status is already the new one, and the
    // page says that the report under it is still the earlier read.
    await page.route("**/effective-policy*", async (route) => { await new Promise((r) => setTimeout(r, 1500)); await route.continue(); });
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(card.getByTestId("use-case-status")).toHaveText("Policy active · Awaiting traffic");
    await expect(report.getByTestId("report-refreshing")).toBeVisible();
    await expect(report.locator(`code[title="${newDigest}"]`)).toBeVisible();
    await expect(report.getByTestId("report-refreshing")).toHaveCount(0);
    await expect(report.getByTestId("report-read-at")).toContainText("UTC");
    await page.unroute("**/effective-policy*");

    // The same view after a fresh navigation.
    beat(newDigest, activated);
    await page.goto(`/use-cases/${refund}?tenant=default`);
    await expect(card.getByTestId("use-case-status")).toHaveText("Policy active · Awaiting traffic");
    await expect(report.locator(`code[title="${newDigest}"]`)).toBeVisible();

    // A failed read of the report: unavailable, never the earlier one.
    await page.route("**/effective-policy*", (route) => route.abort());
    beat(newDigest, activated);
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(report.getByRole("alert")).toBeVisible();
    await expect(report.locator(`code[title="${newDigest}"]`)).toHaveCount(0);
    await expect(card.getByTestId("use-case-status")).toHaveText("Policy active · Awaiting traffic");
    await page.unroute("**/effective-policy*");
  } finally {
    fs.writeFileSync(file, original);
    removeRecords();
  }
});
