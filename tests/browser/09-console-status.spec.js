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
const { editSeed, state, pair, cli, writeRecords, runtimeRecord } = require("./helpers.js");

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

const reportOf = (n) => cli(["agents", "show", n, "--effective", "--json"]);

// policyFixture is refund-bot's file, and a running gateway as `talon serve
// --gateway` reports it: serve(digest) activates a generation with that agent
// file and returns its heartbeat, which refreshes the record and leaves the
// activation time alone. restore puts the file and the records back.
function policyFixture() {
  const st = state();
  const name = st.fixture.action.use_case;
  const file = path.join(st.dir, "agents", name, "agent.talon.yaml");
  const original = fs.readFileSync(file, "utf8");
  let removeRecords = () => {};
  const f = {
    name,
    digest: () => reportOf(name).current_files.policy_digest,
    // The rule that asks for a reviewer is tightened: another action policy.
    tighten: () => {
      expect(original).toContain('value: "50.00"');
      fs.writeFileSync(file, original.replace('value: "50.00"', 'value: "40.00"'));
      return f.digest();
    },
    serve: (digest, catalog = {}, config = {}) => {
      const activated = new Date().toISOString();
      return () => {
        const now = new Date().toISOString();
        const gw = reportOf(name).current_files.gateway_config;
        removeRecords = writeRecords([runtimeRecord({
          instance_id: "browser-gw-status", roles: ["gateway"], started_at: new Date(Date.now() - 3600_000).toISOString(),
          gateway_config: { path: gw.path, digest: gw.digest, loaded_at: now, ...config },
          catalog: { active_generation: "g-change", scan_digest: "s-change", activated_at: activated, reload_enabled: true, reload_interval_ms: 2000, reload_rejected: false,
            agents: [{ name, tenant_id: "default", enabled: true, policy_digest: digest }], ...catalog },
          agent_keys: { declared: 0, loaded: 0 },
        })]);
      };
    },
    stop: () => { removeRecords(); removeRecords = () => {}; },
    restoreFile: () => fs.writeFileSync(file, original),
    restore: () => { f.restoreFile(); f.stop(); },
  };
  return f;
}

// hold keeps every request that matches from reaching the server until the
// test releases it; end releases and removes the barrier, whatever happened.
async function hold(page, matches) {
  let release = () => {};
  const gate = new Promise((resolve) => { release = () => resolve(undefined); });
  const handler = async (route) => { await gate; await route.continue().catch(() => { /* aborted by the page meanwhile */ }); };
  await page.route(matches, handler);
  return { release, end: async () => { release(); await page.unroute(matches, handler); } };
}
const detailOf = (name, tenant) => (url) => url.pathname.endsWith(`/use-cases/${name}`) && url.searchParams.get("tenant") === tenant;
const policyOf = (name, tenant) => (url) => url.pathname.endsWith(`/use-cases/${name}/effective-policy`) && url.searchParams.get("tenant") === tenant;

// expectInViewport: the element lies inside the page as it is first shown,
// not only inside its card (a card can itself be wider than the screen).
async function expectInViewport(page, locator, what) {
  const box = await locator.evaluate((el) => { const r = el.getBoundingClientRect(); return { left: r.left + window.scrollX, right: r.right + window.scrollX, width: document.documentElement.clientWidth }; });
  expect(box.left, `${what}: left edge`).toBeGreaterThanOrEqual(0);
  expect(box.right, `${what}: right edge in a ${box.width} px viewport`).toBeLessThanOrEqual(box.width + 0.5);
}

// tabTo presses Tab until the link has the focus, as a keyboard user would.
async function tabTo(page, locator, limit = 80) {
  for (let i = 1; i <= limit; i++) {
    await page.keyboard.press("Tab");
    if (await locator.evaluate((el) => el === document.activeElement)) {
      const outline = await locator.evaluate((el) => getComputedStyle(el).outlineStyle);
      expect(outline, "the focused link shows its focus").not.toBe("none");
      return i;
    }
  }
  throw new Error(`not reached in ${limit} Tabs: ${locator}`);
}

// A policy file changed and the application has not sent a request since
// (the operator's question: which policy is active now, and what do I do?).
// Three states that need three different answers, on the same use case and
// the same signed record, each checked against `talon agents show`:
//   - the running process loaded the change: active, awaiting traffic; send
//     one safe request, do not restart;
//   - the running process rejected the change: not active; fix the file;
//   - nothing runs: not active; start the runtime;
//   - the gateway config on disk is not the loaded one: restart or restore,
//     although the newest record matches the files (never "Working").
// From the Summary the operator reaches the exact record the status names
// through Policy & Runtime, and comes back to the same use case and tenant.
// CONSOLE_SCREENSHOTS=<dir> also writes the views (light, dark, 1360 and 390 px).
test("a policy change before the next request: awaiting traffic, rejected, stopped", async ({ page }) => {
  const shots = process.env.CONSOLE_SCREENSHOTS;
  const f = policyFixture();
  const refund = f.name;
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

    const newDigest = f.tighten();
    expect(newDigest).not.toBe(oldDigest);

    // 1. Loaded, and the last verified request came before that.
    const loaded = f.serve(newDigest);
    const waiting = await expectStatus(page, refund, "default", "awaiting_traffic", loaded);
    expect(waiting.status).toBe("Policy active · Awaiting traffic");
    expect(waiting.next).toContain(record);
    expect(waiting.next).toContain("no restart is needed");
    expect(waiting.next).toContain(`Send one safe test request with synthetic data from ${refund}`);
    const card = page.getByRole("region", { name: "Status", exact: true });
    await expect(card.locator(".badge.tone-ok")).toHaveCount(0);
    await expect(card.getByTestId("connection-reading").locator("[data-code]")).toHaveAttribute("data-code", "traffic_observed_policy_differs");
    await expect(card.locator(".badge.tone-accent")).toHaveText(waiting.status);
    await expect(card.locator(".badge.tone-warn, .badge.tone-error")).toHaveCount(0);
    // The policy report of the same page says the same: the step, the
    // historical difference in words, and no warning for it.
    const verification = page.getByTestId("verification");
    await expect(verification.getByTestId("verification-next")).toHaveAttribute("data-code", "send_check_request");
    await expect(verification.getByTestId("verification-reading")).toHaveClass(/(^| )info( |$)/);
    await expect(verification.getByTestId("verification-reading")).toContainText("the action policy digest on the record differs from the current one");
    await expect(verification.locator('[data-boundary="action_gateway"]').getByText("Recorded policy digest differs from the current files")).toHaveClass(/tone-info/);

    // The status, its step and its link lie inside the screen itself on a
    // phone, at 200% zoom (half the CSS width) and with the text alone
    // doubled.
    const parts = [card, card.getByTestId("use-case-status"), card.getByTestId("use-case-next"), card.getByRole("link", { name: "View policy and verification" }), card.getByTestId("connection-reading")];
    for (const width of [390, 320, 640]) {
      await page.setViewportSize({ width, height: 800 });
      for (const [i, part] of parts.entries()) await expectInViewport(page, part, `part ${i} at ${width} px`);
    }
    await page.setViewportSize({ width: 1280, height: 720 });
    await card.evaluate((el) => {
      const all = [el, ...el.querySelectorAll("*")].map((e) => [e, parseFloat(getComputedStyle(e).fontSize)]);
      for (const [e, px] of all) e.style.fontSize = `${px * 2}px`;
    });
    for (const [i, part] of parts.entries()) await expectInViewport(page, part, `part ${i} with doubled text`);
    expect(await card.evaluate((el) => [...el.querySelectorAll("*")].filter((e) => e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).display !== "inline").length), "nothing in the card is cut off with doubled text").toBe(0);
    loaded();
    await page.reload();
    await expect(card.getByTestId("use-case-status")).toHaveText(waiting.status);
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
    const rejected = f.serve(oldDigest, { reload_rejected: true, rejected_digest: "s-rejected", rejected_at: new Date().toISOString(), rejected_causes: [`agents/${refund}/agent.talon.yaml: synthetic rejection of the fixture`] });
    const failed = await expectStatus(page, refund, "default", "not_active", rejected);
    expect(failed.status).toBe("Not active");
    expect(failed.next).toContain("rejected the last change to the fleet and keeps serving the previous one");
    expect(failed.next).toContain("synthetic rejection of the fixture");
    expect(failed.next).not.toContain("Send one safe test request");
    await capture("rejected-summary");

    // 3. Nothing runs: the runtime step, not a request.
    f.stop();
    const stopped = await expectStatus(page, refund, "default", "not_active");
    expect(stopped.next).toContain("no Talon process of this installation is running");

    // 4. The earlier file is restored and loaded: the same record verifies
    // under the current policy again.
    f.restoreFile();
    const working = await expectStatus(page, refund, "default", "working", f.serve(oldDigest));
    expect(working.status).toBe("Working");

    // 5. The same files and the same record, and a gateway that loaded
    // another gateway config when it started. refund-bot's requests arrive
    // at the Action Gateway, which every serve process decides.
    const pending = await expectStatus(page, refund, "default", "needs_attention", f.serve(oldDigest, {}, { digest: "0".repeat(64) }));
    expect(pending.next).toContain("The gateway config on disk is not the one in force");
    expect(pending.next).toContain("restart `talon serve`; if it is not, restore the file");
    await expect(card.locator(".badge.tone-ok")).toHaveCount(0);
    await expect(card.getByTestId("connection-reading").locator("[data-code]")).toHaveAttribute("data-code", "traffic_observed_policy_matches");
    await expect(page.getByTestId("verification-reading")).toHaveClass(/(^| )warn( |$)/);
    await capture("pending-config-summary");
  } finally {
    f.restore();
  }
});

// The Summary and the policy report are two reads that can finish in either
// order. Refresh in an open page reads each of them once, and whichever is
// late is shown as the earlier read it is, with its own time: the old green
// status never stands above a newer report as if it were the state now. The
// focus stays on Refresh and the report's section stays mounted.
test("Refresh: either read may be late, and neither passes as current", async ({ page }) => {
  const f = policyFixture();
  const gets = { detail: 0, policy: 0 };
  let barrier = { release: () => {}, end: async () => {} };
  try {
    await pair(page, "/use-cases");
    const oldDigest = f.digest();
    f.serve(oldDigest)();
    await page.goto(`/use-cases/${f.name}?tenant=default`);
    const card = page.getByRole("region", { name: "Status", exact: true });
    const report = page.getByTestId("effective-policy");
    const status = card.getByTestId("use-case-status");
    const refresh = page.getByRole("button", { name: "Refresh" });
    const shows = (digest) => report.locator(`code[title="${digest}"]`);
    await expect(status).toHaveText("Working");
    await expect(shows(oldDigest)).toBeVisible();
    page.on("request", (r) => {
      const u = new URL(r.url());
      if (detailOf(f.name, "default")(u)) gets.detail++;
      if (policyOf(f.name, "default")(u)) gets.policy++;
    });
    await report.evaluate((el) => { el.dataset.sameNode = "yes"; });

    // The policy changes and the running process loads it, with the page open.
    const newDigest = f.tighten();
    const loaded = f.serve(newDigest);
    loaded();

    // 1. The Summary is late, the report is new.
    barrier = await hold(page, detailOf(f.name, "default"));
    await refresh.focus();
    await page.keyboard.press("Enter");
    await expect(shows(newDigest)).toBeVisible();
    await expect(report.getByTestId("report-refreshing")).toHaveCount(0);
    await expect(card.getByTestId("status-refreshing")).toContainText(/This earlier one was read at \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} UTC and may no longer hold/);
    await expect(card.getByText("Earlier status", { exact: true })).toBeVisible();
    await expect(status).toHaveText("Working");
    await expect(card.locator(".badge.tone-ok")).toHaveCount(0);
    await expect(page.getByText("No finding:")).toHaveCount(0);
    await expect(refresh).toBeFocused();
    await page.setViewportSize({ width: 390, height: 800 });
    await expectInViewport(page, card.getByTestId("status-refreshing"), "the notice at 390 px");
    await page.setViewportSize({ width: 1280, height: 720 });
    barrier.release();
    await expect(status).toHaveText("Policy active · Awaiting traffic");
    await expect(card.getByTestId("status-refreshing")).toHaveCount(0);
    await expect(card.getByText("Earlier status", { exact: true })).toHaveCount(0);
    await expect(refresh).toBeFocused();
    await expect(report).toHaveAttribute("data-same-node", "yes");
    expect(gets).toEqual({ detail: 1, policy: 1 });
    await barrier.end();

    // 2. The other way round: the file is restored, the report is late.
    f.restoreFile();
    f.serve(oldDigest)();
    barrier = await hold(page, policyOf(f.name, "default"));
    await page.keyboard.press("Enter");
    await expect(status).toHaveText("Working");
    await expect(card.getByTestId("status-refreshing")).toHaveCount(0);
    await expect(report.getByTestId("report-refreshing")).toContainText("may be older than the status above");
    await expect(shows(newDigest)).toBeVisible();
    barrier.release();
    await expect(shows(oldDigest)).toBeVisible();
    await expect(report.getByTestId("report-refreshing")).toHaveCount(0);
    await expect(report.getByTestId("report-read-at")).toContainText("UTC");
    await expect(refresh).toBeFocused();
    expect(gets).toEqual({ detail: 2, policy: 2 });
    await barrier.end();

    // 3. A failed read of the report: unavailable, never the earlier one.
    await page.route("**/effective-policy*", (route) => route.abort());
    f.serve(oldDigest)();
    await refresh.click();
    await expect(report.getByRole("alert")).toBeVisible();
    await expect(shows(oldDigest)).toHaveCount(0);
    await expect(status).toHaveText("Working");
    await page.unroute("**/effective-policy*");

    // 4. The tenant is switched while a refresh of the earlier one is held:
    // nothing of the earlier tenant stays or arrives late.
    await refresh.click();
    await expect(shows(oldDigest)).toBeVisible();
    const record = reportOf(f.name).last_decision.evidence_id;
    await expect(report.getByRole("link", { name: record }).first()).toBeVisible();
    barrier = await hold(page, (url) => detailOf(f.name, "default")(url) || policyOf(f.name, "default")(url));
    await refresh.click();
    await expect(card.getByTestId("status-refreshing")).toBeVisible();
    await page.getByLabel("Tenant scope").selectOption("acme");
    await expect(page).toHaveURL(/tenant=acme/);
    const nothingOfDefault = async () => {
      await expect(page.getByRole("link", { name: record })).toHaveCount(0);
      await expect(page.locator('main a[href*="/evidence/"][href*="tenant=default"]')).toHaveCount(0);
      await expect(page.getByTestId("effective-policy")).toHaveCount(0);
    };
    await expect(page.getByRole("alert")).toBeVisible(); // tenant acme has no such use case
    await nothingOfDefault();
    barrier.release();
    await page.waitForLoadState("networkidle");
    await nothingOfDefault();
  } finally {
    await barrier.end();
    f.restore();
  }
});

// With the keyboard alone, from the Summary to the exact signed record the
// status names and back. A newer record of another boundary exists, so the
// record is not simply the last one of the use case.
test("keyboard: from the status to the record it names, although another boundary has a newer one", async ({ page }) => {
  const f = policyFixture();
  const newer = `mcp-newer-${Date.now()}`;
  try {
    editSeed("-add-mcp-record", `${f.name}:${newer}`);
    const loaded = f.serve(f.tighten());
    loaded();
    const r = reportOf(f.name);
    const named = r.verification.traffic.find((o) => o.boundary === "action_gateway").evidence_id;
    expect(r.last_decision.evidence_id).toBe(newer);
    expect(r.verification.next.code).toBe("send_check_request");
    expect(r.verification.next.text).toContain(named);
    expect(r.verification.next.text).not.toContain(newer);

    await pair(page, "/use-cases");
    loaded();
    await page.goto(`/use-cases/${f.name}?tenant=default`);
    const card = page.getByRole("region", { name: "Status", exact: true });
    await expect(card.getByTestId("use-case-next")).toContainText(named);
    const row = page.getByTestId("verification").locator('[data-boundary="action_gateway"]');
    await expect(row).toBeVisible();

    await page.getByRole("button", { name: "Refresh" }).focus();
    await tabTo(page, card.getByRole("link", { name: "View policy and verification" }), 12);
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp(`/use-cases/${f.name}\\?tenant=default#uc-effective$`));
    await tabTo(page, row.getByRole("link", { name: named, exact: true }));
    await page.keyboard.press("Enter");
    await expect(page).toHaveURL(new RegExp(`/evidence/${named}\\?tenant=default$`));
    await expect(page.getByText("Signature valid").first()).toBeVisible();
    await page.goBack();
    await expect(page).toHaveURL(new RegExp(`/use-cases/${f.name}\\?tenant=default#uc-effective$`));
    await expect(card.getByTestId("use-case-next")).toContainText(named);
  } finally {
    editSeed("-drop-record", newer);
    f.restore();
  }
});
