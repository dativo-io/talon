// @ts-check
// Action Gateway evidence over real processes (#205): every record below was
// written by `talon serve` when TestE2E_ActionGateway_ArgumentRules called
// the HTTP Action Gateway (establish, a reviewer's decision with a real
// approver credential, claim, dispatch to a counting refund service). That
// test already proved the downstream call counts. Here the browser must show,
// for each signed record, what `talon audit show` says about it.
const { test, expect } = require("@playwright/test");
const { state, pair, cli } = require("../helpers.js");

// showsValue reports whether text carries value as a token of its own: not
// inside a longer run of letters and digits. A page that shows a signed
// record carries about a thousand characters of random hex (the signature,
// digests, ids), and a short digit string such as the argument value 5000
// occurs inside that hex by chance in roughly one run in sixteen
// ("…fe23ea500097…"). That is not the value. The value rendered in any way a
// page would render it (count 5000, "count":5000, count=5000, 5000.) is.
function showsValue(text, value) {
  const quoted = String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`(^|[^0-9A-Za-z])${quoted}($|[^0-9A-Za-z])`).test(text);
}

const humanize = (s) => s.replace(/[_-]+/g, " ");

test("Evidence: the Action decision block shows the actual verdict, the matched rule with the layer that declared it, operation and approval status, and the signature check", async ({ page }) => {
  const f = state().fixture;
  const block = page.getByRole("region", { name: "Action decision", exact: true });
  const fact = (label) => block.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
  const open = async (id) => {
    const d = cli(["audit", "show", id, "--json"]);
    expect(d.verification.state).toBe("valid");
    await page.goto(`/evidence/${id}`);
    await expect(page.getByText("Signature valid").first()).toBeVisible();
    await expect(block).toBeVisible();
    const l = d.record.action_lifecycle;
    await expect(fact("Action")).toHaveText(l.action);
    await expect(fact("Operation")).toContainText(l.operation_id);
    await expect(fact("Verdict")).toHaveText(l.verdict);
    await expect(fact("Operation status")).toHaveText(humanize(l.operation_status));
    if (l.matched_rule_id) {
      await expect(fact("Matched rule")).toHaveText(`${l.matched_rule_id} (declared by ${humanize(l.matched_rule_source)})`);
    } else {
      await expect(fact("Matched rule")).toHaveText("none recorded");
    }
    return { l, outcome: d.outcome };
  };

  await pair(page, `/evidence/${f.records.company_approval}`);

  // A refund of 75.00: approval required by the COMPANY's rule; not an allow.
  let r = await open(f.records.company_approval);
  expect([r.l.verdict, r.l.matched_rule_id, r.l.matched_rule_source, r.l.operation_status]).toEqual(["REQUIRE_APPROVAL", "company:refund-needs-approval", "company", "awaiting_approval"]);
  expect(r.outcome).toMatchObject({ decision: "approval_required", dispatch: "not_dispatched" });
  await expect(page.getByText("Approval required — not dispatched").first()).toBeVisible();
  await expect(page.getByText("Talon allowed it", { exact: false })).toHaveCount(0);

  // The reviewer's decision, by the authenticated approver principal.
  r = await open(f.records.company_decided);
  expect([r.l.approval_status, r.l.operation_status]).toEqual(["approved", "authorized"]);
  expect(r.l.reviewer_principal).toMatch(/^apr_/);
  await expect(fact("Approval")).toContainText("approved");
  await expect(fact("Reviewer")).toContainText(r.l.reviewer_principal);

  // The dispatch after the approval: observed, succeeded.
  r = await open(f.records.company_attempt);
  expect(r.l.operation_status).toBe("succeeded");
  expect(r.outcome).toMatchObject({ decision: "allowed", dispatch: "dispatched", downstream: "completed" });
  await expect(block.getByText(`talon audit verify --operation ${f.approved_operation}`)).toBeVisible();

  // A refund of 900.00: denied by the COMPANY's rule, never dispatched.
  r = await open(f.records.company_denied);
  expect([r.l.verdict, r.l.matched_rule_id, r.l.matched_rule_source, r.l.operation_status]).toEqual(["DENY", "company:refund-too-large", "company", "denied"]);
  expect(r.outcome).toMatchObject({ decision: "denied", dispatch: "not_dispatched" });
  await expect(page.getByText("Talon denied it — not dispatched").first()).toBeVisible();

  // Rules the USE CASE declared: a real deletion needs approval, a mass deletion is denied.
  r = await open(f.records.usecase_approval);
  expect([r.l.verdict, r.l.matched_rule_id, r.l.matched_rule_source]).toEqual(["REQUIRE_APPROVAL", "real-delete-needs-approval", "use_case"]);
  r = await open(f.records.usecase_denied);
  expect([r.l.verdict, r.l.matched_rule_id, r.l.matched_rule_source]).toEqual(["DENY", "mass-delete-denied", "use_case"]);

  // Allowed: no rule's condition held.
  r = await open(f.records.allowed);
  expect(r.l.verdict).toBe("ALLOW");
  expect(r.l.matched_rule_id ?? "").toBe("");

  // No page of these records carries an argument value of the call.
  for (const id of [f.records.company_approval, f.records.company_decided, f.records.company_attempt, f.records.company_denied, f.records.usecase_denied]) {
    await page.goto(`/evidence/${id}`);
    await expect(block).toBeVisible();
    const text = await page.locator("main").innerText();
    // As a token: the page shows the record's signature and digests, and
    // random hex contains "5000" by chance (showsValue).
    for (const value of ["75.00", "900.00", "T-2", "T-3", "5000"]) expect(showsValue(text, value), `${id} shows the argument value ${value}`).toBe(false);
  }
});

// The check above must not pass for a value that is shown, nor fail for hex
// that happens to contain its digits (the signature of a real run).
test("the argument-value check reads tokens: hex containing the digits is not the value, every rendering of the value is", () => {
  const signature = '"signature": "hmac-sha256:42db40fe23ea500097606863984f9b9e419021c6a6c11bebc18111bb4b6de066"';
  expect(signature).toContain("5000");
  expect(showsValue(signature, "5000")).toBe(false);
  expect(showsValue("sha256:5000ab12 and ab125000", "5000")).toBe(false);
  for (const shown of ["count 5000", "count            5000", '{"table":"t","count":5000,"dry_run":true}', "count=5000", "deleted 5000.", "5000", "(5000)", "5000\nrecords"]) {
    expect(showsValue(shown, "5000"), shown).toBe(true);
  }
  for (const shown of ["amount 75.00", "75.00 EUR", '"amount":75.00,', "refund of 75.00."]) expect(showsValue(shown, "75.00"), shown).toBe(true);
  expect(showsValue("175.000", "75.00"), "another number").toBe(false);
  for (const shown of ["ticket T-2", '"ticket_id":"T-2"', "T-2."]) expect(showsValue(shown, "T-2"), shown).toBe(true);
  expect(showsValue("T-25", "T-2"), "another ticket").toBe(false);
});

test("Effective policy: the Action Gateway block equals talon agents show --effective, with the action policy's own activation proof", async ({ page }) => {
  const f = state().fixture;
  const report = cli(["agents", "show", f.use_case, "--effective", "--json"]);
  const b = report.action_boundary;
  expect(b.error ?? "").toBe("");
  expect(b.argument_rules.map((x) => x.source).sort()).toEqual(["company", "company", "use_case", "use_case", "use_case", "use_case"]);
  await pair(page, `/use-cases/${f.use_case}`);
  const block = page.getByTestId("action-boundary");
  await expect(block).toBeVisible();
  for (const a of b.actions) {
    const row = block.getByRole("row").filter({ hasText: a.action }).first();
    await expect(row.getByText(a.decision_basis === "arguments" ? "Depends on arguments" : "Allowed by policy")).toBeVisible();
  }
  for (const rule of b.argument_rules) {
    const row = block.getByRole("row").filter({ hasText: rule.id }).last();
    await expect(row.getByText(rule.condition, { exact: true })).toBeVisible();
    await expect(row.getByText(humanize(rule.source), { exact: true })).toBeVisible();
  }
  // The running `talon serve` was started without --gateway: it enforces the
  // company action policy it read from the file AND reports that file's
  // digest in its runtime record (#431), so the policy reads as proven active
  // exactly when the bytes it read are the bytes on disk — as the CLI says.
  expect(b.proven_active).toBe(true);
  expect(b.proof.state).toBe("proven_active");
  await expect(block.getByText("Proven active", { exact: true })).toBeVisible();
  await expect(block.getByText(b.proof.reason, { exact: true })).toBeVisible();
  await expect(block.getByText("Compiled from current files, not proven active")).toHaveCount(0);
});
