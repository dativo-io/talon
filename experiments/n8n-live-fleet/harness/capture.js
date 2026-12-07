// Screenshots of the real n8n editor and the real Talon Operations Console.
//   node capture.js n8n <n8n-url> <out-dir> <email> <password> <id=file-stem>...
//   node capture.js console <console-url> <code> <out-dir> <prefix> <path=file-stem>...
const fs = require("fs");
const path = require("path");
// Playwright comes from the repository's browser tests: (cd tests/browser && npm ci && npx playwright install chromium)
const { chromium } = require(path.join(__dirname, "..", "..", "..", "tests", "browser", "node_modules", "playwright"));

async function n8n(base, out, email, password, pairs) {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1600, height: 900 }, deviceScaleFactor: 1 });
  let ok = false;
  for (const data of [{ emailOrLdapLoginId: email, password }, { email, password }]) {
    const r = await page.request.post(base + "/rest/login", { data });
    if (r.ok()) { ok = true; break; }
  }
  if (!ok) throw new Error("n8n login failed");
  for (const pair of pairs) {
    const [id, stem] = pair.split("=");
    await page.goto(`${base}/workflow/${id}`, { waitUntil: "networkidle" });
    await page.waitForSelector('[data-test-id="canvas-node"], .vue-flow__node', { timeout: 30000 });
    await page.keyboard.press("Escape");
    await page.waitForTimeout(800);
    const fit = page.locator('[data-test-id="zoom-to-fit"]');
    if (await fit.count()) await fit.first().click(); else await page.keyboard.press("1");
    await page.waitForTimeout(1200);
    await page.screenshot({ path: path.join(out, stem + ".png") });
    console.log("n8n", stem);
  }
  await browser.close();
}

async function consoleShots(base, code, out, prefix, pairs) {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 });
  await page.goto(base + "/overview");
  await page.waitForSelector("#pair", { state: "visible", timeout: 20000 });
  await page.fill("#code", code);
  await page.click("#pair-form button[type=submit]");
  await page.waitForSelector("#pair", { state: "hidden", timeout: 20000 });
  for (const pair of pairs) {
    const i = pair.lastIndexOf("=");
    const route = pair.slice(0, i), stem = pair.slice(i + 1);
    await page.goto(base + route, { waitUntil: "networkidle" });
    await page.waitForTimeout(1500);
    await page.screenshot({ path: path.join(out, prefix + stem + ".png"), fullPage: true });
    console.log("console", prefix + stem);
  }
  await browser.close();
}

(async () => {
  const [mode, ...a] = process.argv.slice(2);
  if (mode === "n8n") { fs.mkdirSync(a[1], { recursive: true }); await n8n(a[0], a[1], a[2], a[3], a.slice(4)); }
  else if (mode === "console") { fs.mkdirSync(a[2], { recursive: true }); await consoleShots(a[0], a[1], a[2], a[3], a.slice(4)); }
  else throw new Error("mode n8n|console");
})().catch((e) => { console.error(e); process.exit(1); });
