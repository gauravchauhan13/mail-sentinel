// Run only on an isolated local mock stack. CI also checks asynchronous Redis delivery.
const { chromium } = require("playwright");
const assert = require("node:assert/strict");
const { setTimeout: delay } = require("node:timers/promises");

async function smoke() {
  const browser = await chromium.launch({
    channel: process.env.BROWSER_CHANNEL || undefined,
  });
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(15000);
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    const capture = process.env.CAPTURE_UI === "1";
    const api = "http://localhost:8000/api/v1";
    const get = async (path) => {
      const response = await page.request.get(api + path);
      assert.equal(response.status(), 200, path);
      return response.json();
    };
    await page.goto("http://localhost:3000");
    await page.getByLabel("Password").fill("admin-dev-password");
    await page.getByRole("button", { name: "Sign in" }).click();
    await page
      .getByRole("navigation")
      .getByRole("link", { name: "Settings" })
      .waitFor();
    assert.equal((await get("/jobs/operations")).mock_mode, true);
    if (!(await get("/accounts")).length) {
      await page
        .getByRole("button", { name: "Mock Connect Account" })
        .first()
        .click();
    }
    const sync = page.waitForResponse(
      (r) => r.url().endsWith("/sync") && r.request().method() === "POST",
    );
    await page.getByRole("button", { name: "Sync Now" }).first().click();
    assert.equal((await (await sync).json()).status, "succeeded");
    assert.ok((await get("/emails")).length > 0);
    await page.getByText(/All analyzed/).waitFor({ timeout: 30000 });
    const rows = page.locator(".mail-line");
    await rows.first().waitFor();
    const total = await rows.count();
    const search = page.getByRole("searchbox");
    await search.fill("no_such_subject_81");
    await page.getByText("Clear filters").click();
    assert.equal(await rows.count(), total);
    await page.locator(".senders button").first().click();
    await page.locator(".remove-filter").click();
    await page.getByLabel("Activity period").selectOption("day");
    assert.equal(await page.locator(".bin").count(), 8);
    await page.locator(".banner button").first().click();
    await page.evaluate(() => document.fonts.ready);
    if (capture) {
      await page.setViewportSize({ width: 1440, height: 980 });
      await page.screenshot({ path: "output/playwright/inbox.png" });
    }
    const rail = page.locator(".sidebar");
    const initialWidth = await rail.evaluate((el) => el.clientWidth);
    await page.getByRole("button", { name: "Collapse sidebar" }).click();
    await page.reload();
    const expand = page.getByRole("button", { name: "Expand sidebar" });
    await expand.waitFor();
    await rows.first().waitFor();
    assert.ok((await rail.evaluate((el) => el.clientWidth)) < initialWidth);
    await page
      .getByRole("navigation")
      .getByRole("link", { name: "Inbox" })
      .waitFor();
    if (capture)
      await page.screenshot({ path: "output/playwright/compact.png" });
    await expand.press("Enter");
    await page.getByRole("button", { name: "Collapse sidebar" }).waitFor();
    await rows.first().click();
    await page.getByRole("button", { name: "View Sanitized Body" }).click();
    await page.locator(".email-body").first().waitFor();
    const analyzed = page.waitForResponse(
      (r) => r.url().endsWith("/analyze") && r.request().method() === "POST",
    );
    await page.getByRole("button", { name: /^(re-)?analyze$/i }).click();
    assert.equal((await analyzed).ok(), true);
    await page.getByRole("button", { name: "Re-analyze" }).waitFor();
    await rows.first().click();
    await page
      .getByRole("button", { name: "Analyze all", exact: true })
      .waitFor();
    const meeting = rows.filter({ hasText: "Coffee" }).first();
    await meeting.click();
    await page.getByRole("button", { name: "Draft reply" }).click();
    const editor = page.getByRole("region", { name: "Reply draft" });
    const field = editor.getByRole("textbox", { name: "Reply", exact: true });
    assert.ok((await field.inputValue()).length > 0);
    await field.fill("Thanks for the invitation!");
    const saved = page.waitForResponse(
      (r) => r.url().endsWith("/approvals") && r.request().method() === "POST",
    );
    await editor.getByRole("button", { name: "Save to Approvals" }).click();
    const draft = await (await saved).json();
    assert.equal(draft.action_type, "draft_email");
    assert.equal(draft.payload_json.body, "Thanks for the invitation!");
    assert.equal(draft.status, "pending");
    await editor.getByText("Draft saved.", { exact: false }).waitFor();
    await editor.getByRole("button", { name: "Close" }).click();
    await meeting.click();
    await page.setViewportSize({ width: 390, height: 844 });
    await page.getByRole("button", { name: "Close menu" }).click();
    assert.equal(await page.locator("#primary-nav").isVisible(), false);
    await page.getByRole("button", { name: "Open menu" }).click();
    for (const label of [
      "Inbox",
      "Tasks",
      "Calendar",
      "Approvals",
      "Audit & Jobs",
      "Settings",
    ]) {
      await page
        .getByRole("navigation")
        .getByRole("link", { name: label, exact: true })
        .click();
      await page.locator("main h1").waitFor();
      await delay(350);
      const width = await page.evaluate(
        () => document.documentElement.scrollWidth,
      );
      assert.ok(width <= 390, label + " overflow: " + width);
      if (capture && label === "Inbox")
        await page.screenshot({
          path: "output/playwright/mobile.png",
          fullPage: true,
        });
    }
    // A small read-only concurrency check, independent of provider quotas.
    const latencies = [];
    await Promise.all(
      Array.from({ length: 4 }, async () => {
        for (let i = 0; i < 10; i++) {
          const started = Date.now();
          const emails = await get("/emails?limit=10");
          assert.ok(emails.length > 0 && emails.length <= 10);
          latencies.push(Date.now() - started);
        }
      }),
    );
    latencies.sort((a, b) => a - b);
    console.log("40 mock inbox reads, concurrency 4, p95 ms", latencies[37]);
    if (process.env.CHECK_WORKER === "1") {
      const [account] = await get("/accounts");
      const response = await page.request.post(
        api + "/accounts/" + account.id + "/sync",
        {
          headers: { "X-CSRF-Token": (await get("/auth/me")).csrf_token },
          data: { execute_now: false },
        },
      );
      assert.equal(response.status(), 200);
      const { job_id } = await response.json();
      let job;
      for (let i = 0; i < 60; i++) {
        job = await get("/jobs/" + job_id);
        if (job.status === "succeeded" || job.status === "dead_letter") break;
        await delay(500);
      }
      assert.equal(job.status, "succeeded");
      assert.ok((await get("/jobs/operations")).worker_last_poll);
    }
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByLabel("Password").waitFor();
    assert.equal((await page.request.get(api + "/accounts")).status(), 401);
    assert.deepEqual(errors, []);
    console.log("Mock browser smoke passed");
  } finally {
    await browser.close();
  }
}
smoke().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
