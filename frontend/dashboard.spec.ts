import AxeBuilder from "@axe-core/playwright";
import { test, expect } from "@playwright/test";
test.use({
  channel: "msedge",
  viewport: { width: 1440, height: 1000 },
  trace: "off",
});

test("indexed search and investigations on desktop and mobile", async ({
  page,
}) => {
  test.setTimeout(90000);
  await page.goto("http://127.0.0.1:5173");
  await page.getByLabel("Username").fill("labuser");
  await page.getByLabel("Password").fill(process.env.LAB_PASS!);
  await page.getByText("Sign in", { exact: true }).click();
  await page.getByRole("link", { name: "Event Search", exact: true }).click();
  await expect(page.getByText(/30 events on this page/)).toBeVisible();
  await page.screenshot({ path: "../screenshots/phase4-search.png" });
  await page
    .getByLabel("Event name", { exact: true })
    .fill("CreateEnvironment");
  await page.getByLabel("AWS region", { exact: true }).fill("ap-south-1");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText(/1 event on this page/)).toBeVisible();
  await page.getByLabel("Search name").fill("Synthetic CloudShell check");
  await page.getByRole("button", { name: "Save search", exact: true }).click();
  await expect(
    page.getByRole("button", {
      name: "Synthetic CloudShell check",
      exact: true,
    }),
  ).toBeVisible();
  await page.getByRole("button", { name: "Share safe filters" }).click();
  await expect(page.getByLabel("Shareable link")).toHaveValue(
    /region=ap-south-1$/,
  );
  await page.setViewportSize({ width: 390, height: 844 });
  const menu = page.getByLabel("Menu", { exact: true });
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.screenshot({
    path: "../screenshots/phase4-search-mobile.png",
    fullPage: true,
  });
  await page
    .getByRole("link", { name: "CreateEnvironment", exact: true })
    .click();
  await expect(
    page.getByRole("heading", { name: "Investigation notes" }),
  ).toBeVisible();
  await page
    .getByLabel("Investigation note")
    .fill("Synthetic investigation evidence.");
  await page.getByRole("button", { name: "Add investigation note" }).click();
  await expect(
    page.getByText("Synthetic investigation evidence."),
  ).toBeVisible();
  await page.getByLabel("Menu", { exact: true }).click();
  await page
    .getByRole("link", { name: "ATT&CK Coverage", exact: true })
    .click();
  await expect(
    page.getByText(/of 44 CloudWatchtower rules mapped/),
  ).toBeVisible();
  await page.getByLabel("Menu", { exact: true }).click();
  await page.getByRole("link", { name: "Reports", exact: true }).click();
  await page.getByRole("button", { name: "Queue report", exact: true }).click();
  const download = page.getByRole("link", {
    name: "Download file",
    exact: true,
  });
  await expect(download).toBeVisible({ timeout: 15000 });
  const file = page.waitForEvent("download");
  await download.click();
  expect((await file).suggestedFilename()).toMatch(/\.csv$/);
});
test("synthetic investigation", async ({ page }) => {
  test.setTimeout(150000);
  const errors: string[] = [];
  const legacyReads: string[] = [];
  page.on("request", (request) => {
    if (request.url().endsWith("/api/dashboard/workspace"))
      legacyReads.push(request.url());
  });
  page.on("pageerror", (e) => errors.push(e.name));
  page.on("response", (r) => {
    if (r.status() >= 400 && r.status() !== 401)
      errors.push(String(r.status()));
  });
  await page.goto("http://127.0.0.1:5173");
  await page.getByLabel("Username").fill("labuser");
  await page.getByLabel("Password").fill(process.env.LAB_PASS!);
  await page.getByText("Sign in", { exact: true }).click();
  await expect(
    page.locator(".metric").filter({ hasText: "Total events" }).locator("b"),
  ).toHaveText("251");
  await expect(page.getByText("DEMO MODE", { exact: true })).toBeVisible();
  await expect(page.getByText("50%", { exact: true })).toBeVisible();
  const audit = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa"])
    .analyze();
  expect(audit.violations.map((x) => x.id)).toEqual([]);
  await page.screenshot({ path: "../screenshots/demo.png", fullPage: true });
  await page.getByLabel("Theme").click();
  await expect(page.locator(".light")).toHaveCount(1);
  await page.getByRole("link", { name: "Review checks" }).click();
  await expect(
    page.getByText("86% evaluation coverage", { exact: false }),
  ).toBeVisible();
  await page.getByLabel("Filter", { exact: true }).selectOption("Unknown");
  await expect(page.locator("tbody tr")).toHaveCount(1);
  await page.getByRole("button", { name: "Inventory", exact: true }).click();
  await expect(page.locator("tbody tr")).toHaveCount(7);
  await page.getByText("Live Events").click();
  await page.getByText("Next", { exact: true }).click();
  await page.getByText("Previous", { exact: true }).click();
  await page.getByRole("button", { name: "name", exact: true }).click();
  await page
    .getByLabel("Filter", { exact: true })
    .selectOption("Recorded failure");
  await page.getByPlaceholder("Search records").fill("nothing-here");
  await expect(page.getByText("No matching records")).toBeVisible();
  await page.getByPlaceholder("Search records").fill("CreateEnvironment");
  await page.locator("tbody tr").first().click();
  await expect(page.getByText(/SubscriptionRequiredException/)).toBeVisible();
  await page.getByLabel("Close", { exact: true }).click();
  await page.getByText("Security Findings", { exact: true }).click();
  await page.locator("tbody tr").first().click();
  await page.getByText("Create incident").click();
  await expect(page.locator("dialog")).toHaveCount(0);
  await page.getByText("Incidents", { exact: true }).click();
  await page.locator("tbody tr").first().click();
  await page
    .getByPlaceholder("Note or remediation")
    .fill("Checked lab evidence");
  const added = page.waitForResponse((response) =>
    response.url().includes("/api/incidents/") &&
    response.url().endsWith("/notes") && response.request().method() === "POST",
  );
  await page.getByText("Add note").click();
  expect((await added).ok()).toBeTruthy();
  await expect(page.locator("dialog")).toHaveCount(0);
  await page.locator("tbody tr").first().click();
  await expect(
    page.getByText("Checked lab evidence", { exact: false }).first(),
  ).toBeVisible();
  await page.getByLabel("Status").selectOption("Resolved");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(
    page.getByRole("cell", { name: "Resolved", exact: true }),
  ).toBeVisible();
  await page.locator("tbody tr").first().click();
  await expect(
    page.getByText("Updated case 1", { exact: false }).first(),
  ).toBeVisible();
  await page.getByLabel("Status").selectOption("Reopened");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByText("Detection Rules", { exact: true }).click();
  await page.locator("tbody tr").first().click();
  await page.getByText("Test with demo").click();
  await expect(page.getByText(/Synthetic matches/)).toBeVisible();
  await page.getByLabel("Close", { exact: true }).click();
  await page.getByText("Reports", { exact: true }).click();
  const dl = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download", exact: true }).click();
  expect((await dl).suggestedFilename()).toContain("pdf");
  await page.getByLabel("Format", { exact: true }).selectOption("csv");
  const csv = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download", exact: true }).click();
  expect((await csv).suggestedFilename()).toMatch(/\.csv$/);
  await page.getByText("Overview", { exact: true }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  const menu = page.getByLabel("Menu", { exact: true });
  await expect(menu).toHaveAttribute("aria-expanded", "false");
  await expect(page.locator("aside")).toBeHidden();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await menu.click();
  await expect(page.locator("aside")).toBeVisible();
  await menu.click();
  await page.screenshot({
    path: "../screenshots/demo-mobile.png",
    fullPage: true,
  });
  await menu.click();
  await page.getByRole("link", { name: "System Health" }).click();
  await expect(
    page.getByRole("heading", { name: "Database connectivity" }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", { name: "AWS service coverage" }),
  ).toBeVisible();
  await expect(
    page.getByText("36 of 36 rules enabled", { exact: true }),
  ).toBeVisible();
  expect(
    await page.evaluate(() => document.documentElement.scrollWidth),
  ).toBeLessThanOrEqual(390);
  await page.screenshot({
    path: "../screenshots/phase3-health-mobile.png",
    fullPage: true,
  });
  await page.setViewportSize({ width: 1440, height: 1000 });
  await page.screenshot({
    path: "../screenshots/phase3-health.png",
    fullPage: true,
  });
  expect(legacyReads).toEqual([]);
  expect(errors).toEqual([]);
});

test("local investigation advisory on Edge desktop and mobile", async ({ page, context }) => {
  test.setTimeout(90000);
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("http://127.0.0.1:5173");
  await page.getByLabel("Username").fill("labuser");
  await page.getByLabel("Password").fill(process.env.LAB_PASS!);
  await page.getByText("Sign in", { exact: true }).click();
  await page.getByRole("link", { name: "Security Findings", exact: true }).click();
  await page.locator("tbody tr").first().click();
  const assistant = page.getByRole("region", { name: "AI Investigation Assistant" });
  if (process.env.LAB_AI !== "1") {
    await expect(assistant.getByText("Local AI is disabled.")).toBeVisible();
    await expect(assistant.getByRole("button", { name: "Explain Alert" })).toHaveCount(0);
    await expect(page.getByText("Create incident", { exact: true })).toBeVisible();
    return;
  }

  const ready = assistant.getByText(/Local model ready/);
  await expect(async () => {
    if (!(await ready.isVisible()) && await assistant.getByText(/Local model unavailable/).isVisible()) {
      await assistant.getByRole("button", { name: "Check model" }).click();
    }
    await expect(ready).toBeVisible({ timeout: 5000 });
  }).toPass({ timeout: 20000 });
  const explain = assistant.getByRole("button", { name: "Explain Alert" });
  await explain.focus();
  await page.keyboard.press("Enter");
  await expect(assistant.getByRole("progressbar")).toBeVisible();
  await expect(assistant.getByRole("heading", { name: "Observed facts" })).toBeVisible();
  await assistant.getByText(/Evidence references \(/).click();
  await assistant.getByText(/E1 · .* · Cited/).click();
  await expect(assistant.getByText("Event ID", { exact: true })).toBeVisible();
  await page.locator("dialog").evaluate((dialog) => (dialog.scrollTop = 0));
  await page.screenshot({ path: "../screenshots/phase5-ai.png" });
  await assistant.getByRole("button", { name: "Copy summary" }).click();
  await expect(assistant.getByText("Summary copied.")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("[E1]");
  await assistant.getByRole("button", { name: "Helpful", exact: true }).click();
  await expect(assistant.getByRole("button", { name: "Helpful", exact: true })).toHaveAttribute("aria-pressed", "true");
  await assistant.getByRole("button", { name: "Regenerate response" }).click();
  await assistant.getByRole("button", { name: "Cancel generation" }).click();
  await expect(assistant.getByText("Generation cancelled.")).toBeVisible();
  await assistant.getByText("Suggested investigation questions").click();
  await assistant.getByRole("button", { name: "Which identity is involved?" }).click();
  await expect(assistant.getByRole("heading", { name: "Observed facts" })).toBeVisible();
  await assistant.getByRole("button", { name: "Unhelpful", exact: true }).click();
  await expect(assistant.getByRole("button", { name: "Unhelpful", exact: true })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Close", exact: true }).click();
  await page.getByRole("button", { name: "Theme", exact: true }).click();

  await page.locator("tbody tr").first().click();
  await page.getByRole("button", { name: "Create incident" }).click();
  await expect(page.locator("dialog")).toHaveCount(0);
  await page.getByRole("link", { name: "Incidents", exact: true }).click();
  await page.locator("tbody tr").first().click();
  await page.setViewportSize({ width: 390, height: 844 });
  await assistant.getByRole("button", { name: "Summarize Incident" }).click();
  await assistant.getByText("Incident breakdown").click();
  await expect(assistant.getByRole("heading", { name: "Executive summary" })).toBeVisible();
  await expect(assistant.getByRole("heading", { name: "Timeline" })).toBeVisible();
  await expect(assistant.getByRole("heading", { name: "Existing MITRE ATT&CK mappings" })).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  await page.locator("dialog").evaluate((dialog) => (dialog.scrollTop = 0));
  await page.screenshot({ path: "../screenshots/phase5-ai-mobile.png" });
  await page.keyboard.press("Escape");
  await expect(page.locator("dialog")).toHaveCount(0);
});
