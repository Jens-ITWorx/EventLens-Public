import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";

test("a new investigation restores its redaction default", async ({ page }) => {
  await page.goto("/#reports");
  const demo = page.getByRole("button", { name: "Load demo", exact: true }).first();
  await demo.click();
  const redact = page.getByLabel("Redact export");
  await redact.uncheck();
  const loaded = page.waitForResponse("**/api/demo");
  await demo.click();
  await loaded;
  await expect(redact).toBeChecked();
});

test("the review sample matches the JSON download", async ({ page }) => {
  await page.goto("/#reports");
  await page.getByRole("button", { name: "Load demo", exact: true }).click();
  const details = page.locator("details").filter({ has: page.getByText("Preview first exported event") });
  await details.locator("summary").press("Enter");
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON" }).click();
  const download = await downloading;
  const file = await download.path();
  expect(file).toBeTruthy();
  const first = JSON.parse(await readFile(file!, "utf8")).events[0];
  await expect(details.locator("dd")).toHaveText([first.id, first.computer || "Unknown", first.summary]);
});

test("a rejected upload identifies the retained investigation", async ({ page }) => {
  await page.goto("/#reports");
  await page.getByRole("button", { name: "Load demo", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Analysis metadata" })).toBeVisible();
  await page
    .locator("input[type=file]")
    .setInputFiles({ name: "invalid.txt", mimeType: "text/plain", buffer: Buffer.from("invalid") });
  const notice = page.getByRole("alert");
  await expect(notice).toContainText("Current investigation and exports still use bundled-demo");
  await notice.getByRole("button", { name: "Dismiss" }).click();
  await expect(notice).toHaveCount(0);
});

test("changing workspace from a scrolled mobile view starts at the top", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/#settings");
  await page.evaluate(() => window.scrollTo(0, document.body.scrollHeight));
  await expect.poll(() => page.evaluate(() => scrollY)).toBeGreaterThan(100);
  await page.getByRole("navigation").getByRole("button", { name: "Analysis" }).click();
  await expect(page.getByRole("heading", { name: "Analysis", exact: true })).toBeInViewport();
  await expect.poll(() => page.evaluate(() => scrollY)).toBe(0);
});
