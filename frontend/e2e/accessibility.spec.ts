import { expect, test } from "@playwright/test";

test("evidence tabs support arrow keys, Home and End and expose the ID when clipboard access is blocked", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: undefined });
    document.execCommand = () => false;
  });
  await page.goto("/#timeline");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  const details = page.getByRole("tab", { name: "Details" });
  await details.press("ArrowRight");
  const raw = page.getByRole("tab", { name: "Normalized JSON" });
  await expect(raw).toBeFocused();
  const record = JSON.parse(await page.getByRole("tabpanel", { name: "Normalized JSON" }).innerText());
  await raw.press("End");
  await expect(page.getByRole("tab", { name: "Insights" })).toBeFocused();
  await page.keyboard.press("ArrowRight");
  await expect(details).toBeFocused();
  await details.press("ArrowLeft");
  await page.keyboard.press("Home");
  await expect(details).toHaveAttribute("aria-selected", "true");
  const copy = page.getByRole("button", { name: "Copy evidence ID" });
  await copy.press("Enter");
  const manual = page.getByRole("textbox", { name: "Text to copy" });
  await expect(manual).toBeFocused();
  await expect(manual).toHaveValue(record.id);
  expect(
    await manual.evaluate((field: HTMLTextAreaElement) =>
      field.value.substring(field.selectionStart, field.selectionEnd),
    ),
  ).toBe(record.id);
});

test("clipboard-enabled browsers copy the selected ID", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.goto("/#timeline");
  await page.getByRole("button", { name: "Load demo", exact: true }).click();
  await page.getByRole("tab", { name: "Normalized JSON" }).click();
  const record = JSON.parse(await page.getByRole("tabpanel").innerText());
  await page.getByRole("tab", { name: "Details" }).click();
  await page.getByRole("button", { name: "Copy evidence ID" }).click();
  await expect(page.getByText("Evidence ID copied.")).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(record.id);
});

test("activating evidence on mobile brings the inspector below the sticky navigation", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/#timeline");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  const heading = page.locator(".inspector-title h3");
  for (const [workspace, row] of [
    ["Timeline", ".event-row"],
    ["Hunting", ".hunting-result"],
  ] as const) {
    await page.getByRole("button", { name: workspace, exact: true }).click();
    await page.locator(row).first().press("Enter");
    await expect(heading).toBeFocused();
    await expect(heading).toBeInViewport({ ratio: 1 });
    const topbar = await page.locator(".event-topbar").boundingBox();
    const rect = await heading.boundingBox();
    expect(rect!.y).toBeGreaterThanOrEqual(topbar!.y + topbar!.height - 1);
  }
});

test("related evidence remains inspectable when the current filter hides it", async ({ page }) => {
  await page.goto("/#timeline");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  for (const [workspace, search] of [
    ["Timeline", "Search normalized evidence"],
    ["Hunting", "Search hunting evidence"],
  ] as const) {
    await page.getByRole("button", { name: workspace, exact: true }).click();
    await page.getByRole("textbox", { name: search }).fill("ExampleApp.exe crashed");
    await expect(page.getByRole("heading", { name: "ExampleApp.exe crashed" })).toBeVisible();
    await page.getByRole("tab", { name: /^Related/ }).click();
    await page
      .getByRole("button", { name: /Crash report created for ExampleApp.exe/ })
      .last()
      .press("Enter");
    await expect(page.getByRole("heading", { name: "Crash report created for ExampleApp.exe" })).toBeVisible();
    await expect(page.getByRole("textbox", { name: search })).toHaveValue("");
  }
});

test("workspace navigation and primary controls expose accessible state", async ({ page }) => {
  await page.goto("/#analysis");
  for (const workspace of ["Analysis", "Timeline", "Hunting", "Reports", "Settings"]) {
    await expect(page.getByRole("button", { name: workspace, exact: false }).first()).toBeEnabled();
  }
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await page.getByRole("button", { name: "Timeline", exact: false }).click();
  await expect(page.getByRole("button", { name: "Timeline", exact: false }).first()).toHaveAttribute(
    "aria-current",
    "page",
  );
  await expect(page.getByRole("textbox", { name: "Search normalized evidence" })).toBeVisible();
  await expect(page.getByLabel("Filter by category")).toBeVisible();
  await expect(page.getByLabel("Filter by level")).toBeVisible();
  await expect(page.getByLabel("Filter by provider")).toBeVisible();
  await expect(page.getByRole("button", { name: "Previous evidence" })).toHaveAttribute(
    "aria-label",
    "Previous evidence",
  );
  await expect(page.getByRole("listitem").first()).toHaveAttribute("aria-setsize", /[0-9]+/);
  await page.getByRole("textbox", { name: "Search normalized evidence" }).focus();
  await page.keyboard.press("Tab");
  await expect(page.locator(":focus")).toBeVisible();

  await page.getByRole("button", { name: "Hunting", exact: false }).click();
  await expect(page.getByRole("textbox", { name: "Search hunting evidence" })).toBeVisible();
  await page.getByRole("button", { name: "Reports", exact: false }).click();
  await expect(page.getByRole("button", { name: "Export JSON", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Settings", exact: false }).click();
  await expect(page.getByRole("group", { name: "Timestamp display" })).toBeVisible();

  await page.setViewportSize({ width: 700, height: 900 });
  await page.getByRole("button", { name: "Timeline", exact: false }).click();
  await expect(page.getByLabel("Evidence time window")).toBeVisible();
  await expect(page.getByLabel("Hide informational noise")).toBeVisible();
  await expect(page.getByLabel("Focus incident")).toBeVisible();
});
