import { expect, test } from "@playwright/test";

test("activity counts simultaneous events, audit failures and undated evidence", async ({ page }) => {
  const record = {
    timestamp: "2026-01-01T00:00:00Z",
    timestamp_valid: true,
    timestamp_source: "event",
    provider: "Example",
    event_id: 1,
    level: "information",
    category: "audit",
    summary: "Example event",
  };
  const unknown = { ...record, id: "unknown", timestamp: null, timestamp_valid: false, timestamp_source: "missing" };
  const events = [{ ...record, id: "one" }, { ...record, id: "two", outcome: "failure" }, unknown];
  await page.route("**/api/demo", (route) => route.fulfill({ json: { source: "example", events, incidents: [] } }));
  await page.goto("/#analysis");
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  const chart = page.getByRole("region", { name: "Event activity" });
  await expect(chart.getByRole("img")).toHaveAccessibleName(/2 timestamped events. Peak of 2/);
  await expect(chart).toContainText("1 event excluded");
  await chart.getByText("Interval counts").press("Enter");
  await expect(chart.getByRole("cell")).toHaveText(["2", "1"]);
  events.splice(0, 2);
  await page.getByRole("button", { name: "Load demo", exact: true }).first().click();
  await expect(chart).toHaveText(/No reliable timestamps/);
});
