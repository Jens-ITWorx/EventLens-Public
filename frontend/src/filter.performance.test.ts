import { describe, expect, it } from "vitest";
import { filterEvents } from "./filter";
import type { EventItem } from "./types";

function makeEvents(count: number): EventItem[] {
  return Array.from({ length: count }, (_, index) => ({
    id: String(index),
    timestamp: "2026-09-09T10:00:00Z",
    provider: index % 2 ? "Application Provider" : "Security Provider",
    event_id: index,
    level: "warning",
    category: "other",
    summary: `Synthetic event ${index}`,
    fields: { message: index === count - 1 ? "needle-value" : "ordinary event" },
  }));
}

describe("large result performance", () => {
  it("searches 100,000 normalized events within a deterministic budget", () => {
    const events = makeEvents(100_000);
    const started = performance.now();
    const result = filterEvents(events, {
      search: "needle-value",
      category: "",
      level: "",
      provider: "",
      noiseMode: "all",
    });
    const elapsed = performance.now() - started;
    expect(result.map((event) => event.id)).toEqual(["99999"]);
    expect(elapsed).toBeLessThan(3_000);
  });
});
