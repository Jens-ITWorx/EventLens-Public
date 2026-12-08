import { describe, expect, it } from "vitest";
import { filterEvents, uniqueProviders } from "./filter";
import type { EventItem } from "./types";

const events: EventItem[] = [
  {
    id: "1",
    timestamp: "2026-09-09T10:00:00Z",
    provider: "DNS Client",
    event_id: 1014,
    level: "warning",
    category: "network",
    summary: "DNS timeout",
    computer: "PC-01",
    fields: { Query: "api.example.test" },
  },
  {
    id: "2",
    timestamp: "2026-09-09T10:00:10Z",
    provider: "Kernel General",
    event_id: 12,
    level: "information",
    category: "system",
    summary: "System started",
    computer: "PC-01",
  },
  {
    id: "3",
    timestamp: "2026-09-09T10:10:20Z",
    provider: "Application Error",
    event_id: 1000,
    level: "error",
    category: "crash",
    summary: "Example.exe crashed",
    computer: "PC-01",
  },
];

const base = { search: "", category: "", level: "", provider: "", noiseMode: "all" as const };

describe("event filters", () => {
  it("combines category and attention filtering", () => {
    expect(filterEvents(events, { ...base, category: "system", noiseMode: "attention" })).toEqual([]);
    expect(filterEvents(events, { ...base, noiseMode: "attention" }).map((event) => event.id)).toEqual(["1", "3"]);
  });

  it("searches normalized evidence fields", () => {
    expect(filterEvents(events, { ...base, search: "api.example.test" }).map((event) => event.id)).toEqual(["1"]);
  });

  it("searches stable evidence IDs", () => {
    expect(filterEvents(events, { ...base, search: "2" }).map((event) => event.id)).toEqual(["2"]);
  });

  it("can focus an incident evidence set", () => {
    expect(filterEvents(events, { ...base, evidenceIds: new Set(["3"]) }).map((event) => event.id)).toEqual(["3"]);
  });

  it("keeps informational incident evidence when focus overrides noise suppression", () => {
    expect(
      filterEvents(events, { ...base, noiseMode: "attention", evidenceIds: new Set(["2"]) }).map((event) => event.id),
    ).toEqual(["2"]);
  });

  it("applies a symmetric time window around selected evidence", () => {
    expect(
      filterEvents(events, { ...base, anchorTimestamp: "2026-09-09T10:00:10Z", windowMinutes: 1 }).map(
        (event) => event.id,
      ),
    ).toEqual(["1", "2"]);
  });

  it("returns stable sorted provider options", () => {
    expect(uniqueProviders(events)).toEqual(["Application Error", "DNS Client", "Kernel General"]);
  });
});
