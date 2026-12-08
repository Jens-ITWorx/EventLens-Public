export const CATEGORIES = [
  "system",
  "service",
  "network",
  "authentication",
  "security",
  "application",
  "crash",
  "other",
];
export const LEVELS = ["critical", "error", "warning", "information", "verbose"];
export const WINDOWS = [0, 1, 5, 15, 60];
export const WORKSPACES = ["analysis", "timeline", "hunting", "reports", "settings"] as const;
export const ROW_HEIGHTS = { comfortable: 58, compact: 48 } as const;
export const OVERSCAN = 8;
export const SETTINGS_KEY = "eventlens.preferences.v1";

export type Workspace = (typeof WORKSPACES)[number];
export type TimestampDisplay = "utc" | "local";
export type Density = "comfortable" | "compact";

export type UiSettings = {
  timestampDisplay: TimestampDisplay;
  defaultNoise: "attention" | "all";
  defaultRedaction: boolean;
  density: Density;
  defaultWorkspace: Workspace;
};

export type FilterState = {
  search: string;
  category: string;
  level: string;
  provider: string;
  windowMinutes: number;
  /** Timestamp the time window is pinned to; set when the window is chosen, not on every selection. */
  windowAnchor: string | null;
  attentionOnly: boolean;
};

export type HuntingState = Omit<FilterState, "attentionOnly"> & {
  eventId: string;
  computer: string;
  incidentOnly: boolean;
};

export type InspectorTab = "details" | "raw" | "related" | "insights";

export const DEFAULT_SETTINGS: UiSettings = {
  timestampDisplay: "utc",
  defaultNoise: "attention",
  defaultRedaction: true,
  density: "comfortable",
  defaultWorkspace: "analysis",
};

export const EMPTY_FILTERS = (attentionOnly: boolean): FilterState => ({
  search: "",
  category: "",
  level: "",
  provider: "",
  windowMinutes: 0,
  windowAnchor: null,
  attentionOnly,
});

export const EMPTY_HUNTING = (): HuntingState => ({
  search: "",
  category: "",
  level: "",
  provider: "",
  windowMinutes: 0,
  windowAnchor: null,
  eventId: "",
  computer: "",
  incidentOnly: false,
});

export function readSettings(): UiSettings {
  if (typeof window === "undefined") return { ...DEFAULT_SETTINGS };
  try {
    const parsed = JSON.parse(window.localStorage.getItem(SETTINGS_KEY) ?? "null") as Partial<UiSettings> | null;
    if (!parsed || typeof parsed !== "object") return { ...DEFAULT_SETTINGS };
    return {
      timestampDisplay: parsed.timestampDisplay === "local" ? "local" : "utc",
      defaultNoise: parsed.defaultNoise === "all" ? "all" : "attention",
      defaultRedaction: typeof parsed.defaultRedaction === "boolean" ? parsed.defaultRedaction : true,
      density: parsed.density === "compact" ? "compact" : "comfortable",
      defaultWorkspace: WORKSPACES.includes(parsed.defaultWorkspace as Workspace)
        ? (parsed.defaultWorkspace as Workspace)
        : "analysis",
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function workspaceFromHash(hash = typeof window === "undefined" ? "" : window.location.hash): Workspace | null {
  const value = hash.replace(/^#/, "");
  return WORKSPACES.includes(value as Workspace) ? (value as Workspace) : null;
}
