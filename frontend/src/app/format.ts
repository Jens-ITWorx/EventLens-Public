import type { Analysis } from "../types";
import type { TimestampDisplay } from "./model";

export function sourceLabel(source: string): string {
  return source.split(/[\\/]/).pop() || source;
}

export function safeDate(timestamp: string | null): Date | null {
  if (!timestamp) return null;
  const date = new Date(timestamp);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function formatClock(timestamp: string | null, display: TimestampDisplay): string {
  const date = safeDate(timestamp);
  if (!date) return "Unknown time";
  return display === "utc"
    ? `${date.toISOString().slice(11, 16)} UTC`
    : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function formatDate(timestamp: string | null, display: TimestampDisplay): string {
  const date = safeDate(timestamp);
  if (!date) return "Unknown date";
  return display === "utc"
    ? date.toISOString().slice(0, 10)
    : date.toLocaleDateString([], { year: "numeric", month: "2-digit", day: "2-digit" });
}

export function formatDateTime(timestamp: string | null, display: TimestampDisplay): string {
  const date = safeDate(timestamp);
  if (!date) return "Unknown — timestamp is not reliable";
  return display === "utc"
    ? `${date.toISOString().replace("T", " ").replace("Z", "")} (UTC)`
    : date.toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });
}

export function formatRange(start: string | null, end: string | null, display: TimestampDisplay): string {
  if (!start) return "Unknown time";
  const startDate = formatDate(start, display);
  const endDate = formatDate(end, display);
  const endLabel =
    end && endDate !== startDate ? `${endDate} · ${formatClock(end, display)}` : formatClock(end, display);
  return `${startDate} · ${formatClock(start, display)} – ${end ? endLabel : "unknown"}`;
}

export function levelLabel(level: string): string {
  return level === "error" || level === "critical"
    ? "High"
    : level === "warning"
      ? "Medium"
      : level === "information"
        ? "Info"
        : level;
}

export function statusLabel(data: Analysis | null): string {
  if (!data) return "No analysis loaded";
  if (!data.parse) return "Complete";
  return data.parse.status === "complete" ? "Complete" : data.parse.status === "partial" ? "Partial" : "Failed";
}

export function downloadText(filename: string, content: string, type: string): void {
  const blob = new Blob([content], { type });
  const href = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(href), 0);
}

export function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

export function exportStem(source: string): string {
  const base = sourceLabel(source).replace(/\.evtx$/i, "");
  return base.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80) || "eventlens";
}
