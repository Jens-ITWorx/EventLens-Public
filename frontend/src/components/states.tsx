import type { ReactNode } from "react";
import type { Incident, ParseStats } from "../types";
import { formatRange } from "../app/format";
import type { TimestampDisplay } from "../app/model";
import { Icon } from "./icons";

export function WorkspaceHeader({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow: string;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <header className="workspace-header">
      <div>
        <p className="eyebrow">{eyebrow}</p>
        <h1>{title}</h1>
        <p className="workspace-description">{description}</p>
      </div>
      {action ? <div className="workspace-header-action">{action}</div> : null}
    </header>
  );
}

export function EmptyState({
  onOpen,
  onDemo,
  title = "No event log loaded",
  description = "Open a local EVTX file or load the deterministic demo to begin an evidence-based investigation.",
}: {
  onOpen: () => void;
  onDemo: () => void;
  title?: string;
  description?: string;
}) {
  return (
    <section className="empty-state" aria-live="polite">
      <div className="empty-state-mark">
        <Icon name="file" />
      </div>
      <div>
        <h2>{title}</h2>
        <p>{description}</p>
        <ol className="workflow-steps" aria-label="EventLens investigation workflow">
          <li>EVTX</li>
          <li>Normalize</li>
          <li>Correlate</li>
          <li>Inspect evidence</li>
          <li>Review/export</li>
        </ol>
        <p className="empty-privacy">
          Analysis stays local, uploads are not intentionally persisted, parsing is bounded, and exports have a
          redaction preview.
        </p>
        <div className="empty-actions">
          <button type="button" className="primary-button" onClick={onOpen}>
            <Icon name="upload" />
            Open .evtx
          </button>
          <button type="button" className="secondary-button" onClick={onDemo}>
            <Icon name="demo" />
            Load demo
          </button>
        </div>
      </div>
    </section>
  );
}

export function PartialAnalysisWarning({ parse }: { parse?: ParseStats | null }) {
  if (!parse || parse.status !== "partial") return null;
  return (
    <section className="partial-warning" role="alert" aria-live="assertive">
      <div className="notice-title">
        <Icon name="warning" />
        <div>
          <strong>Partial analysis — incident reconstruction may be incomplete</strong>
          <span>
            {parse.parsed_events.toLocaleString()} events retained from {parse.records_seen.toLocaleString()} records
            seen; {parse.skipped_records.toLocaleString()} observed record(s) were not retained.
          </span>
        </div>
      </div>
      <p>Review parser issues before treating the timeline or exports as a complete investigation.</p>
      <ul>
        {parse.issues.slice(0, 5).map((issue, index) => (
          <li key={`${issue.code}-${issue.record_id ?? "none"}-${index}`}>
            <code>{issue.code}</code> — {issue.message}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ParserIssueNotice({ parse }: { parse?: ParseStats | null }) {
  if (!parse || !parse.issues.length) return null;
  return (
    <section className="parser-issues" role="status">
      <strong>Parser notes</strong>
      <span>
        {parse.issues.length} non-fatal parser issue(s) were retained with the evidence. Review data-quality notes
        before exporting.
      </span>
      <ul>
        {parse.issues.slice(0, 4).map((issue, index) => (
          <li key={`${issue.code}-${issue.record_id ?? "none"}-${index}`}>
            <code>{issue.code}</code> — {issue.message}
          </li>
        ))}
      </ul>
    </section>
  );
}

export function ErrorBanner({ message, onDemo }: { message: string; onDemo: () => void }) {
  return (
    <section className="error-banner" role="alert">
      <div>
        <strong>Analysis could not be completed</strong>
        <span>{message}</span>
      </div>
      <button type="button" className="text-button" onClick={onDemo}>
        Load demo instead
      </button>
    </section>
  );
}

export function MetricCard({
  icon,
  value,
  label,
  tone = "blue",
}: {
  icon: ReactNode;
  value: string | number;
  label: string;
  tone?: "blue" | "amber" | "green";
}) {
  return (
    <div className={`metric-card tone-${tone}`}>
      <span className="metric-icon">{icon}</span>
      <strong>{value}</strong>
      <span>{label}</span>
    </div>
  );
}

export function IncidentCard({
  incident,
  timestampDisplay,
  selected,
  onOpen,
}: {
  incident: Incident;
  timestampDisplay: TimestampDisplay;
  selected: boolean;
  onOpen: (incident: Incident) => void;
}) {
  const severity =
    incident.severity === "critical" || incident.severity === "error"
      ? "high"
      : incident.severity === "warning"
        ? "medium"
        : "info";
  return (
    <button
      type="button"
      className={`incident-card severity-${severity} ${selected ? "selected" : ""}`}
      onClick={() => onOpen(incident)}
    >
      <div className="incident-card-heading">
        <span className="incident-icon">
          <Icon name="warning" />
        </span>
        <strong>{incident.title}</strong>
        <span className="severity-pill">
          {severity === "high" ? "High" : severity === "medium" ? "Medium" : "Info"}
        </span>
      </div>
      <p>{incident.reasons[0] ?? "Evidence was grouped by a deterministic EventLens rule."}</p>
      <footer>
        <span>{formatRange(incident.start, incident.end, timestampDisplay)}</span>
        <b>
          {incident.original_count} event{incident.original_count === 1 ? "" : "s"}
        </b>
      </footer>
      <span className="incident-card-action">
        Inspect evidence <Icon name="arrow-right" />
      </span>
    </button>
  );
}
