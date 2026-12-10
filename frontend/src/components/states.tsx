import type { ReactNode } from "react";
import type { Incident, ParseStats } from "../types";
import { formatRange, sourceLabel } from "../app/format";
import type { TimestampDisplay } from "../app/model";
import { Icon } from "./icons";

export function WorkspaceHeader({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow?: string;
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <header className="workspace-header">
      <div>
        {eyebrow ? <p className="eyebrow">{eyebrow}</p> : null}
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
  description = "Drop a Windows event log here, or explore a sample investigation with the bundled demo.",
}: {
  onOpen: () => void;
  onDemo: () => void;
  title?: string;
  description?: string;
}) {
  return (
    <section className="empty-state" aria-live="polite">
      <div className="empty-intro">
        <div className="empty-state-mark">
          <Icon name="upload" />
        </div>
        <h2>{title}</h2>
        <p>{description}</p>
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
        <p className="empty-privacy">
          <Icon name="privacy" /> Local processing · .evtx up to 50 MiB
        </p>
      </div>
      <div className="workflow-preview">
        <h3>Investigation workflow</h3>
        <ol className="workflow-steps">
          <li>
            <Icon name="file" />
            <div>
              <strong>Read the log</strong>
              <span>Normalize Windows event records.</span>
            </div>
          </li>
          <li>
            <Icon name="timeline" />
            <div>
              <strong>Reconstruct the timeline</strong>
              <span>See which records support each incident.</span>
            </div>
          </li>
          <li>
            <Icon name="reports" />
            <div>
              <strong>Prepare a report</strong>
              <span>Preview redaction and export the findings.</span>
            </div>
          </li>
        </ol>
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

export function ErrorBanner({
  message,
  source,
  onDismiss,
  onDemo,
}: {
  message: string;
  source?: string;
  onDismiss: () => void;
  onDemo: () => void;
}) {
  return (
    <section className="error-banner" role="alert">
      <div>
        <strong>Action could not be completed</strong>
        <span>{message}</span>
        {source && <span>Current investigation and exports still use {sourceLabel(source)}.</span>}
      </div>
      <button type="button" className="text-button" onClick={source ? onDismiss : onDemo}>
        {source ? "Dismiss" : "Load demo instead"}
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
