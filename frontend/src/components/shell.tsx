import { useEffect, useRef } from "react";
import type { Analysis, Incident } from "../types";
import { sourceLabel, statusLabel } from "../app/format";
import { WORKSPACES, type Workspace } from "../app/model";
import { EventLensMark, Icon } from "./icons";

const WORKSPACE_LABELS: Record<Workspace, string> = {
  analysis: "Analysis",
  timeline: "Timeline",
  hunting: "Hunting",
  reports: "Reports",
  settings: "Settings",
};

export function WorkspaceNav({
  activeWorkspace,
  onNavigate,
}: {
  activeWorkspace: Workspace;
  onNavigate: (workspace: Workspace) => void;
}) {
  const activeButton = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    activeButton.current?.scrollIntoView({ block: "nearest", inline: "center" });
  }, [activeWorkspace]);
  return (
    <nav className="workspace-nav" aria-label="EventLens workspaces">
      {WORKSPACES.map((workspace) => (
        <button
          key={workspace}
          ref={activeWorkspace === workspace ? activeButton : undefined}
          type="button"
          className={activeWorkspace === workspace ? "active" : ""}
          aria-current={activeWorkspace === workspace ? "page" : undefined}
          onClick={() => onNavigate(workspace)}
        >
          <Icon name={workspace} />
          <span>{WORKSPACE_LABELS[workspace]}</span>
        </button>
      ))}
    </nav>
  );
}

export function AppTopbar({
  activeWorkspace,
  onNavigate,
  version,
}: {
  activeWorkspace: Workspace;
  onNavigate: (workspace: Workspace) => void;
  version: string;
}) {
  return (
    <header className="event-topbar">
      <div className="event-brand">
        <span className="event-logo">
          <EventLensMark />
        </span>
        <div>
          <strong>
            Event<span>Lens</span>
          </strong>
          <small>Windows incident reconstruction</small>
        </div>
      </div>
      <WorkspaceNav activeWorkspace={activeWorkspace} onNavigate={onNavigate} />
      <div className="instance-status">
        <span aria-hidden="true" />
        <div>
          <b>Local Instance</b>
          <small>v{version}</small>
        </div>
      </div>
    </header>
  );
}

export function InvestigationContext({
  data,
  activeIncident,
  visibleCount,
  workspace,
}: {
  data: Analysis | null;
  activeIncident: Incident | null;
  visibleCount?: number;
  workspace: Workspace;
}) {
  if (workspace === "settings")
    return (
      <section className="investigation-context preferences-context" aria-label="Local preferences context">
        <div className="investigation-source">
          <Icon name="settings" />
          <span>
            <b>Local preferences</b>
            <small>Interface preferences for this session</small>
          </span>
        </div>
        <div className="context-facts">
          <span>Event text, files and evidence are never stored here</span>
        </div>
      </section>
    );
  if (!data) return null;
  return (
    <section className="investigation-context" aria-label="Current investigation context">
      <div className="investigation-source">
        <Icon name="file" />
        <span>
          <b title={data.source}>{sourceLabel(data.source)}</b>
          <small>{data.parse ? "Windows event log" : "Bundled demo"}</small>
        </span>
      </div>
      <div className="context-facts">
        <span className={`status-badge status-${data.parse?.status ?? "demo"}`}>{statusLabel(data)}</span>
        <span>{data.events.length.toLocaleString()} events</span>
        <span>
          {data.incidents.length} incident{data.incidents.length === 1 ? "" : "s"}
        </span>
        {typeof visibleCount === "number" ? <span>{visibleCount.toLocaleString()} visible</span> : null}
      </div>
      {activeIncident ? (
        <span className="context-incident" title={activeIncident.title}>
          Incident: <b>{activeIncident.title}</b>
        </span>
      ) : null}
    </section>
  );
}

export function GlobalActions({
  loading,
  dragging,
  onOpen,
  onDemo,
  workspace,
}: {
  loading: boolean;
  dragging: boolean;
  onOpen: () => void;
  onDemo: () => void;
  workspace: Workspace;
}) {
  const secondary = workspace === "reports" || workspace === "settings";
  return (
    <section
      className={`global-actions ${dragging ? "dragging" : ""} ${secondary ? "global-actions-secondary" : ""}`}
      aria-label="Analysis actions"
    >
      <div className="action-buttons">
        <button type="button" className="primary-button" onClick={onOpen} disabled={loading}>
          <Icon name="upload" />
          {loading ? "Analyzing…" : "Open .evtx"}
        </button>
        <button type="button" className="secondary-button" onClick={onDemo} disabled={loading}>
          <Icon name="demo" />
          Load demo
        </button>
        <span className="drop-hint">Drop an .evtx file anywhere in the workspace</span>
      </div>
      <span className="context-muted">
        <Icon name="privacy" /> Local, in-memory analysis
      </span>
    </section>
  );
}

export function Statusbar({ data }: { data: Analysis | null }) {
  const status = data ? (data.parse?.status ?? "complete") : "idle";
  return (
    <footer className="event-statusbar">
      <span>
        <Icon name="file" /> {data ? sourceLabel(data.source) : "No source loaded"}
      </span>
      <span>
        <Icon name="info" /> {data ? `${data.events.length.toLocaleString()} events` : "Local only"}
      </span>
      <span className={status}>
        <i className="status-dot" aria-hidden="true" /> {statusLabel(data)}
      </span>
    </footer>
  );
}
