import { useState } from "react";
import type { Analysis, Campaign, Incident } from "../types";
import { formatRange, statusLabel } from "../app/format";
import { analysisIndex } from "../app/indexes";
import type { TimestampDisplay } from "../app/model";
import { Icon } from "../components/icons";
import { EmptyState, IncidentCard, MetricCard, WorkspaceHeader } from "../components/states";

const PAGE_SIZE = 60;
const SEVERITY_RANK: Record<string, number> = { critical: 3, error: 2, warning: 1, info: 0 };

function CampaignCard({
  campaign,
  timestampDisplay,
  onOpen,
}: {
  campaign: Campaign;
  timestampDisplay: TimestampDisplay;
  onOpen: () => void;
}) {
  const tone =
    campaign.severity === "critical" || campaign.severity === "error"
      ? "high"
      : campaign.severity === "warning"
        ? "medium"
        : "info";
  return (
    <button type="button" className={`incident-card campaign-card severity-${tone}`} onClick={onOpen}>
      <div className="incident-card-heading">
        <span className="incident-icon">
          <Icon name="clock" />
        </span>
        <strong>{campaign.title}</strong>
        <span className="severity-pill">{campaign.incident_ids.length} windows</span>
      </div>
      <p>{campaign.reasons[0]}</p>
      <footer>
        <span>{formatRange(campaign.start, campaign.end, timestampDisplay)}</span>
        <b>{campaign.event_count.toLocaleString()} events</b>
      </footer>
      <span className="incident-card-action">
        Inspect first window <Icon name="arrow-right" />
      </span>
    </button>
  );
}

export function AnalysisView({
  data,
  timestampDisplay,
  activeIncidentId,
  onOpen,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  timestampDisplay: TimestampDisplay;
  activeIncidentId: string;
  onOpen: (incident: Incident) => void;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  const [visible, setVisible] = useState(PAGE_SIZE);
  if (!data)
    return (
      <>
        <WorkspaceHeader
          eyebrow="Workspace 01"
          title="Analysis"
          description="A compact overview of the current event-log reconstruction."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  const statusDetail = data.parse
    ? `${data.parse.skipped_records} skipped · ${data.parse.issue_count} parser issue${data.parse.issue_count === 1 ? "" : "s"}`
    : "Deterministic demo fixture";
  const sourceMode = data.parse ? "EVTX file" : "Demo fixture";
  const campaigns = data.campaigns ?? [];
  const index = analysisIndex(data);
  // Incidents inside a campaign are summarized by the campaign card; the rest are ranked by severity, then time.
  const standalone = data.incidents
    .filter((incident) => !incident.campaign_id)
    .map((incident, order) => ({ incident, order }))
    .sort(
      (a, b) =>
        (SEVERITY_RANK[b.incident.severity] ?? 0) - (SEVERITY_RANK[a.incident.severity] ?? 0) || a.order - b.order,
    )
    .map(({ incident }) => incident);
  const shown = standalone.slice(0, visible);
  return (
    <>
      <WorkspaceHeader
        eyebrow="Workspace 01 · Overview"
        title="Analysis"
        description="Understand completeness and incident windows before opening the evidence timeline."
      />
      <section className="analysis-summary" aria-label="Analysis summary">
        <div className={`analysis-status-card status-${data.parse?.status ?? "complete"}`}>
          <span className="eyebrow">Analysis status</span>
          <strong>{statusLabel(data)}</strong>
          <p>{statusDetail}</p>
        </div>
        <div className="metric-grid">
          <MetricCard icon={<Icon name="file" />} value={data.events.length.toLocaleString()} label="events parsed" />
          <MetricCard
            icon={<Icon name="warning" />}
            value={data.incidents.length.toLocaleString()}
            label="incident windows"
            tone={data.incidents.length ? "amber" : "green"}
          />
          <MetricCard
            icon={<Icon name="clock" />}
            value={campaigns.length.toLocaleString()}
            label="recurring campaigns"
          />
          <MetricCard icon={<Icon name="clock" />} value={sourceMode} label="source mode" />
        </div>
      </section>
      {campaigns.length ? (
        <section className="analysis-section">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Recurring activity</p>
              <h2>Campaigns</h2>
            </div>
            <span className="section-count">{campaigns.length.toLocaleString()} found</span>
          </div>
          <div className="incident-grid">
            {campaigns.map((campaign) => (
              <CampaignCard
                key={campaign.id}
                campaign={campaign}
                timestampDisplay={timestampDisplay}
                onOpen={() => {
                  const first = index.incidentById.get(campaign.incident_ids[0]);
                  if (first) onOpen(first);
                }}
              />
            ))}
          </div>
        </section>
      ) : null}
      <section className="analysis-section">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Deterministic reconstruction</p>
            <h2>Incident windows</h2>
            {campaigns.length ? (
              <p className="muted-copy">Windows that belong to a campaign are summarized above.</p>
            ) : null}
          </div>
          <span className="section-count">{standalone.length.toLocaleString()} found</span>
        </div>
        {standalone.length ? (
          <>
            <div className="incident-grid">
              {shown.map((incident) => (
                <IncidentCard
                  key={incident.id}
                  incident={incident}
                  timestampDisplay={timestampDisplay}
                  selected={activeIncidentId === incident.id}
                  onOpen={onOpen}
                />
              ))}
            </div>
            {standalone.length > shown.length ? (
              <button
                type="button"
                className="secondary-button show-more"
                onClick={() => setVisible((count) => count + PAGE_SIZE)}
              >
                Show {Math.min(PAGE_SIZE, standalone.length - shown.length)} more of{" "}
                {(standalone.length - shown.length).toLocaleString()} remaining
              </button>
            ) : null}
          </>
        ) : (
          <div className="quiet-empty">
            <h3>{campaigns.length ? "No other incident windows" : "No incident windows found"}</h3>
            <p>Warning and error evidence remains available in Timeline and Hunting for manual review.</p>
          </div>
        )}
      </section>
      {!data.parse ? (
        <section className="analysis-note analysis-note-demo">
          <Icon name="info" />
          <div>
            <strong>How to continue</strong>
            <p>
              Select an incident to open its linked evidence in Timeline, or use Hunting to search the complete
              normalized event set.
            </p>
          </div>
        </section>
      ) : null}
    </>
  );
}
