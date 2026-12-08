import { useEffect, useRef, useState } from "react";
import type { Analysis, EventItem, Incident } from "../types";
import { formatClock, formatDate, formatDateTime, levelLabel } from "../app/format";
import {
  CATEGORIES,
  LEVELS,
  OVERSCAN,
  WINDOWS,
  type FilterState,
  type InspectorTab,
  type TimestampDisplay,
} from "../app/model";
import { Icon } from "./icons";
import { analysisIndex, evidenceEvents } from "../app/indexes";

export const MAX_INCIDENT_OPTIONS = 500;

export function filterCount(filters: FilterState): number {
  return [
    filters.search,
    filters.category,
    filters.level,
    filters.provider,
    filters.windowMinutes > 0 ? filters.windowMinutes : "",
    filters.attentionOnly ? "attention" : "",
  ].filter(Boolean).length;
}

export function FilterToolbar({
  filters,
  providers,
  visibleCount,
  totalCount,
  anchorTimestamp,
  activeIncident,
  focusIncident,
  onFocusChange,
  onChange,
  onReset,
}: {
  filters: FilterState;
  providers: string[];
  visibleCount: number;
  totalCount: number;
  anchorTimestamp: string | null;
  activeIncident: Incident | null;
  focusIncident: boolean;
  onFocusChange: (value: boolean) => void;
  onChange: (patch: Partial<FilterState>) => void;
  onReset: () => void;
}) {
  const active = filterCount(filters);
  return (
    <section className="filter-toolbar" aria-label="Timeline filters">
      <div className="filter-primary">
        <label className="search-field">
          <Icon name="search" />
          <span className="sr-only">Search normalized evidence</span>
          <input
            aria-label="Search normalized evidence"
            value={filters.search}
            onChange={(event) => onChange({ search: event.target.value })}
            placeholder="Search evidence, paths, IDs, fields…"
          />
        </label>
        <span className="result-count" role="status">
          <strong>{visibleCount.toLocaleString()}</strong> of {totalCount.toLocaleString()} visible
        </span>
      </div>
      <div className="filter-secondary">
        <label>
          <span>Category</span>
          <select
            aria-label="Filter by category"
            value={filters.category}
            onChange={(event) => onChange({ category: event.target.value })}
          >
            <option value="">All categories</option>
            {CATEGORIES.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label>
          <span>Level</span>
          <select
            aria-label="Filter by level"
            value={filters.level}
            onChange={(event) => onChange({ level: event.target.value })}
          >
            <option value="">All levels</option>
            {LEVELS.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label className="provider-filter">
          <span>Provider</span>
          <select
            aria-label="Filter by provider"
            value={filters.provider}
            onChange={(event) => onChange({ provider: event.target.value })}
          >
            <option value="">All providers</option>
            {providers.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label>
          <span>Time window</span>
          <select
            aria-label="Evidence time window"
            value={filters.windowMinutes}
            onChange={(event) => onChange({ windowMinutes: Number(event.target.value) })}
            disabled={!anchorTimestamp}
          >
            <option value={0}>All time</option>
            {WINDOWS.filter(Boolean).map((value) => (
              <option value={value} key={value}>
                ± {value} min
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="filter-actions">
        <label className="toggle-control">
          <input
            type="checkbox"
            checked={filters.attentionOnly}
            onChange={(event) => onChange({ attentionOnly: event.target.checked })}
          />
          <span className="toggle-track" />
          <span>Hide informational noise</span>
        </label>
        <label className="toggle-control">
          <input
            type="checkbox"
            checked={focusIncident}
            onChange={(event) => onFocusChange(event.target.checked)}
            disabled={!activeIncident}
          />
          <span className="toggle-track" />
          <span>Focus incident</span>
        </label>
        <button type="button" className="reset-button" onClick={onReset} disabled={!active}>
          <Icon name="reset" />
          Reset filters{active ? ` (${active})` : ""}
        </button>
      </div>
      {active || (focusIncident && activeIncident) ? (
        <div className="filter-chips" aria-label="Active filters">
          {filters.search ? <span>Search: {filters.search}</span> : null}
          {filters.category ? <span>Category: {filters.category}</span> : null}
          {filters.level ? <span>Level: {filters.level}</span> : null}
          {filters.provider ? <span>Provider: {filters.provider}</span> : null}
          {filters.windowMinutes ? (
            <span title={filters.windowAnchor ?? undefined}>± {filters.windowMinutes} min around pinned evidence</span>
          ) : null}
          {filters.attentionOnly ? <span>Informational hidden</span> : null}
          {focusIncident && activeIncident ? <span>Incident focus: {activeIncident.title}</span> : null}
        </div>
      ) : null}
    </section>
  );
}

export function IncidentContext({
  incidents,
  activeIncidentId,
  focusIncident,
  onSelect,
  onFocus,
}: {
  incidents: Incident[];
  activeIncidentId: string;
  focusIncident: boolean;
  onSelect: (id: string) => void;
  onFocus: (value: boolean) => void;
}) {
  if (!incidents.length) return null;
  const active = incidents.find((incident) => incident.id === activeIncidentId) ?? null;
  const options = incidents.length > MAX_INCIDENT_OPTIONS ? incidents.slice(0, MAX_INCIDENT_OPTIONS) : incidents;
  if (active && options !== incidents && !options.includes(active)) options.push(active);
  return (
    <section className="incident-context">
      <label>
        <span>Selected incident</span>
        <select
          aria-label="Select incident"
          value={activeIncidentId}
          onChange={(event) => onSelect(event.target.value)}
        >
          <option value="">No incident selected</option>
          {options.map((incident) => (
            <option key={incident.id} value={incident.id}>
              {incident.title}
            </option>
          ))}
          {incidents.length > options.length ? (
            <option disabled value="__more">
              {(incidents.length - options.length).toLocaleString()} more incidents — open them from Analysis
            </option>
          ) : null}
        </select>
      </label>
      {active ? (
        <div className="incident-context-detail">
          <span className={`incident-focus-chip ${focusIncident ? "active" : ""}`}>
            {focusIncident ? "Focus active" : "Incident selected"}
          </span>
          <span>{active.evidence_event_ids.length} linked evidence IDs</span>
          <button type="button" className="text-button" onClick={() => onFocus(!focusIncident)}>
            {focusIncident ? "Stop focus" : "Focus evidence"}
          </button>
        </div>
      ) : null}
    </section>
  );
}

function EventRow({
  event,
  selected,
  position,
  total,
  rowHeight,
  timestampDisplay,
  onSelect,
}: {
  event: EventItem;
  selected: boolean;
  position: number;
  total: number;
  rowHeight: number;
  timestampDisplay: TimestampDisplay;
  onSelect: (event: EventItem) => void;
}) {
  return (
    <div role="listitem" aria-posinset={position} aria-setsize={total} style={{ height: rowHeight }}>
      <button
        type="button"
        className={`event-row ${selected ? "active" : ""}`}
        style={{ height: rowHeight }}
        aria-label={`${event.provider}, event ${event.event_id ?? "unknown"}, ${event.summary}`}
        onClick={() => onSelect(event)}
      >
        <span className={`event-rail rail-${event.level}`} aria-hidden="true">
          <span />
        </span>
        <time>{formatClock(event.timestamp, timestampDisplay)}</time>
        <b className="event-id">{event.event_id ?? "—"}</b>
        <span className="event-copy">
          <strong>{event.provider}</strong>
          <span>{event.summary}</span>
        </span>
        <span className="event-host">{event.computer || "—"}</span>
        <span className={`event-level level-${event.level}`}>{levelLabel(event.level)}</span>
      </button>
    </div>
  );
}

export function VirtualizedEventList({
  events,
  selectedId,
  rowHeight,
  timestampDisplay,
  onSelect,
}: {
  events: EventItem[];
  selectedId?: string | null;
  rowHeight: number;
  timestampDisplay: TimestampDisplay;
  onSelect: (event: EventItem) => void;
}) {
  const [scrollTop, setScrollTop] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);
  const [viewportHeight, setViewportHeight] = useState(520);
  useEffect(() => {
    const node = listRef.current;
    if (!node) return;
    const update = () => setViewportHeight(node.clientHeight || 520);
    update();
    const observer = new ResizeObserver(update);
    observer.observe(node);
    return () => observer.disconnect();
  }, []);
  if (!events.length)
    return (
      <div className="event-list empty-list">
        <p role="status">
          No events match the current filters. Reset a filter or show informational noise to continue.
        </p>
      </div>
    );
  const first = Math.max(0, Math.floor(scrollTop / rowHeight) - OVERSCAN);
  const visibleCount = Math.ceil(viewportHeight / rowHeight) + OVERSCAN * 2;
  const last = Math.min(events.length, first + visibleCount);
  return (
    <div
      className="event-list"
      ref={listRef}
      onScroll={(event) => setScrollTop(event.currentTarget.scrollTop)}
      role="list"
      aria-label="Normalized event timeline"
    >
      <div className="event-list-inner" style={{ height: events.length * rowHeight }}>
        <div className="event-list-window" style={{ transform: `translateY(${first * rowHeight}px)` }}>
          {events.slice(first, last).map((event, index) => (
            <EventRow
              key={event.id}
              event={event}
              selected={selectedId === event.id}
              position={first + index + 1}
              total={events.length}
              rowHeight={rowHeight}
              timestampDisplay={timestampDisplay}
              onSelect={onSelect}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

export type InspectorProps = {
  data: Analysis;
  event: EventItem | null;
  visibleEvents: EventItem[];
  activeIncident: Incident | null;
  timestampDisplay: TimestampDisplay;
  tab: InspectorTab;
  onTab: (tab: InspectorTab) => void;
  onSelectEvent: (event: EventItem) => void;
  onMove: (delta: number) => void;
  onOpenTimeline?: () => void;
};

export function EvidenceInspector({
  data,
  event,
  visibleEvents,
  activeIncident,
  timestampDisplay,
  tab,
  onTab,
  onSelectEvent,
  onMove,
  onOpenTimeline,
}: InspectorProps) {
  const selectedIndex = event ? visibleEvents.findIndex((item) => item.id === event.id) : -1;
  const index = analysisIndex(data);
  const relatedIncident = event ? (index.incidentByEvent.get(event.id) ?? activeIncident) : activeIncident;
  const relatedEvents = evidenceEvents(data, relatedIncident);
  const relatedCampaign = relatedIncident?.campaign_id
    ? (index.campaignById.get(relatedIncident.campaign_id) ?? null)
    : null;
  const copy = async (value: string) => {
    if (navigator.clipboard) await navigator.clipboard.writeText(value);
  };
  return (
    <aside className="inspector-panel">
      <header className="panel-header">
        <div>
          <p className="eyebrow">Evidence</p>
          <h2>Inspector</h2>
        </div>
        <div className="inspector-navigation">
          <button
            type="button"
            aria-label="Previous evidence"
            onClick={() => onMove(-1)}
            disabled={!visibleEvents.length || selectedIndex <= 0}
          >
            <Icon name="arrow-left" />
          </button>
          <span>
            {selectedIndex >= 0 ? selectedIndex + 1 : 0} of {visibleEvents.length}
          </span>
          <button
            type="button"
            aria-label="Next evidence"
            onClick={() => onMove(1)}
            disabled={!visibleEvents.length || selectedIndex === visibleEvents.length - 1}
          >
            <Icon name="arrow-right" />
          </button>
        </div>
      </header>
      {event ? (
        <>
          <div className="inspector-title">
            <div>
              <h3>{event.summary}</h3>
              <p>
                Event ID {event.event_id ?? "—"} · {event.provider}
              </p>
            </div>
            <span className={`event-level level-${event.level}`}>{levelLabel(event.level)}</span>
          </div>
          {onOpenTimeline ? (
            <div className="inspector-actions">
              <button type="button" className="text-button" onClick={onOpenTimeline}>
                Open in Timeline <Icon name="arrow-right" />
              </button>
            </div>
          ) : null}
          <div className="inspector-tabs" role="tablist" aria-label="Evidence views">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "details"}
              className={tab === "details" ? "active" : ""}
              onClick={() => onTab("details")}
            >
              Details
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "raw"}
              className={tab === "raw" ? "active" : ""}
              onClick={() => onTab("raw")}
            >
              Normalized JSON
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "related"}
              className={tab === "related" ? "active" : ""}
              onClick={() => onTab("related")}
            >
              Related ({relatedEvents.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "insights"}
              className={tab === "insights" ? "active" : ""}
              onClick={() => onTab("insights")}
            >
              Insights
            </button>
          </div>
          {tab === "details" ? (
            <div className="inspector-content">
              <div className="copy-row">
                <button type="button" className="quiet-button" onClick={() => void copy(event.id)}>
                  Copy event ID
                </button>
                <button
                  type="button"
                  className="quiet-button"
                  onClick={() => void copy(JSON.stringify(event, null, 2))}
                >
                  Copy JSON
                </button>
              </div>
              <dl className="fact-grid">
                <div>
                  <dt>Timestamp</dt>
                  <dd>{formatDateTime(event.timestamp, timestampDisplay)}</dd>
                </div>
                <div>
                  <dt>Timestamp source</dt>
                  <dd>
                    {event.timestamp_source ?? (event.timestamp ? "event" : "missing")} ·{" "}
                    {event.timestamp_valid === false ? "unreliable" : "valid"}
                  </dd>
                </div>
                <div>
                  <dt>Provider</dt>
                  <dd>{event.provider}</dd>
                </div>
                <div>
                  <dt>Event ID</dt>
                  <dd>{event.event_id ?? "—"}</dd>
                </div>
                <div>
                  <dt>Level</dt>
                  <dd>
                    <span className={`level-dot ${event.level}`} />
                    {event.level}
                  </dd>
                </div>
                <div>
                  <dt>Category</dt>
                  <dd>{event.category}</dd>
                </div>
                <div>
                  <dt>Channel</dt>
                  <dd>{event.channel || "—"}</dd>
                </div>
                <div>
                  <dt>Computer</dt>
                  <dd>{event.computer || "—"}</dd>
                </div>
              </dl>
              <section className="normalized-fields">
                <header>
                  <b>Normalized fields</b>
                  <span>{Object.keys(event.fields ?? {}).length}</span>
                </header>
                {Object.keys(event.fields ?? {}).length ? (
                  <div>
                    {Object.entries(event.fields ?? {}).map(([key, value]) => (
                      <p key={key}>
                        <code>{key.replace(/^EventData\./, "").replace(/^UserData\./, "")}</code>
                        <span>{value}</span>
                      </p>
                    ))}
                  </div>
                ) : (
                  <p className="muted-copy">No additional normalized fields.</p>
                )}
              </section>
            </div>
          ) : null}
          {tab === "raw" ? <pre className="inspector-raw">{JSON.stringify(event, null, 2)}</pre> : null}
          {tab === "related" ? (
            <div className="inspector-content related-events">
              {relatedIncident ? (
                <>
                  <p className="muted-copy">
                    {relatedIncident.title} · {relatedIncident.rule_id}
                  </p>
                  {relatedCampaign ? (
                    <p className="campaign-note">
                      <Icon name="clock" /> Part of a recurring campaign: {relatedCampaign.incident_ids.length} adjacent
                      windows, {relatedCampaign.event_count.toLocaleString()} events.
                    </p>
                  ) : null}
                  {relatedEvents.map((related) => (
                    <button
                      type="button"
                      className={related.id === event.id ? "related-event active" : "related-event"}
                      key={related.id}
                      onClick={() => onSelectEvent(related)}
                    >
                      <span>{formatClock(related.timestamp, timestampDisplay)}</span>
                      <strong>{related.event_id ?? "—"}</strong>
                      <span>{related.summary}</span>
                    </button>
                  ))}
                </>
              ) : (
                <p className="muted-copy">Select an incident to inspect related evidence.</p>
              )}
            </div>
          ) : null}
          {tab === "insights" ? (
            <div className="inspector-content insight-copy">
              <p>
                <strong>Evidence relationship</strong>
              </p>
              <p>
                {relatedIncident
                  ? (relatedIncident.reasons[0] ?? "This event is linked by a deterministic rule.")
                  : "This event is not currently linked to a selected incident."}
              </p>
              <p>
                EventLens describes evidence-supported temporal or semantic relationships. It does not claim causality.
              </p>
            </div>
          ) : null}
        </>
      ) : (
        <div className="inspector-placeholder">
          <p>No visible event is selected.</p>
          <span>Clear a filter or show informational noise to continue.</span>
        </div>
      )}
    </aside>
  );
}

export function TimelinePanel({
  events,
  selectedId,
  rowHeight,
  timestampDisplay,
  onSelect,
}: {
  events: EventItem[];
  selectedId: string | null;
  rowHeight: number;
  timestampDisplay: TimestampDisplay;
  onSelect: (event: EventItem) => void;
}) {
  return (
    <article className="timeline-panel panel">
      <header className="panel-header">
        <div>
          <p className="eyebrow">Chronological evidence</p>
          <h2>Event timeline</h2>
        </div>
        <span className="panel-count">{events.length.toLocaleString()} visible</span>
      </header>
      <div className="date-band">{formatDate(events[0]?.timestamp ?? null, timestampDisplay)}</div>
      <VirtualizedEventList
        events={events}
        selectedId={selectedId}
        rowHeight={rowHeight}
        timestampDisplay={timestampDisplay}
        onSelect={onSelect}
      />
    </article>
  );
}
