import { useState } from "react";
import type { Analysis, EventItem, Incident } from "../types";

export const HUNTING_PAGE_SIZE = 200;
import { CATEGORIES, LEVELS, WINDOWS, type HuntingState, type InspectorTab, type TimestampDisplay } from "../app/model";
import { formatClock, formatDate, levelLabel } from "../app/format";
import { Icon } from "../components/icons";
import { EmptyState, WorkspaceHeader } from "../components/states";
import { EvidenceInspector } from "../components/timeline";

export function HuntingView({
  data,
  anchorCandidate,
  state,
  providers,
  results,
  selected,
  activeIncident,
  timestampDisplay,
  inspectorTab,
  incidentEventIds,
  onChange,
  onReset,
  onSelectEvent,
  onMove,
  onTab,
  onOpenTimeline,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  anchorCandidate: string | null;
  state: HuntingState;
  providers: string[];
  results: EventItem[];
  selected: EventItem | null;
  activeIncident: Incident | null;
  timestampDisplay: TimestampDisplay;
  inspectorTab: InspectorTab;
  incidentEventIds: Set<string>;
  onChange: (patch: Partial<HuntingState>) => void;
  onReset: () => void;
  onSelectEvent: (event: EventItem) => void;
  onMove: (delta: number) => void;
  onTab: (tab: InspectorTab) => void;
  onOpenTimeline: () => void;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  // Results are rendered in pages so a broad query over 100,000 events does not create 100,000 DOM rows.
  const [page, setPage] = useState({ results, limit: HUNTING_PAGE_SIZE });
  const limit = page.results === results ? page.limit : HUNTING_PAGE_SIZE;
  if (!data)
    return (
      <>
        <WorkspaceHeader
          eyebrow="Workspace 03 · Exploration"
          title="Hunting"
          description="Search the loaded normalized event set with compact investigative facets."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  const selectedIndex = selected ? results.indexOf(selected) : -1;
  const shown = results.slice(0, Math.max(limit, selectedIndex + 1));
  const active = Boolean(
    state.search ||
      state.eventId ||
      state.provider ||
      state.category ||
      state.level ||
      state.computer ||
      state.windowMinutes ||
      state.incidentOnly,
  );
  return (
    <>
      <WorkspaceHeader
        eyebrow="Workspace 03 · Exploration"
        title="Hunting"
        description="Combine event, provider, host and severity facets to find evidence without changing the source analysis."
      />
      <section className="hunting-query panel">
        <div className="hunting-query-main">
          <label className="search-field large">
            <Icon name="search" />
            <span className="sr-only">Search hunting evidence</span>
            <input
              aria-label="Search hunting evidence"
              value={state.search}
              onChange={(event) => onChange({ search: event.target.value })}
              placeholder="Search summaries, fields, paths, IDs or providers…"
            />
          </label>
          <span className="result-count" role="status">
            <strong>{results.length.toLocaleString()}</strong> of {data.events.length.toLocaleString()} matching events
          </span>
        </div>
        <div className="hunting-facets">
          <label>
            <span>Event ID</span>
            <input
              aria-label="Hunting event ID"
              inputMode="numeric"
              value={state.eventId}
              onChange={(event) => onChange({ eventId: event.target.value.replace(/[^0-9]/g, "") })}
              placeholder="4625"
            />
          </label>
          <label>
            <span>Provider</span>
            <select
              aria-label="Hunting provider"
              value={state.provider}
              onChange={(event) => onChange({ provider: event.target.value })}
            >
              <option value="">All providers</option>
              {providers.map((provider) => (
                <option key={provider}>{provider}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Category</span>
            <select
              aria-label="Hunting category"
              value={state.category}
              onChange={(event) => onChange({ category: event.target.value })}
            >
              <option value="">All categories</option>
              {CATEGORIES.map((category) => (
                <option key={category}>{category}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Level</span>
            <select
              aria-label="Hunting level"
              value={state.level}
              onChange={(event) => onChange({ level: event.target.value })}
            >
              <option value="">All levels</option>
              {LEVELS.map((level) => (
                <option key={level}>{level}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Computer / host</span>
            <input
              aria-label="Hunting computer"
              value={state.computer}
              onChange={(event) => onChange({ computer: event.target.value })}
              placeholder="DEMO-PC"
            />
          </label>
          <label>
            <span>Time window</span>
            <select
              aria-label="Hunting time window"
              value={state.windowMinutes}
              onChange={(event) => onChange({ windowMinutes: Number(event.target.value) })}
              disabled={!state.windowAnchor && !anchorCandidate}
            >
              <option value={0}>All time</option>
              {WINDOWS.filter(Boolean).map((value) => (
                <option value={value} key={value}>
                  ± {value} min
                </option>
              ))}
            </select>
          </label>
          <label className="toggle-control facet-toggle">
            <input
              type="checkbox"
              checked={state.incidentOnly}
              onChange={(event) => onChange({ incidentOnly: event.target.checked })}
            />
            <span className="toggle-track" />
            <span>Known incident evidence only</span>
          </label>
          <button type="button" className="reset-button" onClick={onReset} disabled={!active}>
            <Icon name="reset" />
            Reset hunting
          </button>
        </div>
      </section>
      <section className="hunting-layout">
        <article className="hunting-results panel">
          <header className="panel-header">
            <div>
              <p className="eyebrow">Normalized event set</p>
              <h2>Results</h2>
            </div>
            <span className="panel-count">{results.length.toLocaleString()} found</span>
          </header>
          {results.length ? (
            <>
              <div className="hunting-result-list" role="list">
                {shown.map((event) => (
                  <div role="listitem" key={event.id}>
                    <button
                      type="button"
                      className={`hunting-result ${selected?.id === event.id ? "active" : ""}`}
                      onClick={() => onSelectEvent(event)}
                    >
                      <span className="result-time">
                        {formatDate(event.timestamp, timestampDisplay)}
                        <br />
                        {formatClock(event.timestamp, timestampDisplay)}
                      </span>
                      <strong>{event.event_id ?? "—"}</strong>
                      <span className="result-main">
                        <b>{event.provider}</b>
                        <span>{event.summary}</span>
                      </span>
                      <span className="result-meta">
                        {event.computer || "—"}
                        <br />
                        <small className={`level-text level-${event.level}`}>{levelLabel(event.level)}</small>
                      </span>
                      <span
                        className={`membership-dot ${incidentEventIds.has(event.id) ? "known" : ""}`}
                        title={incidentEventIds.has(event.id) ? "Known incident evidence" : "Unlinked event"}
                        aria-label={incidentEventIds.has(event.id) ? "Known incident evidence" : "Unlinked event"}
                      />
                    </button>
                  </div>
                ))}
              </div>
              {results.length > shown.length ? (
                <button
                  type="button"
                  className="secondary-button show-more"
                  onClick={() => setPage({ results, limit: shown.length + HUNTING_PAGE_SIZE })}
                >
                  Show {Math.min(HUNTING_PAGE_SIZE, results.length - shown.length).toLocaleString()} more of{" "}
                  {(results.length - shown.length).toLocaleString()} remaining
                </button>
              ) : null}
            </>
          ) : (
            <div className="quiet-empty">
              <h3>No matching events</h3>
              <p>Try clearing a facet or search the complete normalized dataset.</p>
              {active ? (
                <button type="button" className="text-button" onClick={onReset}>
                  Reset hunting filters
                </button>
              ) : null}
            </div>
          )}
        </article>
        <EvidenceInspector
          data={data}
          event={selected}
          visibleEvents={results}
          activeIncident={activeIncident}
          timestampDisplay={timestampDisplay}
          tab={inspectorTab}
          onTab={onTab}
          onSelectEvent={onSelectEvent}
          onMove={onMove}
          onOpenTimeline={onOpenTimeline}
        />
      </section>
      <p className="hunting-hint">
        <Icon name="info" /> Results are local normalized evidence. A known-incident marker means the event is linked by
        an existing deterministic rule; it does not establish causality.
      </p>
    </>
  );
}
