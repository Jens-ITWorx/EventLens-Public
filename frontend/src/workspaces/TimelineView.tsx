import type { Analysis, EventItem, Incident } from "../types";
import type { FilterState, InspectorTab, TimestampDisplay } from "../app/model";
import { EmptyState, WorkspaceHeader } from "../components/states";
import { EvidenceInspector, FilterToolbar, IncidentContext, TimelinePanel } from "../components/timeline";

export function TimelineView({
  data,
  anchorCandidate,
  filters,
  providers,
  visibleEvents,
  selected,
  activeIncident,
  activeIncidentId,
  focusIncident,
  timestampDisplay,
  rowHeight,
  inspectorTab,
  onFilterChange,
  onResetFilters,
  onFocusChange,
  onSelectIncident,
  onSelectEvent,
  onMove,
  onTab,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  anchorCandidate: string | null;
  filters: FilterState;
  providers: string[];
  visibleEvents: EventItem[];
  selected: EventItem | null;
  activeIncident: Incident | null;
  activeIncidentId: string;
  focusIncident: boolean;
  timestampDisplay: TimestampDisplay;
  rowHeight: number;
  inspectorTab: InspectorTab;
  onFilterChange: (patch: Partial<FilterState>) => void;
  onResetFilters: () => void;
  onFocusChange: (value: boolean) => void;
  onSelectIncident: (id: string) => void;
  onSelectEvent: (event: EventItem) => void;
  onMove: (delta: number) => void;
  onTab: (tab: InspectorTab) => void;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  if (!data)
    return (
      <>
        <WorkspaceHeader
          eyebrow="Workspace 02 · Investigation"
          title="Timeline"
          description="Search and inspect normalized evidence in chronological context."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  return (
    <>
      <WorkspaceHeader
        eyebrow="Workspace 02 · Investigation"
        title="Timeline"
        description="The primary forensic workspace for event sequence, incident evidence and normalized details."
      />
      <IncidentContext
        incidents={data.incidents}
        activeIncidentId={activeIncidentId}
        focusIncident={focusIncident}
        onSelect={onSelectIncident}
        onFocus={onFocusChange}
      />
      <FilterToolbar
        filters={filters}
        providers={providers}
        visibleCount={visibleEvents.length}
        totalCount={data.events.length}
        anchorTimestamp={filters.windowAnchor ?? anchorCandidate}
        activeIncident={activeIncident}
        focusIncident={focusIncident}
        onFocusChange={onFocusChange}
        onChange={onFilterChange}
        onReset={onResetFilters}
      />
      <section className="timeline-layout">
        <TimelinePanel
          events={visibleEvents}
          selectedId={selected?.id ?? null}
          rowHeight={rowHeight}
          timestampDisplay={timestampDisplay}
          onSelect={onSelectEvent}
        />
        <EvidenceInspector
          data={data}
          event={selected}
          visibleEvents={visibleEvents}
          activeIncident={activeIncident}
          timestampDisplay={timestampDisplay}
          tab={inspectorTab}
          onTab={onTab}
          onSelectEvent={onSelectEvent}
          onMove={onMove}
        />
      </section>
    </>
  );
}
