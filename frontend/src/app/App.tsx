import {
  type ChangeEvent,
  type DragEvent,
  useDeferredValue,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { markdownFromPrepared, prepareExport, type PreparedExport } from "../export";
import { redactInBackground } from "../redactClient";
import type { RedactionSummary } from "../redact";
import { analysisIndex } from "./indexes";
import { filterEvents, needsAttention, uniqueProviders, type EventFilters } from "../filter";
import type { Analysis, EventItem, Incident } from "../types";
import { downloadText, exportStem } from "./format";
import {
  DEFAULT_SETTINGS,
  EMPTY_FILTERS,
  EMPTY_HUNTING,
  ROW_HEIGHTS,
  SETTINGS_KEY,
  readSettings,
  type FilterState,
  type HuntingState,
  type InspectorTab,
  type UiSettings,
  type Workspace,
  workspaceFromHash,
} from "./model";
import { isAnalysis } from "./validation";
import { AppTopbar, GlobalActions, InvestigationContext, Statusbar } from "../components/shell";
import { ErrorBanner, ParserIssueNotice, PartialAnalysisWarning } from "../components/states";
import { AnalysisView } from "../workspaces/AnalysisView";
import { HuntingView } from "../workspaces/HuntingView";
import { ReportsView } from "../workspaces/ReportsView";
import { SettingsView } from "../workspaces/SettingsView";
import { TimelineView } from "../workspaces/TimelineView";

const API = (import.meta.env.VITE_API_BASE_URL ?? (import.meta.env.DEV ? "http://127.0.0.1:8000" : "")).replace(
  /\/$/,
  "",
);
const APP_VERSION = import.meta.env.VITE_EVENTLENS_VERSION ?? "development";

function analysisErrorMessage(status: number, body: unknown): string {
  const detail = typeof body === "object" && body !== null && "detail" in body ? body.detail : null;
  const code = typeof detail === "object" && detail !== null && "code" in detail ? detail.code : null;
  if (code === "no_readable_events") return "No readable Windows events were found in this file.";
  if (code === "parser_rejected_input") return "The EVTX parser rejected the input. Check the file and retry.";
  if (code === "parse_capacity_exceeded") return "EventLens is busy analyzing another upload; retry shortly.";
  if (status === 400) return "Upload a Windows .evtx file.";
  if (status === 413) return "EVTX file exceeds the 50 MiB limit.";
  if (status >= 500) return "The local EventLens service is unavailable. Check the service and retry.";
  return `Analysis failed (HTTP ${status}).`;
}

export function App() {
  const [settings, setSettings] = useState<UiSettings>(readSettings);
  const [activeWorkspace, setActiveWorkspace] = useState<Workspace>(
    () => workspaceFromHash() ?? readSettings().defaultWorkspace,
  );
  const [data, setData] = useState<Analysis | null>(null);
  useLayoutEffect(() => {
    window.scrollTo(0, 0);
  }, [activeWorkspace]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [activeIncidentId, setActiveIncidentId] = useState("");
  const [focusIncident, setFocusIncident] = useState(false);
  const [filters, setFilters] = useState<FilterState>(() => EMPTY_FILTERS(readSettings().defaultNoise === "attention"));
  const [hunting, setHunting] = useState<HuntingState>(EMPTY_HUNTING);
  const [redactExports, setRedactExports] = useState(() => readSettings().defaultRedaction);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<InspectorTab>("details");
  const [settingsNotice, setSettingsNotice] = useState("");
  const [settingsPersistenceFailed, setSettingsPersistenceFailed] = useState(false);
  const [settingsStorageConfirmed, setSettingsStorageConfirmed] = useState(false);
  const [redactionPreview, setRedactionPreview] = useState<{
    data: Analysis;
    summary: RedactionSummary;
    sample?: EventItem;
  } | null>(null);
  const [redactionFailed, setRedactionFailed] = useState(false);
  const [exporting, setExporting] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);
  const requestRef = useRef<AbortController | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
      setSettingsPersistenceFailed(false);
      setSettingsStorageConfirmed(true);
      setSettingsNotice((notice) => {
        if (notice === "Saving preferences…") return "Preferences saved";
        if (notice === "Resetting preferences…") return "Preferences reset to defaults";
        return notice;
      });
    } catch {
      setSettingsPersistenceFailed(true);
      setSettingsStorageConfirmed(false);
      setSettingsNotice("Preferences changed for this session only");
    }
  }, [settings]);
  useEffect(() => {
    if (!settingsNotice) return;
    const timeout = window.setTimeout(() => setSettingsNotice(""), 2_500);
    return () => window.clearTimeout(timeout);
  }, [settingsNotice]);

  useEffect(() => {
    const onHashChange = () => setActiveWorkspace(workspaceFromHash() ?? settings.defaultWorkspace);
    window.addEventListener("hashchange", onHashChange);
    if (!workspaceFromHash()) window.history.replaceState(null, "", `#${activeWorkspace}`);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, [activeWorkspace, settings.defaultWorkspace]);

  const navigate = (workspace: Workspace) => {
    if (workspace === activeWorkspace && window.location.hash === `#${workspace}`) return;
    window.location.hash = workspace;
    setActiveWorkspace(workspace);
  };

  const index = useMemo(() => (data ? analysisIndex(data) : null), [data]);
  // Filtering 100,000 events runs at a lower priority than typing, so inputs stay responsive.
  const deferredFilters = useDeferredValue(filters);
  const deferredHunting = useDeferredValue(hunting);
  const activeIncident = useMemo(() => index?.incidentById.get(activeIncidentId) ?? null, [index, activeIncidentId]);
  const selected = useMemo(
    () => (selectedEventId ? index?.eventById.get(selectedEventId) : null) ?? null,
    [index, selectedEventId],
  );
  const anchorCandidate = selected?.timestamp ?? activeIncident?.start ?? null;
  const evidenceIds = useMemo(
    () => (focusIncident && activeIncident ? new Set(activeIncident.evidence_event_ids) : null),
    [focusIncident, activeIncident],
  );
  const providers = useMemo(() => uniqueProviders(data?.events ?? []), [data]);
  const visibleEvents = useMemo(() => {
    const eventFilters: EventFilters = {
      search: deferredFilters.search,
      category: deferredFilters.category,
      level: deferredFilters.level,
      provider: deferredFilters.provider,
      noiseMode: deferredFilters.attentionOnly ? "attention" : "all",
      evidenceIds,
      windowMinutes: deferredFilters.windowMinutes,
      anchorTimestamp: deferredFilters.windowAnchor,
    };
    return filterEvents(data?.events ?? [], eventFilters);
  }, [data, deferredFilters, evidenceIds]);
  const incidentEventIds = useMemo(() => index?.incidentEventIds ?? new Set<string>(), [index]);
  const huntingResults = useMemo(() => {
    const filtered = filterEvents(data?.events ?? [], {
      search: deferredHunting.search,
      category: deferredHunting.category,
      level: deferredHunting.level,
      provider: deferredHunting.provider,
      noiseMode: "all",
      windowMinutes: deferredHunting.windowMinutes,
      anchorTimestamp: deferredHunting.windowAnchor,
    });
    return filtered.filter(
      (event) =>
        (!deferredHunting.eventId || String(event.event_id ?? "") === deferredHunting.eventId) &&
        (!deferredHunting.computer ||
          (event.computer ?? "").toLowerCase().includes(deferredHunting.computer.toLowerCase())) &&
        (!deferredHunting.incidentOnly || incidentEventIds.has(event.id)),
    );
  }, [data, deferredHunting, incidentEventIds]);

  // Redaction is computed lazily, off the UI thread, and only once Reports needs it.
  useEffect(() => {
    if (!data || !redactExports || activeWorkspace !== "reports") return;
    if (redactionPreview?.data === data) return;
    let cancelled = false;
    setRedactionFailed(false);
    redactInBackground(data).then(
      (result) => {
        if (!cancelled) setRedactionPreview({ data, summary: result.summary, sample: result.analysis.events[0] });
      },
      () => {
        if (!cancelled) setRedactionFailed(true);
      },
    );
    return () => {
      cancelled = true;
    };
  }, [data, redactExports, activeWorkspace, redactionPreview]);
  const currentRedaction = redactionPreview?.data === data ? redactionPreview.summary : null;
  const rowHeight = ROW_HEIGHTS[settings.density];
  const contextVisible =
    activeWorkspace === "timeline"
      ? visibleEvents.length
      : activeWorkspace === "hunting"
        ? huntingResults.length
        : undefined;

  function updateSettings(patch: Partial<UiSettings>) {
    setSettingsStorageConfirmed(false);
    setSettings((current) => ({ ...current, ...patch }));
    setSettingsNotice("Saving preferences…");
    if (patch.defaultNoise)
      setFilters((current) => ({ ...current, attentionOnly: patch.defaultNoise === "attention" }));
    if (typeof patch.defaultRedaction === "boolean") setRedactExports(patch.defaultRedaction);
  }

  function resetSettings() {
    setSettingsStorageConfirmed(false);
    setSettings({ ...DEFAULT_SETTINGS });
    setFilters(EMPTY_FILTERS(true));
    setRedactExports(true);
    setSettingsNotice("Resetting preferences…");
  }

  /** Choosing a time window pins it to the current selection; later selections do not move it. */
  function windowPatch<T extends { windowMinutes: number; windowAnchor: string | null }>(
    current: T,
    patch: Partial<T>,
  ): T {
    const next = { ...current, ...patch };
    if (patch.windowMinutes !== undefined)
      next.windowAnchor =
        patch.windowMinutes > 0
          ? current.windowMinutes > 0 && current.windowAnchor
            ? current.windowAnchor
            : anchorCandidate
          : null;
    return next;
  }

  function resetFilters() {
    setFilters(EMPTY_FILTERS(settings.defaultNoise === "attention"));
    setFocusIncident(false);
  }

  function resetHunting() {
    setHunting(EMPTY_HUNTING());
  }

  function resetView(next: Analysis) {
    setData(next);
    setRedactExports(settings.defaultRedaction);
    setRedactionPreview(null);
    setRedactionFailed(false);
    setSelectedEventId(next.events[0]?.id ?? null);
    setActiveIncidentId(next.incidents[0]?.id ?? "");
    setFocusIncident(false);
    setFilters(EMPTY_FILTERS(settings.defaultNoise === "attention"));
    resetHunting();
    setInspectorTab("details");
  }

  async function loadDemo() {
    requestRef.current?.abort();
    const controller = new AbortController();
    requestRef.current = controller;
    setLoading(true);
    setError("");
    try {
      const response = await fetch(`${API}/api/demo`, { cache: "no-store", signal: controller.signal });
      const body: unknown = await response.json().catch(() => null);
      if (!response.ok) throw new Error("Demo request failed");
      if (!isAnalysis(body)) throw new Error("Demo returned an invalid response");
      if (requestRef.current !== controller || controller.signal.aborted) return;
      resetView(body);
    } catch (reason) {
      if (requestRef.current === controller && !controller.signal.aborted)
        setError(
          reason instanceof Error && reason.message === "Demo returned an invalid response"
            ? reason.message
            : "The local EventLens service is unavailable. Check the service and retry.",
        );
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null;
        setLoading(false);
      }
    }
  }

  async function analyzeFile(file: File) {
    requestRef.current?.abort();
    requestRef.current = null;
    if (!file.name.toLowerCase().endsWith(".evtx")) {
      setLoading(false);
      setError("Choose a Windows .evtx file.");
      return;
    }
    if (file.size > 50 * 1024 * 1024) {
      setLoading(false);
      setError("EVTX file exceeds the 50 MiB limit.");
      return;
    }
    const controller = new AbortController();
    requestRef.current = controller;
    setLoading(true);
    setError("");
    const form = new FormData();
    form.append("file", file);
    try {
      const response = await fetch(`${API}/api/analyze`, {
        method: "POST",
        body: form,
        cache: "no-store",
        signal: controller.signal,
      });
      const body: unknown = await response.json().catch(() => null);
      if (requestRef.current !== controller || controller.signal.aborted) return;
      if (!response.ok) {
        setError(analysisErrorMessage(response.status, body));
        return;
      }
      if (!isAnalysis(body)) throw new Error("Analysis returned an invalid response.");
      resetView(body);
    } catch (reason) {
      if (requestRef.current === controller && !controller.signal.aborted)
        setError(
          reason instanceof Error && reason.message === "Analysis returned an invalid response."
            ? reason.message
            : "The local EventLens service is unavailable. Check the service and retry.",
        );
    } finally {
      if (requestRef.current === controller) {
        requestRef.current = null;
        setLoading(false);
      }
    }
  }

  async function upload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (file) await analyzeFile(file);
    event.target.value = "";
  }

  async function drop(event: DragEvent<HTMLElement>) {
    event.preventDefault();
    setDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) await analyzeFile(file);
  }

  function selectIncident(id: string, openTimeline = false) {
    const incident = index?.incidentById.get(id);
    if (!incident) {
      setActiveIncidentId("");
      return;
    }
    setActiveIncidentId(id);
    setSelectedEventId(incident.evidence_event_ids[0] ?? null);
    setInspectorTab("details");
    if (openTimeline) {
      setFilters(EMPTY_FILTERS(filters.attentionOnly));
      setFocusIncident(true);
      navigate("timeline");
    } else if (filters.windowMinutes > 0 && incident.start) {
      setFilters((current) => ({ ...current, windowAnchor: incident.start }));
    }
  }

  function openHuntingResult() {
    if (!selected) return;
    if (!visibleEvents.includes(selected)) {
      setFocusIncident(false);
      setFilters(EMPTY_FILTERS(filters.attentionOnly && needsAttention(selected)));
    }
    setActiveIncidentId(index?.incidentByEvent.get(selected.id)?.id ?? "");
    navigate("timeline");
  }

  function selectEvent(event: EventItem) {
    setSelectedEventId(event.id);
    if (activeIncident?.evidence_event_ids.includes(event.id)) return;
    const incident = index?.incidentByEvent.get(event.id);
    setActiveIncidentId(incident?.id ?? "");
    if (!incident) setFocusIncident(false);
  }

  function moveSelection(delta: number, events: EventItem[]) {
    if (!events.length) return;
    const index = selected ? events.findIndex((event) => event.id === selected.id) : -1;
    const next =
      index < 0 ? (delta > 0 ? 0 : events.length - 1) : Math.min(events.length - 1, Math.max(0, index + delta));
    selectEvent(events[next]);
  }

  function inspectRow(event: EventItem) {
    if (activeWorkspace === "hunting" && !huntingResults.includes(event)) resetHunting();
    if (activeWorkspace === "timeline" && !visibleEvents.includes(event)) {
      setFilters(EMPTY_FILTERS(filters.attentionOnly && needsAttention(event)));
      if (!evidenceIds?.has(event.id)) setFocusIncident(false);
    }
    selectEvent(event);
    if (window.matchMedia("(max-width: 980px)").matches) {
      requestAnimationFrame(() => {
        const heading = document.getElementById("selected-evidence-heading");
        heading?.focus({ preventScroll: true });
        heading?.scrollIntoView({ block: "start" });
      });
    }
  }

  async function preparedExport(source: Analysis): Promise<PreparedExport> {
    if (!redactExports) return prepareExport(source, false);
    const result = await redactInBackground(source);
    return { analysis: result.analysis, redaction: result.summary };
  }

  async function runExport(kind: "json" | "markdown") {
    if (!data || exporting || (redactExports && !currentRedaction)) return;
    const source = data;
    setExporting(true);
    try {
      const prepared = await preparedExport(source);
      const stem = redactExports ? "redacted" : exportStem(source.source);
      if (kind === "json")
        downloadText(`${stem}-eventlens.json`, JSON.stringify(prepared.analysis, null, 2), "application/json");
      else downloadText(`${stem}-eventlens.md`, markdownFromPrepared(prepared, redactExports), "text/markdown");
    } catch {
      setError("The export could not be prepared. No file was written; retry the export.");
    } finally {
      setExporting(false);
    }
  }

  useEffect(() => {
    if (activeWorkspace !== "hunting" && activeWorkspace !== "timeline") return;
    if (activeWorkspace === "hunting" ? deferredHunting !== hunting : deferredFilters !== filters) return;
    const scopedEvents = activeWorkspace === "hunting" ? huntingResults : visibleEvents;
    if (!selectedEventId || !scopedEvents.some((event) => event.id === selectedEventId))
      setSelectedEventId(scopedEvents[0]?.id ?? null);
  }, [
    activeWorkspace,
    huntingResults,
    visibleEvents,
    selectedEventId,
    deferredFilters,
    filters,
    deferredHunting,
    hunting,
  ]);

  return (
    <main
      className={`event-app-shell density-${settings.density}`}
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setDragging(false);
      }}
      onDrop={drop}
    >
      <AppTopbar activeWorkspace={activeWorkspace} onNavigate={navigate} version={APP_VERSION} />
      <section className="event-main" aria-label={`${activeWorkspace} workspace`}>
        <InvestigationContext
          data={data}
          activeIncident={activeIncident}
          visibleCount={contextVisible}
          workspace={activeWorkspace}
        />
        {data || activeWorkspace === "settings" || loading || dragging ? (
          <GlobalActions
            loading={loading}
            dragging={dragging}
            onOpen={() => fileInput.current?.click()}
            onDemo={() => void loadDemo()}
            workspace={activeWorkspace}
          />
        ) : null}
        <input
          className="hidden-input"
          aria-label="Choose EVTX file"
          ref={fileInput}
          type="file"
          accept=".evtx"
          onChange={upload}
        />
        {loading ? (
          <div className="loading-banner" role="status" aria-live="polite">
            <span className="loading-spinner" aria-hidden="true" />
            Analyzing event log… The application shell remains available.
          </div>
        ) : null}
        {error ? (
          <ErrorBanner
            message={error}
            source={data?.source}
            onDismiss={() => setError("")}
            onDemo={() => void loadDemo()}
          />
        ) : null}
        {data?.parse?.status === "partial" ? <PartialAnalysisWarning parse={data.parse} /> : null}
        {data?.parse && data.parse.status !== "partial" && data.parse.issues.length ? (
          <ParserIssueNotice parse={data.parse} />
        ) : null}
        <div className="workspace-content" inert={loading && !data && activeWorkspace !== "settings"}>
          {activeWorkspace === "analysis" ? (
            <AnalysisView
              data={data}
              timestampDisplay={settings.timestampDisplay}
              activeIncidentId={activeIncidentId}
              onOpen={(incident: Incident) => selectIncident(incident.id, true)}
              onOpenFile={() => fileInput.current?.click()}
              onDemo={() => void loadDemo()}
            />
          ) : null}
          {activeWorkspace === "timeline" ? (
            <TimelineView
              data={data}
              anchorCandidate={anchorCandidate}
              filters={filters}
              providers={providers}
              visibleEvents={visibleEvents}
              selected={selected}
              activeIncident={activeIncident}
              activeIncidentId={activeIncidentId}
              focusIncident={focusIncident}
              timestampDisplay={settings.timestampDisplay}
              rowHeight={rowHeight}
              inspectorTab={inspectorTab}
              onFilterChange={(patch) => setFilters((current) => windowPatch(current, patch))}
              onResetFilters={resetFilters}
              onFocusChange={setFocusIncident}
              onSelectIncident={selectIncident}
              onSelectEvent={inspectRow}
              onMove={(delta) => moveSelection(delta, visibleEvents)}
              onTab={setInspectorTab}
              onOpenFile={() => fileInput.current?.click()}
              onDemo={() => void loadDemo()}
            />
          ) : null}
          {activeWorkspace === "hunting" ? (
            <HuntingView
              data={data}
              anchorCandidate={anchorCandidate}
              state={hunting}
              providers={providers}
              results={huntingResults}
              selected={selected}
              activeIncident={activeIncident}
              timestampDisplay={settings.timestampDisplay}
              inspectorTab={inspectorTab}
              incidentEventIds={incidentEventIds}
              onChange={(patch) => setHunting((current) => windowPatch(current, patch))}
              onReset={resetHunting}
              onSelectEvent={inspectRow}
              onMove={(delta) => moveSelection(delta, huntingResults)}
              onTab={setInspectorTab}
              onOpenTimeline={openHuntingResult}
              onOpenFile={() => fileInput.current?.click()}
              onDemo={() => void loadDemo()}
            />
          ) : null}
          {activeWorkspace === "reports" ? (
            <ReportsView
              data={data}
              redactExports={redactExports}
              redactionPreview={currentRedaction}
              sample={redactionPreview?.data === data ? redactionPreview?.sample : undefined}
              redactionPending={redactExports && !currentRedaction && !redactionFailed}
              redactionFailed={redactionFailed}
              exporting={exporting}
              onRedactionChange={setRedactExports}
              onExportJson={() => void runExport("json")}
              onExportMarkdown={() => void runExport("markdown")}
              timestampDisplay={settings.timestampDisplay}
              onOpenFile={() => fileInput.current?.click()}
              onDemo={() => void loadDemo()}
            />
          ) : null}
          {activeWorkspace === "settings" ? (
            <SettingsView
              settings={settings}
              saveNotice={settingsPersistenceFailed ? "Preferences changed for this session only" : settingsNotice}
              storageFailed={settingsPersistenceFailed}
              storageConfirmed={settingsStorageConfirmed}
              onChange={updateSettings}
              onReset={resetSettings}
            />
          ) : null}
        </div>
        <Statusbar data={data} />
      </section>
    </main>
  );
}
