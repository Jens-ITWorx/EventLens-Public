import type { Analysis, Campaign, EventItem, Incident } from "../types";

export type AnalysisIndex = {
  eventById: Map<string, EventItem>;
  incidentById: Map<string, Incident>;
  /** First incident (in API order) that lists the event as evidence. */
  incidentByEvent: Map<string, Incident>;
  campaignById: Map<string, Campaign>;
  incidentEventIds: Set<string>;
};

const cache = new WeakMap<Analysis, AnalysisIndex>();

/** O(1) lookups shared by all workspaces; built once per loaded analysis. */
export function analysisIndex(data: Analysis): AnalysisIndex {
  const cached = cache.get(data);
  if (cached) return cached;
  const eventById = new Map(data.events.map((event) => [event.id, event]));
  const incidentById = new Map(data.incidents.map((incident) => [incident.id, incident]));
  const incidentByEvent = new Map<string, Incident>();
  for (const incident of data.incidents) {
    for (const id of incident.evidence_event_ids) if (!incidentByEvent.has(id)) incidentByEvent.set(id, incident);
  }
  const campaignById = new Map((data.campaigns ?? []).map((campaign) => [campaign.id, campaign]));
  const index = {
    eventById,
    incidentById,
    incidentByEvent,
    campaignById,
    incidentEventIds: new Set(incidentByEvent.keys()),
  };
  cache.set(data, index);
  return index;
}

export function evidenceEvents(data: Analysis, incident: Incident | null): EventItem[] {
  if (!incident) return [];
  const { eventById } = analysisIndex(data);
  return incident.evidence_event_ids.flatMap((id) => {
    const event = eventById.get(id);
    return event ? [event] : [];
  });
}
