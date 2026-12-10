import { formatBytes } from "./app/format";
import { redactAnalysis, type RedactionSummary } from "./redact";
import type { Analysis, Incident, ParseIssue } from "./types";

export type PreparedExport = { analysis: Analysis; redaction: RedactionSummary | null };

const REDACTION_TOKEN_RE = /^\[REDACTED_[A-Z]+(?:_\d+)?\](?:\.evtx)?$/;

function markdownText(value: string): string {
  const compact = value.replace(/[\r\n]+/g, " ");
  return compact
    .split(/(\[REDACTED_[A-Z]+(?:_\d+)?\])/g)
    .map((part) => {
      if (REDACTION_TOKEN_RE.test(part)) return part;
      return part
        .replaceAll("\\", "\\\\")
        .replaceAll("`", "\\`")
        .replaceAll("*", "\\*")
        .replaceAll("_", "\\_")
        .replaceAll("[", "\\[")
        .replaceAll("]", "\\]")
        .replaceAll("(", "\\(")
        .replaceAll(")", "\\)")
        .replaceAll("!", "\\!")
        .replaceAll("#", "\\#")
        .replaceAll(">", "\\>")
        .replaceAll("<", "\\<")
        .replaceAll("|", "\\|");
    })
    .join("");
}

function markdownCode(value: string): string {
  const normalized = value.replace(/[\r\n]+/g, " ↵ ");
  const runs = normalized.match(/`+/g) ?? [];
  const delimiter = "`".repeat(Math.max(1, ...runs.map((run) => run.length + 1)));
  return `${delimiter} ${normalized} ${delimiter}`;
}

function displayTime(value: string | null): string {
  return value ? value : "unknown timestamp (not used for temporal correlation)";
}

function issueLine(issue: ParseIssue): string {
  const record = issue.record_id == null ? "—" : String(issue.record_id);
  return `- ${markdownCode(issue.code)} · record ${markdownCode(record)} · ${markdownCode(issue.message)}`;
}

function incidentWindow(incident: Incident): string {
  return `${displayTime(incident.start)} → ${displayTime(incident.end)}`;
}

export function prepareExport(source: Analysis, redact: boolean): PreparedExport {
  if (!redact) return { analysis: source, redaction: null };
  const result = redactAnalysis(source);
  return { analysis: result.analysis, redaction: result.summary };
}

export function analysisToMarkdown(source: Analysis, redact = true): string {
  return markdownFromPrepared(prepareExport(source, redact), redact);
}

export function markdownFromPrepared(prepared: PreparedExport, redact: boolean): string {
  const analysis = prepared.analysis;
  const campaigns = analysis.campaigns ?? [];
  const lines = [
    `# EventLens incident report — ${markdownText(analysis.source)}`,
    "",
    `- Events: ${analysis.events.length}`,
    `- Incidents: ${analysis.incidents.length}`,
    `- Campaigns (recurring incidents): ${campaigns.length}`,
    analysis.source_info
      ? `- Source SHA-256: ${markdownCode(analysis.source_info.sha256)} (${formatBytes(analysis.source_info.size_bytes)})`
      : "",
    `- Redaction: ${redact ? `enabled (${prepared.redaction?.total ?? 0} replacement(s))` : "disabled"}`,
    analysis.parse
      ? `- Parser status: ${analysis.parse.status}; records seen ${analysis.parse.records_seen}; parsed ${analysis.parse.parsed_events}; skipped ${analysis.parse.skipped_records}; issues ${analysis.parse.issue_count}; truncated ${analysis.parse.truncated ? "yes" : "no"}`
      : "- Source: deterministic demo fixture",
    analysis.parse
      ? `- Analysis completeness: ${analysis.parse.status === "partial" ? "PARTIAL — incident reconstruction may be incomplete" : analysis.parse.status.toUpperCase()}`
      : "- Analysis completeness: DEMO fixture",
    analysis.parse?.truncation_reason ? `- Truncation reason: ${markdownCode(analysis.parse.truncation_reason)}` : "",
    "",
  ];
  if (analysis.parse?.issues.length) {
    lines.push("## Parser issues", "");
    const counts = Object.entries(analysis.parse.issue_counts ?? {});
    if (counts.length) lines.push(...counts.map(([code, count]) => `- ${markdownCode(code)}: ${count}`), "");
    lines.push(...analysis.parse.issues.map(issueLine));
    if (analysis.parse.issues_truncated) {
      lines.push(
        `- … ${analysis.parse.issue_count - analysis.parse.issues.length} further issue(s) are counted above but not listed individually.`,
      );
    }
    lines.push("");
  }
  if (campaigns.length) {
    lines.push("## Campaigns", "");
    for (const campaign of campaigns) {
      lines.push(
        `### ${markdownText(campaign.title)}`,
        `- Campaign ID: ${markdownCode(campaign.id)}`,
        `- Rule: ${markdownCode(campaign.rule_id)}`,
        `- Severity: ${markdownText(campaign.severity)}`,
        `- Window: ${markdownCode(`${campaign.start} → ${campaign.end}`)}`,
        `- Incidents: ${campaign.incident_ids.length} · evidence events: ${campaign.event_count}`,
        `- Linked incident IDs: ${markdownCode(campaign.incident_ids.join(", "))}`,
        ...campaign.reasons.map((reason) => `- Reason: ${markdownCode(reason)}`),
        "",
      );
    }
  }
  lines.push("## Incidents", "");
  for (const incident of analysis.incidents) {
    lines.push(
      `### ${markdownText(incident.title)}`,
      `- Incident ID: ${markdownCode(incident.id)}`,
      `- Rule: ${markdownCode(incident.rule_id)}`,
      `- Severity: ${markdownText(incident.severity)}`,
      `- Window: ${markdownCode(incidentWindow(incident))}`,
      `- Original events: ${incident.original_count} · compressed count: ${incident.compressed_count}`,
      `- Evidence: ${markdownCode(incident.evidence_event_ids.join(", "))}`,
      ...(incident.campaign_id ? [`- Campaign: ${markdownCode(incident.campaign_id)}`] : []),
      ...incident.reasons.map((reason) => `- Reason: ${markdownCode(reason)}`),
      "",
    );
  }
  lines.push("## Evidence events", "");
  for (const event of analysis.events) {
    lines.push(
      `### ${markdownCode(displayTime(event.timestamp))} — ${markdownText(event.summary)}`,
      `- Record: ${markdownCode(event.id)}`,
      `- Provider: ${markdownCode(event.provider)}`,
      `- Channel: ${markdownCode(event.channel || "—")}`,
      `- Event ID: ${event.event_id ?? "—"}`,
      `- Level: ${markdownText(event.level)}`,
      ...(event.outcome ? [`- Audit outcome: ${markdownText(event.outcome)}`] : []),
      `- Category: ${markdownText(event.category)}`,
      `- Computer: ${markdownCode(event.computer || "—")}`,
      `- Timestamp source: ${markdownCode(event.timestamp_source ?? (event.timestamp ? "event" : "missing"))}`,
      `- Timestamp valid: ${event.timestamp_valid === false ? "no" : "yes"}`,
    );
    for (const [key, value] of Object.entries(event.fields ?? {})) {
      lines.push(`- ${markdownCode(key)}: ${markdownCode(value)}`);
    }
    lines.push("");
  }
  lines.push("_EventLens redaction is best effort. Review this report before sharing._", "");
  return lines.join("\n");
}
