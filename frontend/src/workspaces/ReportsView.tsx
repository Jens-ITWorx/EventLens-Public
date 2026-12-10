import type { RedactionSummary } from "../redact";
import type { Analysis, EventItem } from "../types";
import { formatBytes, sourceLabel, statusLabel } from "../app/format";
import type { TimestampDisplay } from "../app/model";
import { Icon } from "../components/icons";
import { EmptyState, WorkspaceHeader } from "../components/states";

export function ReportsView({
  data,
  redactExports,
  redactionPreview,
  sample,
  redactionPending,
  redactionFailed,
  exporting,
  onRedactionChange,
  onExportJson,
  onExportMarkdown,
  timestampDisplay,
  onOpenFile,
  onDemo,
}: {
  data: Analysis | null;
  redactExports: boolean;
  redactionPreview: RedactionSummary | null;
  sample?: EventItem;
  redactionPending: boolean;
  redactionFailed: boolean;
  exporting: boolean;
  onRedactionChange: (value: boolean) => void;
  onExportJson: () => void;
  onExportMarkdown: () => void;
  timestampDisplay: TimestampDisplay;
  onOpenFile: () => void;
  onDemo: () => void;
}) {
  if (!data)
    return (
      <>
        <WorkspaceHeader
          eyebrow="Output"
          title="Reports"
          description="Review completeness and privacy choices before exporting an investigation."
        />
        <EmptyState onOpen={onOpenFile} onDemo={onDemo} />
      </>
    );
  const parse = data.parse;
  const previewUnavailable = redactExports && (redactionFailed || redactionPending);
  const readiness = previewUnavailable
    ? redactionFailed
      ? "Redaction preview unavailable"
      : "Preparing redaction preview"
    : parse?.status === "partial"
      ? "Review completeness before sharing"
      : redactExports
        ? "Ready for review/export"
        : "Privacy review recommended";
  return (
    <>
      <WorkspaceHeader
        eyebrow="Output"
        title="Reports"
        description="Review the exact analysis metadata, parser issues and redaction behavior before sharing."
      />
      <section
        className={`export-readiness ${parse?.status === "partial" ? "partial" : redactExports && !previewUnavailable ? "ready" : "caution"}`}
      >
        <Icon name={parse?.status === "partial" || !redactExports ? "warning" : "export"} />
        <div>
          <strong>{readiness}</strong>
          <span>
            {previewUnavailable
              ? "Downloads become available after the preview completes."
              : parse?.status === "partial"
                ? "The parser retained a partial result; incident reconstruction may be incomplete."
                : redactExports
                  ? "Redaction substitutions are enabled. Review the generated output before sharing."
                  : "Raw normalized evidence will be exported unless redaction is enabled."}
          </span>
        </div>
      </section>
      <div className="report-grid">
        <section className="report-card panel">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Investigation summary</p>
              <h2>Analysis metadata</h2>
            </div>
          </div>
          <dl className="report-facts">
            <div>
              <dt>Source</dt>
              <dd title={data.source}>{sourceLabel(data.source)}</dd>
            </div>
            <div>
              <dt>Version</dt>
              <dd>EventLens v{import.meta.env.VITE_EVENTLENS_VERSION ?? "development"}</dd>
            </div>
            <div>
              <dt>Events</dt>
              <dd>{data.events.length.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Incidents</dt>
              <dd>{data.incidents.length.toLocaleString()}</dd>
            </div>
            <div>
              <dt>Campaigns</dt>
              <dd>{(data.campaigns ?? []).length.toLocaleString()}</dd>
            </div>
            {data.source_info ? (
              <div className="source-hash">
                <dt>Source SHA-256</dt>
                <dd>
                  <code title="SHA-256 of the uploaded bytes, computed in memory before parsing">
                    {data.source_info.sha256}
                  </code>
                  <small>{formatBytes(data.source_info.size_bytes)}</small>
                </dd>
              </div>
            ) : (
              <div>
                <dt>Source integrity</dt>
                <dd>{parse ? "Source digest unavailable" : "Demo fixture — no uploaded bytes"}</dd>
              </div>
            )}
            <div>
              <dt>Timestamp display</dt>
              <dd>{timestampDisplay === "utc" ? "UTC" : "Local browser time"}</dd>
            </div>
          </dl>
        </section>
        <section className="report-card panel">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Completeness</p>
              <h2>Parser status</h2>
            </div>
            <span className={`status-badge status-${parse?.status ?? "demo"}`}>{statusLabel(data)}</span>
          </div>
          <div className="completeness-summary">
            <strong>{parse ? `${parse.parsed_events.toLocaleString()} retained` : "Demo fixture loaded"}</strong>
            <span>
              {parse
                ? `${parse.records_seen.toLocaleString()} records seen · ${parse.skipped_records.toLocaleString()} skipped · ${parse.issue_count.toLocaleString()} issue(s)`
                : "The bundled demo is deterministic and bypasses raw EVTX parsing."}
            </span>
          </div>
          {parse?.truncation_reason ? (
            <p className="warning-copy">
              Truncation reason: <code>{parse.truncation_reason}</code>
            </p>
          ) : null}
          {parse && Object.keys(parse.issue_counts ?? {}).length ? (
            <div className="issue-counts">
              {Object.entries(parse.issue_counts ?? {}).map(([code, count]) => (
                <span key={code}>
                  <code>{code}</code>
                  <strong>{count.toLocaleString()}</strong>
                </span>
              ))}
            </div>
          ) : null}
          {parse?.issues.length ? (
            <ul className="issue-list">
              {parse.issues.map((issue, index) => (
                <li key={`${issue.code}-${index}`}>
                  <code>{issue.code}</code>
                  <span>{issue.message}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="muted-copy">No parser issues were reported.</p>
          )}
          {parse?.issues_truncated ? (
            <p className="muted-copy">
              Showing the first {parse.issues.length.toLocaleString()} of {parse.issue_count.toLocaleString()} issues;
              the counts above include all of them.
            </p>
          ) : null}
        </section>
        <section className="report-card panel privacy-card">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Privacy before sharing</p>
              <h2>Redaction preview</h2>
            </div>
            <label className="toggle-control">
              <input
                type="checkbox"
                checked={redactExports}
                onChange={(event) => onRedactionChange(event.target.checked)}
              />
              <span className="toggle-track" />
              <span>Redact export</span>
            </label>
          </div>
          <p>
            Redaction is best effort. It propagates known structured values into summaries and applies conservative
            patterns; review the exported file before sharing.
          </p>
          {redactExports && redactionFailed ? (
            <div className="raw-export-warning" role="alert">
              <Icon name="warning" />
              <span>Redaction failed. Reopen Reports to retry with redaction enabled.</span>
            </div>
          ) : redactExports && redactionPending ? (
            <div className="redaction-pending" role="status">
              <span className="loading-spinner" aria-hidden="true" />
              Preparing redaction preview in the background…
            </div>
          ) : redactExports ? (
            <>
              <div className="redaction-stats">
                {(
                  [
                    ["replacements", redactionPreview?.total ?? 0],
                    ["hosts", redactionPreview?.hosts ?? 0],
                    ["identities", redactionPreview?.identities ?? 0],
                    ["emails", redactionPreview?.emails ?? 0],
                    ["IPs", redactionPreview?.ips ?? 0],
                    ["paths", redactionPreview?.paths ?? 0],
                    ["domains", redactionPreview?.domains ?? 0],
                    ["sources", redactionPreview?.sources ?? 0],
                  ] as const
                ).map(([label, value]) => (
                  <span key={label}>
                    <strong>{value.toLocaleString()}</strong>
                    {label}
                  </span>
                ))}
              </div>
              {sample && (
                <details className="untouched-fields">
                  <summary>Preview first exported event</summary>
                  <dl className="report-facts">
                    <div>
                      <dt>Record</dt>
                      <dd>{sample.id}</dd>
                    </div>
                    <div>
                      <dt>Computer</dt>
                      <dd>{sample.computer || "Unknown"}</dd>
                    </div>
                    <div>
                      <dt>Summary</dt>
                      <dd>{sample.summary}</dd>
                    </div>
                  </dl>
                </details>
              )}
              {redactionPreview?.untouchedFieldKeys.length ? (
                <details className="untouched-fields">
                  <summary>
                    {redactionPreview.untouchedFieldCount} field name(s) contain values exported without masking
                  </summary>
                  {redactionPreview.untouchedFieldCount > redactionPreview.untouchedFieldKeys.length && (
                    <p>Showing the first {redactionPreview.untouchedFieldKeys.length} field names.</p>
                  )}
                  <ul>
                    {redactionPreview.untouchedFieldKeys.map((key) => (
                      <li key={key}>
                        <code>{key}</code>
                      </li>
                    ))}
                  </ul>
                </details>
              ) : null}
            </>
          ) : (
            <div className="raw-export-warning">
              <Icon name="warning" />
              <span>Raw normalized evidence will be exported. Review carefully before sharing.</span>
            </div>
          )}
        </section>
        <section className="report-card panel export-card">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Portable output</p>
              <h2>Export report</h2>
            </div>
          </div>
          <p>
            JSON preserves the analysis contract. Markdown is formatted for human review. Both include completeness
            metadata, parser issues and evidence IDs.
          </p>
          <div className="export-actions">
            <button
              type="button"
              className="primary-button"
              onClick={onExportMarkdown}
              disabled={exporting || previewUnavailable}
            >
              <Icon name="export" />
              {exporting ? "Preparing…" : "Export Markdown"}
            </button>
            <button
              type="button"
              className="secondary-button"
              onClick={onExportJson}
              disabled={exporting || previewUnavailable}
            >
              <Icon name="export" />
              Export JSON
            </button>
          </div>
        </section>
      </div>
    </>
  );
}
