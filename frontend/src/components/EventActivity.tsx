import { useMemo } from "react";
import type { TimestampDisplay } from "../app/model";
import { needsAttention } from "../filter";
import type { EventItem } from "../types";
import "./event-activity.css";

const MAX_BINS = 24;

function groupActivity(events: EventItem[]) {
  let start = Infinity;
  let end = -Infinity;
  let timed = 0;
  const timestamps = events.map((event) => {
    const time = event.timestamp && event.timestamp_valid !== false ? Date.parse(event.timestamp) : NaN;
    if (Number.isFinite(time)) {
      start = Math.min(start, time);
      end = Math.max(end, time);
      timed++;
    }
    return time;
  });
  if (!timed) return null;

  const duration = end - start + 1;
  const width = Math.ceil(duration / MAX_BINS);
  const bins = Array.from({ length: Math.ceil(duration / width) }, (_, i) => ({
    start: start + i * width,
    end: Math.min(start + (i + 1) * width - 1, end),
    total: 0,
    attention: 0,
  }));
  timestamps.forEach((time, index) => {
    if (!Number.isFinite(time)) return;
    const bin = bins[Math.floor((time - start) / width)];
    bin.total++;
    if (needsAttention(events[index])) bin.attention++;
  });
  return { start, end, bins, timed, peak: Math.max(...bins.map((bin) => bin.total)) };
}

export function EventActivity({ events, display }: { events: EventItem[]; display: TimestampDisplay }) {
  const activity = useMemo(() => groupActivity(events), [events]);
  const formatter = useMemo(
    () =>
      new Intl.DateTimeFormat(undefined, {
        timeZone: display === "utc" ? "UTC" : undefined,
        month: "short",
        day: "numeric",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hourCycle: "h23",
        ...(activity && activity.end - activity.start < 24_000 ? { fractionalSecondDigits: 3 as const } : {}),
      }),
    [activity, display],
  );
  const zone = display === "utc" ? "UTC" : formatter.resolvedOptions().timeZone;
  return (
    <section className="activity-panel" aria-labelledby="activity-heading">
      <header>
        <h2 id="activity-heading">Event activity</h2>
        {activity && (
          <div className="activity-legend">
            <span>
              <i className="activity-attention" />
              Needs attention
            </span>
            <span>
              <i className="activity-other" />
              Other events
            </span>
          </div>
        )}
      </header>
      {activity ? (
        <>
          <div
            className="activity-plot"
            role="img"
            aria-label={`Event volume over time. ${activity.timed} timestamped events. Peak of ${activity.peak} in one interval. Counts are available below.`}
          >
            <div className="activity-scale" aria-hidden="true">
              <span>{activity.peak.toLocaleString()}</span>
              <span>0</span>
            </div>
            <div className="activity-bars">
              {activity.bins.map((bin) => (
                <div
                  className="activity-slot"
                  key={bin.start}
                  title={`${formatter.format(bin.start)} – ${formatter.format(bin.end)} (${zone}) · ${bin.total} events · ${bin.attention} need attention`}
                >
                  <div className="activity-attention" style={{ height: `${(bin.attention / activity.peak) * 100}%` }} />
                  <div
                    className="activity-other"
                    style={{ height: `${((bin.total - bin.attention) / activity.peak) * 100}%` }}
                  />
                </div>
              ))}
            </div>
          </div>
          <div className="activity-axis">
            <span>{formatter.format(activity.start)}</span>
            <span>{zone}</span>
            {activity.start !== activity.end && <span>{formatter.format(activity.end)}</span>}
          </div>
          <details className="activity-detail">
            <summary>Interval counts</summary>
            <table>
              <caption>Event counts by interval ({zone})</caption>
              <thead>
                <tr>
                  <th scope="col">Interval start</th>
                  <th scope="col">All events</th>
                  <th scope="col">Need attention</th>
                </tr>
              </thead>
              <tbody>
                {activity.bins.map((bin) => (
                  <tr key={bin.start}>
                    <th scope="row">{formatter.format(bin.start)}</th>
                    <td>{bin.total.toLocaleString()}</td>
                    <td>{bin.attention.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
          {activity.timed < events.length && (
            <p>
              {(events.length - activity.timed).toLocaleString()}{" "}
              {events.length - activity.timed === 1 ? "event" : "events"} excluded due to missing or unreliable
              timestamps.
            </p>
          )}
        </>
      ) : (
        <p>No reliable timestamps are available for this chart.</p>
      )}
    </section>
  );
}
