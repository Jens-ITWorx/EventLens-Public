# EventLens

**Reconstruct incidents from Windows event logs in a local browser workspace.**

Open an exported Windows Event Log (`.evtx`), review related events in a
timeline, and inspect the evidence behind each incident window. EventLens processes the log in memory and exports reports
from the browser.

[Try the demo](#try-the-demo) · [Run locally](#run-locally) · [Docker](#docker) · [Privacy](docs/PRIVACY.md)

![EventLens Analysis workspace with the bundled demo incident windows](docs/assets/eventlens-demo-overview.png)

_Analysis brings together the source, evidence and incident windows. Both
screenshots use the bundled synthetic demo in a local checkout._

## Try the demo

1. **Load demo** from Analysis to start with synthetic event records.
2. **Choose an incident** to see its timeline. Check the rule that grouped the events and inspect their original evidence.
3. **Narrow the search** in Timeline or Hunting by time, level, host, provider or event ID.
4. **Open Reports** to review redaction and export the investigation as JSON or Markdown.

![EventLens Reports workspace with redaction controls and export preview](docs/assets/eventlens-redaction-export.png)

_The Reports workspace lets you review the redaction preview before exporting._

## What is included

- In-memory EVTX parsing with a 50 MiB upload cap, a 100,000-event cap and explicit complete, partial or failed outcomes.
- Deterministic incident grouping, repeated-event compression and stable evidence identifiers.
- A virtualized timeline, evidence filters, incident focus and parser-completeness details.
- Browser-based report export with redaction preview, source-file size and SHA-256.

## Privacy and security

Event logs can contain usernames, hostnames, IP addresses, e-mail addresses, executable paths and application-specific data. EventLens:

- processes uploads only for the current request and closes the multipart handle;
- never renders raw XML as markup and escapes untrusted values through React rendering;
- bounds input size, parser records, fields, strings, normalized output and parse time;
- bounds request bytes independently of `Content-Length` and admits only a small number of concurrent parses;
- does not log event contents or write an application database;
- previews best-effort redaction of hosts, identities (including domain accounts, SIDs and machine accounts), e-mails, IPv4/IPv6, Windows/UNC paths and source filenames before export.

Redaction is a privacy aid, not a formal DLP engine. Review an export before sharing it. See [SECURITY.md](SECURITY.md) and [docs/PRIVACY.md](docs/PRIVACY.md).

## Run locally

Backend (locked dependencies):

```bash
cd backend
python -m pip install uv==0.10.0
python -m uv sync --locked --extra dev
python -m uv run --locked --extra dev uvicorn app.main:app --reload --port 8000
```

Frontend:

```bash
cd frontend
npm ci
npm test
npm run lint
npm run build
npm run dev
```

The development UI uses `http://127.0.0.1:8000` for the API. Set `VITE_API_BASE_URL` when the API runs elsewhere. In a production image the UI and API are same-origin.

## Docker

```bash
docker compose up --build
```

Open [http://localhost:1252](http://localhost:1252). The production image uses digest-pinned base images, `npm ci`, `backend/uv.lock`, a non-root runtime user, dropped Linux capabilities, a read-only root filesystem and a bounded `/tmp` tmpfs. The health endpoint is [http://localhost:1252/health](http://localhost:1252/health); its `revision` is the exact injected build SHA (`local` for an unlabelled development build).

For an Unraid DockerMan-managed Compose deployment, the compose metadata publishes the WebUI URL and serves the durable canonical icon locally at `/eventlens-icon-512.png` through `net.unraid.docker.webui` and `net.unraid.docker.icon`. A broker-managed deployment must preserve those service labels for DockerMan to import them; EventLens does not claim DockerMan lifecycle ownership.

## Analyze your first event log

Start with the deterministic demo to learn the timeline, filters and report controls without uploading incident data. For a real investigation, load an authorized EVTX file, inspect the parser's completion status, narrow the time window and review the original evidence behind a correlation before exporting a report.

An empty filtered timeline does not establish that nothing happened. Check the selected interval, event filters and parse/truncation status. Review redacted exports before sharing them: best-effort redaction is not a guarantee that every identifying value has been removed.

## Validation

The release gates are reproducible from a clean checkout:

```bash
cd backend
python -m uv sync --locked --extra dev
python -m uv run --locked --extra dev pytest -q -W error::DeprecationWarning
python -m uv run --locked --extra dev ruff check .
python -m uv run --locked --extra dev pip-audit --strict

cd ../frontend
npm ci
npm test
npm run lint
npm run build
npx playwright install chromium
npm run test:e2e
npm audit --audit-level=moderate
```

The private canonical repository maintains its own validation and deployment workflows. This public snapshot includes the application and reproducible tests; it does not include private infrastructure automation or deployment evidence.

## Deployment and access

Compose binds port 1252 to loopback by default. Configure network isolation and an authenticated HTTPS reverse proxy before exposing it to other users. Set `EVENTLENS_REVISION` at build time when reproducible deployment identity is needed.

## Limitations

- Correlation describes temporal/semantic relationships supported by evidence; it does not prove causality.
- Rules are intentionally small and Windows-focused. Custom rules, hunting queries, alerting and retention are outside the product boundary.
- The EVTX parser and browser analysis are bounded for safety; partial parses surface issues instead of pretending completeness.
- Redaction is best-effort and application-specific values may still contain sensitive data.
- A real Windows EVTX file is required for parser analysis; the bundled demo intentionally bypasses only the raw parser step.

## License

No project-wide license file is included in this repository. Publishing the source does not grant an open-source license. Normal copyright restrictions and the applicable terms for individual third-party components remain in effect.

## Public source distribution

Development takes place on Gitea. The dedicated publication branch supplies the [public GitHub repository](https://github.com/Jens-ITWorx/EventLens). The curated snapshot contains application source, dependency locks and public examples.