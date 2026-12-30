<div align="center">

<h1>PulseOps</h1>

<p><b>Self-hosted service telemetry, synthetic uptime engine and access-log auditor.</b><br/>
One async service layer, three entry points: CLI, REST API, scheduler worker.</p>

[![CI](https://img.shields.io/github/actions/workflow/status/Caleb-Aheto/pulseops/ci.yml?style=flat-square&labelColor=0d1117&label=CI&logo=githubactions&logoColor=white)](https://github.com/Caleb-Aheto/pulseops/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Caleb-Aheto/pulseops?style=flat-square&labelColor=0d1117&color=3b82f6&label=release)](https://github.com/Caleb-Aheto/pulseops/releases)
![Python](https://img.shields.io/badge/python-3.12%2B-3776AB?style=flat-square&labelColor=0d1117&logo=python&logoColor=white)
[![License](https://img.shields.io/github/license/Caleb-Aheto/pulseops?style=flat-square&labelColor=0d1117&color=22c55e)](LICENSE)

![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&labelColor=0d1117&logo=fastapi&logoColor=white)
![Typer](https://img.shields.io/badge/Typer%20%2B%20Rich-CLI-6366f1?style=flat-square&labelColor=0d1117)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.x%20async-D71F00?style=flat-square&labelColor=0d1117&logo=sqlalchemy&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-4169E1?style=flat-square&labelColor=0d1117&logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-compose-2496ED?style=flat-square&labelColor=0d1117&logo=docker&logoColor=white)
![uv](https://img.shields.io/badge/uv-managed-DE5FE9?style=flat-square&labelColor=0d1117&logo=uv&logoColor=white)
![Ruff](https://img.shields.io/badge/Ruff-lint%20%2B%20format-D7FF64?style=flat-square&labelColor=0d1117&logo=ruff&logoColor=white)

<p>
<a href="#quickstart-local-uv">Quickstart</a> ·
<a href="#docker-compose">Docker</a> ·
<a href="ARCHITECTURE.md">Architecture</a> ·
<a href="BACKLOG.md">Backlog</a> ·
<a href="CONTRIBUTING.md">Contributing</a>
</p>

</div>

> [!IMPORTANT]
> **Beta.** The latest release is v0.4.0: monitors, the HTTP prober, incidents, the worker, telemetry, the log audit engine, the HTTP API, the CLI and the CI-verified container image, the live log watcher, the web dashboard and webhook alerts, TLS certificate expiry tracking, the public status page, editing monitors from the dashboard and restart-safe log watching, plus durable alerts that survive restarts and webhook outages, worker heartbeat and freshness states, audit report retention and a one-request monitor overview. See [`CHANGELOG.md`](CHANGELOG.md) for each release. Expect breaking changes before 1.0. Commands below are tagged with the issue that introduced them, e.g. `[#5]`.

---

## Problem

Small teams running a few HTTP services usually choose between a hosted uptime SaaS (data leaves your network, per-monitor pricing) and a full Prometheus/Grafana stack (high operational cost for a handful of endpoints). Neither handles the common follow-up question, *"what was in the access logs when it went down?"*, without a separate tool.

PulseOps is a single self-hosted process group that probes endpoints, stores every result, manages incidents with flap protection, reports uptime/latency telemetry, and audits access-log batches against deterministic rules. It runs on SQLite for development and PostgreSQL for production.

## Core capabilities

| Capability | Detail |
|---|---|
| **Synthetic probes** | Per-monitor interval, timeout, expected status codes, optional body keyword. Hard per-probe deadline, retries on transient network errors only. Every outcome is classified as `success` / `failure` / `timeout` / `error` with a precise `error_type`. |
| **Incident lifecycle** | Opens after *N* consecutive failures and resolves after *M* consecutive successes. A reopen cooldown suppresses flapping. The database enforces at most one open incident per monitor. |
| **Telemetry** | Uptime %, p50/p95/p99 latency, incident count and downtime over `1h` / `24h` / `7d` / `30d`. |
| **Log audit** | nginx `combined` or JSON Lines uploads → status/latency aggregates + rule findings (5xx rate, error bursts, slow p95, sensitive-path scans, noisy clients, auth failures). Streaming, memory-bounded, and raw lines are never stored. |
| **Live log watcher** | `pulseops audit watch` or `PULSEOPS_WATCH_PATHS` in the worker tails log files by polling (no extra dependency; works on Linux, Windows and Docker bind mounts), survives rotation and truncation, never splits a line, and audits each batch of new lines into a normal report. The worker saves its position after every batch, so a restart picks up the lines written while it was down. |
| **Web dashboard** | `GET /dashboard`: a self-contained operator console (no extra dependency, no build step) with monitor, incident, alert and audit panels, one-click probe, pause/resume, edit, delete, each monitor's recent checks, acknowledge and log upload, and a 10 s auto-refresh. The page is open, but it reads and acts only through `/api/v1` with your bearer token, which it can remember on your device if you ask it to. |
| **TLS certificate expiry** | Every scheduled probe of an `https` monitor also reads the server certificate's expiry over a verified, SNI-enabled handshake (standard library only). The API, `monitor show` and the dashboard show the date; the webhook hears about it at 14 days, 7 days and expiry, once per step. A failed check is logged and never affects the probe. |
| **Webhook alerts** | Set `PULSEOPS_ALERT_WEBHOOK_URL` and the worker POSTs a JSON alert when an incident opens, reopens or resolves, when a monitor's TLS certificate nears or passes expiry, and when a live-watched log batch has warning or critical findings. The payload renders as-is in Discord and Slack. Alerts are saved with the incident they announce and retried for about 3.5 hours, so a restart or a webhook outage does not lose them. Every delivery is kept in a history you can read from the API, the CLI and the dashboard, and a slow or failing webhook never delays a probe. |
| **Three entry points** | Typer CLI, FastAPI REST API (bearer auth, RFC 9457 `problem+json` errors), singleton APScheduler worker. All three call the same service layer in-process. |
| **Portable persistence** | SQLAlchemy 2.x async over `aiosqlite` or `asyncpg`. Alembic migrations ship inside the package. |

## Architecture

```mermaid
flowchart LR
    OP["Operator shell"] -->|argv| CLI["pulseops CLI<br/>Typer + Rich"]
    CON["API consumers<br/>curl, scripts, dashboards"] -->|"HTTP/JSON + Bearer"| API["pulseops serve<br/>FastAPI + uvicorn"]
    WRK["pulseops worker<br/>APScheduler, singleton"]

    CLI --> SVC
    API --> SVC
    WRK --> SVC

    subgraph SVC["Service layer · async, framework-free, unit of work per call"]
        direction TB
        MS["MonitorService"]
        PS["ProbeService"]
        IS["IncidentService"]
        US["UptimeService"]
        AS["AuditService"]
        RS["RetentionService"]
    end

    SVC --> REPO["Repositories<br/>SQLAlchemy AsyncSession"]
    SVC --> PROBER["HttpProber<br/>httpx.AsyncClient, never raises"]
    SVC --> AUDIT["Audit engine<br/>parse → aggregate → rules"]
    SVC -.-> DOM["Domain, pure<br/>incident_policy · stats · enums"]

    REPO --> DB[("SQLite via aiosqlite<br/>or PostgreSQL via asyncpg")]
    PROBER -->|"GET / HEAD"| TGT["Monitored HTTP services"]
```

**Scheduled probe path.** Everything after the HTTP call commits in one transaction:

```mermaid
sequenceDiagram
    autonumber
    participant J as Worker job (probe-id)
    participant P as ProbeService
    participant H as HttpProber
    participant T as Target service
    participant D as Database
    J->>P: run_scheduled(monitor_id)
    P->>H: probe(spec)
    H->>T: GET / HEAD with hard deadline
    T-->>H: status, body, latency
    H-->>P: ProbeResult (classified, never raises)
    Note over P,D: single transaction
    P->>D: INSERT probe_run
    P->>P: incident_policy.evaluate()
    P->>D: UPDATE monitor streaks and status
    P->>D: open / extend / reopen / resolve incident
```

Import-layer rules (`core` ← `domain` ← `db`/`probes`/`audit` ← `services` ← `api`/`cli`/`worker`) are enforced by an `ast`-based test, so a violation fails CI. Full design: [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Quickstart (local, uv)

**Requires:** [uv](https://docs.astral.sh/uv/) ≥ 0.13. uv installs Python 3.12+ if needed.

```bash
git clone https://github.com/Caleb-Aheto/pulseops.git
cd pulseops
uv sync                                          # runtime + dev deps into .venv
uv run pulseops --help                           # list commands                         [#2]
uv run pulseops --version                        # same as `pulseops version`            [#2]

uv run pulseops db upgrade                       # create ./pulseops.db (SQLite)          [#4]
uv run pulseops serve --embedded-worker          # API + scheduler on 127.0.0.1:8000     [#12]
```

In a second terminal:

```bash
uv run pulseops monitor add example https://example.com --interval 60 --expect 200    # [#5]
uv run pulseops monitor list                                                           # [#5]
uv run pulseops monitor check example     # manual probe, exit 10 if not up            [#7]
uv run pulseops audit run access.log --format nginx_combined                           # [#11]
uv run pulseops audit watch access.log --format nginx_combined --interval 5  # Ctrl-C stops [#36]
uv run pulseops alert test                # send a test alert, exit 10 if it failed    [#50]
uv run pulseops alert deliveries --status failed --limit 25                            # [#50]
curl -s http://127.0.0.1:8000/healthz                                                  # [#12]
```

Then open <http://127.0.0.1:8000/dashboard> in a browser [#38].

Without `PULSEOPS_API_TOKEN` the API is unauthenticated and binds to loopback only. `serve` refuses a non-loopback `--host` unless a token is set.

### Live log watching

`audit watch` tails a file from its current end (`--from-beginning` audits the existing content first) and, every `--interval` seconds, audits the new complete lines into an ordinary audit report, listed by `audit list` and `GET /api/v1/audit-reports`. A half-written line waits for its newline, a rotated or truncated file is re-read from byte 0, and a batch that fails to parse is logged while watching goes on. Add `--monitor NAME` to attach the reports to a monitor and `--json` for one JSON line per report. Ctrl-C or SIGTERM exits 0.

To have the worker (or `serve --embedded-worker`) watch files next to its probes, list them as `path:format` or `path:format:monitor_name`:

```bash
export PULSEOPS_WATCH_PATHS="/var/log/nginx/access.log:nginx_combined:example,/srv/app/app.jsonl:jsonl"
export PULSEOPS_WATCH_INTERVAL_SECONDS=30     # default 5
uv run pulseops worker
```

The worker remembers where it stopped in each file (the `log_watch_offsets` table, written after every audited batch and never past a half-written line), so after a restart or crash it audits the lines written while it was down on its first poll. A file that was rotated or truncated in the meantime is read from byte 0, and a file it has never watched starts at its current end, so a large existing log is not re-ingested. A crash in the middle of a batch audits that batch again after the restart (at least once, never skipped). `pulseops audit watch` keeps no position. On Windows the file identity comes from the volume serial number and file index; a share that reports no file index (inode 0) falls back to size checks only. In Docker, bind-mount the log directory read-only into the `worker` service and use the container path. Rules run per batch, so a longer interval gives rate rules such as AUD001 enough requests to fire. Details: [ARCHITECTURE §12.5](ARCHITECTURE.md#125-live-log-watcher-serviceslog_watchpy-v02).

## API quickstart

With `uv run pulseops serve --embedded-worker` running, every route of the [API contract](ARCHITECTURE.md#10-http-api-contract) is under `/api/v1`. The interactive docs are at <http://127.0.0.1:8000/docs>. Errors are RFC 9457 `application/problem+json` with a stable `code`.

```bash
API=http://127.0.0.1:8000/api/v1
AUTH="Authorization: Bearer ${PULSEOPS_API_TOKEN:-unused}"   # ignored when no token is set

# Create a monitor (201 + Location); keep its id (needs jq)
MONITOR_ID=$(curl -s -H "$AUTH" -H 'Content-Type: application/json' -X POST "$API/monitors" \
  -d '{"name": "example", "url": "https://example.com", "interval_seconds": 60}' | jq -r .id)

# Probe it now (201, trigger=manual). A repeat within 30 s gives 429 with Retry-After.
curl -s -i -H "$AUTH" -X POST "$API/monitors/$MONITOR_ID/probe"

# Probe history, filtered and paged; uptime over 1h | 24h | 7d | 30d
curl -s -H "$AUTH" "$API/monitors/$MONITOR_ID/probe-runs?outcome=failure&since=2026-01-01T00:00:00Z&limit=20"
curl -s -H "$AUTH" "$API/monitors/$MONITOR_ID/uptime?window=7d"

# Incidents: open first, then newest first; acknowledge an open one
curl -s -H "$AUTH" "$API/incidents?status=open"
curl -s -H "$AUTH" -X POST "$API/incidents/<incident-id>/acknowledge"

# Audit a log file (multipart, capped by PULSEOPS_AUDIT_MAX_UPLOAD_BYTES), then list reports
curl -s -H "$AUTH" -X POST "$API/audit-reports" \
  -F file=@access.log -F log_format=nginx_combined -F monitor_id="$MONITOR_ID"
curl -s -H "$AUTH" "$API/audit-reports?min_severity=warning"

# Alert webhook: send a test alert, then read the delivery history (newest first)
curl -s -H "$AUTH" -X POST "$API/alerts/test"
curl -s -H "$AUTH" "$API/alerts/deliveries?status=failed&limit=25"
curl -s -H "$AUTH" "$API/alerts/status"   # can alerts go out, and how many are waiting
```

### Web dashboard

`pulseops serve` also serves an operator dashboard at <http://127.0.0.1:8000/dashboard>. It needs no Node, npm or extra package: the API serves one HTML file with inline CSS and vanilla JavaScript.

- **Token bar.** Paste `PULSEOPS_API_TOKEN` and press **Connect**; the bar then collapses to a status tag that reads **Token saved · checking…** and turns to **Connected** only once data has loaded with that token (**Unreachable** or **API error** otherwise). The token stays in this tab's `sessionStorage` and is sent as `Authorization: Bearer …` on every `/api/v1` call. Tick **Remember token on this device** to keep it in `localStorage` instead, so reloads, new tabs and browser restarts stay connected (leave it unticked on shared machines). **Disconnect** forgets it everywhere and clears the panels. Without a configured token the API is open and the page loads straight away.
- **Time window.** `1h`, `24h` (default), `7d` or `30d`: the uptime and latency columns follow it. **Refresh** reloads now (its icon spins while loading).
- **Summary cards.** Readiness (`/readyz`, including whether the worker is alive), monitors, up, down, paused, open incidents and the latest audit severity, in one flat strip.
- **Stale data is never shown as healthy.** When the worker stops reporting for 60 s, or a monitor's check is overdue, its `UP` turns into an amber `STALE`, it leaves the **Up** count (the caption says how many), and the update line says that checks have stopped. **Last check** marks each overdue monitor.
- **Monitors.** Status, URL, a 30-check heartbeat bar (hover a tick for its time, HTTP status and latency), uptime %, p50/p95/p99 latency over the chosen window, **TLS** days left (`64d`; amber from 14 days, crimson from 7 days and `exp` once expired; `—` for HTTP or not yet known) and last check, with **Check now** (manual probe; the cooldown's `Retry-After` is shown), **Pause / Resume**, **Checks** (headed by the exact TLS certificate expiry in UTC, then a response-time chart of the last 30 checks with p50/p95/p99, then the latest 10 probe runs: time, trigger, outcome, HTTP status, duration, attempts and error), **Edit** (the monitor modal pre-filled with its name, URL, method, interval, timeout, expected codes, keyword and **Verify TLS**; **Save changes** sends only what you changed, keeps its checks, incidents and alert deliveries, and shows validation or name conflicts in the modal), **Delete** (after a confirmation dialog; its probe history and incidents go too) and **Add monitor** (the same modal with Healthz, Web Page and REST API presets).
- **Incidents.** Open first, then the most recent, with status badges, a derived severity (critical while open and unacknowledged) and **Acknowledge**.
- **Alerts.** Whether alerts can go out right now (worker not running, no webhook on the worker, or alerts waiting, with the age of the oldest and the last error), the 25 latest webhook deliveries (time, event, monitor, status, attempts, HTTP status and the title or error), and a **Test alert** button that sends a harmless `alert.test` from the API and reports the result in a toast, including how to set `PULSEOPS_ALERT_WEBHOOK_URL` when none is configured.
- **Live audit reports.** Uploads and `PULSEOPS_WATCH_PATHS` batches alike, severity filter pills, findings AUD001–AUD007 with colour-coded rule badges grouped by severity on demand, and a drag-and-drop upload zone for a one-off log check.
- **Auto-refresh** every 10 s (**Auto 10s**), toggled per tab. Notices appear as toasts in the bottom-right corner.

The page follows your system's dark or light theme until you pick one with the **Dark / Light** toggle in the header; that choice is remembered in the browser. It honours reduced-motion settings, and it works on tablets and phones: below 1100 px the summary cards reflow into two rows, and below 768 px every table turns into stacked, labelled rows with full-size action buttons, so nothing scrolls sideways. The header's **Status page** link opens the public page below.

The page itself is unauthenticated, like `/healthz` and `/docs`, but holds no data. Everything it shows or changes goes through the bearer-protected API, under a strict nonce-based Content-Security-Policy. Details: [ARCHITECTURE §10.2](ARCHITECTURE.md#102-web-dashboard-get-dashboard-v02).

### Public status page

<http://127.0.0.1:8000/status> is a read-only status page you can share with people who should not hold the API token. It needs no login, even when `PULSEOPS_API_TOKEN` is set, and refreshes itself every 30 s:

- an overall banner: **All systems operational**, **Degraded service** (some services down), **Major outage** (services down and none up), or why the status is not known: no services yet, waiting for the first checks, some checks delayed, or checks stopped;
- every **enabled** monitor by name, with its status (**NO RECENT DATA** when it was up but is no longer being checked), a 30-check heartbeat bar and its uptime over 24 h and 7 d (scheduled checks only);
- the open incidents, with the service, when it started and how long it has lasted.

If the page gets no answer for 90 s it stops showing the last status and reads **Status unavailable**.

Its data comes from `GET /api/v1/public/status`, which you can also poll yourself:

```bash
curl -s http://127.0.0.1:8000/api/v1/public/status | jq '.status, .monitors[].name'   # [#52]
```

It shows monitor **names**, states, uptime and incident start times only: never a URL, keyword, error message, HTTP status, latency, TLS detail, audit report or alert. Paused monitors are not listed, so pause a monitor to keep it off the page. Because names become public, give monitors names you are happy to show, or switch the page off with `PULSEOPS_PUBLIC_STATUS_ENABLED=false` (both routes then answer `404`). It uses the same strict Content-Security-Policy as the dashboard and stores nothing but your theme choice. Details: [ARCHITECTURE §10.3](ARCHITECTURE.md#103-public-status-page-get-status-get-apiv1publicstatus-v03).

### Webhook alerts

Point `PULSEOPS_ALERT_WEBHOOK_URL` at a Discord or Slack incoming webhook, or at any endpoint that accepts a JSON `POST`, and restart the worker (or `serve --embedded-worker`):

```bash
export PULSEOPS_ALERT_WEBHOOK_URL="https://discord.com/api/webhooks/<id>/<token>"   # [#40]
uv run pulseops worker
```

| Event | Severity | Sent when |
|---|---|---|
| `incident.opened` | `critical` | a monitor fails its failure threshold of scheduled probes |
| `incident.reopened` | `critical` | it fails again within its reopen cooldown |
| `incident.resolved` | `info` | it passes its recovery threshold |
| `audit.findings` | `warning` / `critical` | a live-watched log batch (`PULSEOPS_WATCH_PATHS` or `pulseops audit watch`) has findings that severe |
| `tls.expiry` | `warning` / `critical` | an `https` monitor's certificate gets worse: 14 days or less (`warning`), 7 days or less (`critical`), expired (`critical`). Once per step; a renewal resets it silently |

Each alert carries an `id` (the same on every attempt), `event`, `title`, `severity`, `summary`, `timestamp`, the `monitor` (id, name, URL) and the `incident`, `audit_report` or `tls` state (`alert_level`, `expires_at`, `days_left`) it concerns, plus `content` and `text` fields that Discord and Slack display directly.

An alert is saved in the database together with the incident or audit it announces, and the worker sends it within about 5 s, so a webhook never delays a probe and a restart loses nothing. Each attempt has a 5 s deadline and redirects are not followed. A network error, a timeout, HTTP `429` or a `5xx` answer is retried up to 10 times over about 3.5 hours, waiting at least as long as a `Retry-After` header asks (up to 1 hour); any other answer fails at once. One monitor's alerts always arrive in order. After a crash an alert can arrive twice, with the same `id`.

Alerts raised while no webhook is configured are not saved, so setting one later does not send old news. If you remove the URL while alerts are waiting, they are kept and go out once you set one again. **Give the API, the worker and `audit watch` the same URL**: the worker sends the real alerts, the API only the test alert. `GET /api/v1/alerts/status` and the dashboard show whether each has a webhook, but not whether the URLs differ.

**A dead worker cannot tell you that it is dead.** Have an independent monitor poll `/readyz` and check that the JSON field `worker` equals `"ok"`:

```bash
curl -fsS "http://127.0.0.1:8000/readyz" | jq -e '.worker == "ok"'
```

Where only text can be matched, look for `"worker":"ok"` in the body (it has no spaces). A second PulseOps on another host can do that with a keyword monitor.

Every delivery that ends, delivered or failed, is recorded (#50) with its attempts, the final HTTP status and a short error summary such as `HTTP 503 Service Unavailable`. Read the history with `pulseops alert deliveries [--status failed] [--json]`, `GET /api/v1/alerts/deliveries` or the dashboard's **Alerts** panel. It is pruned, like the probe history, after `PULSEOPS_RETENTION_DAYS`. To check the webhook end to end, send a harmless `alert.test` with `pulseops alert test`, `POST /api/v1/alerts/test` or the dashboard's **Test alert** button. Without a webhook configured, these return a `409 webhook_not_configured` (CLI exit 4).

The URL is treated as a secret: it is never logged or stored, and error summaries are built without it. After upgrading, run `pulseops db upgrade` (it adds the `alert_deliveries` and `alert_outbox` tables). Full contract: [ARCHITECTURE §8.6](ARCHITECTURE.md#86-outbound-alerts-servicesalertspy-servicesalert_outboxpy-servicesalert_deliveriespy).

### TLS certificate expiry

No setting needed: after `pulseops db upgrade` (#48 adds two columns to `monitors`), the worker checks the certificate of every `https` monitor with TLS verification on, on each scheduled probe, and keeps its expiry and an alert level (`none`, `warning` ≤ 14 days, `critical` ≤ 7 days, `expired`):

```bash
uv run pulseops monitor show payments-api            # TLS expires / TLS alert level rows  [#48]
uv run pulseops monitor show payments-api --json | jq '{tls_expires_at, tls_alert_level}'
```

`http://` monitors and monitors with `--no-verify-tls` are not checked. A failed check (DNS, timeout, handshake) logs `tls.inspection_failed` and leaves both the probe result and the last known expiry untouched. Details: [ARCHITECTURE §7.3](ARCHITECTURE.md#73-tls-certificate-expiry-probestlspy-domaintls_policypy-v03).

## Docker Compose

One image runs every role. Startup order: `postgres` (healthy) → `api` (runs `pulseops db upgrade`, then serves; healthy when `/readyz` returns 200) → `worker`. `/readyz` stays 200 when the worker is missing or dead, so to be told about that, watch its `worker` field (`ok`, `stale` or `never`), not its status code ([how](#webhook-alerts)).

```bash
# 1. Secrets (.env is git-ignored; Compose refuses to start without both)
cat > .env <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 24)
PULSEOPS_API_TOKEN=$(openssl rand -hex 32)
ENV

# 2. Build and start, blocking on health checks                                       [#2+]
docker compose up -d --build --wait

# 3. Call the API
export PULSEOPS_API_TOKEN=$(grep PULSEOPS_API_TOKEN .env | cut -d= -f2)
curl -s -H "Authorization: Bearer $PULSEOPS_API_TOKEN" \
  http://127.0.0.1:8000/api/v1/monitors                                               # [#12]

# 4. CLI inside the stack
docker compose exec api pulseops monitor list

# 5. Dashboard: open http://127.0.0.1:8000/dashboard and paste PULSEOPS_API_TOKEN       # [#38]
#    Public status page (no token): http://127.0.0.1:8000/status                        # [#52]

# Operate
docker compose logs -f api worker
docker compose down            # keep data
docker compose down -v         # also drop the Postgres volume
```

**Container hardening:** multi-stage build (uv builder → `python:3.12-slim`), non-root uid `10001`, read-only root filesystem, `cap_drop: [ALL]`, `no-new-privileges`, API published on `127.0.0.1` only. Run exactly **one** worker (ADR-2). CI builds the image and smoke-tests this stack on every pull request.

**Prebuilt image** (`linux/amd64`, published from `v*` tags with provenance and an SBOM):

```bash
docker pull ghcr.io/caleb-aheto/pulseops:0.4.0                                          # [#14]
```

The image's default command is `pulseops serve --host 0.0.0.0`: without `PULSEOPS_API_TOKEN` it refuses to start and exits non-zero (ARCHITECTURE §15).

## Configuration

Environment variables prefixed `PULSEOPS_` (a `.env` file is also read). Full table: [ARCHITECTURE §13](ARCHITECTURE.md#13-configuration).

| Variable | Default | Purpose |
|---|---|---|
| `PULSEOPS_DATABASE_URL` | `sqlite+aiosqlite:///./pulseops.db` | `postgresql://…` is normalised to `asyncpg` |
| `PULSEOPS_API_TOKEN` | *unset* | Bearer token for `/api/v1/*`. Required for a non-loopback bind. |
| `PULSEOPS_MAX_CONCURRENT_PROBES` | `20` | Global probe concurrency |
| `PULSEOPS_RETENTION_DAYS` | `30` | Days of probe and alert delivery history kept |
| `PULSEOPS_AUDIT_RETENTION_DAYS` | `30` | Days of audit reports kept (1–3650) |
| `PULSEOPS_AUDIT_MAX_UPLOAD_BYTES` | `52428800` | Log upload cap (50 MiB); also the largest batch one watch poll reads |
| `PULSEOPS_WATCH_PATHS` | *empty* | Comma-separated `path:format[:monitor_name]` files the worker tails and audits |
| `PULSEOPS_WATCH_INTERVAL_SECONDS` | `5` | Poll interval of the worker's log-watch jobs (1–3600) |
| `PULSEOPS_PUBLIC_STATUS_ENABLED` | `true` | Serve the anonymous `/status` page and `/api/v1/public/status`; `false` answers `404` |
| `PULSEOPS_ALERT_WEBHOOK_URL` | *empty* | `http(s)` webhook for incident, TLS, live-audit and test alerts (Discord and Slack ready). Empty: no alerts. Set the same URL for the API and the worker. |

## Engineering standards

| Gate | Enforcement |
|---|---|
| Lint + format | Ruff, the single style authority (35 rule families incl. `ANN`, `ASYNC`, `S`, `DTZ`) |
| Tests | pytest + pytest-asyncio, warnings are errors, `--strict-markers` |
| Coverage | `--cov` with branch coverage, fail under **85 %** |
| Databases | Test matrix on SQLite (Python 3.12 / 3.13 / 3.14) plus a real PostgreSQL job |
| Architecture | `tests/test_architecture.py` rejects cross-layer imports |
| Supply chain | Actions pinned to commit SHAs; weekly Dependabot for `uv`, Docker base images, Compose service images and GitHub Actions (PostgreSQL stays on 17: majors are moved by hand); `uv.lock` enforced in CI |

```bash
uv sync
uv tool install pre-commit && pre-commit install
uv run ruff format . && uv run ruff check .
uv run pytest --cov
```

## Project structure

```text
pulseops/
├── .github/               CI (ruff, pytest on SQLite + PostgreSQL, Docker and browser smoke tests), image release, Dependabot, CODEOWNERS, issue forms
├── src/pulseops/
│   ├── core/              settings, error hierarchy, clock, logging
│   ├── domain/            pure: enums, incident_policy state machine, tls_policy, public_status, stats
│   ├── db/                models, async engine, SQLite pragmas, Alembic migrations
│   ├── repositories/      monitors, probe_runs, incidents, audit_reports, alert_deliveries, alert_outbox, log_watch_offsets
│   ├── schemas/           Pydantic v2 I/O models shared by API and CLI --json
│   ├── services/          monitors, probing, incidents, uptime, overview, audits, log_watch (+ offsets), retention, alerts, public_status
│   ├── probes/            HttpProber, TlsInspector, ProbeSpec / ProbeResult
│   ├── audit/             parsers (jsonl, nginx) → aggregator → rules AUD001–AUD007
│   ├── worker/            scheduler, reconciler, runner (SIGINT/SIGTERM shutdown)
│   ├── api/               app factory, deps, problem+json handlers, routers, static dashboard and status pages
│   └── cli/               Typer app, command groups, rich output
├── tests/                 mirrors src/ one-to-one + import-layer enforcement
├── Dockerfile             multi-stage uv builder → slim non-root runtime
├── compose.yaml           postgres + api + worker
├── ARCHITECTURE.md        design, data model, API contract, decision log
├── BACKLOG.md             sequenced issues #2–#14 (v0.1.0), #36–#46 (v0.2.x) and #48–#54 (v0.3.0)
├── CLAUDE.md              workflow and coding rules (agents and humans)
├── CONTRIBUTING.md · SECURITY.md · LICENSE
├── pyproject.toml         deps, scripts, ruff, pytest, coverage, alembic
└── uv.lock
```

## Roadmap

**Foundation**
- [x] #1: Tooling, CI quality gate, governance docs, architecture and backlog
- [x] #15: Dockerfile, Compose stack and governance files drafted (verified in #14)

**Phase 1: Foundation code**
- [x] #2: Package skeleton, CLI entry point, architecture-lint test
- [x] #3: Core: settings, error hierarchy, clock, logging
- [x] #4: Database layer, Alembic baseline, `pulseops db`

**Phase 2: Synthetic uptime engine**
- [x] #5: Monitor management (schemas, repository, service, CLI)
- [x] #6: HTTP prober: outcome classification, deadline, retries
- [x] #7: Incident policy, probe pipeline, incident service
- [x] #8: Scheduler worker: reconciliation, concurrency, retention

**Phase 3: Telemetry and log audit**
- [x] #9: Uptime and latency telemetry
- [x] #10: Audit engine: parsers, aggregator, rules (pure)
- [x] #11: Audit service, persistence, `pulseops audit`

**Phase 4: HTTP API and release**
- [x] #12: API foundation and monitor endpoints
- [x] #13: Probe, telemetry, incident and audit endpoints → **v0.1.0**
- [x] #14: Containerised stack verified in CI

**v0.2.0**
- [x] #36: Automatic live log watcher and worker integration
- [x] #38: Built-in visual web dashboard for monitors, incidents and live log audits
- [x] #40: Outbound webhook alerts and dashboard monitor actions → **v0.2.0**

**v0.3.0**
- [x] #48: TLS certificate expiry tracking and warning alerts
- [x] #50: Reliable alerts: webhook retries, delivery history, test alert
- [x] #52: Public status page, responsive mobile layout, favicon and typography polish
- [x] #54: Edit monitors from the dashboard, crash-safe live log watcher offsets, Dependabot cleanup → **v0.3.0**

**v0.4.0** (pull request numbers)
- [x] #64: Honest dashboard states, audit status filter, uptime below 100 after any failure
- [x] #65: Worker heartbeat and freshness states
- [x] #66: Dashboard and status page contrast, layout and controls
- [x] #67: Audit report retention, interrupted-audit recovery, overview endpoint
- [x] #68: Durable alert outbox and webhook visibility
- [x] #69: Status page fix above 500 monitors, audit wording, browser smoke test in CI → **v0.4.0**

**Post-0.1 (icebox)**
- [ ] Email notifications, multiple alert targets, per-monitor routing and alert cooldowns
- [ ] TCP / DNS probes, custom headers and bodies
- [ ] Prometheus `/metrics` endpoint
- [ ] Charts and long-range probe history in the web dashboard

## Security

Report vulnerabilities privately per [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE) © Caleb Kwaku Aheto
