# PulseOps Architecture

> **Status:** v0.1 baseline plus the v0.2 live log watcher (§12.5), web dashboard (§10.2) and
> webhook alerts (§8.6), and the v0.3 TLS certificate expiry tracking (§7.3), reliable
> alerts (§8.6: retries, delivery history and a test alert), the public status page with a
> responsive dashboard (§10.2, §10.3), editing monitors from the dashboard (§10.2) and
> restart-safe live log watcher offsets (§12.5, ADR-15). After v0.3: the worker heartbeat and
> freshness rules (§8.7, ADR-16), the batched prunes, interrupted audits and the overview (ADR-17),
> and the durable alert outbox (§8.6, ADR-18).
> This is the source of truth
> for structure, data model, API contract and runtime rules. Code that disagrees with this
> document is a bug **in one of them**: fix the code, or change this document in the same PR and
> say why.

PulseOps is a self-hosted **Service Telemetry, Log Audit & Synthetic Uptime Engine**. It probes
HTTP endpoints on a schedule, stores every probe result, opens and resolves incidents with
flap protection, computes uptime and latency telemetry, and audits batches of access logs
against a set of deterministic rules.

---

## Contents

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [System context](#2-system-context)
3. [Runtime processes and deployment](#3-runtime-processes-and-deployment)
4. [Layering and dependency rules](#4-layering-and-dependency-rules)
5. [Repository layout](#5-repository-layout)
6. [Data model](#6-data-model)
7. [Probe execution semantics](#7-probe-execution-semantics)
8. [Incident state machine and cooldown rules](#8-incident-state-machine-and-cooldown-rules)
9. [Error handling](#9-error-handling)
10. [HTTP API contract](#10-http-api-contract)
11. [CLI surface](#11-cli-surface)
12. [Log audit engine](#12-log-audit-engine)
13. [Configuration](#13-configuration)
14. [Observability](#14-observability)
15. [Security](#15-security)
16. [Testing strategy](#16-testing-strategy)
17. [Architecture decision log](#17-architecture-decision-log)

---

## 1. Goals and non-goals

**Goals (v0.1)**

- Synthetic HTTP(S) uptime probes with per-monitor interval, timeout, expected status codes and
  an optional body keyword.
- Persisted probe history (`ProbeRun`) and derived telemetry: uptime %, p50/p95/p99 latency,
  incident count and downtime per time window.
- Incident lifecycle with a failure threshold, a recovery threshold and flap suppression
  (reopen cooldown).
- Batch log audit of uploaded access logs (JSON Lines, nginx `combined`) producing an
  `AuditReport` with aggregates and rule-based findings.
- A single codebase with three entry points: CLI, HTTP API and background worker. They share
  one service layer.
- **v0.2:** a live log watcher (§12.5) that tails access logs by polling and audits each batch of
  new lines into an ordinary `AuditReport`, from the CLI or as worker jobs.
- **v0.2:** a built-in web dashboard (§10.2) at `GET /dashboard`: one static page whose script
  reads and drives the public `/api/v1` routes with the operator's bearer token.
- **v0.2:** outbound webhook alerts (§8.6): an optional `PULSEOPS_ALERT_WEBHOOK_URL` receives a
  JSON alert (Discord- and Slack-ready) when an incident opens, reopens or resolves, and when a
  live-watcher batch has warning or critical findings.
- **v0.3:** TLS certificate expiry tracking (§7.3): every scheduled probe of an `https` monitor
  also reads the leaf certificate's `notAfter` over a verified, SNI-enabled handshake, stores it
  with a `none | warning | critical | expired` alert level and sends a `tls.expiry` webhook alert
  when that level gets worse.
- **v0.3:** reliable alerts (§8.6, ADR-13): up to three delivery attempts with a short backoff
  for transient failures, a bounded `alert_deliveries` history (API, CLI and dashboard) and an
  on-demand `alert.test` alert.
- **v0.3:** a public, read-only status page (§10.3, ADR-14) at `GET /status`, fed by the
  anonymous, sanitized `GET /api/v1/public/status`, plus a favicon and a responsive layout for
  phones and tablets on both pages (§10.2).
- **v0.3:** an **Edit** action on the dashboard (§10.2) that changes a monitor in place through
  the existing `PATCH /api/v1/monitors/{monitor_id}`, keeping its history, incidents and alert
  deliveries.
- **v0.3:** crash-safe live log watching (§12.5, ADR-15): the worker saves each watched file's
  position in `log_watch_offsets` after every handled batch and resumes from it after a
  restart, so lines written while it was down are audited instead of skipped.
- **After v0.3:** a durable alert outbox (§8.6, ADR-18): alerts are saved with what they announce and
  survive restarts and webhook outages of a few hours, and the dashboard says when they cannot go
  out.
- SQLite for development and tests, PostgreSQL for production, Alembic for migrations.

**Non-goals (v0.1)**: deferred to the backlog icebox

- Notifications beyond one generic webhook (§8.6): no email, several targets, per-monitor
  routing, alert cooldowns, repeat reminders, signed payloads, or re-sending an alert from the
  history. Alerts wait in a durable outbox until they are delivered or given up (ADR-18).
- Non-HTTP probes (TCP, ICMP, DNS), custom request headers and bodies. TLS expiry is tracked
  only as a side check of `https` monitors (§7.3), not as a probe type of its own.
- Multiple worker replicas or distributed locking. There is exactly one scheduler.
- A log shipping or indexing pipeline. The audit engine analyses batches and stores aggregates
  only, never raw log lines. The live watcher (§12.5) only polls files and feeds each batch of
  new lines to that same engine.
- A web UI beyond the built-in dashboard (§10.2) and status page (§10.3): no user accounts,
  server-side sessions or long-range history views (the dashboard charts each monitor's latest
  30 checks and lists the latest 10), and no status-page branding, incident updates or
  maintenance windows. Also multi-tenancy, RBAC and a Prometheus `/metrics` endpoint.

---

## 2. System context

```text
  ┌──────────────┐              ┌──────────────────────────┐
  │   Operator   │              │  API consumers (curl,    │
  │   (shell)    │              │  scripts, /dashboard)    │
  └──────┬───────┘              └────────────┬─────────────┘
         │ argv                              │ HTTP/JSON  (Bearer token,
         │                                   │ RFC 9457 problem+json errors)
         ▼                                   ▼
  ┌──────────────┐   ┌──────────────────────────────┐   ┌───────────────────────────────┐
  │ pulseops CLI │   │ pulseops serve               │   │ pulseops worker               │
  │ typer + rich │   │ FastAPI + uvicorn            │   │ APScheduler AsyncIOScheduler  │
  │              │   │ routers ─► services          │   │  ├─ reconcile   (every 15 s)  │
  │              │   │ (optional embedded worker)   │   │  ├─ probe:<id>  (per monitor) │
  │              │   │                              │   │  ├─ watch:<n>   (per log file)│
  └──────┬───────┘   └──────────────┬───────────────┘   │  └─ upkeep      (§12.1, §13)  │
         │ in-process               │ in-process        └───────────────┬───────────────┘
         └──────────────┬───────────┴───────────────────────────────────┘
                        ▼
  ┌──────────────────────────────────────────────────────────────────────────────────┐
  │ Service layer: pulseops.services  (async, framework-free, unit-of-work per call) │
  │  MonitorService · ProbeService · IncidentService · UptimeService ·               │
  │  AuditService · LogWatcher · RetentionService · AlertOutboxService ·             │
  │  AlertDeliveryService · PublicStatusService                                      │
  └───────┬──────────────────────┬─────────────────────────┬─────────────────────────┘
          │                      │                         │
          ▼                      ▼                         ▼
  ┌────────────────┐   ┌────────────────────┐   ┌─────────────────────────────────┐
  │ Repositories   │   │ HttpProber         │   │ Audit engine (sync, pure)       │
  │ SQLAlchemy 2.x │   │ httpx.AsyncClient  │   │ parser ─► aggregator ─► rules   │
  │ AsyncSession   │   │ never raises;      │   │ run via asyncio.to_thread       │
  └───────┬────────┘   │ returns ProbeResult│   └─────────────────────────────────┘
          │            └─────────┬──────────┘
          │                      │ GET/HEAD
          ▼                      ▼                 ┌─────────────────────────────────┐
  ┌─────────────────────┐  ┌──────────────────┐    │ Domain (pure): incident_policy, │
  │ SQLite  (aiosqlite) │  │ Monitored HTTP   │    │ stats, enums. Imported by       │
  │   or                │  │ services         │    │ services, probes and audit.     │
  │ PostgreSQL (asyncpg)│  └──────────────────┘    └─────────────────────────────────┘
  │ schema via Alembic  │
  └─────────────────────┘
```

**Key flows**

| Flow | Path |
|---|---|
| Scheduled probe | worker job `probe:<id>` → `ProbeService.run_scheduled()` → `HttpProber.probe()` and, concurrently, `TlsInspector.inspect()` (§7.3) → one transaction: insert `ProbeRun` → `incident_policy.evaluate()` → update `Monitor` runtime state → open / extend / reopen / resolve `Incident` → `tls_policy.evaluate()` → update the monitor's TLS state |
| Manual probe | API `POST /monitors/{id}/probe` or CLI `monitor check` → `ProbeService.run_manual()` → cooldown check → prober → insert `ProbeRun(trigger=manual)`. **No state-machine effect** (ADR-5). |
| Config change | API/CLI → `MonitorService` → DB. Worker's reconcile job notices it (≤ 15 s) and adds, removes or reschedules jobs. |
| Log audit | API multipart upload or CLI `audit run` → `AuditService` → `asyncio.to_thread(engine.run)` → persist `AuditReport` |
| Live log watch | CLI `audit watch` loop or worker job `watch:<n>` → `LogWatcher.poll_once()` → `LogTailer.read()` (new complete lines) → `AuditService.run_audit()` → one `AuditReport` per non-empty batch → worker only: `LogWatchOffsetService.save()` of the position after the batch (§12.5). At worker startup `LogWatchOffsetService.load()` → `LogTailer.resume()` picks the start position. |
| Telemetry | API/CLI → `UptimeService.summarize(monitor, window)` → SQL over `probe_runs` + `incidents` |
| Alert | `ProbeService.run_scheduled()` (OPEN / REOPEN / RESOLVE, or a worse TLS alert level) or `LogWatcher.poll_once()` (warning or critical report) → `AlertOutboxService.enqueue()` **in the same transaction** → one `alert_outbox` row → worker job `alert_dispatch` every 5 s → `POST` to `PULSEOPS_ALERT_WEBHOOK_URL`, retried for hours on transient failures → one `alert_deliveries` row (§8.6) |
| Test alert | API `POST /alerts/test`, CLI `alert test` or the dashboard's **Test alert** → `AlertDeliveryService.send_test()` → up to 3 quick attempts, awaited, never queued → one `alert_deliveries` row, returned (§8.6) |
| Public status | Browser `GET /status` (static page, no auth) → the page's script calls `GET /api/v1/public/status` anonymously every 30 s → `PublicStatusService.snapshot()` → six read-only statements: the worker's heartbeat; enabled monitors' ids, names, states and schedules; 24 h and 7 d scheduled-run counts; the latest 30 scheduled outcomes (one statement per 500 monitors); open incidents (§10.3) |
| Worker heartbeat | Worker job `heartbeat` every 15 s → `WorkerHeartbeatService.beat()` → the one `worker_heartbeats` row → read by `/readyz`, `GET /api/v1/public/status` and `GET /api/v1/alerts/status`, which judge its age (§8.7) |
| Web dashboard | Browser `GET /dashboard` (static page, no auth) → the page's script calls `/readyz` and `/api/v1/*` with `Authorization: Bearer <token>` from `sessionStorage` (or `localStorage` when remembered) → the same routers and services as any API client (§10.2) |

---

## 3. Runtime processes and deployment

| Process | Command | Responsibility | Instances |
|---|---|---|---|
| CLI | `pulseops <cmd>` | Admin, local checks, audits, live log watches, migrations | ad hoc |
| API | `pulseops serve` | HTTP API, health/readiness | 1..N (stateless) |
| Worker | `pulseops worker` | Scheduling, probing, TLS expiry inspection (§7.3), incident evaluation, retention of probe, alert and audit history (§13), ending interrupted audits (§12.1), a 15 s heartbeat (§8.7), log watching (`PULSEOPS_WATCH_PATHS`), webhook alerts (`PULSEOPS_ALERT_WEBHOOK_URL`) | **exactly 1** |
| Migrations | `pulseops db upgrade` | Alembic upgrade to `head` | once per deploy, before API and worker start |

**Topologies**

```text
 Development (single host, SQLite WAL)        Production (PostgreSQL)
 ─────────────────────────────────────        ────────────────────────────────────────────
 pulseops serve --embedded-worker             pulseops db upgrade      (deploy step)
   └─ FastAPI lifespan starts scheduler       pulseops serve  × N      (behind a proxy)
 SQLite file ./pulseops.db                    pulseops worker × 1      (singleton)
                                              PostgreSQL 15+
```

- The **embedded worker** (`PULSEOPS_EMBEDDED_WORKER=true` or `serve --embedded-worker`) starts the
  scheduler inside the FastAPI lifespan. It is only valid with a single API process. `serve`
  refuses to combine it with `--workers > 1`.
- Running two schedulers against one database causes duplicate probes. v0.1 does not guard
  against this beyond documenting it (ADR-2). Startup logs a `worker.started` event with host
  and PID to make duplicates visible. The heartbeat (§8.7) does not detect them either: two
  workers write the same row.
- **Containers** (`Dockerfile`, `compose.yaml`): one image runs every role. Compose starts
  `postgres` (healthy) → `api` (runs `pulseops db upgrade` once, then `serve`; healthy when
  `/readyz` is 200) → `worker`. Because the worker waits for the api, `/readyz` reports a missing
  or stale worker in its body and still answers 200 (§8.7): a 503 would keep the worker from ever
  starting. The api is published on `127.0.0.1:8000` only. Containers run
  as `pulseops` (uid/gid 10001) with a read-only root filesystem, `cap_drop: [ALL]` and
  `no-new-privileges`. The project is installed into the image's venv as a non-editable wheel,
  which therefore ships the Alembic `env.py`, `script.py.mako` and every revision. Before
  scaling the api beyond one replica, move the migration step into a separate one-shot job.
- **CI** (`docker` job in `ci.yml`): builds the image (runtime image ≤ 300 MB), starts the
  stack with only `POSTGRES_PASSWORD` and `PULSEOPS_API_TOKEN` on an empty volume, and smoke
  tests health, auth, a scheduled probe of `http://api:8000/healthz` and graceful stops
  (`docker compose stop` < 10 s). On SIGTERM the worker exits 0; the api exits 143 because
  uvicorn re-raises the signal after its clean shutdown.
- **Release** (`release.yml`): a `v*` tag publishes `ghcr.io/caleb-aheto/pulseops:<version>` and
  `:latest` (linux/amd64) with OCI labels and provenance + SBOM attestations.
- SQLite connections set `journal_mode=WAL`, `busy_timeout=5000`, `foreign_keys=ON`,
  `synchronous=NORMAL`, so the API and the worker can share one file on one host.

---

## 4. Layering and dependency rules

```text
            cli ──────┐        api ──────┐        worker
             │        │         │        │          │
             ▼        │         ▼        │          ▼
        ┌──────────────────────────────────────────────┐
        │                  services                    │
        └──┬────────────┬───────────┬───────────┬──────┘
           ▼            ▼           ▼           ▼
     repositories     probes      audit      schemas
           │            │           │           │
           ▼            └─────┬─────┴───────────┘
           db                 ▼
           │               domain   (pure: no I/O, no frameworks)
           └───────┬──────────┘
                   ▼
                  core     (config, errors, logging, clock)
```

| Package | May import (within `pulseops`) | Must NOT import |
|---|---|---|
| `core` | nothing | any other `pulseops` package |
| `domain` | `core` | `db`, `sqlalchemy`, `httpx`, `fastapi`, `typer`, `rich` |
| `db` | `core`, `domain` | `services`, `repositories`, `schemas`, `api`, `cli`, `worker` |
| `repositories` | `core`, `domain`, `db` | `services`, `schemas`, `api`, `cli`, `worker` |
| `probes` | `core`, `domain` | `db`, `repositories`, `api`, `cli`, `worker` |
| `audit` | `core`, `domain` | `db`, `repositories`, `httpx`, `api`, `cli`, `worker` |
| `schemas` | `core`, `domain` | `db`, `services`, `api`, `cli`, `worker` |
| `services` | `core`, `domain`, `db`, `repositories`, `probes`, `audit`, `schemas` | `fastapi`, `typer`, `rich`, `apscheduler`, `api`, `cli`, `worker` |
| `worker` | `core`, `db`, `services` | `api`, `cli`, `fastapi`, `typer` |
| `api` | `core`, `domain`, `db` (engine/session only), `services`, `schemas`, `worker` (embedded runner only) | `cli`, `repositories` |
| `cli` | `core`, `domain`, `db`, `services`, `schemas`, `worker`, `api.app` (for `serve`) | `repositories` |

`tests/test_architecture.py` enforces these rules by parsing imports with `ast`. A violation
fails CI.

---

## 5. Repository layout

```text
pulseops/
├── .github/
│   ├── workflows/ci.yml              # ruff, pytest (SQLite + Postgres), image + Compose and browser smoke tests
│   ├── workflows/release.yml         # v* tag → GHCR image with provenance + SBOM
│   ├── scripts/docker-checks.sh      # image and Compose checks run by the CI docker job
│   ├── scripts/browser_smoke.py      # headless Chromium checks run by the CI browser job (§16),
│   │                                 #   with its own locked Playwright (browser_smoke.py.lock)
│   ├── dependabot.yml                # weekly uv, docker, docker-compose, github-actions updates
│   │                                 #   (no postgres majors: it stays on 17-alpine)
│   ├── CODEOWNERS
│   ├── ISSUE_TEMPLATE/               # bug_report.yml, feature_request.yml, config.yml
│   └── pull_request_template.md
├── src/pulseops/
│   ├── __init__.py                   # __version__ (importlib.metadata)
│   ├── __main__.py                   # `python -m pulseops` → cli.main:app
│   ├── py.typed
│   ├── core/
│   │   ├── config.py                 # Settings (pydantic-settings), get_settings()
│   │   ├── errors.py                 # PulseOpsError hierarchy (§9)
│   │   ├── logging.py                # configure_logging(): RichHandler (dev) / JSON (prod)
│   │   └── clock.py                  # Clock protocol, SystemClock, utcnow()
│   ├── domain/
│   │   ├── enums.py                  # StrEnums shared by every layer (§6.2)
│   │   ├── incident_policy.py        # pure state machine: evaluate(...) -> Decision (§8)
│   │   ├── tls_policy.py             # TLS expiry thresholds and alert dedup (§7.3)
│   │   ├── public_status.py          # overall status and public check rules (§10.3)
│   │   ├── freshness.py              # worker stale and check overdue rules (§8.7)
│   │   └── stats.py                  # percentile(), uptime_pct(), window overlap math
│   ├── db/
│   │   ├── base.py                   # Base, naming convention, UTCDateTime, JSONType, str_enum
│   │   ├── models.py                 # Monitor, ProbeRun, Incident, AuditReport, AlertDelivery,
│   │   │                             #   AlertOutbox, LogWatchOffset, WorkerHeartbeat
│   │   ├── engine.py                 # create_engine(settings), SQLite pragmas, session factory
│   │   ├── migrate.py                # upgrade(), current_revision(), is_at_head() (Alembic API)
│   │   └── migrations/
│   │       ├── env.py                # async env; URL from Settings; render_as_batch on SQLite
│   │       ├── script.py.mako        # lint-clean revision template
│   │       └── versions/             # 88c679eb5481 core tables → ec4f3bb1b9e7 TLS expiry
│   │                                 #   → 575d9f726d17 alert_deliveries
│   │                                 #   → e53e3a965238 log_watch_offsets
│   │                                 #   → 62d7c614ebdd worker_heartbeats
│   │                                 #   → d8420885423b retention and overview indexes
│   │                                 #   → 19b00d2d55d5 alert_outbox
│   ├── repositories/
│   │   ├── batches.py                # delete_batch(): the bounded DELETE of every prune (§13)
│   │   ├── monitors.py
│   │   ├── probe_runs.py
│   │   ├── incidents.py
│   │   ├── audit_reports.py
│   │   ├── alert_deliveries.py
│   │   ├── alert_outbox.py           # claim_due() and the writes fenced by its claim (§8.6)
│   │   ├── log_watch_offsets.py
│   │   └── worker_heartbeats.py
│   ├── schemas/                      # Pydantic v2 I/O models shared by API and CLI --json
│   │   ├── common.py                 # Page[T], ProblemDetail
│   │   ├── monitors.py               # MonitorCreate, MonitorUpdate, MonitorRead, MonitorDetail
│   │   ├── probes.py                 # ProbeRunRead, LatencyPercentiles, UptimeRead
│   │   ├── overview.py               # OverviewRead: monitors with telemetry (§10 row 24)
│   │   ├── incidents.py              # IncidentRead
│   │   ├── audits.py                 # AuditReportRead, AuditReportSummary, FindingRead
│   │   ├── alerts.py                 # AlertDeliveryRead, AlertingStatusRead
│   │   └── public_status.py          # PublicStatusRead and its parts: the public data (§10.3)
│   ├── services/
│   │   ├── unit_of_work.py           # one session + transaction per call; driver errors → 503
│   │   ├── monitors.py               # CRUD, pause/resume, name uniqueness
│   │   ├── probing.py                # run_scheduled(), run_manual(), reset_streaks()
│   │   ├── incidents.py              # apply Decision, list, acknowledge
│   │   ├── uptime.py                 # summarize(monitor_id, window)
│   │   ├── overview.py               # read(window): a page of monitors with their telemetry
│   │   ├── audits.py                 # run_audit(stream, fmt, ...), fail_interrupted(), list, get
│   │   ├── log_watch.py              # LogTailer, LogWatcher, parse_watch_paths (§12.5)
│   │   ├── log_watch_offsets.py      # load/save each watched file's position (§12.5, ADR-15)
│   │   ├── health.py                 # check_readiness(): DB reachable + at head (/readyz)
│   │   ├── worker_heartbeat.py       # beat() by the worker, liveness() for /readyz (§8.7)
│   │   ├── retention.py              # prune probe_runs, alert_deliveries and audit_reports in batches
│   │   ├── alerts.py                 # Alert builders, WebhookSender: one HTTP attempt (§8.6)
│   │   ├── alert_outbox.py           # enqueue() in the caller's transaction, dispatch_due() (ADR-18)
│   │   ├── alert_deliveries.py       # list deliveries, status(), send_test() (§8.6)
│   │   └── public_status.py          # snapshot(): the sanitized anonymous status (§10.3)
│   ├── probes/
│   │   ├── result.py                 # ProbeSpec, ProbeResult (frozen dataclasses)
│   │   ├── http.py                   # HttpProber: execution, retries, classification
│   │   └── tls.py                    # TlsInspector: leaf-certificate expiry (§7.3)
│   ├── audit/
│   │   ├── records.py                # LogRecord, ParseRejected
│   │   ├── parsers/
│   │   │   ├── jsonl.py
│   │   │   └── nginx.py
│   │   ├── aggregate.py              # single-pass bounded-memory Aggregator
│   │   ├── rules.py                  # AUD001..AUD007 pure rule functions
│   │   └── engine.py                 # run(chunks, fmt, *, top_n, max_reject_ratio) -> AuditOutcome
│   ├── worker/
│   │   ├── scheduler.py              # build_scheduler(): job defaults, §8.4 job options, JobGuard
│   │   ├── reconciler.py             # sync APScheduler jobs with enabled monitors
│   │   └── runner.py                 # run_worker(): lifecycle, SIGINT/SIGTERM, shutdown
│   ├── api/
│   │   ├── app.py                    # create_app(settings) factory + lifespan
│   │   ├── deps.py                   # SessionDep, SettingsDep, require_token
│   │   ├── errors.py                 # exception handlers → application/problem+json
│   │   ├── middleware.py             # X-Request-ID
│   │   ├── static/
│   │   │   ├── dashboard.html        # the web dashboard: inline CSS + vanilla JS, no build (§10.2)
│   │   │   ├── status.html           # the public status page, same rules (§10.3)
│   │   │   └── favicon.svg           # the pulse mark, served at /favicon.svg
│   │   └── routers/
│   │       ├── health.py
│   │       ├── monitors.py
│   │       ├── overview.py           # GET /api/v1/overview (row 24)
│   │       ├── incidents.py
│   │       ├── audits.py
│   │       ├── alerts.py             # delivery history, test alert, status (rows 20, 21, 25)
│   │       ├── dashboard.py          # GET /dashboard: the page, its CSP nonce and headers
│   │       ├── status_page.py        # GET /status: the public page, the dashboard's headers
│   │       ├── public.py             # GET /api/v1/public/status: anonymous data (row 23)
│   │       └── favicon.py            # GET /favicon.svg (not in the OpenAPI)
│   └── cli/
│       ├── main.py                   # `app` (entry point), registers sub-apps
│       ├── runtime.py                # run_async(), error → exit-code mapping
│       ├── output.py                 # rich tables, --json rendering
│       └── commands/
│           ├── db.py  serve.py  worker.py
│           ├── monitor.py  incident.py  audit.py  alert.py
├── tests/                            # mirrors src/pulseops/ one-to-one
│   ├── conftest.py                   # settings, engine, session, frozen clock, api_client
│   ├── fixtures/logs/                # nginx_combined.log, app.jsonl, golden reports
│   ├── test_architecture.py          # import-layer enforcement (§4)
│   ├── core/ domain/ db/ repositories/ probes/ audit/
│   └── services/ worker/ api/ cli/
├── .dockerignore
├── .env.example
├── .gitignore
├── .pre-commit-config.yaml           # ruff-check --fix, ruff-format, uv-lock, hygiene hooks
├── .python-version                   # 3.12
├── Dockerfile                        # multi-stage: uv builder → slim runtime, non-root
├── compose.yaml                      # postgres + api + worker
├── ARCHITECTURE.md  BACKLOG.md  CLAUDE.md  CONTRIBUTING.md  README.md  SECURITY.md  LICENSE
├── pyproject.toml                    # deps, scripts, ruff, pytest, coverage, alembic
└── uv.lock
```

---

## 6. Data model

### 6.1 Entity relationships

```text
┌──────────────────────┐ 1      * ┌──────────────────────┐
│       monitors       │──────────│      probe_runs      │
│──────────────────────│ CASCADE  │──────────────────────│
│ id (uuid, pk)        │          │ id (uuid, pk)        │
│ name (uq)            │          │ monitor_id (fk)      │◄──┐ opening_probe_run_id
│ url, method, ...     │          │ trigger, outcome     │   │ resolving_probe_run_id
│ status, streaks      │          │ started_at, ...      │   │ (SET NULL: retention
└───┬──────────────┬───┘          └──────────────────────┘   │  prunes probe runs)
    │ 1            │ 0..1                                    │
    │ CASCADE      │ SET NULL                                │
    │ *            │ *                                       │
┌───┴──────────────┴───┐          ┌──────────────────────┐   │
│      incidents       │          │    audit_reports     │   │
│──────────────────────│          │──────────────────────│   │
│ id, monitor_id (fk)  │──────────┼──────────────────────┼───┘
│ status, opened_at    │          │ id, monitor_id (fk?) │
│ resolved_at, ...     │          │ source_*, findings   │
│ ≤ 1 OPEN per monitor │          │ summary (json)       │
└──────────────────────┘          └──────────────────────┘
```

`alert_deliveries` (v0.3, §8.6) hangs off `monitors` by a nullable `monitor_id` with
`ON DELETE SET NULL` and keeps a `monitor_name` snapshot, so deleting a monitor keeps its
delivery history. It references nothing else.

`alert_outbox` (§8.6, ADR-18) holds the alerts not delivered yet, each with its whole payload. A row
is written with the incident, TLS level or audit report it announces and is deleted in the
transaction that writes its `alert_deliveries` row, under the same `id`. It has no foreign key: the
payload is a snapshot, so deleting the monitor does not stop its alert. No prune touches it (§13).

`log_watch_offsets` (v0.3, §12.5, ADR-15) holds one row per watched file, keyed by a unique
`path_key`, with the file identity (`file_device`, `file_inode`), the `byte_offset` and an
optional `monitor_id` with `ON DELETE SET NULL`, so deleting the watch's monitor keeps the
position. It references nothing else.

`worker_heartbeats` (§8.7, ADR-16) holds at most one row, `id = 1`: when the worker last reported, and
whether it has an alert webhook (`NULL`: it did not say, because it predates ADR-18).
It references nothing. No row means that no worker has ever reported to this database.

### 6.2 Portable type conventions

| Concern | Decision | Why |
|---|---|---|
| Primary keys | `uuid.UUID` via `sqlalchemy.Uuid`, generated in Python (`uuid4`) | Native `UUID` on Postgres, `CHAR(32)` on SQLite. No BigInteger-autoincrement quirk on SQLite. IDs are safe to expose. |
| Timestamps | `UTCDateTime` TypeDecorator over `DateTime(timezone=True)` | Rejects naive datetimes on write and re-tags UTC on read (SQLite drops tzinfo). |
| Enums | `StrEnum` stored as `VARCHAR(32)` + **named** CHECK constraint, storing the enum *value* | Avoids Postgres `CREATE TYPE` migration pain. Values are lowercase and human-readable in SQL. |
| JSON | `JSON().with_variant(JSONB(), "postgresql")` | JSONB on Postgres, JSON text on SQLite. |
| Constraint names | Deterministic naming convention on `MetaData` | Alembic autogenerate and batch mode on SQLite need named constraints. |
| Relationships | `lazy="raise"` | Implicit lazy loading in async code raises `MissingGreenlet`. Force explicit `selectinload()`. |
| Deletes | DB-level `ON DELETE` + `passive_deletes=True` | The database is the integrity authority. |

### 6.3 Reference implementation

These modules are normative. Issue #4 implements them verbatim, apart from formatting. They
were executed against SQLite with aiosqlite, and their DDL was compiled for PostgreSQL, while
this document was written.

```python
# src/pulseops/core/clock.py
"""The only module allowed to read the wall clock."""

from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


def utcnow() -> datetime:
    """Aware UTC now. Used for ORM column defaults; services receive a Clock."""
    return datetime.now(UTC)
```

```python
# src/pulseops/domain/enums.py
"""Enumerations shared by every layer. Values are persisted: never rename a value."""

import enum


class HttpMethod(enum.StrEnum):
    GET = "GET"
    HEAD = "HEAD"


class MonitorStatus(enum.StrEnum):
    UNKNOWN = "unknown"  # never probed, or no open incident and no success since reset
    UP = "up"
    DOWN = "down"  # invariant: DOWN <=> an OPEN incident exists


class ProbeTrigger(enum.StrEnum):
    SCHEDULED = "scheduled"
    MANUAL = "manual"


class ProbeOutcome(enum.StrEnum):
    SUCCESS = "success"  # response received and every assertion passed
    FAILURE = "failure"  # response received, an assertion failed
    TIMEOUT = "timeout"  # deadline exceeded on the final attempt
    ERROR = "error"  # transport/TLS/DNS/internal error on the final attempt


class IncidentStatus(enum.StrEnum):
    OPEN = "open"
    RESOLVED = "resolved"


class LogFormat(enum.StrEnum):
    JSONL = "jsonl"
    NGINX_COMBINED = "nginx_combined"


class AuditStatus(enum.StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class UptimeWindow(enum.StrEnum):  # not persisted; the `window` of §8.5 / §10 row 12
    ONE_HOUR = "1h"
    ONE_DAY = "24h"
    SEVEN_DAYS = "7d"
    THIRTY_DAYS = "30d"


class Severity(enum.StrEnum):
    NONE = "none"
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class TlsAlertLevel(enum.StrEnum):  # §7.3, least to most severe
    NONE = "none"  # more than 14 days left, or no certificate known
    WARNING = "warning"  # 14 days or less
    CRITICAL = "critical"  # 7 days or less
    EXPIRED = "expired"  # expired


class AlertEvent(enum.StrEnum):  # the `event` of a webhook alert (§8.6); persisted since v0.3
    INCIDENT_OPENED = "incident.opened"
    INCIDENT_REOPENED = "incident.reopened"
    INCIDENT_RESOLVED = "incident.resolved"
    AUDIT_FINDINGS = "audit.findings"
    TLS_EXPIRY = "tls.expiry"
    TEST = "alert.test"  # a harmless test sent on demand (API, CLI, dashboard)


class AlertDeliveryStatus(enum.StrEnum):  # how one delivery ended, after its retries
    DELIVERED = "delivered"  # the webhook answered 2xx
    FAILED = "failed"  # attempts exhausted, a non-retryable answer, or abandoned at shutdown


class WatchStartMode(enum.StrEnum):  # not persisted; the `start` of watch.started (§12.5)
    END = "end"  # no saved offset: the current end of the file
    BEGINNING = "beginning"  # byte 0 on request (`audit watch --from-beginning`)
    SAVED = "saved"  # the saved offset: same file identity and the file is not shorter
    ROTATED = "rotated"  # a saved offset, but a new file identity: byte 0
    TRUNCATED = "truncated"  # a saved offset, but the file is now shorter: byte 0
    MISSING = "missing"  # the file does not exist yet: read once it appears
```

```python
# src/pulseops/db/base.py
"""Declarative base and portable column types."""

import enum
import uuid
from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, Enum, MetaData, Uuid
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator

from pulseops.core.clock import utcnow

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class UTCDateTime(TypeDecorator[datetime]):
    """Timezone-aware UTC datetimes on every backend."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:
            msg = "naive datetime rejected; use pulseops.core.clock"
            raise ValueError(msg)
        return value.astimezone(UTC)

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None:  # SQLite
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


JSONType = JSON().with_variant(JSONB(), "postgresql")


def str_enum[E: enum.StrEnum](enum_cls: type[E], name: str) -> Enum:
    """Portable enum column: VARCHAR + named CHECK constraint, persisting `.value`."""
    return Enum(
        enum_cls,
        name=name,
        native_enum=False,
        create_constraint=True,
        length=32,
        validate_strings=True,
        values_callable=lambda cls: [member.value for member in cls],
    )


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)
    type_annotation_map = {  # noqa: RUF012 - read by SQLAlchemy at class creation
        datetime: UTCDateTime(),
        uuid.UUID: Uuid(),
    }


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow, onupdate=utcnow)
```

```python
# src/pulseops/db/models.py
"""ORM models. Runtime-state columns on Monitor are written only by the probe pipeline."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, Float, ForeignKey, Index, String, text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from pulseops.core.clock import utcnow
from pulseops.db.base import Base, JSONType, TimestampMixin, str_enum
from pulseops.domain.enums import (
    AlertDeliveryStatus,
    AlertEvent,
    AuditStatus,
    HttpMethod,
    IncidentStatus,
    LogFormat,
    MonitorStatus,
    ProbeOutcome,
    ProbeTrigger,
    Severity,
    TlsAlertLevel,
)


class Monitor(TimestampMixin, Base):
    __tablename__ = "monitors"
    __table_args__ = (
        CheckConstraint("interval_seconds BETWEEN 10 AND 86400", name="interval_range"),
        CheckConstraint(
            "timeout_seconds > 0 AND timeout_seconds < interval_seconds",
            name="timeout_below_interval",
        ),
        CheckConstraint("failure_threshold BETWEEN 1 AND 10", name="failure_threshold_range"),
        CheckConstraint("recovery_threshold BETWEEN 1 AND 10", name="recovery_threshold_range"),
        CheckConstraint(
            "reopen_cooldown_seconds BETWEEN 0 AND 86400", name="reopen_cooldown_range"
        ),
        CheckConstraint("consecutive_failures >= 0", name="consecutive_failures_nonneg"),
        CheckConstraint("consecutive_successes >= 0", name="consecutive_successes_nonneg"),
    )

    # --- configuration (written by MonitorService) ---------------------------------
    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    url: Mapped[str] = mapped_column(String(2048))
    method: Mapped[HttpMethod] = mapped_column(
        str_enum(HttpMethod, "http_method"), default=HttpMethod.GET
    )
    expected_status_codes: Mapped[list[int]] = mapped_column(JSONType, default=lambda: [200])
    keyword: Mapped[str | None] = mapped_column(String(256))
    interval_seconds: Mapped[int] = mapped_column(default=60)
    timeout_seconds: Mapped[float] = mapped_column(Float, default=10.0)
    follow_redirects: Mapped[bool] = mapped_column(default=True)
    verify_tls: Mapped[bool] = mapped_column(default=True)
    failure_threshold: Mapped[int] = mapped_column(default=3)
    recovery_threshold: Mapped[int] = mapped_column(default=2)
    reopen_cooldown_seconds: Mapped[int] = mapped_column(default=300)
    enabled: Mapped[bool] = mapped_column(default=True, index=True)

    # --- runtime state (written ONLY by ProbeService; single-writer rule) ----------
    status: Mapped[MonitorStatus] = mapped_column(
        str_enum(MonitorStatus, "monitor_status"), default=MonitorStatus.UNKNOWN
    )
    consecutive_failures: Mapped[int] = mapped_column(default=0)
    consecutive_successes: Mapped[int] = mapped_column(default=0)
    last_probe_at: Mapped[datetime | None]
    last_status_change_at: Mapped[datetime | None]
    # The leaf TLS certificate of an https target (§7.3; revision ec4f3bb1b9e7).
    tls_expires_at: Mapped[datetime | None]
    tls_alert_level: Mapped[TlsAlertLevel] = mapped_column(
        str_enum(TlsAlertLevel, "tls_alert_level"),
        default=TlsAlertLevel.NONE,
        server_default=TlsAlertLevel.NONE.value,
    )

    probe_runs: Mapped[list["ProbeRun"]] = relationship(
        back_populates="monitor", lazy="raise", passive_deletes=True
    )
    incidents: Mapped[list["Incident"]] = relationship(
        back_populates="monitor", lazy="raise", passive_deletes=True
    )


class ProbeRun(Base):
    __tablename__ = "probe_runs"
    __table_args__ = (
        Index(None, "monitor_id", "started_at"),
        # Covers the overview's window statistics (§8.5), so they never read the table rows.
        Index(None, "monitor_id", "trigger", "started_at", "outcome", "duration_ms"),
        CheckConstraint("duration_ms >= 0", name="duration_nonneg"),
        CheckConstraint("attempts >= 1", name="attempts_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    monitor_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("monitors.id", ondelete="CASCADE"))
    trigger: Mapped[ProbeTrigger] = mapped_column(
        str_enum(ProbeTrigger, "probe_trigger"), default=ProbeTrigger.SCHEDULED
    )
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime]
    duration_ms: Mapped[int]  # duration of the FINAL attempt
    outcome: Mapped[ProbeOutcome] = mapped_column(str_enum(ProbeOutcome, "probe_outcome"))
    status_code: Mapped[int | None]
    error_type: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(String(1024))
    response_bytes: Mapped[int | None]
    attempts: Mapped[int] = mapped_column(default=1)

    monitor: Mapped[Monitor] = relationship(back_populates="probe_runs", lazy="raise")


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        # At most one OPEN incident per monitor, enforced by the database.
        Index(
            "uq_incidents_one_open_per_monitor",
            "monitor_id",
            unique=True,
            sqlite_where=text("status = 'open'"),
            postgresql_where=text("status = 'open'"),
        ),
        Index(None, "status", "opened_at"),
        CheckConstraint(
            "(status = 'open' AND resolved_at IS NULL)"
            " OR (status = 'resolved' AND resolved_at IS NOT NULL)",
            name="resolved_at_matches_status",
        ),
        CheckConstraint("reopen_count >= 0", name="reopen_count_nonneg"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    monitor_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("monitors.id", ondelete="CASCADE"), index=True
    )
    status: Mapped[IncidentStatus] = mapped_column(
        str_enum(IncidentStatus, "incident_status"), default=IncidentStatus.OPEN
    )
    title: Mapped[str] = mapped_column(String(256))
    opened_at: Mapped[datetime]
    resolved_at: Mapped[datetime | None]
    acknowledged_at: Mapped[datetime | None]
    reopen_count: Mapped[int] = mapped_column(default=0)
    failed_probe_count: Mapped[int] = mapped_column(default=0)
    last_error: Mapped[str | None] = mapped_column(String(1024))
    # Indexed: without them, pruning a probe run scans every incident for its SET NULL (§13).
    opening_probe_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("probe_runs.id", ondelete="SET NULL"), index=True
    )
    resolving_probe_run_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("probe_runs.id", ondelete="SET NULL"), index=True
    )

    monitor: Mapped[Monitor] = relationship(back_populates="incidents", lazy="raise")


class AuditReport(Base):
    __tablename__ = "audit_reports"
    __table_args__ = (
        Index(None, "created_at"),
        Index(None, "status", "created_at"),
        CheckConstraint(
            "lines_parsed + lines_rejected <= lines_total", name="line_counts_consistent"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    monitor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitors.id", ondelete="SET NULL"), index=True
    )
    source_name: Mapped[str] = mapped_column(String(255))  # basename only, never a full path
    source_sha256: Mapped[str] = mapped_column(String(64), index=True)
    source_bytes: Mapped[int]
    log_format: Mapped[LogFormat] = mapped_column(str_enum(LogFormat, "log_format"))
    status: Mapped[AuditStatus] = mapped_column(
        str_enum(AuditStatus, "audit_status"), default=AuditStatus.RUNNING
    )
    max_severity: Mapped[Severity] = mapped_column(
        str_enum(Severity, "severity"), default=Severity.NONE, index=True
    )
    lines_total: Mapped[int] = mapped_column(default=0)
    lines_parsed: Mapped[int] = mapped_column(default=0)
    lines_rejected: Mapped[int] = mapped_column(default=0)
    window_start: Mapped[datetime | None]
    window_end: Mapped[datetime | None]
    summary: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    findings: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    error_message: Mapped[str | None] = mapped_column(String(1024))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    completed_at: Mapped[datetime | None]


class AlertDelivery(Base):  # v0.3, §8.6: one row per finished webhook delivery
    __tablename__ = "alert_deliveries"
    __table_args__ = (
        Index(None, "created_at"),
        Index(None, "status", "created_at"),
        CheckConstraint("attempts >= 1", name="attempts_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    event_type: Mapped[AlertEvent] = mapped_column(str_enum(AlertEvent, "alert_event"))
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    title: Mapped[str] = mapped_column(String(256))
    monitor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitors.id", ondelete="SET NULL"), index=True
    )
    monitor_name: Mapped[str | None] = mapped_column(String(64))  # snapshot at send time
    status: Mapped[AlertDeliveryStatus] = mapped_column(
        str_enum(AlertDeliveryStatus, "alert_delivery_status")
    )
    attempts: Mapped[int]
    http_status: Mapped[int | None]  # the final attempt's HTTP status, if it got an answer
    error_summary: Mapped[str | None] = mapped_column(String(512))  # never holds the URL
    created_at: Mapped[datetime]
    completed_at: Mapped[datetime]


class AlertOutbox(Base):  # §8.6, ADR-18: one row per alert not delivered yet
    __tablename__ = "alert_outbox"
    __table_args__ = (
        Index(None, "monitor_id", "created_at"),
        CheckConstraint("attempts >= 0", name="attempts_nonneg"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)  # payload `id`
    event_type: Mapped[AlertEvent] = mapped_column(str_enum(AlertEvent, "alert_event"))
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    title: Mapped[str] = mapped_column(String(256))
    monitor_id: Mapped[uuid.UUID | None]  # no foreign key
    monitor_name: Mapped[str | None] = mapped_column(String(64))
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType)
    attempts: Mapped[int] = mapped_column(default=0)  # counts claims; fences later writes
    next_attempt_at: Mapped[datetime]  # when due, or when the running attempt's claim expires
    last_http_status: Mapped[int | None]
    last_error: Mapped[str | None] = mapped_column(String(512))  # never holds the URL
    created_at: Mapped[datetime]


class LogWatchOffset(Base):  # v0.3, §12.5, ADR-15: one watched file's saved position
    __tablename__ = "log_watch_offsets"
    __table_args__ = (
        CheckConstraint("byte_offset >= 0", name="byte_offset_nonneg"),
        CheckConstraint(
            "(file_device IS NULL AND file_inode IS NULL)"
            " OR (file_device IS NOT NULL AND file_inode IS NOT NULL)",
            name="file_identity_complete",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    path_key: Mapped[str] = mapped_column(String(1024), unique=True)  # normcase(abspath)
    file_device: Mapped[str | None] = mapped_column(String(40))  # st_dev, decimal
    file_inode: Mapped[str | None] = mapped_column(String(40))  # st_ino, decimal
    byte_offset: Mapped[int] = mapped_column(BigInteger)
    monitor_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("monitors.id", ondelete="SET NULL"), index=True
    )
    updated_at: Mapped[datetime]


class WorkerHeartbeat(Base):  # §8.7, ADR-16: when the worker last reported, at most one row
    __tablename__ = "worker_heartbeats"
    __table_args__ = (CheckConstraint("id = 1", name="single_row"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=False)
    last_seen_at: Mapped[datetime]
    alert_webhook_configured: Mapped[bool | None]  # what that worker reports; NULL: unknown
```

### 6.4 Invariants

| # | Invariant | Enforced by |
|---|---|---|
| I1 | At most one `OPEN` incident per monitor | Partial unique index `uq_incidents_one_open_per_monitor` |
| I2 | `resolved_at IS NULL` ⇔ `status = 'open'` | CHECK `resolved_at_matches_status` |
| I3 | `monitor.status = DOWN` ⇔ an `OPEN` incident exists for it | `ProbeService` transaction (same commit); property test |
| I4 | `0 < timeout_seconds < interval_seconds`, `10 ≤ interval ≤ 86400` | CHECK + Pydantic validation (422 before the DB) |
| I5 | `consecutive_failures > 0` ⇒ `consecutive_successes = 0`, and vice versa | `incident_policy.evaluate()` + unit tests |
| I6 | All datetimes are timezone-aware UTC | `UTCDateTime`, ruff `DTZ`, `Clock` |
| I7 | Monitor runtime-state columns (status, streaks, `last_*`, `tls_*`) are written only by `ProbeService` | Code review + `tests/test_architecture.py` grep rule |
| I8 | `alert_deliveries.error_summary` and `alert_outbox` never hold the webhook URL or any part of it | Built from status codes and error classes only, then scrubbed (§8.6); tests |
| I9 | `log_watch_offsets.byte_offset` never passes a line that was not handed to an audit (or deliberately skipped, §12.5): it is written only after the batch is handled and stops before a buffered unfinished line | `LogWatcher` saves `LogTailer.committed_offset` after the batch; watcher and worker restart tests |
| I10 | `worker_heartbeats` holds at most one row | CHECK `single_row` (`id = 1`) |
| I11 | A finished audit's own result always beats the `Interrupted` mark (§12.1) | `fail_interrupted` updates only `running` rows; a completion always writes `error_message`; late-finish tests |
| I12 | An incident transition, worse TLS level or completed watch report that alerts has its `alert_outbox` row, and no row exists for one that rolled back (webhook configured) | `enqueue()` runs in the caller's transaction (§8.6); rollback tests |

### 6.5 Engine and session rules

- `db/engine.py` builds a single `AsyncEngine` per process from `Settings.database_url`. It
  normalises `postgresql://` to `postgresql+asyncpg://` and `sqlite:///` to `sqlite+aiosqlite:///`.
- SQLite: a `connect` event sets the pragmas in §3. Postgres: `pool_pre_ping=True`,
  `pool_size=5`, `max_overflow=10`.
- SQLite connections are opened through a creator that, when a connect fails, waits for the
  aiosqlite worker thread to stop before raising. Without it the worker can call back into an
  event loop that `asyncio.run` has already closed (omnilib/aiosqlite#394).
- `async_sessionmaker(engine, expire_on_commit=False)`. Each service call is one unit of work:
  `async with session_factory() as session, session.begin(): ...`.
- `Base.metadata.create_all()` is used **only in tests**. Every runtime schema change goes through
  Alembic. Migrations use `render_as_batch=True` when the dialect is SQLite.
- Migrations live inside the package, so `pulseops db upgrade` works from an installed wheel.
  `db/migrate.py` builds an Alembic `Config` programmatically with
  `script_location = "pulseops.db:migrations"`.

---

## 7. Probe execution semantics

### 7.1 Algorithm (`HttpProber.probe(spec) -> ProbeResult`, which never raises except `CancelledError`)

```text
attempt = 1
loop:
    t0 = perf_counter()
    async with asyncio.timeout(spec.timeout_seconds):              # hard total deadline
        send request (method, url, follow_redirects, httpx.Timeout(spec.timeout_seconds))
        if spec.keyword: read body up to PROBE_MAX_BODY_BYTES (streamed), decode errors="replace"
        else:            do not read the body
    classify  → SUCCESS | FAILURE | TIMEOUT | ERROR  (table 7.2)
    duration_ms = round((perf_counter() - t0) * 1000)
    if outcome in {TIMEOUT, ERROR} and retryable(error_type)
       and attempt <= PROBE_RETRIES
       and elapsed_total + backoff + timeout < 0.8 * interval_seconds:
        await sleep(PROBE_RETRY_BACKOFF_SECONDS * 2 ** (attempt - 1)); attempt += 1; continue
    return ProbeResult(outcome, status_code, error_type, error_message[:1024],
                       duration_ms, response_bytes, attempts=attempt, started_at, finished_at)
```

- **HTTP responses are never retried.** A wrong status code is an answer, not a transient
  failure.
- The worker shares two `httpx.AsyncClient` instances for its whole lifetime (`verify=True` and
  `verify=False`), because TLS verification is a client-level setting in httpx. Redirects and
  timeouts are set per request. Connection limits equal `PULSEOPS_MAX_CONCURRENT_PROBES`.
- User-Agent: `pulseops/<version> (+synthetic-probe)`.
- A global `asyncio.Semaphore(PULSEOPS_MAX_CONCURRENT_PROBES)` wraps only the network section,
  never DB work.
- `sleep` and the clock are injected, so tests never wait in real time.

### 7.2 Outcome classification

| Condition (final attempt) | `outcome` | `error_type` | Retryable |
|---|---|---|---|
| Status in `expected_status_codes` and keyword (if any) found | `success` | `null` | n/a |
| Status not in `expected_status_codes` | `failure` | `status_mismatch` | no |
| Keyword not found within the body cap | `failure` | `keyword_missing` | no |
| `httpx.TooManyRedirects` | `failure` | `too_many_redirects` | no |
| `httpx.ConnectTimeout` / `ReadTimeout` / `WriteTimeout` / `PoolTimeout` | `timeout` | `connect_timeout` / `read_timeout` / `write_timeout` / `pool_timeout` | yes |
| `asyncio.timeout` deadline exceeded | `timeout` | `deadline_exceeded` | yes |
| `httpx.ConnectError` caused by `ssl.SSLError` | `error` | `tls_error` | no |
| `httpx.ConnectError` (incl. DNS resolution failure) | `error` | `connect_error` | yes |
| `httpx.RemoteProtocolError` / `LocalProtocolError` | `error` | `protocol_error` | yes |
| Other `httpx.TransportError` | `error` | `transport_error` | yes |
| `httpx.InvalidURL` / `UnsupportedProtocol` | `error` | `invalid_url` | no |
| Any other `Exception` | `error` | `internal` (logged with traceback) | no |
| `asyncio.CancelledError` | **re-raised**, never recorded | n/a | n/a |

### 7.3 TLS certificate expiry (`probes/tls.py`, `domain/tls_policy.py`, v0.3)

```text
ProbeService.run_scheduled ─┬─► HttpProber.probe()      ──► ProbeResult ──────────────┐
   (scheduled probes only)  └─► TlsInspector.inspect()  ──► TlsObservation | None ──┐  │
                                  concurrent, never raise                           ▼  ▼
                     one transaction: ProbeRun + incident decision + tls_policy.evaluate()
                                      ── commit ──► tls.expiry alert if the level got worse
```

- **Which monitors.** Only `https://` URLs with `verify_tls=true`, and only on **scheduled**
  probes (ADR-5: manual probes never touch runtime state). An `http://` target, or one with TLS
  verification off, is not inspected (`NOT_APPLICABLE`) and its TLS state is cleared to
  `tls_expires_at = null`, `tls_alert_level = none`.
- **The inspection.** One extra TLS connection per scheduled probe, run concurrently with the
  HTTP request: `asyncio.open_connection(host, port, ssl=context, server_hostname=host)`, so
  SNI is sent and the hostname is checked. The context requires a valid chain
  (`CERT_REQUIRED`, `check_hostname=True`) and uses the same CA bundle as the HTTP prober's
  verifying client (httpx's, or `SSL_CERT_FILE`/`SSL_CERT_DIR`). Port: the URL's, else 443. The
  whole connect + handshake runs under `asyncio.timeout(monitor.timeout_seconds)` and a semaphore
  of `PULSEOPS_MAX_CONCURRENT_PROBES`. The leaf certificate's `notAfter` (from `getpeercert()`)
  becomes an aware UTC datetime; the connection is then closed without waiting for the peer.
  Redirects are not followed: the certificate is the monitored host's own. Only the standard
  library touches the network (`ssl`, `socket` through `asyncio`), so there is no new dependency.
- **Non-fatal.** `TlsInspector.inspect` never raises except `CancelledError`. DNS errors,
  refused connections, the deadline, handshake and verification failures, and a missing or
  malformed `notAfter` log `tls.inspection_failed` (WARNING, host and error class only, never the
  URL) and return `None`: the stored TLS state is kept unchanged, and the probe run, streaks,
  status and incidents are exactly what they would be without the inspection. One exception:
  when verification refuses the certificate **as expired** (`X509_V_ERR_CERT_HAS_EXPIRED`), the
  observation is `rejected_as_expired` and the level becomes `expired`, keeping the last known
  date (`null` if none was ever read).
- **Thresholds** (inclusive, on the exact time left, `tls_policy.alert_level`):

  | Time left until `notAfter` | `tls_alert_level` | Alert `severity` |
  |---|---|---|
  | more than 14 days | `none` | no alert |
  | ≤ 14 days | `warning` | `warning` |
  | ≤ 7 days | `critical` | `critical` |
  | ≤ 0 (expired) | `expired` | `critical` |

- **Deduplication by transition.** The stored level is the alert state. `tls_policy.evaluate`
  computes the new level from each successful inspection and the probe time; a `tls.expiry`
  alert (§8.6) is built only when the new level is **worse** than the stored one
  (`none → warning → critical → expired`). The same level again sends nothing. A better level
  (a renewed certificate) is stored without an alert, so a renewal resets to `none` cleanly and
  the next approach to expiry alerts again. The level and expiry are written in the probe
  transaction, together with the queued alert, like an incident's (§8.6).
  `tls.level_changed` is logged whenever the stored level changes.
- **Cost and limits.** One handshake per scheduled probe of each `https` monitor. Only the leaf
  certificate is checked: no intermediates, OCSP or CRL. A monitor with `verify_tls=false` has
  no expiry (reading an unverified certificate would need DER parsing outside the standard
  library's verified path). Thresholds are module constants.

---

## 8. Incident state machine and cooldown rules

### 8.1 States

```text
                         success
     ┌──────────────┐ ───────────────────────────────► ┌──────────────┐
     │   UNKNOWN    │                                  │      UP      │◄─┐ success, or
     │ (no incident)│                                  │ (no incident)│──┘ failures < F
     └──────┬───────┘                                  └───┬──────▲───┘
            │ F consecutive failures                       │      │
            │ → OPEN (or REOPEN within cooldown)           │      │ R consecutive
            │                    F consecutive failures    │      │ successes
            │                    → OPEN / REOPEN           │      │ → RESOLVE
            ▼                                              ▼      │
     ┌─────────────────────────────────────────────────────────────┴──┐
     │  DOWN: exactly one OPEN incident                               │◄─┐ failure → EXTEND
     │  success with streak < R keeps DOWN                            │──┘
     └────────────────────────────────────────────────────────────────┘
```

`F = failure_threshold` (default 3), `R = recovery_threshold` (default 2). Only **scheduled**
probes drive the state machine (ADR-5).

### 8.2 Pure evaluator contract

```python
# src/pulseops/domain/incident_policy.py  (signature contract)
class Action(enum.StrEnum):
    NONE = "none"
    OPEN = "open"
    REOPEN = "reopen"
    EXTEND = "extend"
    RESOLVE = "resolve"


@dataclass(frozen=True, slots=True)
class MonitorState:
    status: MonitorStatus
    consecutive_failures: int
    consecutive_successes: int
    failure_threshold: int
    recovery_threshold: int
    reopen_cooldown_seconds: int
    has_open_incident: bool
    last_resolved_at: datetime | None  # most recent RESOLVED incident, if any


@dataclass(frozen=True, slots=True)
class Decision:
    action: Action
    status: MonitorStatus
    consecutive_failures: int
    consecutive_successes: int


def evaluate(state: MonitorState, outcome: ProbeOutcome, now: datetime) -> Decision: ...
```

### 8.3 Decision table (`evaluate`)

| Outcome | Open incident? | Condition | Action | New status | Streaks |
|---|---|---|---|---|---|
| success | no | n/a | `NONE` | `UP` | succ+1, fail=0 |
| success | yes | succ+1 < R | `NONE` | `DOWN` | succ+1, fail=0 |
| success | yes | succ+1 ≥ R | `RESOLVE` | `UP` | succ+1, fail=0 |
| non-success | yes | n/a | `EXTEND` | `DOWN` | fail+1, succ=0 |
| non-success | no | fail+1 < F | `NONE` | unchanged | fail+1, succ=0 |
| non-success | no | fail+1 ≥ F and `last_resolved_at` within cooldown | `REOPEN` | `DOWN` | fail+1, succ=0 |
| non-success | no | fail+1 ≥ F otherwise | `OPEN` | `DOWN` | fail+1, succ=0 |

Applying a decision (`IncidentService.apply`, same transaction as the `ProbeRun` insert):

- **OPEN**: insert an incident with `title = "<name> is down: <error_type or status_code>"`,
  `failed_probe_count = consecutive_failures`, `opening_probe_run_id = run.id` and `last_error`.
- **REOPEN**: on the most recent resolved incident, set `status=open`, `resolved_at=NULL`,
  `resolving_probe_run_id=NULL`, `reopen_count += 1`, `failed_probe_count += 1` and
  `acknowledged_at=NULL`.
- **EXTEND**: `failed_probe_count += 1`, `last_error = …`.
- **RESOLVE**: `status=resolved`, `resolved_at=now`, `resolving_probe_run_id=run.id`.
- `last_status_change_at = now` whenever the status changes. `last_probe_at = now` always.
- If an `IntegrityError` on I1 occurs (a concurrent writer, which should be impossible with a
  single worker), roll back, log `incident.conflict`, and re-run evaluation once with a fresh
  state.

### 8.4 Cooldown and rate rules (summary)

| Rule | Setting (default) | Behaviour |
|---|---|---|
| Failure threshold | `monitor.failure_threshold` (3) | An incident opens only after F consecutive non-success scheduled probes. |
| Recovery threshold | `monitor.recovery_threshold` (2) | An incident resolves only after R consecutive successful scheduled probes. |
| Reopen cooldown (flap suppression) | `monitor.reopen_cooldown_seconds` (300) | A re-failure within the cooldown of the last resolution **reopens** that incident instead of creating a new one. `0` disables it. |
| Manual probe cooldown | `PULSEOPS_MANUAL_PROBE_COOLDOWN_SECONDS` (30) | Per monitor, measured from the latest `trigger=manual` run. API → `429` + `Retry-After: <ceil seconds>`. CLI → exit 6, unless `--force`. |
| Probe retry backoff | `PULSEOPS_PROBE_RETRIES` (1), `PULSEOPS_PROBE_RETRY_BACKOFF_SECONDS` (0.5) | Exponential backoff for retryable errors only, bounded by 80 % of the interval. |
| Scheduler overlap | n/a | `max_instances=1`, `coalesce=True`, `misfire_grace_time = max(1, interval // 2)`: a slow probe never stacks. |
| Scheduler jitter | n/a | First run at `now + uniform(0, min(interval, 30))`; `IntervalTrigger(jitter=min(5, interval // 10))`. |
| Pause / resume | n/a | Pausing removes the job within one reconcile cycle and does **not** touch incidents. When the reconciler re-adds a job it calls `ProbeService.reset_streaks()`: streaks become 0, and status becomes `UNKNOWN` unless an incident is open (then `DOWN`). Starting the worker re-adds every job, so after a restart up monitors read `UNKNOWN` until their next check. |
| Config change | n/a | Interval changes are rescheduled on the next reconcile. Threshold changes apply from the next probe. |

### 8.5 Telemetry definitions (`UptimeService`)

- Windows (`UptimeWindow`): `1h`, `24h`, `7d`, `30d`, ending at `clock.now()`. The window is
  half-open, `(start, end]`: a run counts when `start < started_at ≤ end`. Only
  `trigger=scheduled` runs count.
- `uptime_pct = 100 × success / total`, rounded to 3 dp. `null` when `total = 0`. `100` means that
  every probe succeeded: when at least one did not, the value is capped at `99.999`, so 259,199 of
  259,200 (30 days of 10 s probes with one failure) is `99.999`, not `100`. The same rule gives
  `uptime_24h` and `uptime_7d` (§10.3). A display with fewer decimals must not round it back up:
  the CLI prints 3 dp, and the dashboard and the status page show at most `99.99 %`.
- `latency_ms.{p50,p95,p99}` are nearest-rank percentiles (rank `⌈p/100 × n⌉`, `p = 0` → the
  minimum) over the `duration_ms` of **successful** runs, computed in Python for portability.
  `null` when there are none.
- An incident overlaps the window when `opened_at ≤ end` and it is open or `resolved_at > start`.
  `downtime_seconds` (float, 3 dp) is the sum of each overlapping incident's
  `[opened_at, resolved_at or now]` clipped to the window. `incident_count` counts the overlapping
  incidents.
- `summarize` issues at most 3 SQL statements, whatever the history size: the monitor lookup,
  the window's scheduled runs and the overlapping incidents.
- `OverviewService` (§10 row 24, ADR-17) gives the same `uptime_pct` and percentiles for a whole
  page of monitors, aggregated in SQL instead: it counts runs per monitor and distinct duration,
  then takes the smallest duration whose cumulative count reaches `p %` of the successful runs, in
  integer arithmetic. Tests hold it equal to `summarize` in every window. The index
  `probe_runs (monitor_id, trigger, started_at, outcome, duration_ms)` covers the query. A page is 4
  SQL statements, whatever the number of monitors: the count, the page, the window's statistics
  and the latest 30 runs of each monitor.

### 8.6 Outbound alerts (`services/alerts.py`, `services/alert_outbox.py`, `services/alert_deliveries.py`)

```text
ProbeService.run_scheduled ─► incident_alert() / tls_alert() ─┐  in the same
  (OPEN, REOPEN, RESOLVE, worse TLS)                          ├─ transaction ─► alert_outbox row
LogWatcher.poll_once ───────► audit_alert() ──────────────────┘
  (completed, warning or critical)

alert_dispatch, every 5 s ─► claim a due row (30 s) ─► POST, ≤ 5 s ─► 2xx, or given up: row moves to alert_deliveries
  (≤ 100 alerts, one by one)                                       └► 429, 5xx, network, timeout: due again later

POST /alerts/test · alert test ─► AlertDeliveryService.send_test() ─► ≤ 3 quick attempts, awaited ─► alert_deliveries row
```

- **Opt-in.** `PULSEOPS_ALERT_WEBHOOK_URL` (§13) names one webhook. Empty, the default, means
  no outbound request and **no queueing**: an alert raised without a webhook is not stored, so the
  outbox cannot grow where none was ever set, and setting one later does not send old news. If the
  URL is removed while alerts wait, those stay, no new ones join them, the dashboard shows them, and
  they are sent once a URL is set again. A set value must be an absolute `http`/`https`
  URL with a host and without userinfo; anything else fails settings validation
  (`ConfigurationError`, exit 78) without echoing the value.
- **Triggers.** Only these five:

  | Source | `event` | `severity` | When |
  |---|---|---|---|
  | Scheduled probe | `incident.opened` | `critical` | the decision is `OPEN` (§8.3) |
  | Scheduled probe | `incident.reopened` | `critical` | the decision is `REOPEN` |
  | Scheduled probe | `incident.resolved` | `info` | the decision is `RESOLVE` |
  | Live log watcher (§12.5) | `audit.findings` | the report's `max_severity` | a `completed` batch report whose `max_severity` is `warning` or `critical` |
  | Scheduled probe (§7.3) | `tls.expiry` | `warning`, or `critical` for `critical` and `expired` | the monitor's `tls_alert_level` moved to a worse level |
  | Operator (v0.3) | `alert.test` | `info` | `POST /api/v1/alerts/test`, `pulseops alert test` or the dashboard's **Test alert** button |

  `EXTEND` and `NONE` decisions, manual probes (ADR-5), `info`/`none` reports, rejected or failed
  batches, uploaded audits (`audit run`, §10 row 16), an unchanged or better TLS level and a
  failed TLS inspection never alert.
- **Queued with what they announce** (ADR-18). `ProbeService` and the log watcher's audit write the
  alert into `alert_outbox` in the transaction that writes the incident, TLS level or completed
  report. Both are saved or neither is, so a crash between them cannot lose an alert and a webhook
  never hears about state that rolled back. The probe or watch job never waits for the webhook.
- **Dispatch.** The worker's guarded `alert_dispatch` job (at startup, then every 5 s, only with a
  webhook) sends due alerts one after another, at most 100 per run, so a burst drains in one run
  when the webhook is quick. A run ends early when nothing is due, when the worker stops, or on a
  429 or a `Retry-After`. No transaction is open during the HTTP request.
- **Claims.** A sender first claims an alert with one `UPDATE … RETURNING` that adds 1 to `attempts`
  and moves `next_attempt_at` 30 s ahead. This needs no row locks and is the same on SQLite and
  PostgreSQL: of two senders, one updates the row and the other finds nothing due. The result is
  written `WHERE attempts = <claimed>`, so a sender whose claim ran out changes nothing
  (`alert.claim_lost`). The 30 s cover the 5 s attempt deadline and up to 5 s of waiting for
  SQLite's lock before and after it; the lease is derived from the deadline
  (`max(30 s, deadline + 15 s)`).
- **At least once.** An alert whose sender died is sent again when its claim expires. If the webhook
  had already accepted it, it arrives twice, with the same `id` in the payload.
- **Order.** A monitor's alerts go oldest first (`created_at`, then `id`), and a later one waits until
  the earlier one is delivered or given up, so a recovery never arrives before its outage. Other
  monitors are not held up. Alerts without a monitor (`monitor_id` is `NULL`) wait for nothing.
- **Attempts.** Each is one JSON `POST` (TLS verified, redirects **not** followed, `User-Agent:
  pulseops/<version> (+alert-webhook)`) under a 5 s `asyncio.timeout` for the whole exchange; the
  response body is never read. A 2xx answer delivers the alert and logs `alert.sent`. Only a
  transient failure earns another attempt: HTTP `429`, any `5xx`, an `httpx` network, timeout or
  remote-protocol error, or the deadline. Any other answer (`3xx`, other `4xx`) or error (an invalid
  URL, a local protocol error) fails at once.
- **Backoff.** The waits are 5 s, 15 s, 45 s, 135 s, 405 s, 1215 s and then 3600 s, each logged as
  `alert.retrying` at WARNING. After **10 attempts**, about 3.5 h, the alert is given up: `failed` in
  the history and `alert.failed` at WARNING.
- **`Retry-After`** (seconds or an HTTP date, at most 1 h) is honoured on 429 and 503. The limit is
  the webhook's, not one alert's, so it moves **every** waiting alert to at least that time, and only
  ever later: one that already waits longer keeps its own time.
- **Shutdown and restart.** Stopping the worker ends a dispatch after its current alert. The rest
  stays queued and is sent after the next start.
- **Delivery history.** The transaction that deletes a finished alert from the outbox writes its
  `alert_deliveries` row (§6.3) under the same `id`. The row holds the event, severity, title (cut to
  256 characters), the monitor's id and a name snapshot (the id becomes `NULL` if the monitor is
  deleted), `status`, `attempts`, the final attempt's `http_status` and an `error_summary`;
  `created_at` is when the alert was raised, so time spent waiting shows. The summary is built from
  the status code and phrase (`HTTP 503 Service Unavailable`) or the error class and a fixed
  description (`ConnectError: network error`), never from exception messages, and is then scrubbed
  of the webhook URL, its path and its query, and cut to 256 characters (I8). Rows older than
  `PULSEOPS_RETENTION_DAYS` are pruned by the daily retention job after the probe runs (§13); alerts
  still waiting never are. The history is read through `GET /api/v1/alerts/deliveries` (§10 row 20),
  `pulseops alert deliveries` and the dashboard's Alerts panel (§10.2).
- **Status.** `GET /api/v1/alerts/status` (§10 row 25) says whether alerts can go out. The worker
  sends them, so it reports with each heartbeat whether **it** has a webhook; the API's own setting
  is reported separately, because it only decides whether a test alert works. Neither value can show
  that the two processes have *different* URLs: give every process the same one.
- **Test alert.** `AlertDeliveryService.send_test()` builds `alert.test` (severity `info`, title
  `PulseOps test alert`, no monitor, incident, report or TLS block) and, because someone waits for the
  answer, sends it at once instead of queueing it: at most 3 attempts on the same transient failures,
  1 s and 2 s apart, without honouring `Retry-After`. It then writes the history row and returns it.
  It tests the webhook as the calling process sees it, not the worker or the outbox. With no webhook configured it raises `ConflictError`
  `webhook_not_configured` (409, CLI exit 4) whose detail says to set
  `PULSEOPS_ALERT_WEBHOOK_URL` and restart; nothing is sent or recorded. A failed test
  delivery is still a `201` with `status: "failed"` (CLI exit 10).
- **Who sends.** The worker and the embedded worker. `pulseops audit watch` queues its alerts in the
  same outbox and dispatches while it runs, so it needs no worker; it may then also send the
  worker's waiting alerts, which is why both need the same URL. On exit it keeps sending what is due
  for up to 5 s, and the rest waits for the worker or the next watch. The API process sends only test
  alerts (row 21); the CLI's `alert test` sends one; `monitor check` and `audit run` send none.
- **A dead worker sends nothing**, not even about itself (§8.7). Point an independent monitor at
  `/readyz` and check that the JSON field `worker` equals `"ok"`, or, where only text can be
  matched, that the body contains `"worker":"ok"` (the response has no spaces). A second PulseOps
  can do this with a `keyword` monitor.
- **Payload.** One JSON object:

  ```json
  {
    "id": "…",
    "source": "pulseops",
    "version": "0.3.0",
    "event": "incident.opened",
    "title": "payments-api is down: status_mismatch",
    "severity": "critical",
    "summary": "payments-api failed 3 consecutive scheduled probe(s). Last error: Unexpected status 503; expected 200.",
    "timestamp": "2026-12-16T10:15:00Z",
    "monitor": {"id": "…", "name": "payments-api", "url": "https://payments.example.com/health"},
    "incident": {"id": "…", "status": "open", "title": "…", "opened_at": "…", "resolved_at": null,
                 "acknowledged_at": null, "reopen_count": 0, "failed_probe_count": 3, "last_error": "…"},
    "audit_report": null,
    "tls": null,
    "content": "[PulseOps] CRITICAL: payments-api is down: status_mismatch\n…\nMonitor: payments-api (https://…)",
    "text": "[PulseOps] CRITICAL: payments-api is down: status_mismatch\n…",
    "allowed_mentions": {"parse": []}
  }
  ```

  - `id` is the delivery's id, the same on every attempt: a receiver can use it to drop a repeat.
  - `timestamp` is when it happened: the probe time, or the report's `completed_at`. All
    timestamps are ISO-8601 UTC with `Z`, as in the API.
  - `monitor` is `null` for a watched file with no monitor and for `alert.test`. For a watched file it is the monitor
    as resolved when the watch started.
  - `audit_report` (for `audit.findings`) holds `id`, `source_name`, `log_format`, `status`,
    `max_severity`, the line counts, the window and `findings` as `rule_id`, `severity`, `title`
    and `detail`. Finding `evidence` (client IPs, paths) and `summary` stay in the report (§15).
  - `tls` (for `tls.expiry`, else `null`, #48) is
    `{"alert_level": "warning", "expires_at": "2027-01-01T12:00:00Z", "days_left": 12}`:
    `days_left` is whole days rounded down (negative once expired); `expires_at` and
    `days_left` are `null` when verification refused the certificate as expired before any date
    was read. The title reads `"<name>: TLS certificate expires in 12 days"` or `"<name>: TLS
    certificate has expired"`, and the summary names the host and the exact expiry.
  - `content` (Discord) and `text` (Slack) carry the same ready-to-read message: severity and
    title, the summary, and the monitor. `content` is capped at 2000 characters; `text` escapes
    `&`, `<` and `>` as Slack requires. `allowed_mentions` stops Discord from turning any text
    into a ping. Any other receiver can ignore these three fields.

### 8.7 Freshness: worker heartbeat and overdue checks (`domain/freshness.py`, `services/worker_heartbeat.py`)

A stored status says what the last check found, not that anyone is still checking. Two rules, both
decided by the server's clock, tell the difference (ADR-16):

| Question | Rule | Result |
|---|---|---|
| Is the worker alive? | no heartbeat row | `never` |
| | `abs(now − last_seen_at) ≤ 60 s` | `ok` |
| | otherwise | `stale` |
| Is a monitor's check late? | `enabled` and `now − updated_at > interval + min(interval, 4 × timeout) + 60 s` | `overdue` |

- **Heartbeat.** The worker's `heartbeat` job writes `last_seen_at`, and whether the worker has an
  alert webhook (§8.6), at startup and then every 15 s,
  so three beats in a row may be lost before the worker is stale. It is an ordinary guarded job
  (§9.3) with `coalesce=True` and `max_instances=1` (§8.4): a failed beat logs
  `worker.job_error` and stops nothing. Every job is its own asyncio task and the probe slots
  (`PULSEOPS_MAX_CONCURRENT_PROBES`) are taken inside the prober, so slow or retrying probes never hold a
  heartbeat back. Stopping writes nothing: the row ages the same way after a stop and a crash.
- **Overdue allowance.** One interval, the longest a probe with retries can take (up to 4
  attempts, never more than the interval, §7.1), and 60 s for the reconcile cycle, the first-run
  delay, jitter and backoff. A 60 s monitor with a 10 s timeout is overdue after 160 s, an hourly
  one after 3 700 s.
- **Measured from `updated_at`**, which every scheduled probe moves, whatever its outcome, and
  which also moves when a monitor is created, edited, resumed or (re)scheduled by the worker. A
  brand-new or resumed monitor and a restarted worker therefore get a full allowance. A **manual**
  probe does not move it. A paused monitor is never overdue.
- **Cold start.** Before the first heartbeat the worker is `never`, which is not healthy: there is
  no grace period for it, because a live worker beats as soon as it starts.
- **Effect.** `/readyz` reports the worker's state but stays 200 (§3). `MonitorRead.overdue`,
  `PublicMonitor.overdue` and `PublicStatusRead.stale` carry the results. The overall public status
  is never `operational` with a stale or missing worker or an overdue check (§10.3), and neither
  page shows a healthy state for one (§10.2, §10.3). Incidents, uptime and alerts are unchanged: a
  dead worker opens no incident and sends no alert (§8.6 says how to be told about it).
- **Clocks.** The API and the worker compare each other's timestamps, so hosts must keep their
  clocks within a minute (NTP). A heartbeat more than 60 s in the future is `stale`, not `ok`.

---

## 9. Error handling

### 9.1 Exception hierarchy (`pulseops.core.errors`)

Every domain error carries a stable machine `code` (snake_case), an HTTP `status`, a CLI
`exit_code` and a human `detail`. Services raise **only** these, never `HTTPException` and never
`typer.Exit`.

| Exception | `code` (default) | HTTP | CLI exit | Raised when |
|---|---|---|---|---|
| `PulseOpsError` (base) | `internal_error` | 500 | 1 | Never raised directly. |
| `ConfigurationError` | `configuration_error` | 500 | 78 | Invalid settings or an unsupported DB URL at startup |
| `AuthenticationError` | `unauthorized` | 401 | n/a | Missing or invalid bearer token |
| `NotFoundError` | `<entity>_not_found` | 404 | 3 | Monitor, incident or report does not exist; `status_page_not_found` when `PULSEOPS_PUBLIC_STATUS_ENABLED=false` (§10.3) |
| `ConflictError` | `monitor_name_taken`, `incident_resolved`, `webhook_not_configured` | 409 | 4 | Uniqueness or state conflict; a test alert with no `PULSEOPS_ALERT_WEBHOOK_URL` |
| `DomainValidationError` | `validation_error` | 422 | 5 | A business-rule violation Pydantic cannot express |
| `RateLimitedError(retry_after)` | `manual_probe_cooldown` | 429 | 6 | Manual probe cooldown |
| `PayloadTooLargeError` | `payload_too_large` | 413 | 5 | Audit upload > `AUDIT_MAX_UPLOAD_BYTES` |
| `AuditRejectedError(report_id)` | `audit_rejected` | 422 | 7 | Reject ratio > `AUDIT_MAX_REJECT_RATIO` (report persisted as `failed`) |
| `DatabaseUnavailableError` | `database_unavailable` | 503 | 8 | `OperationalError` or `InterfaceError` from the driver |

Extra CLI exit codes: `0` success, `2` usage error (Typer), `10` completed but the outcome was
not a success (for scripting): `monitor check` whose probe outcome was not `success`, or
`alert test` whose delivery `failed`, `130` interrupted.

### 9.2 API error envelope (RFC 9457, `application/problem+json`)

```json
{
  "type": "https://pulseops.dev/problems/monitor_name_taken",
  "title": "Conflict",
  "status": 409,
  "detail": "A monitor named 'payments-api' already exists.",
  "instance": "/api/v1/monitors",
  "code": "monitor_name_taken",
  "request_id": "01JF3Z8Q4M6T2C9V7K5R1N0B8D"
}
```

- `RequestValidationError` (422) adds `"errors": [{"loc": [...], "msg": "...", "type": "..."}]`.
- `429` sets a `Retry-After` header. `401` sets `WWW-Authenticate: Bearer`. `AuditRejectedError`
  adds `"report_id"`.
- Validation `errors` carry only `loc`, `msg` and `type`. The submitted input is never echoed (a
  rejected URL may hold credentials).
- An unhandled exception returns a generic 500 with `code="internal_error"` and the
  `request_id`. The traceback is logged and **never** returned.
- Every response carries `X-Request-ID`, echoed from the request or generated. A supplied id is
  echoed only if it matches `[A-Za-z0-9._:-]{1,128}`; anything else is replaced by a new one, so
  it cannot inject text into headers or logs.

### 9.3 Layer rules

| Layer | Rule |
|---|---|
| Repositories | No exception translation, except `IntegrityError` on a **named** constraint → `ConflictError` (match on the constraint name, never on message text). PostgreSQL reports the name; SQLite reports only the `table.column` list of a UNIQUE violation, which `repositories/integrity.py` maps back to the named constraint in the model metadata. |
| Services | Raise domain errors. Wrap driver `OperationalError` / `InterfaceError` in `DatabaseUnavailableError`. Never catch bare `Exception`. |
| Probes | Return a `ProbeResult` for every failure mode in §7.2. Only `CancelledError` propagates. `TlsInspector.inspect` (§7.3) returns `None` for every failure, logging `tls.inspection_failed`; its final `except Exception` fallback logs with traceback, like the prober's. |
| Worker jobs | Each job body sits in `try/except Exception`: log `worker.job_error` with traceback and `monitor_id`, then return. The scheduler must never die from a job. A failure to persist a probe result is logged and dropped (no retry, no buffering). Log-watch jobs log a failed batch themselves (§12.5), so it never reaches the guard. |
| API | Handlers map `PulseOpsError` → problem+json. Routers contain no `try/except`. |
| CLI | `cli/runtime.py` catches `PulseOpsError` → a red one-line `rich` message on stderr and its `exit_code`. Tracebacks only with `--verbose`. |
| Readiness | `/readyz` returns 503 with `code=database_unavailable` or `code=migrations_pending`. It never raises. |

---

## 10. HTTP API contract

Base path `/api/v1`. JSON only (except the multipart upload). UUIDs in paths. All timestamps
are ISO-8601 with `Z`. When `PULSEOPS_API_TOKEN` is set, every `/api/v1/*` route requires
`Authorization: Bearer <token>`, compared with `secrets.compare_digest`, **except**
`/api/v1/public/*` (row 23), the anonymous status data (§10.3, ADR-14). Health routes, the
dashboard page (row 19, §10.2) and the status page (row 22, §10.3) are always open; the two
status routes can be switched off with `PULSEOPS_PUBLIC_STATUS_ENABLED=false` (§13).

**Pagination**: list endpoints take `limit` (1–200, default 50) and `offset` (≥ 0, default 0) and
return `{"items": [...], "total": int, "limit": int, "offset": int}`. Ordering is fixed per
endpoint (newest first unless stated).

**Time filters** (row 11): `since` and `until` bound `started_at` as the half-open range
`[since, until)` and must carry a timezone (`Z` or an offset). A naive timestamp, or `since`
later than `until`, is a 422 `validation_error`.

| # | Method | Path | Purpose | Request | Success | Errors |
|---|---|---|---|---|---|---|
| 1 | GET | `/healthz` | Liveness | n/a | `200 {"status":"ok"}` | n/a |
| 2 | GET | `/readyz` | DB reachable and migrations at head | n/a | `200 {"status":"ready","revision":"…","worker":"ok\|stale\|never","worker_last_seen_at":"…"\|null,"generated_at":"…"}`; a stale or missing worker is still 200 (§8.7) | 503 |
| 3 | GET | `/api/v1/monitors` | List monitors (by `name`) | `enabled?`, `status?`, `limit`, `offset` | `200 Page[MonitorRead]` | 401, 422 |
| 4 | POST | `/api/v1/monitors` | Create a monitor | `MonitorCreate` | `201 MonitorRead` + `Location` | 401, 409 `monitor_name_taken`, 422 |
| 5 | GET | `/api/v1/monitors/{monitor_id}` | Get one | n/a | `200 MonitorRead` | 401, 404 |
| 6 | PATCH | `/api/v1/monitors/{monitor_id}` | Partial config update (≥ 1 field) | `MonitorUpdate` | `200 MonitorRead` | 401, 404, 409, 422 |
| 7 | DELETE | `/api/v1/monitors/{monitor_id}` | Delete (cascades runs and incidents) | n/a | `204` | 401, 404 |
| 8 | POST | `/api/v1/monitors/{monitor_id}/pause` | `enabled=false` (idempotent) | n/a | `200 MonitorRead` | 401, 404 |
| 9 | POST | `/api/v1/monitors/{monitor_id}/resume` | `enabled=true` (idempotent) | n/a | `200 MonitorRead` | 401, 404 |
| 10 | POST | `/api/v1/monitors/{monitor_id}/probe` | Manual probe now (also allowed while paused) | n/a | `201 ProbeRunRead` | 401, 404, 429 |
| 11 | GET | `/api/v1/monitors/{monitor_id}/probe-runs` | Probe history (by `started_at` desc) | `since?`, `until?`, `outcome?`, `trigger?`, `limit`, `offset` | `200 Page[ProbeRunRead]` | 401, 404, 422 |
| 12 | GET | `/api/v1/monitors/{monitor_id}/uptime` | Telemetry summary | `window=1h\|24h\|7d\|30d` (default `24h`) | `200 UptimeRead` | 401, 404, 422 |
| 13 | GET | `/api/v1/incidents` | List incidents (open first, then `opened_at` desc) | `status?`, `monitor_id?`, `limit`, `offset` | `200 Page[IncidentRead]` | 401, 422 |
| 14 | GET | `/api/v1/incidents/{incident_id}` | Get one | n/a | `200 IncidentRead` | 401, 404 |
| 15 | POST | `/api/v1/incidents/{incident_id}/acknowledge` | Set `acknowledged_at` (idempotent while open) | n/a | `200 IncidentRead` | 401, 404, 409 `incident_resolved` |
| 16 | POST | `/api/v1/audit-reports` | Upload a log file and run the audit synchronously | multipart: `file`, `log_format`, `monitor_id?` | `201 AuditReportRead` + `Location` | 401, 404 (monitor), 413, 422 (`audit_rejected` or validation) |
| 17 | GET | `/api/v1/audit-reports` | List reports, without `findings`/`summary` (by `created_at` desc) | `monitor_id?`, `min_severity?`, `status?` (`running` \| `completed` \| `failed`), `limit`, `offset`; filters combine with AND | `200 Page[AuditReportSummary]` | 401, 422 |
| 18 | GET | `/api/v1/audit-reports/{report_id}` | Full report | n/a | `200 AuditReportRead` | 401, 404 |
| 19 | GET | `/dashboard` | Web dashboard page (static HTML, no data; §10.2) | n/a | `200 text/html` | n/a |
| 20 | GET | `/api/v1/alerts/deliveries` | Webhook delivery history (by `created_at` desc; §8.6) | `status?=delivered\|failed`, `limit`, `offset` | `200 Page[AlertDeliveryRead]` | 401, 422 |
| 21 | POST | `/api/v1/alerts/test` | Send an `alert.test` from the API at once (≤ 3 attempts, never queued), record and return it | n/a | `201 AlertDeliveryRead` (`status` may be `failed`) | 401, 409 `webhook_not_configured`, 503 |
| 22 | GET | `/status` | Public status page (static HTML, no data; §10.3) | n/a | `200 text/html` | 404 `status_page_not_found` |
| 23 | GET | `/api/v1/public/status` | Anonymous, sanitized status snapshot (**no bearer token**; §10.3) | n/a | `200 PublicStatusRead`, `Cache-Control: max-age=15` | 404 `status_page_not_found`, 503 |
| 24 | GET | `/api/v1/overview` | Every monitor (by name) with its uptime, latency and latest 30 checks (§8.5) | `window=1h\|24h\|7d\|30d` (default `24h`), `limit`, `offset` | `200 OverviewRead` | 401, 422, 503 |
| 25 | GET | `/api/v1/alerts/status` | Whether alerts can go out, and what is waiting (§8.6) | n/a | `200 AlertingStatusRead` | 401, 503 |

`OverviewRead` is a `Page` plus `window`, `start` and `end`. Each item holds `monitor`
(`MonitorRead`), `uptime` (`total_probes`, `successful_probes`, `uptime_pct`, `latency_ms`, as in
row 12) and `recent_runs`: the latest 30 runs of any trigger, newest first, whatever the window, with
`id`, `trigger`, `outcome`, `started_at`, `duration_ms`, `status_code` and `error_type`. A run's
`error_message` and `attempts` are only in row 11, incidents and downtime only in row 12. Rows 3, 11
and 12 are unchanged.

`AlertingStatusRead` holds `worker` (`ok | stale | never`, §8.7), `worker_webhook_configured` (`true`,
`false`, or `null` when no worker of this version has reported), `api_webhook_configured`, `pending`,
`oldest_pending_at` and `last_error` (of the oldest waiting alert that has failed; both `null` when
there is none). It never holds the webhook URL.

`GET /favicon.svg` serves the PulseOps mark (`image/svg+xml`, `Cache-Control: public,
max-age=86400`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`)
for both pages. It is an asset, not part of the contract: it stays out of the OpenAPI document
(`include_in_schema=False`) and out of this table.

### 10.1 Schema constraints (`schemas/monitors.py`)

| Field | Type | Constraint | Default |
|---|---|---|---|
| `name` | `str` | `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$` (slug, ≤ 64) | required |
| `url` | `str` | `http`/`https` only, no userinfo, ≤ 2048 chars | required |
| `method` | `HttpMethod` | `GET` or `HEAD`. `keyword` requires `GET`. | `GET` |
| `expected_status_codes` | `list[int]` | 1–20 unique values, each 100–599 | `[200]` |
| `keyword` | `str \| None` | 1–256 chars | `None` |
| `interval_seconds` | `int` | 10–86400 | `60` |
| `timeout_seconds` | `float` | `> 0`, `≤ 60`, `< interval_seconds` | `10.0` |
| `follow_redirects` / `verify_tls` | `bool` | n/a | `True` / `True` |
| `failure_threshold` / `recovery_threshold` | `int` | 1–10 | `3` / `2` |
| `reopen_cooldown_seconds` | `int` | 0–86400 | `300` |
| `enabled` | `bool` | n/a | `True` |

All request models use `ConfigDict(extra="forbid")`. All response models use
`ConfigDict(from_attributes=True)`. `MonitorUpdate` has every field optional, re-validates
cross-field rules against the merged state in the service, and returns 422 when empty.
`MonitorRead` adds `id`, `status`, `consecutive_failures`, `consecutive_successes`,
`last_probe_at`, `last_status_change_at`, `tls_expires_at` (ISO-8601 `Z` or `null`),
`tls_alert_level` (`none | warning | critical | expired`, §7.3), `created_at` and
`updated_at`, and the computed `overdue` (§8.7). The TLS fields and `overdue` are read-only:
`MonitorCreate` and `MonitorUpdate` reject them (422).

`UptimeRead`: `{monitor_id, window, start, end, total_probes, successful_probes, uptime_pct,
latency_ms: {p50, p95, p99} | null, incident_count, downtime_seconds}`.

### 10.2 Web dashboard (`GET /dashboard`, v0.2, v0.3)

`api/routers/dashboard.py` serves `api/static/dashboard.html`, one self-contained page with
inline CSS and vanilla JavaScript. There is no build step, no third-party asset and no new
dependency. The template is read once at import and shipped in the wheel.

- **Auth stance.** The route is open, like `/healthz`, `/readyz` and `/docs`. The page is a
  static shell: it renders no data server-side, holds no token and sets no cookie. Its script
  calls `/readyz` and the `/api/v1` routes with `fetch` (paths relative to the page, so it also
  works behind a path prefix) and sends `Authorization: Bearer <token>` on `/api/v1/*` calls.
  The operator types the token into the token bar; **Connect** keeps it in `sessionStorage`
  (this tab only, gone when the tab closes), or in `localStorage` when **Remember token on this
  device** is ticked (off by default; the token then survives reloads, new tabs and browser
  restarts in that browser profile). Ticking or clearing the box moves a saved token between the
  two stores at once. Apart from that opt-in token, `localStorage` holds only the display
  theme (`pulseops.theme`: `dark` or `light`), written when the operator presses the header
  theme toggle (#46). **Disconnect** removes the token from both stores, clears the box and
  resets every panel: rows, KPI values and captions, panel tones, counts and monitor names (the
  upload form's monitor list included). **Connect** and **Disconnect** each end the running
  session: its reads are aborted, any answer that still arrives is dropped, and a change already
  sent finishes without refreshing the panels.
  A `401` asks for the token. `/api/v1/*` auth is unchanged: the dashboard can do exactly what
  its token can do through the API.
- **Response headers.** `Content-Type: text/html; charset=utf-8`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
  and `Content-Security-Policy: default-src 'none'; script-src 'nonce-N'; style-src 'nonce-N';
  connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'`, where `N` is a fresh 128-bit nonce per response that tags the page's
  one `<script>` and one `<style>`. The page's one `<link>` is
  `<link rel="icon" type="image/svg+xml" href="favicon.svg">` (relative, like the API calls),
  which `img-src 'self'` allows (#52). `/status` sends exactly the same headers (§10.3).
- **XSS.** Every API value reaches the DOM through `textContent`, `createElement` or
  `setAttribute`. The script never uses `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
  `document.write`, `eval` or `new Function`, the markup has no inline event handlers or `style`
  attributes, and a monitor URL becomes a link only when it parses as `http:` or `https:`.
  Charts are inline SVG built with `createElementNS` plus CSS (no library, no `<canvas>`, no
  `url(...)` reference). Geometry computed from data (the latency chart's
  `clip-path: polygon(...)`, tooltip position) is written through the CSSOM
  (`style.setProperty`, `style.clipPath`), which a nonce-only `style-src` allows; never as a
  `style` attribute string.
- **Look and motion** (#44, #46). A precision console: flat zinc surfaces, 1 px hairline borders,
  3–6 px radii (no pill shapes, glows or gradient blobs), uppercase monospace labels and section
  headers (`MONITORS · 1 TOTAL · 24H`, `INCIDENTS · 0 OPEN`, `ALERTS · 25 RECENT`), and tabular
  monospace metrics. Primary actions and switches are monochrome (`#f8fafc` with `#09090b` text in
  dark, `#09090b` with `#ffffff` text in light); emerald, amber and crimson mark telemetry state
  only, through static 6 px square indicators. Every colour token is a CSS `light-dark()` pair. In
  light the canvas (`--bg`) is a grey that sets the white panels (`--panel`) apart; in dark the
  two are close and the panel's hairline does that. Text tokens (`--ink`, `--ink-2`, `--ink-3` and
  the four tones) keep at least 4.5:1 and control borders (`--control`) at least 3:1 on every
  surface, as do the `AUD001`–`AUD007` badges on their own tint; a test computes these ratios from
  the shipped tokens. `--line` and `--line-strong` are hairlines for structure, never the only
  edge of a control. The KPI dividers are the strip's background seen through 1 px gaps. The page
  follows `prefers-color-scheme` until the header **Dark / Light** toggle pins a theme on
  `<html data-theme>` (kept in `localStorage`, above). Transitions use `cubic-bezier(0.16, 1, 0.3, 1)`;
  tables and cards show shimmer skeletons until the first load, the Refresh icon spins while a
  fetch is in flight, and notices are bottom-right toasts that dismiss themselves (the 401 prompt
  stays until the next successful load). An empty table shows one full-width line of text under
  its header. `prefers-reduced-motion: reduce` stops every animation. Focus is a 2 px outline,
  which forced-colors mode keeps; there the state marks fall back to system colours.
- **Page basics.** A skip link to `#main` comes first, `theme-color` follows the theme in use,
  every column header has `scope="col"`, and dialogs contain their own scrolling.
- **Units.** One convention here and on `/status`: `99.27%`, `68d`, `2h 5m`, `1m ago`, `1,093 ms`,
  the inner spaces non-breaking and the figures tabular; nouns agree with their number
  (`1 check`, `3 checks`), and an empty value is always an em dash (`—`).
- **Header and type** (#52). The tab title is `PulseOps`. The header shows the pulse mark and a
  19 px, weight 700, `-0.02em` `PulseOps` wordmark, with no version subtitle, then the token
  bar, a **Status page** link (`href="status"`, new tab, `rel="noopener noreferrer"`) and the
  theme toggle, every control 28 px high. Type has six sizes: labels 11 px, data 12 px, body
  13 px, titles 15 px, KPI words 18 px (`READY`, `CRITICAL`) and KPI figures 26 px (`--fs-*`);
  space follows 4 px steps (`--sp-*`). Panel
  headings are 12 px / 700, KPI labels, table headers, window tabs and the toolbar label 600 in
  the secondary ink (`--ink-2`), filter pills 600 and monitor names 13 px / 600, in both themes.
- **Responsive** (#52). Desktop (≥ 1280 px) shows seven KPI cells in one row and full tables, with
  no sideways scrolling in Monitors. KPI words never wrap: from 1101 to 1279 px, where the seven
  cells are narrow, they step down to 15 px. From 769 to 1279 px **Pause / Resume** and **Edit**
  move into the row menu and the monitor column stays in view while a table scrolls; a table wider than its
  panel says `Scroll sideways for more columns` and shades the edge that hides some. The Checks
  drawer is always as wide as the visible panel, so its chart is never cut off. Long names and
  URLs end in an ellipsis, with the full value in the tooltip and on keyboard focus.
  At `≤ 1100 px` the KPI strip has 4 columns with **System readiness** spanning two (two
  even rows) and the header and toolbar wrap. At `≤ 768 px` the header stops being sticky, and
  the Monitors, Incidents, Alerts and Live audit reports tables (each in a
  `<div class="table-wrap stack">`) become stacked rows: the header row is visually hidden and
  each cell sits under its column label, which the script copies from the `<th>` text into
  `data-label` after every render (`labelCells`) and CSS shows with `content: attr(data-label)`.
  The monitor name heads each row, actions wrap as 32 px buttons, and drawers stay full width
  (the Checks drawer's own runs table scrolls sideways inside its card). At `≤ 560 px` the KPI
  strip has 2 columns. No width from 375 px up scrolls the page sideways.
- **Row menu and confirmation.** **Delete** is never beside the everyday actions: it sits in each
  row's **⋯** menu (`role="menu"`; arrow keys, Home, End and Esc). It asks first in the page's own
  `alertdialog`, which names the monitor and says that its checks and incidents go with it.
  **Cancel** has the focus; Esc and the backdrop also mean no.
- **Edit** (#54). Each monitor row, and each stacked card on phones, has an **Edit** action
  between **Pause / Resume** and **Checks** (in the row menu from 769 to 1279 px): a plain
  monochrome button like **Check now**. It
  opens the **Add monitor** modal in edit mode (`data-mode="edit"`): the title reads **Edit
  monitor**, the presets are hidden, the submit button reads **Save changes**, and the form is
  pre-filled from the row's `MonitorRead`: name, URL, method, interval, timeout, expected codes
  (`200, 204`), keyword and a **Verify TLS certificate** switch (`verify_tls`, also on the add
  form, checked by default). A closed **Redirects and incident rules** section, on both forms,
  holds `follow_redirects`, `failure_threshold`, `recovery_threshold` and
  `reopen_cooldown_seconds`. The timeout takes any fraction the API stores (`2.25`). Each problem,
  found by the form or by the API, shows under its field and is tied to it by `aria-describedby`;
  focus moves to the first. Esc, the backdrop and **✕** ask before they discard edits; **Cancel**
  closes at once. Saving compares each field with the values the modal opened with
  and sends only the changed ones to the unchanged row 6, `PATCH /api/v1/monitors/{monitor_id}`
  (`MonitorUpdate`): a cleared keyword is sent as `null`, so a field edited elsewhere in the
  meantime is never overwritten, and an unchanged form closes with a `No changes to <name>.`
  toast and no request. A `422` (schema or the merged cross-field rules), `409
  monitor_name_taken` or `404` keeps the modal open with the problem's text; a `401` asks for
  the token. Success closes the modal, toasts `Monitor <name> updated; changes apply from its
  next check.` and refreshes. Closing an edit always resets the form, so the next **Add
  monitor** starts empty, and focus returns to that row's **Edit** button. The monitor keeps
  its id, probe runs, incidents and alert deliveries; the worker applies a new interval on its
  next reconcile (§8.4). Renaming a monitor named in `PULSEOPS_WATCH_PATHS` makes the next
  worker start fail with `monitor_not_found` until the setting is updated, as with
  `monitor update --rename`. The desktop table still fits without sideways scrolling from
  1280 px up.
- **Contract.** Every call site passes its method and path template as literals
  (`api("POST", "api/v1/monitors/{monitor_id}/probe", ...)`), and a test checks each pair against
  the generated OpenAPI.

| Panel | Data (rows of §10) | Actions |
|---|---|---|
| Header | n/a | Connect / Disconnect, **Remember token on this device**. Once a token is saved the bar collapses to a status tag whose menu holds the Remember switch and Disconnect; it expands again on a `401` or after Disconnect. The tag reads **Connected** only after a load succeeded (`Token saved · checking…` before that), `API error · HTTP <status>` when the API answered with an error, `Unexpected response` when the answer was not the API's, and `Unreachable` only when there was no HTTP answer. An API without a token reads `Connected · no token needed` and has no menu. **Status page** link (§10.3, #52). **Dark / Light** theme toggle |
| Toolbar | n/a | **Time window** `1h` / `24h` / `7d` / `30d` (default `24h`, kept per tab in `sessionStorage`), **Auto 10s** switch, **Refresh** (its icon spins while a fetch is in flight) |
| Summary cards | readiness (2); monitors, up, down and paused (3); open incidents (13, `status=open`); latest audit severity (17). Captions stay short enough to never clip mid-word at 1366 px (`worker active`, `last check ok`, `monitor failing`, `not scheduled`; **Last audit** shows the report's age, `5m ago`), and are empty until data loads; the full explanation, the Alembic revision (on **System readiness**), and the audit's source and exact time, sit in tooltips (#50) | n/a |
| Monitors | all pages of row 24, which carry each monitor, its uptime % and p50/p95/p99 latency over the chosen window (`window=1h\|24h\|7d\|30d`) and its latest runs; a compact **TLS** column (#48) from `tls_expires_at` / `tls_alert_level`; `last_probe_at`; a **heartbeat bar** per monitor (its `recent_runs`: the latest 30 runs of any trigger, oldest left, a short green bar for success and a tall red bar broken in two for every failed outcome, timeouts included; one `role="slider"` per row, so the arrow keys give the same time, HTTP status and latency as hovering; `No checks yet` when there are none); p95 leads p50 and p99, and a p95 or p99 of 1,000 ms or more is amber; **Checks** drawer on demand, headed by the exact TLS expiry (`TLS CERTIFICATE · EXPIRES 2027-02-22 23:53:08 UTC · 64 DAYS LEFT`, or why there is none), then from its own page of full runs (11, `limit=30`, read only while the drawer is open): a response-time chart of `duration_ms` over those 30 runs with p50/p95/p99 pills and hover / arrow-key inspection, above the ten newest runs. When a few checks (a 10 s timeout) run far above the rest, the axis follows the rest and those checks sit in an off-scale band, marked by triangles, counted in the legend and labelled with the slowest real value | **Check now** (10, `Retry-After` shown on 429), **Pause / Resume** (8, 9), **Edit** (6, #54: the monitor modal pre-filled, only changed fields sent; errors shown in the modal), **Checks** (expand / collapse the drawer), **Delete** (7, in the row menu, only after the confirmation dialog naming the monitor; runs and incidents cascade), **Add monitor** (4, in a modal with **Healthz**, **Web Page** and **REST API** presets that only fill the form; problem+json errors shown in the modal) |
| Incidents | the 25 newest by the row 13 order (open first), each with its **Duration** (so far, by the server's clock, while open). When more are stored a line says `Showing 25 of 31 incidents.` and counts any open one left out | **Acknowledge** (15) on open, unacknowledged incidents |
| Alerts (#50) | the 25 newest webhook deliveries (20) as `TIME`, `EVENT`, `MONITOR`, `STATUS`, `ATTEMPTS`, `HTTP`, `DETAIL` (title, plus the error summary when it failed), headed `ALERTS · <N> RECENT`. A line above them (25) says what keeps alerts from going out, first match: `Alerts are not being sent · worker not running` (or `no worker has reported yet`), `Webhook state unknown · update and restart the worker`, `No webhook configured on the worker` (adding `only the API has one: Test alert works, but real alerts are not sent` when so), then `2 alerts waiting · oldest 4m ago · HTTP 503 Service Unavailable`, then that only the worker has a webhook. The first three add the waiting alerts when there are any. Empty reads `Webhook configured · no recent deliveries` when nothing is wrong, else `No recent deliveries`. The panel is green only while alerts can go out | **Test alert** (21): sent by the API, not the worker; disabled with a `Sending…` label until the delivery, retries included, ends; the outcome is a toast (delivered with its HTTP status and attempts, failed with its summary, or how to configure `PULSEOPS_ALERT_WEBHOOK_URL` on `webhook_not_configured`), then the panels refresh |
| Live audit reports | the 20 newest reports (17), from uploads and live-watcher batches alike, headed `LIVE AUDIT REPORTS · <N> TOTAL`, or `· 20 NEWEST OF <N>` with a coverage line when there are more (below); findings on demand (18), grouped critical → warning → info, each with a colour-coded rule badge (`AUD001`–`AUD007`) | Severity filter pills **All / Critical / Warning / Info**; upload form with a drag-and-drop zone (16: `file`, `log_format`, optional `monitor_id`) |

Derived values, computed in the browser only:

- **Up / Down** count enabled monitors whose `status` is `up` / `down`. **Paused** counts
  `enabled=false` monitors whatever their last status.
- The **Down** caption matches its number: `monitor failing`, `monitors failing`, `none failing`,
  or `none known` while some monitor is not current. Only the **Incidents** card counts incidents.
- Incidents have no stored severity. The badge is **critical** for an open, unacknowledged
  incident and **warning** for an open, acknowledged one; a resolved incident shows `—`.
- **Incidents** is captioned `<n> acked` while some are open, `<n> acked in list` when not every
  open incident is among the 25 loaded (acknowledgements are known only for those), and
  `<n> recorded` with none open.
- The **Up** caption reads `last check ok` only when the latest check of every up monitor
  succeeded. A monitor stays `up` while its failures are below the threshold (§8.3), so the caption
  is `<n> checks failed` when an up monitor has a failing streak or its newest run (any trigger)
  failed, `last check n/a` when a latest check is not known, and `none up` when no monitor is up.
  The **UP** badge of a monitor in a failing streak says in its tooltip how far it is from an
  incident.
- **Uptime** shows two decimals and reads `100.00%` only when every probe in the window
  succeeded, by the probe counts of row 12; anything less shows at most `99.99%`.
- **Latest audit severity** is the `max_severity` of the newest report when it has a result. A
  `failed` report shows `FAILED` (crimson), an unfinished one `RUNNING`, and a completed one without
  a single parsed line and without findings `NO DATA`. Those three show `UNKNOWN` in the severity
  column and never claim that the rules passed; a completed report with rejected lines says how
  many lines could not be checked.
- The **severity filter** keeps the listed reports whose `max_severity` equals the pill (no extra
  request); an expanded report then shows only that severity's findings. It covers only the 20
  listed reports. When more are stored, a coverage line above the table says so and gives the
  number of older critical, warning and failed reports, from the `total` of three row 17 requests
  (`min_severity=critical`, `min_severity=warning` and `status=failed`, each `limit=1`). Row 17
  counts in SQL and never reads the `summary` and `findings` payloads. With a pill other than
  **All** the line also counts the listed reports that have no result and so match no severity.
- The **TLS** cell shows whole days left, rounded down (`64d`), counted from the browser's
  clock with the §7.3 thresholds: a 6 px amber square from 14 days down, crimson from 7 days
  down, and `exp` (crimson) once expired or when the level is `expired`. `—` for an `http`
  target or an unknown certificate. Its tooltip and the drawer header give the exact UTC expiry.
- The drawer's **p50/p95/p99 pills** use the §8.5 nearest-rank rule over the *successful* runs
  among the 30 charted (any trigger), so they can differ from the table's window percentiles,
  which count scheduled runs only.

**Auto-refresh** reloads every panel every 10 s. It is on by default, the choice is kept per tab,
and a hidden tab skips its ticks. A refresh requested while one is running is queued, never
dropped, so an action's result always shows. One refresh costs five requests (eight when more
than 20 audit reports are stored), one overview request per 200 monitors (four SQL statements each,
§8.5) and one probe-runs request (`limit=30`) per **open** Checks drawer. Every overview page of a
refresh asks for the window that was selected when it began, and a load whose session has ended
(**Disconnect**, a new token) stops before its next page. Changing the time window triggers an immediate refresh. Until it lands the table keeps the
old window's figures, still readable in the secondary ink, under a moving line; the headings keep
naming that window and the panel reads `24h · loading 7d…` (`aria-busy`).

A refresh patches the Monitors, Incidents and Live audit reports rows in place, matched by
`data-key` (`patchRows`), so keyboard focus, an open **Evidence** block and a busy row action
survive it; a busy action ignores further presses until its request ends. When the focused control
is gone (monitor deleted, incident acknowledged) focus moves to that panel's heading. The
response-time chart is a `role="slider"` over its checks, whose `aria-valuetext` gives each check's
time, outcome, HTTP status and latency. Its points are spaced in proportion to `started_at`, so a
pause shows as a gap; the pointer inspects the nearest check, and the two axis labels include the
date when the checks span more than one local day.

A failed refresh keeps the last good data and never looks current: KPI values and figures drop to
the secondary ink, badges lose their fill, successes in the heartbeats lose their green, and the
update line turns crimson and reads `Update failed · data from <time>`, its square is green only beside loaded, current data
with **Auto 10s** on (grey beside `Not loaded yet`), and a time window that could not be loaded falls
back to the one on screen. Before a first successful load the tables read `Could not load data ·
press Refresh`; only a `401` or **Disconnect** asks for a token there. **System readiness** reads
`Not ready` only when `/readyz` answered so, and `Unknown · API unreachable` without an answer.

**Freshness** (§8.7). The page never decides that something is late: it reads `worker` from
`/readyz` and `overdue` from each `MonitorRead`, and counts ages from `generated_at`, so a skewed
browser clock is harmless. Amber means "not being checked", red means "failed":

| State | Readiness card | Rows | Update line |
|---|---|---|---|
| Worker `ok` | `Ready` · `worker active`, green | as stored | `Updated <time>`, green with **Auto 10s** on |
| Worker `stale` | `Worker stale` · `seen 4m ago`, amber | up rows become `STALE` | `Checks stopped · worker last seen …`, amber |
| Worker `never` | `No worker` · `never seen`, amber | up rows become `STALE` | `Checks not running · no worker seen`, amber |
| `/readyz` failed | `Unknown` or `Not ready`, red | up rows become `STALE` | `Loaded <time> · worker state unknown`, amber |
| Monitor `overdue` | unchanged | an up row becomes `STALE`; **Last check** turns amber and adds `overdue` | unchanged |

`DOWN` and `UNKNOWN` rows keep their badge. In heartbeat bars of rows that are not current
(and of paused monitors) successes turn grey; failures stay red.
`STALE` monitors leave the **Up** count, whose caption then says where they went (`2 more stale`,
or `3 stale` with none up); **Monitors** reads `N enabled · M unknown`, and its tooltip lists up,
stale, down and unknown, which always add up to the enabled count. The Monitors panel is green only
when every enabled monitor is current, at least one is up and none is down.

### 10.3 Public status page (`GET /status`, `GET /api/v1/public/status`, v0.3)

A read-only page for people who must see service health but must not hold the API token
(ADR-14). `api/routers/status_page.py` serves `api/static/status.html` under the same rules as the
dashboard (§10.2): one self-contained page, inline CSS and vanilla JavaScript, no build step, no
third-party asset, read once at import.

- **Data boundary.** `GET /api/v1/public/status` returns `PublicStatusRead`, built by
  `PublicStatusService.snapshot()`, which reads only monitor ids, names, states and schedules,
  scheduled run times and outcomes, open-incident times and the worker's heartbeat. The schedules
  and the heartbeat leave it only as two booleans, `overdue` and `stale`. Nothing else can reach it:

  | Field | Content |
  |---|---|
  | `status` | `operational` \| `degraded` \| `major_outage` \| `unknown` (`SystemStatus`, `domain/public_status.py`), first match wins: `major_outage` when at least one listed monitor is `down` and none is `up`; `degraded` when some are `down` and at least one is `up`; `unknown` when `stale` is true, any listed monitor is `overdue`, or none is `up` (no monitor at all included); else `operational`. `unknown` monitors count neither way. |
  | `stale` | `true` when the worker's state is not `ok` (§8.7): every state below is only the last known one |
  | `generated_at` | the server's `clock.now()` |
  | `monitors[]` | every **enabled** monitor, by `name`: `name`, `status` (`up` \| `down` \| `unknown`), `overdue` (§8.7), `uptime_24h` and `uptime_7d` (§8.5 rules: scheduled runs only, half-open windows ending now, 3 dp, at most `99.999` after a failure, `null` without runs) and `checks`: the latest 30 **scheduled** runs, **oldest first**, each `{status: up \| down, checked_at}` (`up` only for `success`) |
  | `incidents[]` | the open incidents of enabled monitors, newest first: `monitor_name`, `status` (`open`), `opened_at`, and `title` built as `"<monitor name> is down"` (the stored title names the error, §8.3) |

  Never included: monitor ids, URLs, methods, keywords, expected codes or any other
  configuration; HTTP status codes, latencies, attempts, error types or messages; TLS state;
  incident ids, `last_error`, acknowledgements, counts or resolved incidents; audit reports;
  alert deliveries; settings, the webhook URL or the token. **Paused monitors and their
  incidents are left out entirely**, the usual status-page behaviour for a service that is not
  being watched, so an internal monitor can be hidden by pausing it. Monitor **names are
  public** on this page.
- **Cost.** At most six SQL statements per request for up to 500 enabled monitors: the
  worker's heartbeat, the enabled monitors (id, name, status and schedule only), one grouped count per window, one `UNION ALL` of
  per-monitor `LIMIT 30` queries on the `(monitor_id, started_at)` index, and the open
  incidents. SQLite allows 500 terms in one compound `SELECT`, so every further 500 monitors add
  one more `UNION ALL` statement. With no enabled monitor only the first two run. Responses carry
  `Cache-Control: max-age=15` (no `public`, so a shared cache never reuses it for a request with
  credentials).
- **Auth and switch.** Both routes are unauthenticated even with `PULSEOPS_API_TOKEN` set:
  `/api/v1/public/*` is mounted without `require_token` and is the only such part of `/api/v1`.
  A stray `Authorization` header is ignored. `PULSEOPS_PUBLIC_STATUS_ENABLED=false` (§13) turns
  both into `404 status_page_not_found` (problem+json); `/dashboard` is unaffected.
- **Page.** Title `PulseOps · Status`, the favicon, the dashboard's header mark and bold wordmark
  with a `STATUS` tag, the **Dark / Light** toggle (`pulseops.theme`, shared with the
  dashboard), an overall banner (`All systems operational`, `Degraded service`, `Major outage`,
  one of the `unknown` titles below, or `Status unavailable` without a current answer, when both
  tables read `Unknown · the status could not be loaded`), four KPI cells (services,
  operational, down, open incidents; the **Down** caption matches its number, `service failing` or
  `services failing`; the **Operational** caption follows the §10.2 **Up** rule over
  the listed scheduled checks, and the banner line counts up services whose latest check failed), a **Services** table (status, name, 30-tick heartbeat,
  uptime 24 h and 7 d, `100.00%` only for exactly 100) and an **Incidents** table (status, service, title, opened, duration
  counted from `generated_at`, so a skewed visitor clock is harmless). The heartbeat has the
  dashboard's shapes and arrow keys, telling each check's time and state. Same design system, units and
  page basics as §10.2 (each page carries its own copy of the tokens, kept equal by a test) and the same `≤ 1100 px` / `≤ 768 px` / `≤ 560 px` responsive rules (2-column KPI and
  stacked tables on phones).
- **Unknown status** (§8.7). The banner says why, first match wins: `No services monitored`;
  `Status unknown: checks have stopped` (`stale`, with earlier checks; amber); `Some checks are
  delayed` (an `overdue` monitor; amber); `Waiting for new checks` (earlier checks but no up
  monitor, such as just after a worker restart); `Waiting for the first checks`. A known outage
  keeps its title and its line adds `checks have stopped`. An up service that is not current reads
  `NO RECENT DATA`, leaves the **Operational** count (`2 no recent data`, or `1 more: no recent data` beside a non-zero count) and has a grey
  heartbeat; **Services** reads `N awaiting a check` when some are `unknown`,
  else `not being checked` with `stale`. With `stale` the
  update line is amber and gives the age of the newest check, counted from `generated_at`.
- **Script.** It fetches `api/v1/public/status` (relative, `credentials: "omit"`, no
  `Authorization` header) every 30 s while the tab is visible, and at once when a tab comes
  back after a longer while; a failed refresh keeps the last good view and marks the update
  line as failed, but only for 90 s after the last answer: then the page reads `Status
  unavailable` until a refresh succeeds. That timer measures elapsed time, so the visitor's clock
  does not matter; a tab hidden that long returns to `Checking status…`. The page holds no token: `localStorage` keeps only `pulseops.theme` (`dark` or
  `light`) and `sessionStorage` is unused. Every value reaches the DOM through `textContent`,
  `createElement` or `setAttribute`, with the same banned sinks as the dashboard.
- **Headers.** Exactly the dashboard's (§10.2): the nonce CSP with a fresh nonce per response,
  `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

---

## 11. CLI surface

All commands accept `--json` (machine output via the same Pydantic schemas) where they print
data, and `--verbose/-v`. The CLI calls services in-process through `cli/runtime.run_async()`.
It never calls the HTTP API.

| Command | Description |
|---|---|
| `pulseops version` | Print the version |
| `pulseops db upgrade [--revision head]` / `db current` | Run Alembic programmatically |
| `pulseops serve [--host] [--port] [--workers N] [--embedded-worker] [--insecure-no-auth]` | Run the API (uvicorn). Refuses (exit 78) a non-loopback `--host` without `PULSEOPS_API_TOKEN` unless `--insecure-no-auth` is given, and the embedded worker (flag or `PULSEOPS_EMBEDDED_WORKER`) with `--workers > 1` (§3). Only `localhost` and loopback IP literals count as loopback. |
| `pulseops worker` | Run the scheduler until SIGINT/SIGTERM, with graceful shutdown (waits ≤ 10 s for running probes) |
| `pulseops monitor add NAME URL [--interval] [--timeout] [--expect 200 --expect 204] [--keyword] [--method] ...` | Create |
| `pulseops monitor list [--enabled/--disabled] [--status] [--limit 50] [--offset 0]` | Rich table, ordered by name (paging as in §10) |
| `pulseops monitor show NAME` | Details (including **TLS expires** and **TLS alert level**, §7.3), latest 10 runs (any trigger, newest first) and 24 h uptime. `--json` prints `MonitorDetail`: the `MonitorRead` fields (with `tls_expires_at` and `tls_alert_level`) plus `latest_probe_runs: [ProbeRunRead]` and `uptime: UptimeRead`. |
| `pulseops monitor update NAME [--rename NEW] [--clear-keyword] [--field ...]` | Partial update (the `add` options, all optional) |
| `pulseops monitor pause NAME` / `resume NAME` / `remove NAME [--yes/-y]` | Lifecycle. `remove` asks for confirmation unless `--yes`. |
| `pulseops monitor check NAME [--force]` | Manual probe. Exit 10 if the outcome is not success. |
| `pulseops incident list [--open] [--monitor NAME]` / `incident show ID` / `incident ack ID` | Incidents |
| `pulseops audit run PATH --format jsonl\|nginx_combined [--monitor NAME]` | Run an audit and print the findings table, coloured by severity. Exit 7 if rejected, 5 if the file exceeds `AUDIT_MAX_UPLOAD_BYTES`, 3 for an unknown monitor. |
| `pulseops audit watch PATH --format jsonl\|nginx_combined [--interval 5] [--monitor NAME] [--from-beginning] [--json]` | Tail a log and audit each batch of new complete lines every `--interval` seconds (1–3600) until SIGINT/SIGTERM (§12.5). Prints one summary line per report, or one JSON line with `--json`. Starts at the end of the file unless `--from-beginning`, and keeps no position between runs (only the worker persists offsets, ADR-15). Exit 0 on SIGINT/SIGTERM (not 130: stopping is the normal end), 3 for an unknown monitor, 2 for invalid arguments. A rejected batch is logged and watching goes on. |
| `pulseops audit list [--min-severity]` / `audit show ID` | Reports |
| `pulseops alert test [--json]` | Send an `alert.test` to the webhook through the retry path and print the recorded delivery (§8.6). Exit 0 if delivered, 10 if it failed (still recorded), 4 `webhook_not_configured`, 8 database unavailable. |
| `pulseops alert deliveries [--status delivered\|failed] [--limit 25] [--offset 0] [--json]` | Webhook delivery history, newest first (paging as in §10, default limit 25) |

The CLI addresses monitors by **name**. The API addresses them by **UUID**.

---

## 12. Log audit engine

### 12.1 Pipeline

```text
bytes stream ─► line splitter ─► parser (jsonl | nginx_combined) ─► LogRecord ─► Aggregator ─► rules ─► AuditOutcome
   │  sha256 + byte count          │ ParseRejected → lines_rejected++     (bounded memory)   (pure)
   │  computed while streaming     │ blank line → counted in lines_total only
```

- The engine is **synchronous and pure** (`Iterable[bytes] → AuditOutcome`). `AuditService` runs
  it through `asyncio.to_thread` and persists the result. The API streams the upload to a
  `SpooledTemporaryFile` and aborts with 413 as soon as the size cap is exceeded
  (`api/uploads.py`): a `Content-Length` over the cap is refused before the body is read; otherwise
  a byte counter on the ASGI `receive` stops the stream once the body passes the cap plus 64 KiB
  of multipart framing, and the file part's exact size is checked after parsing. Nothing is
  persisted for a 413. The service then reads the spooled file in 64 KiB chunks.
- Lines decode as UTF-8 with `errors="replace"`. Lines over 16 KiB are rejected.
- **Determinism**: the same bytes and format produce an identical `summary` and `findings` (golden
  tests).
- If `lines_rejected / max(lines_total, 1) > AUDIT_MAX_REJECT_RATIO`, the report is persisted with
  `status=failed` and `AuditRejectedError` is raised.
- **Report lifecycle** (`AuditService.run_audit`): one unit of work commits a `running` report
  (with `source_sha256=""` and `source_bytes=0` until the engine has read the source), the engine
  runs in a thread, and a second unit of work records the result. The source is read in 64 KiB
  chunks, and passing `max_bytes` raises `PayloadTooLargeError` mid-stream, before parsing
  completes. Outcomes:
  - `completed`: the counts, the window, `summary`, `findings` and `max_severity`.
  - `failed` by rejection: the checksum, size and line counts, with no analysis (`summary={}`,
    `findings=[]`, `max_severity=none`). The `error_message` names the report ID.
  - `failed` by `PayloadTooLargeError` or the 7-day span check: only `error_message`.
  - `failed` by interruption (ADR-17): a crash, a cancellation or a result that could not be saved
    leaves the report `running`. The worker's `audit_recovery` job runs `fail_interrupted` at startup
    and every 5 min: one `UPDATE` marks every report still `running` 15 min after its start `failed`,
    with `completed_at` and an `error_message` that starts with `Interrupted:`. Only age counts, at
    startup too, because the API, the CLI and the worker can all be running audits. An audit that is
    merely slow still wins: its result overwrites the status, `completed_at` and message. No alert
    is sent. Without a worker nothing is swept, and such reports stay `running`.
  An unknown `monitor_id` raises `monitor_not_found` before any report is written. A missing report
  is `audit_report_not_found`. `source_name` keeps the text after the last `/` or `\` on every
  platform, truncated to 255 characters.
- Raw lines are never persisted. Evidence holds aggregates only (paths, counts, client IPs, at
  most 10 per finding).
- `run(chunks: Iterable[bytes], fmt, *, top_n, max_reject_ratio) -> AuditOutcome` returns
  `log_format`, `source_sha256`, `source_bytes`, `lines_total`, `lines_parsed`, `lines_blank`,
  `lines_rejected`, `window_start`/`window_end`, `summary`, `findings`, `max_severity` and
  `rejected`. The engine **never raises** for the reject ratio: it sets `rejected=True` when the
  ratio is strictly greater than `max_reject_ratio`, and the service raises
  `AuditRejectedError`. The only domain error it raises is the 7-day span check (§12.3).
- Lines split on `\n`. A trailing `\r` is dropped and a UTF-8 BOM on the first line is ignored.
  A final line without a newline still counts. The 16 KiB limit applies to the line without its
  line ending, and an oversized line is discarded while it streams, so memory stays bounded.
  Every line counts in `lines_total`. A blank (whitespace-only) line counts there only.

### 12.2 Formats

| Format | Required | Optional |
|---|---|---|
| `jsonl` | `ts` \| `timestamp` \| `time` (ISO-8601; naive → UTC), `status` (int) | `method`, `path` \| `url` (query stripped), `latency_ms` \| `duration_ms`, `request_time` (seconds → ms), `client_ip` \| `remote_addr`, `bytes` |
| `nginx_combined` | `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"` | trailing `$request_time` (seconds → ms) |

- Parsers return a `LogRecord` or a `ParseRejected(reason)`. The reason never contains the raw
  line or field values.
- `jsonl`: when several aliases are present, the first in the order listed wins. A `null` field
  counts as absent. A field that is present but malformed rejects the line: a non-string
  timestamp, `status` that is not an int in 100–599 (bools and strings are rejected), a
  negative or non-finite latency, or a non-integer `bytes`. `method` is upper-cased. `url` may
  be absolute, in which case only its path is kept.
- `nginx_combined`: `$time_local` month names are parsed locale-independently. `-` for
  `$remote_addr`, `$body_bytes_sent` or `$request_time` means absent. A `$request` that is not
  `METHOD TARGET [PROTOCOL]` (nginx logs `"-"` or raw bytes for malformed requests) keeps the
  line, with no method or path.
- Latencies are floats in milliseconds, rounded to 3 dp after any seconds → ms conversion.

### 12.3 Aggregates (`summary`)

`requests`, `status_classes` (`1xx`…`5xx`), `status_codes`, `error_rate_5xx`, `rate_4xx`,
`top_paths`, `top_error_paths`, `top_clients` (each top-N, default 10), `latency_ms`
(`p50`/`p95`/`p99`/`max` or `null`), `peak_rpm`, and `window_start`/`window_end`.

- `status_classes` always has the five keys. `status_codes` is keyed by the code as a string,
  in ascending order. `error_rate_5xx` and `rate_4xx` are ratios in 0–1, rounded to 4 dp, and
  `0.0` when there are no requests.
- `top_paths` and `top_error_paths` are `[{"path", "count"}]`, and `top_clients` is
  `[{"client", "count"}]`. Each is sorted by count descending, then key ascending, and
  `"__other__"` ranks like any key. `top_error_paths` counts 5xx responses only.
- `latency_ms` is `{"p50", "p95", "p99", "max"}`, using nearest-rank percentiles as in §8.5, or
  `null` when no record has a latency. `peak_rpm` is the busiest UTC minute.
  `window_start`/`window_end` are the earliest and latest record timestamps, in ISO-8601 UTC.

Memory bounds: distinct path and client keys are capped at 10 000 (overflow folds into
`"__other__"`). Latency percentiles are exact up to 50 000 samples, then use a reservoir sample
with a fixed seed (deterministic). `max` stays exact. Per-minute buckets are capped at 10 080
(7 days): a record that widens the span from the first to the last minute past that is rejected
with a `DomainValidationError`.

### 12.4 Rules (`audit/rules.py`, v0.1 thresholds are module constants)

| ID | Name | Fires when | Severity |
|---|---|---|---|
| AUD001 | `high_5xx_rate` | ≥ 100 requests and 5xx ratio ≥ 5 % (≥ 20 % is critical) | warning / critical |
| AUD002 | `error_burst` | Any minute with ≥ 20 5xx responses **and** ≥ 50 % 5xx | critical |
| AUD003 | `slow_p95` | Latency present and p95 ≥ 1000 ms (≥ 3000 ms is critical) | warning / critical |
| AUD004 | `sensitive_path_scan` | Requests to `/.env`, `/.git/`, `/wp-admin`, `/wp-login.php`, `/phpmyadmin`, `/.aws/`, `/etc/passwd`, `/server-status` | warning |
| AUD005 | `noisy_client` | One client ≥ 25 % of ≥ 1000 requests (warning if that client's 4xx ratio ≥ 50 %) | info / warning |
| AUD006 | `auth_failures` | 401+403 ≥ 10 % of ≥ 100 requests | warning |
| AUD007 | `parse_quality` | 1 % ≤ rejected ratio ≤ `AUDIT_MAX_REJECT_RATIO` | info |

Finding shape: `{"rule_id", "severity", "title", "detail", "evidence": {...}}`. `max_severity` is
the highest finding severity, or `none`.

Every threshold is inclusive and compared as an exact fraction, so a value exactly at a
threshold fires. Findings are listed in rule-ID order. Rule details:

- **AUD002** emits one finding. Its evidence holds `burst_minutes` (the count) and the worst
  10 `minutes`.
- **AUD004** matches a path that starts with one of the listed prefixes, case-insensitively, so
  `/.env.bak` matches and `/app/.env` does not.
- **AUD005** emits one finding listing every qualifying client. It is a warning if any of them
  has a 4xx ratio ≥ 50 %. The `"__other__"` bucket never qualifies.
- **AUD007** still fires when the ratio is exactly `AUDIT_MAX_REJECT_RATIO`. Above that ratio the
  run is rejected instead.

### 12.5 Live log watcher (`services/log_watch.py`, v0.2; persisted offsets v0.3)

```text
log file ─► LogTailer.read()  every N s ─► complete lines ─► AuditService.run_audit() ─► AuditReport
             os.fstat identity + offset       partial line buffered      one report per non-empty batch
                                                                               │ handled (audited,
worker start: log_watch_offsets ─► LogTailer.resume()                          ▼ rejected or failed)
              (saved identity + offset)  saved / rotated / truncated / end   log_watch_offsets ◄─ save
```

- **Entry points.** `pulseops audit watch` runs one watcher in the foreground. The worker (and the
  embedded worker) adds one guarded interval job `watch:<n>` per `PULSEOPS_WATCH_PATHS` entry,
  every `PULSEOPS_WATCH_INTERVAL_SECONDS`, next to the probe jobs. The reconciler ignores them.
- **Polling, standard library only.** No inotify, FSEvents or ReadDirectoryChangesW: they are
  unreliable across Docker bind mounts and network filesystems, and would add a dependency. Each
  poll opens the file, `fstat`s the open handle, reads and closes it. No handle stays open between
  polls, so the watcher never blocks a rename on Windows.
- **Start position.** `audit watch`: the current end of the file by default, byte 0 with
  `--from-beginning`. The worker resumes from its saved offset (below), or starts at the end of
  a file it has never watched. When the start position is inside a line, the rest of that line
  is skipped, so a fragment never reaches a parser. A missing file is waited for and read from
  byte 0 once it appears.
- **Persisted offsets** (worker only, v0.3, #54, ADR-15). At startup each `PULSEOPS_WATCH_PATHS`
  file loads its row from `log_watch_offsets` by `path_key` =
  `os.path.normcase(os.path.normpath(Path(path).absolute()))`: absolute (relative paths resolve
  against the worker's working directory), case-normalised on Windows, symlinks **not** resolved,
  at most 1024 characters (longer: `ConfigurationError`, exit 78, before the scheduler starts).
  `LogTailer.resume()` then picks the start, logged as `watch.started` with `start`:

  | Saved row | File now | Start | `start` |
  |---|---|---|---|
  | none (first watch of this path) | any | end of file, as in v0.2, so a large existing log is not re-ingested | `end` |
  | identity `(st_dev, st_ino)` equal, or unknown on either side | size ≥ `byte_offset` | `byte_offset`: the lines written while the worker was down are audited on the first poll | `saved` |
  | identity differs (rotation by rename) | any | byte 0, logs `watch.rotated` | `rotated` |
  | identity equal or unknown | size < `byte_offset` (truncation) | byte 0, logs `watch.truncated` | `truncated` |
  | any | missing | keeps the saved identity and offset; the first read after the file appears applies the rotation and truncation checks | `missing` |

  The start position is saved at once (so a crash before the first batch still resumes there),
  then after **every handled batch**: completed, rejected or failed by the usual policy. The
  value saved is `LogTailer.committed_offset`, the end of the last line handed out or skipped,
  never inside the buffered unfinished line (an over-long line keeps its start until its newline
  arrives), together with the file identity. A save happens only when the position or identity
  changed, so an idle file costs no write. A crash, cancellation or unexpected error between the
  read and the save leaves the previous row in place, so after a restart the batch is read and
  audited **again**: delivery is at least once, never skipped, and a batch whose report was
  committed just before the crash yields a duplicate report. A failed save (`PulseOpsError`, e.g.
  the database is down) logs `watch.offset_save_failed` (WARNING, `code`, `offset`) and is
  retried after the next poll; it never stops the watcher. `monitor_id` is stored for reference
  and set to `NULL` if the monitor is gone. A path removed from `PULSEOPS_WATCH_PATHS` keeps its
  row; adding it back resumes from it.
- **Cross-platform identity.** `file_identity()` uses `os.fstat` on the open handle. On POSIX it
  is the device and inode. On Windows, CPython fills `st_dev` with the volume serial number and
  `st_ino` with the file index (up to 128 bits on ReFS), so both are stored as decimal strings,
  not integers. A filesystem that reports `st_ino = 0` (some SMB/network shares, FAT) has no
  identity: both columns are `NULL` and only the size check applies, so a rotation to a file at
  least as long as the old offset is not detected. Inode reuse (a rotated file deleted and a new
  one given the same inode while the worker was down) is indistinguishable from the same file;
  when the saved offset then falls inside a line, that line's rest is skipped. Because no handle
  stays open, Windows rotation is never blocked by the watcher.
- **Rotation and truncation.** File identity is `(st_dev, st_ino)`. A new identity means rotation
  by rename; a size below the offset means truncation (`copytruncate`). Both restart at byte 0,
  drop any buffered partial line and log `watch.rotated` / `watch.truncated` (WARNING). A
  filesystem that reports `st_ino = 0` gets truncation detection only. Known limits: lines written
  to the old file after the last poll before a rename are not read, and a truncation that regrows
  past the old offset within one interval is not detected.
- **Partial lines.** Only lines ending in `\n` are audited. The unfinished trailing line is
  buffered until its newline arrives, so a split write never becomes a parse rejection. The
  buffer is bounded at 16 KiB + 2 bytes: a longer line is cut there, its rest is dropped up to the
  newline, and the kept prefix is passed on so the engine counts it as one rejected line (§12.1).
- **Batches.** A poll reads at most `AUDIT_MAX_UPLOAD_BYTES` minus the buffered bytes (but at least
  64 KiB), so a burst is audited over several polls. Each non-empty batch is one `run_audit` call
  and one `AuditReport` with the usual lifecycle, reject ratio and rules (`source_name` is the
  basename, `monitor_id` is optional). Rules run per batch, so a rule with a minimum request count
  (AUD001, AUD005, AUD006) fires only on batches that large.
- **Alerts.** A `completed` report whose `max_severity` is `warning` or `critical` is
  completed in the same transaction that queues its `audit.findings` alert, with the watch's monitor
  (§8.6). It is sent later, so a slow webhook never delays the next poll.
- **Failures never stop the watcher.** `AuditRejectedError` logs `watch.rejected` (the report is
  persisted `failed`), any other `PulseOpsError` logs `watch.failed` with its `code`, and an
  `OSError` reading the file logs `watch.read_error`, all at WARNING. The batch is not retried
  (as in §9.3). `CancelledError` propagates.
- **Startup checks.** A malformed `PULSEOPS_WATCH_PATHS` raises `ConfigurationError` (exit 78)
  before anything starts. An unknown monitor name raises `monitor_not_found` (exit 3) before the
  scheduler starts. A path that exists but cannot be opened (a directory, no permission) raises
  `ConfigurationError`.
- **Shutdown.** In the CLI, SIGINT/SIGTERM set a stop event: the watcher wakes from its sleep at
  once, audits the complete lines already written one last time, logs `watch.stopped` and the
  command exits 0. In the worker, watch jobs stop with the scheduler (§3); a job cancelled
  mid-batch saves nothing, so the restarted worker audits that batch again.
- **`PULSEOPS_WATCH_PATHS` syntax.** Comma-separated `path:format` or `path:format:monitor_name`
  entries, split from the right so `C:\logs\app.log:jsonl` keeps its drive letter. The format
  is `jsonl` or `nginx_combined`; the monitor name follows the §10.1 slug rule. Blank entries are
  ignored, a path listed twice is an error, and a path cannot contain a comma.

---

## 13. Configuration

`pulseops.core.config.Settings` is a `BaseSettings` with `env_prefix="PULSEOPS_"`,
`env_file=".env"` and `extra="ignore"`. `get_settings()` is `lru_cache`d. Tests construct
`Settings(...)` explicitly and inject it. They never mutate `os.environ` without `monkeypatch`.

| Variable | Type | Default | Notes |
|---|---|---|---|
| `PULSEOPS_ENV` | `dev\|test\|prod` | `dev` | `prod` → JSON logs by default |
| `PULSEOPS_DATABASE_URL` | str | `sqlite+aiosqlite:///./pulseops.db` | Normalised to async drivers (§6.5) |
| `PULSEOPS_DB_ECHO` | bool | `false` | SQL echo |
| `PULSEOPS_LOG_LEVEL` | str | `INFO` | |
| `PULSEOPS_LOG_JSON` | bool | `ENV == prod` | |
| `PULSEOPS_API_HOST` / `PULSEOPS_API_PORT` | str / int | `127.0.0.1` / `8000` | |
| `PULSEOPS_API_TOKEN` | `SecretStr \| None` | `None` | Required for a non-loopback bind |
| `PULSEOPS_EMBEDDED_WORKER` | bool | `false` | §3 |
| `PULSEOPS_MAX_CONCURRENT_PROBES` | int 1–500 | `20` | |
| `PULSEOPS_PROBE_RETRIES` | int 0–3 | `1` | |
| `PULSEOPS_PROBE_RETRY_BACKOFF_SECONDS` | float | `0.5` | |
| `PULSEOPS_PROBE_MAX_BODY_BYTES` | int | `1048576` | Keyword search cap |
| `PULSEOPS_RECONCILE_INTERVAL_SECONDS` | int 5–300 | `15` | |
| `PULSEOPS_MANUAL_PROBE_COOLDOWN_SECONDS` | int 0–3600 | `30` | |
| `PULSEOPS_RETENTION_DAYS` | int 1–3650 | `30` | Prune of `probe_runs` and `alert_deliveries` at worker startup, then daily |
| `PULSEOPS_AUDIT_RETENTION_DAYS` | int 1–3650 | `30` | Prune of `audit_reports` (by `created_at`, whatever the status) at worker startup, then daily |
| `PULSEOPS_AUDIT_MAX_UPLOAD_BYTES` | int | `52428800` (50 MiB) | |
| `PULSEOPS_AUDIT_MAX_REJECT_RATIO` | float 0–1 | `0.2` | |
| `PULSEOPS_AUDIT_TOP_N` | int 1–100 | `10` | |
| `PULSEOPS_WATCH_PATHS` | str | `""` | Comma-separated `path:format[:monitor_name]` log files the worker tails (§12.5). Empty: no watching. Each file's position is saved in `log_watch_offsets` and resumed after a restart (ADR-15). |
| `PULSEOPS_WATCH_INTERVAL_SECONDS` | int 1–3600 | `5` | Poll interval of the worker's log-watch jobs |
| `PULSEOPS_PUBLIC_STATUS_ENABLED` | bool | `true` | Serve `/status` and `/api/v1/public/status` (§10.3). `false`: both are `404 status_page_not_found`. |
| `PULSEOPS_ALERT_WEBHOOK_URL` | `SecretStr` | `""` | Webhook that receives incident, TLS, live-audit and test alerts (§8.6). Empty: no alerts, and a test alert is a 409 `webhook_not_configured`. When set: an absolute `http`/`https` URL with a host and no userinfo. Never logged or stored. |

**Retention** (`RetentionService`, ADR-17). Two guarded jobs, `retention` (probe runs, then alert
deliveries) and `audit_retention`, run at startup and then daily, so one failing never holds up the
other. A row exactly at the cutoff is kept. Rows go oldest first in batches of 500, each its own
transaction found through an index, with 50 ms between batches so that probes and the heartbeat can
write; probe runs go monitor by monitor, because their index starts with `monitor_id`. Batches
already committed stay deleted if a later one fails. When the worker stops, a running prune ends after its
current batch and the next run continues. **No prune reads `alert_outbox`**: an alert still waiting is
never deleted, however old. Deleting rows does not shrink a SQLite file: the space is
reused by new rows.

---

## 14. Observability

- Logging uses the stdlib `logging` module with `RichHandler` in dev and a one-line-JSON
  formatter in prod. Every event has a stable `event` name plus fields; logs never interpolate
  free text.
- Event catalogue: `monitor.created|updated|deleted|paused|resumed`,
  `probe.completed` (monitor_id, outcome, status_code, duration_ms, attempts, trigger),
  `probe.internal_error` (error_class, with traceback; §7.2 last row),
  `tls.inspection_failed` (host, error_class; §7.3), `tls.level_changed` (monitor_id,
  previous_level, alert_level, expires_at),
  `incident.opened|reopened|extended|resolved|acknowledged|conflict`,
  `audit.completed|failed|rejected`,
  `watch.started|audited|rejected|failed|read_error|rotated|truncated|stopped` (path, offset or
  report_id, batch_bytes; `watch.started` adds `start`: `end`, `beginning`, `saved`, `rotated`,
  `truncated` or `missing`), `watch.offset_save_failed` (path, code, offset; §12.5), `alert.sent|failed` (alert_event, the webhook's
  host only, attempts, status_code or error_class), `alert.retrying` (alert_event, host, attempt,
  delay_seconds, status_code or error_class), `alert.claim_lost` (alert_event, delivery_id, attempt;
  §8.6), `alert.dispatch_failed` (code; `audit watch` only, a worker's is a `job_error`),
  `alert.test_sent` (delivery_id, status, attempts), `worker.started|stopped|reconciled|job_error`
  (a failed heartbeat is a `job_error` with `job="heartbeat"`; a good one logs nothing),
  `retention.pruned` (deleted, alert_deliveries_deleted, cutoff, retention_days),
  `retention.audits_pruned` (deleted, cutoff, audit_retention_days),
  `audit.interrupted` (reports, after_seconds; only when there were any), `api.request` (method, path template, status, duration_ms, request_id),
  `api.internal_error` (error_class, method, path, request_id, with traceback; §9.2 unhandled).
- Secrets (`api_token`, DB password, the alert webhook URL) are never logged. The DB URL is
  logged with the password masked, and the webhook only by its host; the configured token,
  password and webhook URL are also scrubbed from every rendered line.

---

## 15. Security

- **SSRF stance**: PulseOps exists to probe internal services, so private address ranges are
  allowed by design. Only `http`/`https` schemes are accepted, and URLs with userinfo are rejected.
  Operators expose the API only behind authentication (bearer token, loopback default).
- **Auth**: a static bearer token for v0.1, compared in constant time. `serve` refuses to bind a
  non-loopback address without a token.
- **Dashboard** (§10.2): `/dashboard` is open but static. It carries no data, token or cookie,
  and every action goes through `/api/v1` with the bearer token, which the browser keeps in
  `sessionStorage` for that tab only, unless the operator ticks **Remember token on this device**:
  then it stays in `localStorage` until **Disconnect**, readable by anyone who can use that
  browser profile, so leave it unticked on shared machines. The only other `localStorage`
  value is the chosen theme (`dark` or `light`), which is not sensitive. A nonce-based CSP allows only the page's own inline script
  and style, `connect-src 'self'`, no framing and no form posts. The script writes API values
  as text only. Anyone who can run script on the API's origin could read the token from
  `sessionStorage`, so serve nothing else from that origin.
- **Public status** (§10.3, ADR-14): `/status` and `/api/v1/public/status` are anonymous by
  design, even with a token configured. They disclose only enabled monitors' names and up/down
  states, whether checks are running and on time, 24 h and 7 d uptime, the times and up/down
  result of their latest 30 scheduled checks and when their open incidents started: never a URL, keyword, error text, status code,
  latency, TLS detail, audit, delivery or setting, enforced by reading only those columns and by
  leakage tests. Monitor names are therefore public: name monitors accordingly, pause one to
  hide it, or set `PULSEOPS_PUBLIC_STATUS_ENABLED=false`. The route has no rate limit; each
  request costs at most six statements (one more per 500 monitors beyond the first 500), and
  `max-age=15` lets a reverse proxy absorb bursts.
- **Alert webhook** (§8.6): the URL is a secret (chat webhook URLs carry their token in the
  path): it is a `SecretStr`, never logged and scrubbed from log lines. Redirects are not
  followed, so a webhook cannot bounce alerts to another host. Payloads carry no finding
  evidence and disable chat mentions. The delivery history never stores the URL: an
  `error_summary` is assembled from status codes and error class names, never exception text
  (httpx messages can quote the URL), and is scrubbed of the URL, its path and its query
  before it is written (I8). The test alert route is authenticated like every `/api/v1` route
  and sends only a fixed, harmless payload. Error text in an incident's `last_error` comes from the
  probed service and is sent as is.
- **TLS inspection** (§7.3): connects only to the monitor's own host and port, with the
  verifying context of the HTTP prober, reads the certificate and hangs up. It sends no
  request, and its failures are logged with the host only, never the URL (a query may hold a
  token).
- **Uploads**: size-capped, streamed, processed in a worker thread, never written to a permanent
  location and never executed. `source_name` stores the basename only.
- **Watch offsets** (§12.5): `log_watch_offsets` stores the configured path, file identity numbers
  and a byte offset, never log content.
- **Data**: audit evidence can contain client IPs, which are personal data in some
  jurisdictions. It is truncated to the top N and deletable with the report (`DELETE` is in the
  icebox).
- **SQL**: SQLAlchemy Core/ORM only. No string-built SQL apart from the static `text()` index
  predicates.
- **Supply chain**: `uv.lock` is committed, CI uses `uv sync --locked`, and Dependabot runs weekly
  for `uv`, Docker base images, Compose service images and GitHub Actions. It ignores semver-major
  bumps of APScheduler (ADR-3), the Python base image (major and minor: builder and runtime must
  match) and the `postgres` Compose image (a major upgrade needs a dump/restore or `pg_upgrade`,
  so PostgreSQL stays on `17-alpine` until it is moved by hand with the CI service image). Released images carry
  provenance and SBOM attestations. The runtime image has no `uv`, source tree, tests or `.env`.

---

## 16. Testing strategy

| Level | Location | Tools | Notes |
|---|---|---|---|
| Pure domain | `tests/domain/`, `tests/audit/` | pytest | Table-driven. `incident_policy` covers every row of §8.3. |
| Prober | `tests/probes/` | respx, fake sleep | Every row of §7.2. No real network, ever (`respx.mock(assert_all_mocked=True)`). |
| TLS expiry | `tests/probes/test_tls.py`, `tests/domain/test_tls_policy.py`, `tests/services/test_probing.py` | fake `open_connection` streams, scripted inspectors | §7.3: `notAfter` parsing, SNI and verification settings, every failure non-fatal, http skipped, threshold boundaries, alert only on a worse level, renewal reset. An autouse fixture in `tests/conftest.py` refuses `open_tls_connection`, so no test opens a real TLS connection. |
| Persistence | `tests/db/`, `tests/repositories/` | real SQLite file in `tmp_path`; Postgres when `PULSEOPS_TEST_DATABASE_URL` is set | No mocking of SQLAlchemy. Migration test: upgrade → downgrade → upgrade on an empty DB, plus `alembic check` (no drift); each revision's own downgrade, CHECK constraints and `ON DELETE SET NULL`. |
| Services | `tests/services/` | frozen `Clock`, respx | Full transaction semantics, invariants I1–I7 |
| Alerts | `tests/services/test_alerts.py`, `tests/services/test_alert_outbox.py`, `tests/services/test_alert_deliveries.py`, plus the probing, log-watch, retention, worker, API and CLI tests | respx, frozen `Clock`, recording queues, an `asyncio.Event` for a slow webhook | Payload shape, triggers, retry classification; ADR-18: a rollback leaves neither incident nor alert, nothing queued without a webhook, restart, expired and lost claims, two senders at once, backoff and its limit, both `Retry-After` forms moving the queue only later, order per monitor with `created_at` ties, bursts over 100, stop during a run, waiting alerts never pruned, every status answer, no URL in logs, rows or responses, no real waits |
| Log watcher | `tests/services/test_log_watch.py`, `tests/services/test_log_watch_offsets.py`, `tests/worker/test_runner.py` | real files in `tmp_path`, fake `sleep`, an in-memory offset store and the real `LogWatchOffsetService` | Rotation, truncation, partial lines, rejection resilience, clean stop; #54: every row of the resume table, the committed offset (partial and over-long lines), save only after a handled batch, a crash or cancellation mid-batch re-audited after a restart, a failed save retried, identities beyond 64 bits, worker restarts on a real database; no real waits |
| Freshness | `tests/domain/test_freshness.py`, `tests/services/test_worker_heartbeat.py`, `tests/repositories/test_worker_heartbeats.py`, `tests/worker/test_runner.py`, plus the probing, monitors, health and page tests | frozen `Clock`; a real scheduler with every probe slot stuck | §8.7: both thresholds to the microsecond, paused, new, edited and resumed monitors, a heartbeat that runs beside stuck probes, a failed beat that stops nothing |
| Retention, audit recovery | `tests/services/test_retention.py`, `tests/services/test_audits.py`, `tests/repositories/test_batches.py`, `tests/worker/test_runner.py` | frozen `Clock`, fake `sleep`, a gated reader, `EXPLAIN QUERY PLAN` on SQLite | §12.1, §13: cutoffs, batches and pauses, a failure or stop between batches, every batch through an index, the 15 min threshold, a late result or rejection beating the interrupted mark, one failing job stopping no other |
| Overview | `tests/services/test_overview.py`, `tests/api/routers/test_overview.py` | real DB, statement counter | Equal to `UptimeService` in all four windows (ties, even and odd counts, 1–2 runs, no successes, window edges), 4 statements for 1 or 50 monitors, paging, no error text, auth and 422 |
| Worker | `tests/worker/` | APScheduler with `start(paused=True)` + direct job invocation | Reconcile diffing, error isolation, no real sleeps |
| API | `tests/api/` | `httpx.AsyncClient(transport=ASGITransport(app))` | Every row of §10, including problem+json shapes and auth |
| Dashboard | `tests/api/routers/test_dashboard.py` | ASGI client + stdlib `html.parser` | Headers and CSP nonce, open route vs. `/api/v1` auth, no external assets, inline handlers or HTML sinks, every scripted call in the OpenAPI, `localStorage` only for an opted-in token and the theme, `confirm()` before delete, design-system rules (radii, indicators, monochrome actions, empty states), the Alerts panel and **Test alert** states, short KPI captions, the #52 title, favicon, wordmark, Status page link, type weights and responsive breakpoints, the #54 **Edit** action (position, prefill from `MonitorRead`, changed-fields-only `PATCH` against the OpenAPI `MonitorUpdate` body, errors in the modal, reset for the next add). The layout (no sideways scroll at 390, 768, 1366 and 1440 px in both themes) and the edit flow are checked in headless Chromium before a UI PR, outside the suite (no browser dependency, no localhost services in tests) |
| Public status | `tests/domain/test_public_status.py`, `tests/services/test_public_status.py`, `tests/api/routers/test_public.py`, `test_status_page.py`, `test_favicon.py` | real DB, statement counter, ASGI client + `html.parser` | §10.3: overall-status table, enabled-only listing, uptime windows and triggers, the 30 checks oldest first, name-only incident titles, stale worker and overdue monitors, six statements up to 500 monitors and a full answer beyond them, exact payload fields, leakage of URLs, tokens, errors, codes, latencies, audits, deliveries and paused monitors, anonymous with a token set, the off switch, the page's headers, nonce, sinks, theme-only `localStorage`, one public call site, 30 s refresh, responsive rules, the favicon's headers and inert SVG |
| CLI | `tests/cli/` | `typer.testing.CliRunner` (sync tests) | Exit codes in §9.1, `--json` output parses |
| Architecture | `tests/test_architecture.py` | `ast` | §4 import rules |
| Browser smoke | `.github/scripts/browser_smoke.py`, the CI `browser` job; outside the suite | Playwright (locked beside the script, not in `pyproject.toml`), headless Chromium | A real server with its embedded worker on a throwaway SQLite file, one monitor and one audited fixture log. `/dashboard` and `/status`, light and dark, at 1280 and 375 px: expected headlines, no console or page error (CSP violations included), no sideways scroll, no clipped KPI card |

The coverage gate is 85 % line+branch in CI (`--cov`). `filterwarnings = error` is on: a
deprecation warning is a failing test.

---

## 17. Architecture decision log

| ADR | Decision | Consequence |
|---|---|---|
| ADR-1 | CLI and API share an in-process service layer. The CLI never calls the HTTP API. | The CLI works without a running server. One place for business rules. |
| ADR-2 | The worker is a separate singleton process that reconciles its jobs from the DB every 15 s. No IPC between API and worker. | Config changes take effect within ≤ 15 s. No message broker. Running two workers duplicates probes (documented). |
| ADR-3 | APScheduler **3.x** with the in-memory job store. The DB is the source of truth. | No job-store schema to migrate. 4.x is a different API and is pinned out (`<4`). |
| ADR-4 | UUID keys, VARCHAR+CHECK enums, JSON→JSONB variant, `UTCDateTime` | One model definition works on SQLite and Postgres without dialect branches. |
| ADR-5 | Manual probes are **observational**: persisted and returned, but they do not move streaks, status or incidents, and they are excluded from uptime. | No cross-process races on runtime state. Uptime is not biased by operators re-checking during an outage. |
| ADR-6 | RFC 9457 problem details with a stable `code` | Clients branch on `code`, not on prose. |
| ADR-7 | No `from __future__ import annotations` | FastAPI, Pydantic, Typer and SQLAlchemy evaluate annotations at runtime. Python 3.12 syntax (PEP 604/695) makes it unnecessary. |
| ADR-8 | The audit engine is synchronous and pure, run through `asyncio.to_thread` | Easy to test deterministically. CPU work never blocks the event loop. |
| ADR-9 | The live log watcher polls with `os.fstat` identity and a byte offset, and audits each batch as an ordinary report. **Amended by ADR-15** (offsets persisted by the worker). | No new dependency and the same behaviour on Linux, Windows and bind mounts. Detection lags by up to one interval; offsets are not persisted across restarts. |
| ADR-10 | The web dashboard is one static page with inline vanilla JS, served by the API and calling the public `/api/v1` routes from the browser with the operator's bearer token | No dependency, no build step, no server-side session and no second auth path: the page can do only what its token can do through the API. Inline code needs a per-response CSP nonce. Refreshing used to cost two requests per monitor; since ADR-17 one overview request serves 200. |
| ADR-11 | Alerts go to one generic webhook. They are built in the probe or watch path, handed over after the commit and delivered from a background task with a 5 s deadline, no retries and no delivery log. The payload adds `content`/`text` for Discord and Slack. **Amended by ADR-13** (retries and delivery history) **and ADR-18** (queued in the transaction). | No dependency and no schema change, and a slow or failing webhook can never delay or roll back probes, incidents or audits. Delivery is best effort: an alert lost to a webhook outage survives only as an `alert.failed` log line. |
| ADR-12 | TLS expiry is read by a second, verified TLS handshake from the standard library, run beside each scheduled `https` probe, and alerts only when the stored level gets worse | No dependency and no coupling to httpx internals or redirect targets; the certificate checked is the monitored host's. One extra handshake per probe. A failed inspection never changes the probe's outcome. The stored level doubles as the dedup state, so a restart never re-sends an alert. |
| ADR-13 | Amends ADR-11 (#50). A delivery makes up to 3 attempts, 5 s each, with 1 s and 2 s of in-memory backoff, retrying only transient failures (429, 5xx, network and timeout errors). Every finished delivery writes one `alert_deliveries` row in its own unit of work after the exchange; the daily retention job prunes it. An authenticated `alert.test` sends a harmless alert through the same path on demand. **Amended by ADR-18**: only the test alert still works this way. | Still no dependency, and webhook trouble still never delays or rolls back probes, incidents or audits: retries and recording happen in the background task. A short webhook blip no longer loses an alert, and operators can see and test delivery without reading logs. Retries are not durable: a restart, `alert.dropped` or the 2 s shutdown grace can still lose an alert, and `Retry-After` is not honoured. The history adds one table and one write per alert, and it never stores the URL. |
| ADR-14 | A public status page (#52): `GET /status` plus an anonymous `GET /api/v1/public/status`, the only `/api/v1` route without bearer auth, built by a service that reads only monitor names and states, scheduled-run times and outcomes, and open-incident times; paused monitors are left out; on by default with `PULSEOPS_PUBLIC_STATUS_ENABLED` to turn it off | Health can be shared without sharing the token, with no new dependency, table or second auth path. The data boundary lives in what the query reads, not in filtering afterwards, and every field is named in §10.3, so adding one is a reviewed contract change. Monitor names become public on upgrade unless the switch is off. Versioned under `/api/v1` for clients, at the price of a documented exception to "every `/api/v1` route needs the token". No rate limit; at most five statements per request (six since ADR-16). |
| ADR-15 | Amends ADR-9 (#54). The worker persists each watched file's position in a `log_watch_offsets` row (path key, `st_dev`/`st_ino` as decimal strings or `NULL`, byte offset, optional monitor) and saves it only after a batch is handled, never past a buffered unfinished line. At startup it resumes from the saved offset when the identity matches (or is unknown) and the file is not shorter, restarts at byte 0 after a rotation or truncation, and starts at the end of a file it has never watched. `audit watch` persists nothing. | Lines written while the worker was down, or lost to a crash mid-batch, are now audited instead of skipped, with no new dependency: one small table and at most one write per batch. Delivery is at least once: a crash after a batch's report is committed but before its offset is saved audits that batch again (a duplicate report). Identity is as good as the filesystem's: inode-0 filesystems get size checks only, and inode reuse while the worker is down can pass for the same file. Stale rows of paths no longer watched stay until removed by hand. |
| ADR-16 | The worker writes a heartbeat to a single-row `worker_heartbeats` table every 15 s, and the API judges it (stale after 60 s). A monitor is overdue when its `updated_at` is older than one interval, a full probe with retries and 60 s. Both reach clients as computed fields; the public status gains `unknown`, `stale` and `overdue`. `/readyz` reports the worker but stays 200 (§8.7). | A dead worker used to leave every page healthy, because a stored `up` never expires. A row in the shared database needs no new port, dependency or setting and works for embedded and separate workers alike. **`/readyz` stays 200** because Compose starts the worker only after the API is healthy, and an API without a worker still serves history; alert on its `worker` field instead. **Measuring from `updated_at`** gives new, resumed, edited and rescheduled monitors their grace period without another column. The price: any edit, even renaming one stuck monitor, restarts its overdue window and hides the problem for one more allowance (160 s at the defaults). That is accepted because a dead worker is still caught by the heartbeat within 60 s whatever is edited. One row means no detection of duplicate workers (ADR-2), and hosts need clocks within a minute of each other. |
| ADR-17 | History is bounded and read in bulk. Audit reports get their own age limit (`PULSEOPS_AUDIT_RETENTION_DAYS`, 30 days) and every prune deletes in batches of 500 rows, one short transaction each. The worker marks audits still `running` after 15 min as failed, and a late result overwrites that. The dashboard reads monitors, uptime, percentiles and heartbeat runs from one `GET /api/v1/overview`, aggregated in SQL. One revision adds the four indexes these need. | An audit report holds its whole analysis (about 4 KB, more with findings), so the table grew without limit. **Age, not a count**, because a cap would let one noisy log push out every other log's findings. **Batches**, because one large `DELETE` held SQLite's only write lock for tens of seconds, blocking probes and the heartbeat. **A threshold instead of failing every `running` report at startup**, because another process may still be running one. **SQL percentiles** through a histogram and a window function give exactly §8.5's nearest-rank values on SQLite and PostgreSQL, which `percentile_disc` (PostgreSQL only) would not. Cost: four more indexes to maintain on write, the widest on `probe_runs`; the SQL and Python percentile rules must stay equal, which tests check. |
| ADR-18 | Amends ADR-11 and ADR-13. Alerts are written to an `alert_outbox` table in the transaction of the incident, TLS level or audit report they announce, and the worker's `alert_dispatch` job sends them: up to 100 per 5 s run, one at a time, 10 attempts over about 3.5 h, `Retry-After` honoured for the whole queue, in order per monitor. A claim is one `UPDATE` with a 30 s lease and `attempts` as its fencing token. **Without a webhook nothing is queued.** The worker reports with its heartbeat whether it has a webhook, and `GET /api/v1/alerts/status` serves that beside the API's own setting. `alert.test` stays direct. | A restart, a full in-memory queue or a webhook outage of more than 3 s used to lose alerts; now one is lost only after hours of failures, and then it is `failed` in the history. **A separate table**, because `alert_deliveries` means "finished" (`attempts >= 1`, `completed_at` set) to its readers and its prune; waiting rows there would need both constraints loosened and every reader to filter. The outbox stays small and no prune knows it. **Not queueing without a webhook** keeps the table empty for everyone who never sets one; the price is that alerts raised before a webhook is set are never sent. Alerts already waiting when the URL is removed are kept, their number fixed, and may arrive long after the event; `timestamp` tells when it happened. **A lease instead of `SKIP LOCKED`**, because SQLite has no row locks and a transaction must not stay open for an HTTP request. Delivery is at least once, so a crash can repeat an alert (same `id`). An alert is up to 5 s later than before, and queueing it can now fail the probe's transaction, as any write in it can. Dead-worker alerts stay out: the worker cannot send them, and an API that did would need to elect one sender among its processes. |
