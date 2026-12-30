# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-30

**Upgrading from 0.3.0:** three new Alembic revisions (`62d7c614ebdd`, table `worker_heartbeats`;
`d8420885423b`, four indexes; `19b00d2d55d5`, table `alert_outbox` and a column on
`worker_heartbeats`); run `pulseops db upgrade` before starting the new API and worker.

- **On PostgreSQL, stop the worker while upgrading:** building an index blocks writes to its
  table, and `probe_runs` can be large. Reads continue.
- **The first worker start deletes audit reports older than 30 days**; set
  `PULSEOPS_AUDIT_RETENTION_DAYS` (up to 3650) first to keep them longer.

**Rolling back:** an older image does not start on the newer schema and `pulseops db` has no
downgrade command, so run `uv run alembic downgrade e53e3a965238` from a checkout of this version,
with `PULSEOPS_DATABASE_URL` set, **before** going back to the older image. It drops only the four
indexes and those two tables; the alert delivery history stays. Deleted audit reports do not come back.
**Alerts still waiting in `alert_outbox` are lost by the downgrade.** In this order: wait until
`pending` in `GET /api/v1/alerts/status` is 0, stop the worker (and any `audit watch`), then downgrade.

### Added

- **Durable alerts**: an alert is saved in the same transaction as the incident, certificate change or
  audit report it announces, and sent by a worker job every 5 s. A worker restart, a burst of more
  than 100 alerts or a webhook outage of a few hours no longer loses any. Payloads gain an `id`, the
  same on every attempt; after a crash an alert can arrive twice.
- **`GET /api/v1/alerts/status`** and a line in the dashboard's Alerts panel: whether the worker is
  running and has a webhook, whether the API has one, and how many alerts are waiting, since when and
  why. No new setting or dependency.
- **`GET /api/v1/overview`**: every monitor with its uptime, p50/p95/p99 latency over
  `1h`/`24h`/`7d`/`30d` and its latest 30 checks, up to 200 monitors per request in four SQL
  statements. `GET /api/v1/monitors`, `/uptime`, `/probe-runs` and the CLI are unchanged.
- **Audit report retention**: `PULSEOPS_AUDIT_RETENTION_DAYS` (1–3650, default 30). Audit reports
  were never deleted before.
- **Interrupted audits end**: the worker marks an audit still `running` 15 minutes after its start as
  `failed`, with a message that starts with `Interrupted:`. An audit that finishes later still records its
  real result.
- **Worker heartbeat and freshness**: the worker records a heartbeat every 15 s, and is reported
  stale after 60 s without one. A monitor is **overdue** when its scheduled check is late by its
  own interval and timeout. `/readyz` gains `worker` (`ok`, `stale`, `never`),
  `worker_last_seen_at` and `generated_at`, and still answers 200 without a worker; monitor
  responses and `--json` gain `overdue`; `GET /api/v1/public/status` gains `stale` and, per
  monitor, `overdue`. No new setting or dependency.
- `GET /api/v1/audit-reports` takes a `status` filter (`running`, `completed`, `failed`) (#64).

### Changed

- **Webhook retries**: up to 10 attempts over about 3.5 hours instead of 3 within seconds, honouring
  `Retry-After` on 429 and 503 up to 1 hour, and one monitor's alerts always go out in order. A failed
  alert therefore reaches the delivery history only when it is given up; until then it counts as
  waiting. An alert can go out up to 5 s later than before. The test alert still makes 3 quick attempts.
- The log events `alert.dropped`, `alert.cancelled` and `alert.record_failed` and the `abandoned` field
  are gone; `alert.claim_lost` and `alert.dispatch_failed` are new.
- The dashboard loads all monitors with one request per 200 instead of two per monitor, plus one per
  open **Checks** drawer.
- Old probe runs, alert deliveries and audit reports are deleted in batches of 500 with a pause in
  between, so the daily prune no longer blocks probes on SQLite, and it stops between two batches when
  the worker shuts down.
- **`GET /api/v1/public/status` can answer `status: "unknown"`**: with no monitors, none checked
  yet, a stale or missing worker, or an overdue check. These used to read `operational`.
- The dashboard and the status page no longer look healthy when nothing is being checked: up
  monitors become `STALE` / `NO RECENT DATA` and leave the up count, the banner and the update line
  say that checks have stopped, and overdue checks are marked. Known outages stay visible.
- The status page reads `Status unavailable` after 90 s without an answer.
- After a worker restart the status page reads `Waiting for new checks`, not `All systems
  operational`, until a first check succeeds.
- Timeouts are red on the dashboard's heartbeat bars, charts and badges, as on the status page;
  amber now means stale, overdue or expiring.
- **System readiness** reads `Ready` · `worker active`; the Alembic revision moved to the card's
  tooltip. The words on it and on **Last audit** are larger.
- The `detail` of new `AUD002`, `AUD004` and `AUD005` findings agrees with its number (`1 request
  targeted a sensitive path.`, `5 requests targeted sensitive paths.`) instead of `request(s)`,
  `minute(s)` and `client(s)`. Stored reports keep their text.

### Fixed

- `/status` and `GET /api/v1/public/status` no longer fail on SQLite with more than 500 enabled
  monitors.
- Uptime is capped at `99.999` after any failed check, so it never rounds up to 100 % (#64).
- The dashboard no longer shows a failed refresh, an unverified token or an unknown last check as
  current, connected or ok (#64).

## [0.3.0] - 2026-12-17

The third release, still beta: PulseOps now tracks TLS certificate expiry, retries webhook alerts
and keeps a delivery history, serves a public read-only status page, lets you edit monitors from
a dashboard that now works on tablets and phones, and resumes live log watching where it left off
after a restart. No new runtime or dev dependency.

**Upgrading from 0.2.0:** three new Alembic revisions (`ec4f3bb1b9e7`, `575d9f726d17`,
`e53e3a965238`); run `pulseops db upgrade` before starting the new API and worker. The public
status page is **on by default** and shows monitor names; set
`PULSEOPS_PUBLIC_STATUS_ENABLED=false` to turn it off.

### Added

- **TLS certificate expiry tracking and transition alerts** (#48): every scheduled probe of an
  `https` monitor (with TLS verification on) also reads the leaf certificate's expiry over a
  verified, SNI-enabled handshake under the monitor's timeout, using only the standard library
  and the HTTP prober's CA bundle. New `monitors.tls_expires_at` and `monitors.tls_alert_level` columns (`none`,
  `warning` ≤ 14 days, `critical` ≤ 7 days, `expired`) appear in the API's monitor responses,
  `pulseops monitor show` and `--json`. A `tls.expiry` webhook alert (with a `tls` payload
  block: level, expiry, days left) fires once each time the level gets worse; a renewed
  certificate resets it to `none` silently. `http://` monitors are skipped. A failed check logs
  `tls.inspection_failed` and never changes the probe result, incidents or the stored expiry.
  The dashboard gets a compact **TLS** column (`64d`, amber from 14 days, crimson from 7 days,
  `exp`, `—`) and the exact UTC expiry at the top of the **Checks** drawer. No new dependency.
  **Migration:** run `pulseops db upgrade` (revision `ec4f3bb1b9e7`); existing monitors start at
  `none` with no known expiry.

- **Reliable webhook alerts** (#50): a delivery now makes up to 3 attempts (5 s each, with 1 s
  and 2 s of backoff) when the webhook times out, drops the connection or answers `429` or
  `5xx`; other answers fail at once. Retries run in the background after the commit, as
  before, and stopping the worker cuts a pending backoff short. Every finished delivery is
  recorded in a new `alert_deliveries` table (event, severity, title, monitor, status,
  attempts, final HTTP status and an error summary that never contains the webhook URL),
  pruned after `PULSEOPS_RETENTION_DAYS`. New routes `GET /api/v1/alerts/deliveries` and
  `POST /api/v1/alerts/test` (a harmless `alert.test` through the same retry path; `409
  webhook_not_configured` without a webhook), new CLI commands `pulseops alert test` (exit 10
  when the delivery fails) and `pulseops alert deliveries [--status] [--limit 25] [--json]`,
  and an **Alerts** panel on the dashboard with a **Test alert** button. New log events
  `alert.retrying`, `alert.record_failed` and `alert.test_sent`; `alert.sent` and
  `alert.failed` now carry `attempts`. No new dependency. **Migration:** run
  `pulseops db upgrade` (revision `575d9f726d17`).

- **Public status page** (#52): `GET /status` is a read-only page anyone can open, even with
  `PULSEOPS_API_TOKEN` set: an overall banner (`All systems operational`, `Degraded service`,
  `Major outage`), every enabled monitor's status, 30-check heartbeat and 24 h / 7 d uptime,
  and the open incidents, refreshed every 30 s, with the dashboard's design, Dark / Light
  toggle and strict CSP. Its data, `GET /api/v1/public/status`, is the first anonymous
  `/api/v1` route and carries names, states, uptime and times only: never URLs, keywords,
  errors, status codes, latencies, TLS, audits, alerts or settings. Paused monitors are not
  listed. New setting `PULSEOPS_PUBLIC_STATUS_ENABLED` (default `true`; `false` makes both
  routes `404 status_page_not_found`). **Monitor names become public on upgrade** unless you
  turn it off. No new dependency, no migration.

- **Favicon** (#52): `GET /favicon.svg`, the PulseOps pulse mark, now shows in the browser tab
  of the dashboard and the status page.

- **Edit monitors from the dashboard** (#54): every monitor row, and every stacked card on
  phones, has an **Edit** button next to **Pause / Resume**. It opens the monitor modal
  pre-filled with the monitor's name, URL, method, interval, timeout, expected status codes,
  keyword and a new **Verify TLS certificate** switch (also on **Add monitor**), and **Save
  changes** sends only what you changed through the existing `PATCH
  /api/v1/monitors/{monitor_id}`, so the monitor keeps its probe history, incidents and alert
  deliveries. Validation errors and name conflicts appear in the modal. No API change.

- **Crash-safe live log watching** (#54): the worker now remembers how far it read each
  `PULSEOPS_WATCH_PATHS` file in a new `log_watch_offsets` table, saved after every handled
  batch and never past a half-written line. After a restart or crash it resumes there, so the
  lines written while it was down are audited on the first poll; a file rotated or truncated in
  the meantime is read from byte 0, and a file it has never watched still starts at its end. A
  batch interrupted by a crash is audited again after the restart (at least once, never
  skipped). `watch.started` gains a `start` field, and a failed save logs
  `watch.offset_save_failed`. `pulseops audit watch` is unchanged. No new dependency.
  **Migration:** run `pulseops db upgrade` (revision `e53e3a965238`).

### Changed

- **Dashboard visual overhaul** (#44): `GET /dashboard` gets an obsidian/slate look (with a
  light variant), live status beacons, skeleton loaders and bottom-right toasts instead of the
  top banner. New: a `1h | 24h | 7d | 30d` time window for uptime and p50/p95/p99, a 30-check
  heartbeat bar per monitor with tooltips, a response-time chart in the **Checks** drawer, an
  **Add monitor** modal with presets, audit severity filters, colour-coded `AUD001`–`AUD007`
  badges and a drag-and-drop upload zone. Each refresh now loads `probe-runs?limit=30` for
  every monitor (previously only for expanded ones, with `limit=10`). Still one self-contained
  page: no new dependency, no external asset, same CSP and XSS rules.

- **Dashboard precision telemetry look** (#46): `GET /dashboard` drops pill shapes, glows and
  card meters for flat hairline panels with 3–6 px radii, uppercase monospace labels and
  section headers (`MONITORS · 1 TOTAL · 24H`), static 6 px square status indicators and
  monochrome primary buttons; emerald, amber and crimson now mark telemetry state only. New
  **Dark / Light** toggle in the header (follows the OS until pressed; the choice is kept in
  `localStorage` under `pulseops.theme`, the only value there besides an opted-in token). A
  compact **Refresh** whose icon spins while loading and an **Auto 10s** switch. Empty tables
  show one line of text instead of a placeholder box. Same CSP and XSS rules.

- **Dashboard KPI captions** (#50): the `UP`, `DOWN` and `PAUSED` cards read `last check ok`,
  `open incident` and `not scheduled` (the full meaning moved to their tooltips), and
  `LAST AUDIT` shows the report's age (`5 min ago`) with its source and exact time in the tooltip,
  so no caption is cut off mid-word at 1366 or 1440 px.

- **Dashboard header, type and layout** (#52): the tab title is now `PulseOps`; the header
  drops the `v0.2.0 dashboard` subtitle for a larger, bold `PulseOps` wordmark and gains a
  **Status page** link; panel headings, KPI labels, table headers, window tabs, filters and
  monitor names are slightly heavier and clearer in both themes. The dashboard now works on
  tablets and phones: the KPI strip reflows to 4 columns at 1100 px and 2 on phones, and at
  768 px every table becomes stacked, labelled rows with full-size action buttons, with no
  sideways scrolling. Desktop layouts at 1366 and 1440 px are unchanged.

- **Dependabot and README** (#54): Dependabot no longer proposes PostgreSQL major upgrades
  (`postgres` semver-major bumps in `compose.yaml` are ignored; 17-alpine still gets minor and
  patch updates), since a major upgrade needs a dump/restore of the data volume. The README
  shows the latest GitHub release instead of a hand-written status badge and lists every
  Dependabot ecosystem; its beta note, `docker pull` tag and roadmap now point at v0.3.0.

- **Supported versions**: `SECURITY.md` now lists `0.3.x` as supported and `0.2.x` as
  unsupported. Only `0.3.x` and `main` receive security fixes now.

### Security

- `GET /status` and `GET /api/v1/public/status` are anonymous by design, even with
  `PULSEOPS_API_TOKEN` set. They expose only monitor names, states, uptime and incident start
  times, never URLs, keywords, errors, status codes, latencies, TLS details, audits, alerts or
  settings, and paused monitors are not listed (#52).
- A delivery's `error_summary` in the alert history never contains the webhook URL or its
  tokens (#50).
- The status page uses the dashboard's strict nonce-based CSP and stores nothing but the theme
  choice (#52).

## [0.2.0] - 2026-12-16

The second release, and the first beta: PulseOps now watches live log files, serves a built-in
web dashboard and pushes webhook alerts. No new runtime or dev dependency, no schema change and
no migration since 0.1.0.

### Added

- **Live log watcher** (#36): `pulseops audit watch PATH --format ... [--interval] [--monitor]
  [--from-beginning] [--json]` tails a log file and audits each batch of new complete lines into
  an ordinary audit report. Polling uses only the standard library (`os.fstat` identity and a
  byte offset), survives rotation and truncation, buffers partial lines, and keeps watching after
  a rejected batch. `PULSEOPS_WATCH_PATHS` and `PULSEOPS_WATCH_INTERVAL_SECONDS` make the worker
  (and the embedded worker) watch files alongside its probe jobs.
- **Web dashboard** (#38): `GET /dashboard` serves a self-contained status page (inline CSS and
  vanilla JS, no new dependency and no build step). It shows readiness, monitor counts, open
  incidents and the latest audit severity; a monitors table with 24 h uptime, p50/p95 latency
  and **Check now**, **Pause / Resume** and **+ Add monitor**; incidents with **Acknowledge**;
  and audit reports, including live-watcher batches, with findings by severity and an upload
  form. It refreshes every 10 s. The page itself is unauthenticated and holds no data: the
  browser sends the API token, kept in `sessionStorage`, as a bearer header on `/api/v1` calls.
  A per-response CSP nonce, `nosniff`, `X-Frame-Options: DENY` and `no-store` protect it.
- **Webhook alerts** (#40): set `PULSEOPS_ALERT_WEBHOOK_URL` and the worker, the embedded worker
  and `pulseops audit watch` POST a JSON alert when a scheduled probe opens, reopens or resolves
  an incident, and when a live-watched log batch reports `warning` or `critical` findings. The
  payload carries the event, title, severity, summary, timestamp, monitor and incident or report,
  plus `content`/`text` fields that Discord and Slack render directly. Alerts are sent after the
  database commit from a background task (5 s deadline, no redirects, no retries), so a slow or
  failing webhook only logs `alert.failed`. The URL is validated at startup, kept secret and never
  logged. No new dependency.
- **Dashboard polish and monitor actions** (#40): **Delete** (with a confirmation dialog), an
  expandable **Checks** view of each monitor's latest 10 probe runs that refreshes with the page,
  and a **Remember token on this device** option that keeps the API token in `localStorage`
  instead of the tab's `sessionStorage`. Toggling it moves a saved token between the two stores
  at once, and **Disconnect** clears both. The CSP nonce, the XSS rules and the OpenAPI call-site
  contract are unchanged.

### Changed

- The package is classified `Development Status :: 4 - Beta` (was `3 - Alpha`), and the README
  status badge reads `v0.2.0-beta`. Only `0.2.x` and `main` receive security fixes now.
- The container image builds with uv 0.13.15 (#35), and the Dependabot config no longer sets an
  unsupported semver cooldown on its Docker ecosystems (#32).
- `compose.yaml` passes the optional `PULSEOPS_ALERT_WEBHOOK_URL` through to the API and worker
  (#40).

### Security

- `PULSEOPS_ALERT_WEBHOOK_URL` is a secret: it must be an absolute `http`/`https` URL with a host
  and no userinfo, a bad value is rejected at startup (exit 78) without echoing it, and it is
  never logged (#40).
- The dashboard keeps the API token in `sessionStorage` by default. `localStorage` is used only
  when the operator ticks **Remember token on this device**, and only for the token (#40).

## [0.1.0] - 2026-12-14

The first release: a self-hosted service telemetry, log audit and synthetic uptime engine with
an HTTP API, a CLI and a background worker.

### Added

- **Package and CLI skeleton** (#2): the `pulseops` command with `--version`, `--verbose` and
  `version`, `python -m pulseops`, the `py.typed` marker and an import-layer architecture test.
- **Core** (#3): `PULSEOPS_*` settings, the error hierarchy with stable codes, HTTP statuses and
  CLI exit codes, an injectable UTC clock, and structured logging (rich in dev, JSON in prod).
- **Database layer** (#4): async SQLAlchemy models for monitors, probe runs, incidents and audit
  reports on SQLite or PostgreSQL, the Alembic baseline, and `pulseops db upgrade|current`.
- **Monitor management** (#5): validated monitor schemas, repository, service and the
  `pulseops monitor` command group.
- **HTTP prober** (#6): `HttpProber` with outcome classification (success, failure, timeout,
  error), a per-probe deadline, keyword checks and bounded retries with backoff.
- **Incident pipeline** (#7): the pure incident state machine with failure and recovery
  thresholds and a reopen cooldown, the transactional probe pipeline, rate-limited manual probes
  that never change monitor state, and `pulseops incident list|show|ack`.
- **Scheduler worker** (#8): `pulseops worker` with job reconciliation, bounded probe
  concurrency, graceful shutdown on SIGINT/SIGTERM and daily retention of probe history.
- **Uptime telemetry** (#9): uptime percentage, p50/p95/p99 latency, incident count and downtime
  over `1h`, `24h`, `7d` and `30d` windows, in at most three SQL statements.
- **Log audit engine** (#10): streaming `jsonl` and `nginx_combined` parsers, a bounded-memory
  aggregator and rules AUD001-AUD007, deterministic for a given input.
- **Audit service** (#11): persisted audit reports, a size cap and reject-ratio check, and
  `pulseops audit run|list|show`.
- **API foundation** (#12): the FastAPI app with bearer-token auth, request ids, RFC 9457
  problem+json errors, `/healthz`, `/readyz`, the monitor endpoints and `pulseops serve`.
- **Probe, telemetry, incident and audit endpoints** (#13):
  - `POST /api/v1/monitors/{id}/probe`: a manual probe, `429` with `Retry-After` in cooldown.
  - `GET /api/v1/monitors/{id}/probe-runs`: history filtered by `since`, `until`, `outcome` and
    `trigger`, with pagination.
  - `GET /api/v1/monitors/{id}/uptime`: the telemetry summary for a window.
  - `GET /api/v1/incidents`, `GET /api/v1/incidents/{id}` and
    `POST /api/v1/incidents/{id}/acknowledge`.
  - `POST /api/v1/audit-reports`: a streamed multipart upload with an early `413`, audited
    synchronously. `GET /api/v1/audit-reports` and `GET /api/v1/audit-reports/{id}`.
  - A contract test that keeps the OpenAPI routes equal to the ARCHITECTURE §10 table.
  - An "API quickstart" in the README.
- **Container image** (#14): the Dockerfile and Compose stack verified end to end against the
  real commands, a CI job that builds the image (≤ 300 MB) and smoke-tests the stack, weekly
  Dependabot updates for base and service images, and a release workflow that publishes
  `ghcr.io/caleb-aheto/pulseops` with provenance and SBOM attestations.

[Unreleased]: https://github.com/Caleb-Aheto/pulseops/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/Caleb-Aheto/pulseops/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Caleb-Aheto/pulseops/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Caleb-Aheto/pulseops/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Caleb-Aheto/pulseops/releases/tag/v0.1.0
