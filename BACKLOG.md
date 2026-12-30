# PulseOps Backlog (v0.1)

Thirteen sequential issues (#2–#14) in four phases. Each one is sized for a single
`feat/<issue-number>-<slug>` branch and a single PR (see `CLAUDE.md` §2). Implement them **in
numeric order**. An issue may start only after every issue in its "Depends on" line is merged.

> **Numbering.** #1 is the merged foundation PR, and the issue numbers below match GitHub.
> GitHub numbers issues and PRs from one shared counter, so create a new issue **before**
> opening any PR that would take its number. #14 was added after the first twelve were filed.
> If GitHub ever assigns a different number, update this file in the same PR.

## Labels

```bash
# one-time label setup (GitHub CLI). Already created the original set? Run only the
# type:bug, needs-triage and area:docker lines (the issue forms in .github/ISSUE_TEMPLATE use them).
gh label create "phase:1-foundation"      --color 0E8A16 --description "Phase 1: foundation"
gh label create "phase:2-uptime"          --color 1D76DB --description "Phase 2: synthetic uptime engine"
gh label create "phase:3-telemetry-audit" --color 5319E7 --description "Phase 3: telemetry and log audit"
gh label create "phase:4-api"             --color B60205 --description "Phase 4: HTTP API and release"
gh label create "type:feature"  --color A2EEEF
gh label create "type:chore"    --color FEF2C0
gh label create "type:infra"    --color D4C5F9
gh label create "type:bug"      --color D73A4A --description "Something is broken"
gh label create "needs-triage"  --color EDEDED --description "Awaiting maintainer triage"
gh label create "priority:p0"   --color D93F0B --description "Blocks later work"
gh label create "priority:p1"   --color FBCA04
for a in core db cli api worker probes incidents audit telemetry ci docker; do
  gh label create "area:$a" --color C5DEF5
done
```

## Dependency graph

```text
#2 ─► #3 ─┬──────────► #4 ─► #5 ─┬──────────► #7 ─┬─► #8 ─► #12 ─► #13 ─► #14
          │             │        │            ▲   │                 ▲
          ├─► #6 ───────┼────────┼────────────┘   └─► #9 ───────────┤
          │             ▼        ▼                                  │
          └───────────► #10 ─► #11 ─────────────────────────────────┘

Phase 1: #2–#4 · Phase 2: #5–#8 · Phase 3: #9–#11 · Phase 4: #12–#14
Numeric order is always a valid build order.
```

## Definition of Done (applies to every issue)

- Branch `feat/<n>-<slug>`. The PR body contains `Closes #<n>`, the ticked AC checklist and the
  Verification Gate output.
- Every acceptance criterion is covered by at least one **named** test.
- `ruff format --check`, `ruff check` and `pytest --cov` (≥ 85 %) are green locally and in CI (all
  jobs, including `test-postgres`).
- Public contracts match `ARCHITECTURE.md`, or `ARCHITECTURE.md` is updated in the same PR.

---

## Phase 1: Foundation

### #2: Bootstrap package skeleton, CLI entry point and repo hygiene

**Labels:** `phase:1-foundation` `type:chore` `area:cli` `area:ci` `priority:p0`
**Depends on:** none
**Branch:** `feat/2-project-skeleton`
**Refs:** ARCHITECTURE §5, §11. CLAUDE §1–§3.

**Scope**
- `src/pulseops/__init__.py` (`__version__` via `importlib.metadata.version("pulseops")`),
  `__main__.py`, `py.typed`, and empty `__init__.py` files for every package in ARCHITECTURE §5.
- `cli/main.py`: root `typer.Typer` named `app` (`no_args_is_help=True`), a global
  `--verbose/-v` callback, an eager `--version` option and a `version` command.
- `tests/test_smoke.py`. `tests/test_architecture.py`: an `ast`-based checker for the ARCHITECTURE
  §4 table, with a self-test that feeds it a synthetic violation.
- Repo hygiene: `.python-version` (`3.12`), `.env.example` (every variable from ARCHITECTURE §13,
  commented, plus the `POSTGRES_PASSWORD` that `compose.yaml` needs), and
  `.github/pull_request_template.md` (Summary / Closes / AC checklist / Verification /
  Follow-ups). `.gitignore` (GitHub Python template) and `LICENSE` already exist: only append
  `*.db`, `*.db-shm` and `*.db-wal` to `.gitignore` if they are missing.
- `README.md` already exists (repo-polish PR). Keep its quickstart accurate for what this issue
  ships.
- `.github/workflows/ci.yml`: add the `push: branches: [main]` trigger and delete the NOTE comment.

**Out of scope:** settings, logging, DB and any business command.

**Acceptance criteria**
- [ ] `uv run pulseops --help` exits 0 and lists `version`. `uv run pulseops` with no args prints
      help.
- [ ] `uv run pulseops version` and `uv run pulseops --version` print exactly
      `importlib.metadata.version("pulseops")`.
- [ ] `uv run python -m pulseops version` works.
- [ ] A smoke test imports every runtime dependency in `pyproject.toml` with warnings-as-errors.
- [ ] `test_architecture.py` passes on the tree and fails on its synthetic violation (asserted).
- [ ] `uv build` produces a wheel that contains `pulseops/py.typed` (asserted in a test that
      inspects the wheel built into `tmp_path`, marked `slow`).
- [ ] `uvx pre-commit run --all-files` passes.
- [ ] CI is green on Python 3.12/3.13/3.14 and on `test-postgres`. `ci-ok` passes.

---

### #3: Core: settings, error hierarchy, clock and logging

**Labels:** `phase:1-foundation` `type:feature` `area:core` `priority:p0`
**Depends on:** #2
**Branch:** `feat/3-core-foundation`
**Refs:** ARCHITECTURE §6.3 (`core/clock.py`), §9.1, §13, §14.

**Scope**
- `core/config.py`: `Settings` with every variable and constraint in §13. A `database_url`
  validator normalises `postgresql://` → `postgresql+asyncpg://` and `sqlite:///` →
  `sqlite+aiosqlite:///`, and raises `ConfigurationError` for other schemes. `api_token:
  SecretStr | None`. `get_settings()` is cached. `Settings.masked_database_url()`.
- `core/errors.py`: the full hierarchy in §9.1, where each class has class attributes `code`,
  `http_status` and `exit_code`, and `RateLimitedError.retry_after: int`.
- `core/clock.py` exactly as in §6.3. `tests/conftest.py` gets a `FrozenClock` (with
  `advance(seconds)`) and a `frozen_clock` fixture.
- `core/logging.py`: `configure_logging(settings)` (RichHandler in dev, one-line JSON in prod) and
  `log_event(logger, event, **fields)`.
- `cli/runtime.py`: `run_async(coro)` plus `handle_errors()`, which maps `PulseOpsError` → a red
  stderr line and its exit code. `--verbose` sets DEBUG and shows tracebacks.

**Out of scope:** the DB engine (in #4).

**Acceptance criteria**
- [ ] Precedence test: an env var beats `.env`, which beats the default (`monkeypatch` +
      `tmp_path/.env`).
- [ ] URL normalisation is parametrised over postgres/sqlite variants. `mysql://...` raises
      `ConfigurationError`.
- [ ] A parametrised test asserts `code`/`http_status`/`exit_code` for **every** row of §9.1.
- [ ] The JSON log formatter emits one line with `ts` (UTC ISO-8601 `Z`), `level`, `logger`,
      `event` and the extra fields. A test proves the `api_token` value never appears in the
      output, even when passed as a field.
- [ ] `FrozenClock.now()` is aware UTC. `advance()` moves it.
- [ ] A CLI test triggers a `NotFoundError` through a hidden test command and gets exit code 3
      and no traceback (with a traceback under `--verbose`).

---

### #4: Database layer: models, engine, Alembic baseline and `pulseops db`

**Labels:** `phase:1-foundation` `type:feature` `area:db` `priority:p0`
**Depends on:** #3
**Branch:** `feat/4-database-layer`
**Refs:** ARCHITECTURE §6 (all), §3 (SQLite pragmas), §16.

**Scope**
- `domain/enums.py`, `db/base.py` and `db/models.py` **verbatim** from §6.3.
- `db/engine.py`: `create_engine(settings) -> AsyncEngine` (SQLite `connect`-event pragmas;
  Postgres `pool_pre_ping`, `pool_size=5`, `max_overflow=10`) and
  `create_session_factory(engine)` (`expire_on_commit=False`).
- `db/migrate.py`: an Alembic `Config` built in code (`script_location="pulseops.db:migrations"`),
  `upgrade(revision="head")`, `current_revision()` and `is_at_head()`.
- `db/migrations/env.py`, rewritten for async: the URL comes from `Settings`,
  `target_metadata=Base.metadata`, `compare_type=True`, and `render_as_batch=True` on SQLite.
  `script.py.mako` is lint-clean (PEP 604 types, no unused imports). The initial revision is
  `create core tables`.
- CLI: `pulseops db upgrade [--revision]` and `pulseops db current`.
- `tests/conftest.py`: `settings`, `engine`, `session_factory` and `session` fixtures. SQLite uses a
  new file per test. When `PULSEOPS_TEST_DATABASE_URL` is set, Postgres runs `drop_all` +
  `create_all` per test.

**Out of scope:** repositories and services.

**Acceptance criteria**
- [ ] Model tests: defaults, an aware-UTC round trip, rejection of naive datetimes, I1 (a second
      OPEN incident raises `IntegrityError`), I2, I4 (`timeout >= interval` rejected), a CASCADE on
      monitor delete, SET NULL on probe-run and monitor delete, and enums stored as values.
- [ ] A migration test on a fresh DB: `upgrade head` → `downgrade base` → `upgrade head`, then
      `alembic check` reports no drift.
- [ ] A test asserts that SQLite connections have `foreign_keys=1` and `journal_mode=wal`.
- [ ] `pulseops db upgrade` against an empty file creates all four tables. `db current` then
      prints the head revision.
- [ ] The `test-postgres` CI job runs the model and migration tests against PostgreSQL 17 and
      passes.

---

## Phase 2: Synthetic Uptime Engine

### #5: Monitor management: schemas, repository, service and CLI

**Labels:** `phase:2-uptime` `type:feature` `area:core` `area:cli` `priority:p0`
**Depends on:** #4
**Branch:** `feat/5-monitor-management`
**Refs:** ARCHITECTURE §10.1, §11, §9.

**Scope**
- `schemas/common.py` (`Page[T]`) and `schemas/monitors.py` (`MonitorCreate`, `MonitorUpdate`,
  `MonitorRead`) with every constraint in §10.1.
- `repositories/monitors.py`: get, get_by_name, list (filters `enabled`, `status`; order by
  `name`; limit/offset; total), add, delete.
- `services/monitors.py`: `MonitorService` with create, get, get_by_name, list, update (merged
  cross-field re-validation), delete, pause and resume. It writes **configuration columns only**.
  Name conflicts are pre-checked, with an `IntegrityError` on `uq_monitors_name` as a fallback,
  and both raise `ConflictError(code="monitor_name_taken")`.
- CLI `pulseops monitor add | list | show | update | pause | resume | remove` with `--json`. `remove`
  asks for confirmation unless `--yes` is given.

**Out of scope:** probing, incidents and API routes.

**Acceptance criteria**
- [ ] Each §10.1 validation rule has a failing-input test: bad slug, `ftp://` scheme, URL with
      userinfo, URL > 2048 chars, `timeout_seconds >= interval_seconds`, `keyword` + `HEAD`,
      duplicate or out-of-range status codes, interval out of range.
- [ ] An empty `MonitorUpdate` raises `DomainValidationError`. A `PATCH`-style update of only
      `interval_seconds` to below the current timeout is rejected.
- [ ] A duplicate name gives `ConflictError` with `code == "monitor_name_taken"` (CLI exit 4).
- [ ] `pause`/`resume` are idempotent and never modify the runtime-state columns (asserted).
- [ ] `monitor list --json` output validates as `Page[MonitorRead]`. `monitor show` on an unknown
      name exits 3.
- [ ] `test_architecture.py` still passes (services import no Typer or Rich).

---

### #6: HTTP prober with outcome classification, deadline and retries

**Labels:** `phase:2-uptime` `type:feature` `area:probes` `priority:p0`
**Depends on:** #3
**Branch:** `feat/6-http-prober`
**Refs:** ARCHITECTURE §7.1, §7.2.

**Scope**
- `probes/result.py`: `ProbeSpec` and `ProbeResult` as frozen, slotted dataclasses.
- `probes/http.py`: `HttpProber`, built with two `httpx.AsyncClient`s (verified and unverified),
  `Settings`, `Clock`, an injected `sleep` and an injected `monotonic`. A shared
  `asyncio.Semaphore` wraps the network section. Hard deadline via `asyncio.timeout`. Body read
  only when `keyword` is set, streamed up to `PROBE_MAX_BODY_BYTES`. User-Agent per §7.1. Retry
  policy per §7.1. `ProbeHttpClients` is an async context manager that owns both clients.
- No database access.

**Out of scope:** persistence, scheduling and incident logic.

**Acceptance criteria**
- [ ] **Every row** of the §7.2 table has a respx-backed test asserting `outcome`, `error_type`
      and retry behaviour.
- [ ] Transient `ConnectError` then `200` gives `success`, `attempts == 2`, and the fake `sleep`
      is called with the backoff value.
- [ ] A `503` response is never retried (`attempts == 1`).
- [ ] The retry budget is respected: no retry when `elapsed + backoff + timeout ≥ 0.8 × interval`.
- [ ] A keyword placed beyond the body cap gives `keyword_missing`. `HEAD` probes never read the
      body.
- [ ] `asyncio.CancelledError` raised inside a request propagates out of `probe()`.
- [ ] `error_message` is truncated to 1024 characters. `duration_ms` reflects the final attempt
      (fake `monotonic`).
- [ ] The whole test module runs in < 1 s with no real sleeping and no real network.

---

### #7: Incident policy, probe pipeline and incident service

**Labels:** `phase:2-uptime` `type:feature` `area:incidents` `area:probes` `area:cli` `priority:p0`
**Depends on:** #5, #6
**Branch:** `feat/7-incident-pipeline`
**Refs:** ARCHITECTURE §8 (all), §6.4, §9, ADR-5.

**Scope**
- `domain/incident_policy.py`: `Action`, `MonitorState`, `Decision` and `evaluate()` exactly as in
  §8.2–§8.3. Pure.
- `repositories/probe_runs.py` and `repositories/incidents.py`.
- `services/probing.py`: `ProbeService.run_scheduled(monitor_id)`, which runs prober → insert
  `ProbeRun` → evaluate → apply in **one transaction**, with `with_for_update()` on the monitor
  row (a no-op on SQLite). `run_manual(monitor_id, *, force=False)` applies the cooldown rule and
  has no state effects. `reset_streaks(monitor_id)`.
- `services/incidents.py`: `IncidentService.apply(decision, ...)`, `list`, `get` and
  `acknowledge`. One retry on an I1 `IntegrityError` (§8.3).
- CLI: `pulseops monitor check NAME [--force]` (exit 10 on a non-success outcome, 6 on
  cooldown), `pulseops incident list [--open] [--monitor]`, `incident show ID` and
  `incident ack ID`.
- Structured log events `probe.completed` and `incident.*` per §14.

**Out of scope:** the scheduler (in #8) and uptime statistics (in #9).

**Acceptance criteria**
- [ ] A table-driven unit test covers **all 7 rows** of §8.3.
- [ ] A scenario test with a frozen clock and respx: F failures → OPEN; another failure →
      EXTEND (`failed_probe_count` +1); R successes → RESOLVE; a failure streak within
      `reopen_cooldown_seconds` → REOPEN of the **same** incident id with `reopen_count == 1`; the
      same after the cooldown → a **new** incident.
- [ ] Invariants I1, I3 and I5 are asserted after every step of the scenario.
- [ ] Manual probes persist `trigger=manual` and leave streaks, status and incidents unchanged.
- [ ] A second manual probe within the cooldown raises `RateLimitedError` with `retry_after` equal
      to the ceiling of the remaining seconds. `--force` bypasses it in the CLI only.
- [ ] Acknowledging a resolved incident raises `ConflictError("incident_resolved")`.
      Acknowledging twice while open is idempotent.
- [ ] The I1 conflict path is tested by pre-inserting an OPEN incident that the loaded state did
      not see.
- [ ] `reset_streaks` zeroes the streaks and sets status `UNKNOWN`, or `DOWN` when an incident is
      open.

---

### #8: Scheduler worker: reconciliation, concurrency, shutdown and retention

**Labels:** `phase:2-uptime` `type:feature` `area:worker` `priority:p0`
**Depends on:** #7
**Branch:** `feat/8-scheduler-worker`
**Refs:** ARCHITECTURE §3, §8.4, §9.3 (worker row), ADR-2, ADR-3.

**Scope**
- `worker/scheduler.py`: `build_scheduler()` → `AsyncIOScheduler` with job defaults
  `max_instances=1` and `coalesce=True`, per-job `misfire_grace_time` and `jitter` per §8.4, and an
  error-isolating job wrapper (logs `worker.job_error`).
- `worker/reconciler.py`: `Reconciler.sync()` diffs enabled monitors (id, interval) against jobs
  `probe:<uuid>`. It adds jobs (first run at `now + uniform(0, min(interval, 30))`, seeded RNG
  injectable), removes jobs for deleted or paused monitors, reschedules on interval change, and
  calls `ProbeService.reset_streaks()` when it (re)adds a job. Runs at startup and every
  `RECONCILE_INTERVAL_SECONDS`.
- `services/retention.py` plus a daily job that deletes `probe_runs` older than
  `RETENTION_DAYS` (logs `retention.pruned`).
- `worker/runner.py`: `run_worker(settings)` owns the engine, the HTTP clients and the
  scheduler, handles SIGINT/SIGTERM, and waits ≤ 10 s for in-flight probes.
  `start_embedded(app_state)` and `stop_embedded()` are for #12.
- CLI: `pulseops worker`.

**Out of scope:** the API and distributed locking.

**Acceptance criteria**
- [ ] Reconciler tests (scheduler started `paused=True`): add, remove on delete, remove on pause,
      reschedule on interval change, a no-op when unchanged, and `reset_streaks` called exactly
      once per (re)add.
- [ ] Job options are asserted: `max_instances == 1`, `coalesce is True`, `misfire_grace_time ==
      max(1, interval // 2)`, and the trigger jitter.
- [ ] A job whose service call raises is logged as `worker.job_error`, the scheduler keeps
      running, and other jobs still execute.
- [ ] A retention test with a frozen clock deletes only rows older than the cutoff. Incidents
      whose `opening_probe_run_id` pointed at a pruned row now have `NULL`.
- [ ] A graceful shutdown test: `run_worker` returns cleanly when its stop event is set, and both
      HTTP clients are closed.
- [ ] An end-to-end test drives two reconcile cycles and fires due jobs manually (no wall-clock
      waits), producing `ProbeRun` rows through respx.

---

## Phase 3: Telemetry and Log Audit

### #9: Uptime and latency telemetry

**Labels:** `phase:3-telemetry-audit` `type:feature` `area:telemetry` `area:cli` `priority:p1`
**Depends on:** #7
**Branch:** `feat/9-uptime-telemetry`
**Refs:** ARCHITECTURE §8.5, §10 (row 12), §11 (`monitor show`).

**Scope**
- `domain/stats.py`: `percentile(values, p)` (nearest-rank), `uptime_pct(success, total)` and
  `overlap_seconds(interval, window)`.
- `schemas/probes.py`: `ProbeRunRead` and `UptimeRead`.
- `services/uptime.py`: `UptimeService.summarize(monitor_id, window)` for windows `1h|24h|7d|30d`,
  counting scheduled runs only.
- CLI `monitor show NAME` gains "Latest 10 probe runs" and "24 h uptime" panels. `--json` includes
  them.

**Out of scope:** API routes (in #13).

**Acceptance criteria**
- [ ] `percentile` has property-style tests (monotonic in p, bounded by min/max) and fixed
      examples. An empty input returns `None`.
- [ ] `uptime_pct` returns `None` for zero probes and rounds to 3 dp.
- [ ] Manual runs are excluded from `total_probes` and latency (asserted).
- [ ] Downtime is clipped to the window: an incident opened before the window, an incident still
      open (counted to `now`), and an incident fully inside the window.
- [ ] Latency percentiles use successful runs only.
- [ ] The query count for `summarize` is bounded (≤ 3 SQL statements, asserted with a
      `before_cursor_execute` listener).

---

### #10: Log audit engine: parsers, aggregator and rules (pure)

**Labels:** `phase:3-telemetry-audit` `type:feature` `area:audit` `priority:p1`
**Depends on:** #4 (uses `domain/enums.py`)
**Branch:** `feat/10-audit-engine`
**Refs:** ARCHITECTURE §12 (all), ADR-8.

**Scope**
- `audit/records.py` (`LogRecord`, `ParseRejected`), `audit/parsers/jsonl.py` and
  `audit/parsers/nginx.py` per §12.2.
- `audit/aggregate.py`: a single-pass `Aggregator` with the memory bounds in §12.3. Percentiles
  are exact up to 50 000 samples, then a seeded reservoir. Path and client keys are capped at
  10 000 with `"__other__"`.
- `audit/rules.py`: AUD001–AUD007 as pure functions over the summary, with thresholds as module
  constants.
- `audit/engine.py`: `run(chunks: Iterable[bytes], fmt, *, top_n, max_reject_ratio) ->
  AuditOutcome`, which computes sha256, the byte count and line counters (blank lines, lines
  > 16 KiB rejected).
- Fixtures: `tests/fixtures/logs/nginx_combined.log`, `app.jsonl`, and golden JSON outputs.

**Out of scope:** persistence, CLI and API.

**Acceptance criteria**
- [ ] Parser tests: valid lines, each documented field alias, seconds → ms conversion, query
      string stripped, naive timestamp → UTC, and malformed lines → `ParseRejected`.
- [ ] Each rule AUD001–AUD007 has firing, non-firing and boundary-value tests (exactly at the
      threshold).
- [ ] Golden tests: each fixture produces a `summary` + `findings` equal to the stored golden
      JSON. Running twice gives byte-identical JSON (determinism).
- [ ] The reject-ratio overflow is reported in `AuditOutcome` (`rejected=True`) without raising
      from the pure engine.
- [ ] A memory-bound test: 20 000 distinct paths result in ≤ 10 001 path keys.
- [ ] The engine imports nothing from `db`, `httpx` or `services` (architecture test).

---

### #11: Audit service, persistence and `pulseops audit` CLI

**Labels:** `phase:3-telemetry-audit` `type:feature` `area:audit` `area:cli` `priority:p1`
**Depends on:** #5, #10
**Branch:** `feat/11-audit-service`
**Refs:** ARCHITECTURE §12.1, §9.1 (`AuditRejectedError`, `PayloadTooLargeError`).

**Scope**
- `repositories/audit_reports.py` and `schemas/audits.py` (`AuditReportRead`,
  `AuditReportSummary`, `FindingRead`).
- `services/audits.py`: `AuditService.run_audit(source: BinaryIO, source_name, fmt, monitor_id |
  None, max_bytes)` inserts a `RUNNING` report, runs the engine through `asyncio.to_thread`,
  updates it to `COMPLETED`/`FAILED`, and raises `AuditRejectedError(report_id)` or
  `PayloadTooLargeError`. Also `list` (filter `monitor_id`, `min_severity`) and `get`. Stores the
  basename only.
- CLI: `pulseops audit run PATH --format ... [--monitor NAME]` (a rich findings table coloured by
  severity; exit 7 when rejected), `audit list [--min-severity]` and `audit show ID`, all with
  `--json`.

**Out of scope:** the upload endpoint (in #13).

**Acceptance criteria**
- [ ] A successful run persists `COMPLETED`, the counts, the window, `max_severity` and findings
      that match the golden fixture.
- [ ] A rejected run persists `FAILED` with `error_message`, and raises `AuditRejectedError`
      carrying that `report_id` (CLI exit 7).
- [ ] An oversized input raises `PayloadTooLargeError` before parsing completes, and no
      `COMPLETED` report exists.
- [ ] `source_name` is stored as the basename even when given `/var/log/nginx/access.log`.
- [ ] An unknown `--monitor` name exits 3. `min_severity=warning` filters out `info`/`none`
      reports.
- [ ] A test proves the event loop is not blocked: a concurrent `asyncio.sleep(0)` ticker keeps
      advancing during a large audit.

---

## Phase 4: HTTP API and Release

### #12: API foundation and monitor endpoints

**Labels:** `phase:4-api` `type:feature` `area:api` `priority:p0`
**Depends on:** #5, #8
**Branch:** `feat/12-api-foundation`
**Refs:** ARCHITECTURE §9.2, §9.3, §10 (rows 1–9), §15, §3 (embedded worker).

**Scope**
- `api/app.py`: `create_app(settings) -> FastAPI` with a lifespan that creates the engine and
  session factory and optionally starts and stops the embedded worker. OpenAPI title, version and
  tags are set.
- `api/middleware.py` (`X-Request-ID`), `api/errors.py` (all `PulseOpsError` subclasses +
  `RequestValidationError` + unhandled → problem+json per §9.2), and `api/deps.py` (`SessionDep`,
  `SettingsDep`, `require_token` using `secrets.compare_digest`).
- `api/routers/health.py` (`/healthz`, `/readyz` with the DB check and `is_at_head()`) and
  `api/routers/monitors.py` (rows 3–9).
- CLI `pulseops serve [--host] [--port] [--embedded-worker] [--insecure-no-auth]`, with the
  non-loopback-without-token refusal and the `--embedded-worker` + `--workers > 1` refusal.

**Out of scope:** probe, uptime, incident and audit routes (in #13).

**Acceptance criteria**
- [ ] Every row 1–9 of §10 has tests for the success status and each listed error status, and
      error bodies are `application/problem+json` with the correct `code`.
- [ ] Auth: with a token configured, a missing token gives 401 and a wrong token gives 401 on
      `/api/v1/*`, while `/healthz` stays 200. With no token, the routes are open.
- [ ] `POST /monitors` returns 201 with a `Location` header. `DELETE` returns 204 with an empty
      body.
- [ ] `/readyz` returns 503 `migrations_pending` on an un-migrated DB, and 200 after
      `db upgrade`.
- [ ] An unhandled exception returns 500 `internal_error` with `request_id` and no traceback in
      the body. `X-Request-ID` is echoed when supplied.
- [ ] `serve --host 0.0.0.0` without a token exits non-zero with a clear message (tested by
      patching `uvicorn.run`).
- [ ] The embedded worker starts and stops cleanly with the app lifespan (scheduler `running`
      flag asserted).

---

### #13: Probe, telemetry, incident and audit endpoints; v0.1.0 release

**Labels:** `phase:4-api` `type:feature` `area:api` `area:ci` `priority:p1`
**Depends on:** #7, #9, #11, #12
**Branch:** `feat/13-api-resources-release`
**Refs:** ARCHITECTURE §10 (rows 10–18), §8.4 (manual cooldown), §12.1 (upload streaming).

**Scope**
- `api/routers/monitors.py`: row 10 (manual probe, `Retry-After` on 429) and rows 11–12
  (probe-runs with filters, uptime).
- `api/routers/incidents.py` (rows 13–15) and `api/routers/audits.py` (rows 16–18). The upload
  is streamed in 64 KiB chunks into a `SpooledTemporaryFile` with an early 413.
- `tests/api/test_openapi_contract.py` asserts that the set of `(method, path)` pairs in the
  generated OpenAPI equals the 18 rows of §10 exactly.
- Release: `version = "0.1.0"` in `pyproject.toml`, `CHANGELOG.md` (Keep a Changelog), and a README
  section "API quickstart" with `curl` examples. The `v0.1.0` tag is **not** pushed here. It
  follows #14, so the release also publishes a container image.

**Out of scope:** everything in the Icebox.

**Acceptance criteria**
- [ ] Every row 10–18 of §10 has tests for the success status and each listed error status.
- [ ] Manual probe: 201 with `trigger == "manual"`. An immediate repeat gives 429 with an integer
      `Retry-After` header and `code == "manual_probe_cooldown"`.
- [ ] `probe-runs` filters (`since`, `until`, `outcome`, `trigger`) and pagination `total` are
      correct. An invalid `window` gives 422.
- [ ] Incidents list ordering is open first, then `opened_at` desc (asserted). Ack on a resolved
      incident gives 409 `incident_resolved`.
- [ ] Audit upload: 201 with `Location`; > the cap gives 413 `payload_too_large` (asserted
      without reading the whole body into memory); a rejected file gives 422 `audit_rejected`
      with `report_id`; an unknown `monitor_id` gives 404.
- [ ] The OpenAPI contract test passes: no undocumented routes and no missing routes.
- [ ] Coverage ≥ 85 % overall. CI is green on all jobs. The version reads `0.1.0` from
      `pulseops version`.

---

### #14: Containerize PulseOps with Dockerfile and Docker Compose

**Labels:** `phase:4-api` `type:infra` `area:docker` `area:ci` `priority:p1`
**Depends on:** #4, #8, #12, #13
**Branch:** `feat/14-containerize`
**Refs:** ARCHITECTURE §3, §15. `SECURITY.md`. `Dockerfile`, `compose.yaml`, `.dockerignore`.

**Context:** `Dockerfile`, `compose.yaml` and `.dockerignore` were committed (repo-polish PR) before
`pulseops serve`, `worker` and `db upgrade` existed, so they have never been run against the real
commands. This issue makes them work end to end and keeps them working in CI.

**Scope**
- Run the baseline files against the real commands and fix whatever breaks. Any behaviour change
  is reflected in `README.md` and ARCHITECTURE §3.
- A test asserts that the built wheel contains `pulseops/db/migrations/env.py`, `script.py.mako`
  and every revision, so `pulseops db upgrade` works from the non-editable install in the image.
- `ci.yml` gets a `docker` job (pull requests): a Buildx build with the GitHub Actions cache, then the smoke
  test below against `docker compose up -d --wait`, then `docker compose down -v`. The job is added
  to `ci-ok`'s `needs`.
- `.github/dependabot.yml` adds weekly `docker` (Dockerfile) and `docker-compose` (compose.yaml)
  ecosystems with the same cooldown.
- `.github/workflows/release.yml`: on `v*` tags, build and push
  `ghcr.io/caleb-aheto/pulseops:<version>` and `:latest` with `permissions: packages: write`, OCI
  labels and provenance + SBOM attestations. Actions are pinned to SHAs.

**Out of scope:** Kubernetes or Helm, multi-arch images (linux/amd64 only for v0.1), and
image signing.

**Acceptance criteria**
- [ ] `docker build .` succeeds from a clean checkout. The CI job fails if the runtime image
      exceeds 300 MB. (The locked runtime venv alone is about 140 MB. `fastapi[standard]` brings
      in `fastapi-cloud-cli`, `sentry-sdk` and `opentelemetry`. If the image is over budget,
      propose `fastapi` + `uvicorn[standard]` + `python-multipart` in the PR. Do not change it
      silently.)
- [ ] The container runs as `pulseops` (uid/gid 10001). `/app/.venv` is not writable by that
      user. The runtime image has no `uv` binary, `tests/`, `.git` or `.env`.
- [ ] With only `.env` (`POSTGRES_PASSWORD`, `PULSEOPS_API_TOKEN`) and an empty volume,
      `docker compose up -d --wait` brings postgres and api to `healthy` and worker to
      `running`. Migrations run once (api) and the worker starts only after `/readyz` is 200.
- [ ] Smoke test: `/healthz` gives 200; `/api/v1/monitors` gives 401 without the token and 200
      with it. A monitor targeting `http://api:8000/healthz` records at least one `success`
      probe run within 90 s.
- [ ] `docker compose stop worker` and `docker compose stop api` each exit 0 within 10 s
      (graceful shutdown).
- [ ] `docker compose config` fails with the explanatory message when `PULSEOPS_API_TOKEN` is
      unset. `docker run <image>` without a token refuses to bind `0.0.0.0` (the §15 guard) and
      exits non-zero.
- [ ] `actionlint` is clean. The Dependabot config validates.
- [ ] `release.yml` runs successfully through `workflow_dispatch` with `push: false` (build-only
      dry run). After merge, the maintainer pushes `v0.1.0` and the image appears in GHCR.

---

## v0.2.0

Post-v0.1 features, one issue and one branch each, filed on GitHub before work starts.

### #36: Automatic live log file watcher and worker integration

**Labels:** `enhancement` `area:audit` `area:worker` `area:cli`
**Depends on:** #8, #11
**Branch:** `feat/36-live-log-watcher`
**Refs:** ARCHITECTURE §1, §2, §3, §11, §12.5, §13, §14, ADR-9.

**Scope**
- No new dependency: stdlib polling with `os.fstat` identity (`st_dev`, `st_ino`) and a byte
  offset, so Linux, Windows and Docker bind mounts behave the same and the image stays ≤ 300 MB.
- `services/log_watch.py`: `LogTailer` (offset and identity tracking, reset to 0 on rotation or
  truncation, bounded partial-line buffer), `LogWatcher` (`poll_once()` audits new complete lines
  through `AuditService.run_audit`; `run(stop, interval)` with an injected `sleep`; rejected or
  failed batches and read errors are logged and watching goes on) and `parse_watch_paths()`.
- CLI: `pulseops audit watch PATH --format jsonl|nginx_combined [--interval 5] [--monitor NAME]
  [--from-beginning] [--json]`. Exit 0 on SIGINT/SIGTERM, 3 for an unknown monitor, 2 for
  invalid arguments.
- Settings `PULSEOPS_WATCH_PATHS` (`path:format[:monitor_name]`, comma-separated, default empty)
  and `PULSEOPS_WATCH_INTERVAL_SECONDS` (1–3600, default 5): the worker and the embedded worker
  add one guarded `watch:<n>` job per entry.

**Out of scope:** persisted offsets across restarts, glob patterns, a watch-status API, native
change notifications.

**Acceptance criteria**
- [ ] No new runtime or dev dependency.
- [ ] Tailer: EOF start by default and byte 0 with `from_beginning`; only complete lines; partial
      lines buffered across polls; reset to 0 on rotation and truncation; missing files tolerated;
      over-long lines bounded.
- [ ] Watcher: new complete lines become one `completed` report (both formats, optional monitor);
      no new lines writes nothing.
- [ ] A rejected batch logs `watch.rejected` at WARNING and the next batch still audits; a read
      error does not stop the loop.
- [ ] The loop polls on the injected interval without real sleeps and stops cleanly, auditing the
      last complete lines.
- [ ] `parse_watch_paths`: empty, `path:format`, `path:format:monitor`, Windows drive letters;
      malformed entries raise `ConfigurationError`.
- [ ] Worker: a guarded `watch:<n>` job per path at the configured interval that audits new lines;
      an unknown monitor stops startup (exit 3); the reconciler leaves watch jobs alone.
- [ ] CLI: appended lines audited, `--from-beginning`, `--monitor`, exit 3, exit 2 for bad
      arguments, exit 0 on SIGINT and SIGTERM.

---

### #38: Built-in visual web dashboard for monitors, incidents and live log audits

**Labels:** `enhancement` `area:api`
**Depends on:** #12, #13, #36
**Branch:** `feat/38-web-dashboard`
**Refs:** ARCHITECTURE §1, §2, §5, §10 (row 19), §10.2, §15, §16, ADR-10.

**Scope**
- No new dependency and no Node/npm build: one self-contained HTML page (inline CSS + vanilla
  JS) in `api/static/dashboard.html`, shipped in the wheel and served with `HTMLResponse`.
- `api/routers/dashboard.py`: `GET /dashboard`, unauthenticated like `/healthz` and `/docs`; a
  static shell with a per-response CSP nonce, `nosniff`, `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. `/api/v1/*` auth is unchanged.
- The page: a token bar (`sessionStorage`, Connect / Disconnect, sent as a bearer header);
  summary cards (readiness, total / up / down / paused monitors, open incidents, latest audit
  severity); a monitors table with 24 h uptime, p50/p95 latency, last check, **Check now**,
  **Pause / Resume** and **+ Add monitor**; an incidents panel with status and derived severity
  badges and **Acknowledge**; a live audit reports panel with expandable findings by severity
  and an upload form; a 10 s auto-refresh toggle. All dynamic text is written as text.

**Out of scope:** server-side sessions or cookies, accounts/RBAC, charts or history views,
WebSocket/SSE push, editing or deleting monitors from the page.

**Acceptance criteria**
- [ ] No new runtime or dev dependency; no Node/npm tooling.
- [ ] `GET /dashboard` returns 200 `text/html; charset=utf-8` with every panel and control.
- [ ] `/dashboard` is open with a token configured; `/api/v1/*` still gives 401 without it.
- [ ] CSP with a fresh nonce per response on every `<script>`/`<style>`, plus `nosniff`,
      `X-Frame-Options`, `Referrer-Policy`, `Cache-Control` and `X-Request-ID`.
- [ ] No external resource, inline handler, `style` attribute or HTML-from-string sink.
- [ ] Every scripted `(method, path)` is in the generated OpenAPI.
- [ ] The OpenAPI contract test covers §10 rows 1–19; `/dashboard` is `text/html` with no security
      requirement.
- [ ] The wheel ships `pulseops/api/static/dashboard.html`.

---

### #40: Outbound webhook notifications and dashboard monitor actions

**Labels:** `enhancement` `area:incidents` `area:audit` `area:worker` `area:api`
**Depends on:** #36, #38
**Branch:** `feat/40-webhook-alerts`
**Refs:** ARCHITECTURE §1, §2, §3, §5, §8.6, §10.2, §12.5, §13, §14, §15, §16, ADR-11.

**Scope**
- No new dependency: httpx and the standard library only, so the image stays well under 300 MB.
- Setting `PULSEOPS_ALERT_WEBHOOK_URL` (secret, default empty = disabled; an absolute
  `http`/`https` URL with a host and no userinfo when set; never logged).
- `services/alerts.py`: `Alert`, pure incident and audit builders, the JSON payload (with
  `content`/`text` for Discord and Slack and `allowed_mentions` disabled), `NullNotifier`,
  `WebhookNotifier` (background delivery, 5 s deadline, no redirects or retries, bounded
  backlog) and `open_alert_notifier()`.
- Triggers: scheduled probes that OPEN, REOPEN or RESOLVE an incident (after the commit), and
  live-watcher reports with `max_severity` `warning` or `critical`. Wired into the worker, the
  embedded worker and `pulseops audit watch`.
- Dashboard: **Delete** (row 7, after `confirm()`), **Checks** (row 11, `limit=10`) and a
  **Remember token on this device** checkbox (`localStorage` when ticked, `sessionStorage`
  otherwise).

**Out of scope:** several targets, per-monitor routing or cooldowns, retries or a delivery log,
email, signed payloads, alerts for uploaded audits, monitor editing from the dashboard.

**Acceptance criteria**
- [ ] No new runtime or dev dependency.
- [ ] Setting: empty default and blank disable alerts; http(s) URLs accepted; other schemes, no
      host and userinfo rejected (exit 78) without echoing the value; the URL is never logged.
- [ ] Payloads for opened, reopened, resolved and audit alerts match §8.6, with `content`,
      `text` and `allowed_mentions`; `content` ≤ 2000 characters.
- [ ] OPEN, REOPEN and RESOLVE post one alert after the commit; EXTEND, NONE and manual probes
      post nothing.
- [ ] Warning and critical watcher batches post one alert; info, clean, rejected and failed
      batches post nothing.
- [ ] A failing (5xx, connect error, timeout) or hanging webhook never delays or rolls back the
      probe, incident or report; failures log `alert.failed`, a full backlog `alert.dropped`.
- [ ] Worker, embedded worker and `audit watch` alert when the URL is set and not otherwise.
- [ ] Dashboard: Delete with `confirm()`, Checks with `limit=10`, opt-in `localStorage`; every
      scripted call is in the OpenAPI; CSP and XSS rules unchanged.

---

### #44: Dashboard visual telemetry overhaul (heartbeat bars, latency charts, UX polish)

**Labels:** `enhancement` `area:api` `area:telemetry` `accessibility`
**Depends on:** #38, #40
**Branch:** `feat/44-dashboard-visual-overhaul`
**Refs:** ARCHITECTURE §8.5, §10 (rows 11, 12), §10.2, §15.

**Scope**
- Restyle `api/static/dashboard.html`: obsidian/slate surfaces (light variant), tabular numerals,
  `cubic-bezier(0.16, 1, 0.3, 1)` motion, pulsing beacons, skeleton loaders, bottom-right toasts.
- Token bar collapses to a Connected pill; `1h | 24h | 7d | 30d` window switcher (row 12) with
  p50/p95/p99; balanced summary cards with meters.
- Heartbeat bar per monitor and a response-time chart in the Checks drawer from one
  `probe-runs?limit=30` page per monitor per refresh (row 11). Inline SVG and CSS only.
- Add-monitor modal with Healthz, Web Page and REST API presets; audit severity filter pills,
  `AUD001`–`AUD007` rule badges and a drag-and-drop upload zone.

**Out of scope:** new API routes or schemas, long-range history, a theme toggle, monitor editing.

**Acceptance criteria**
- [ ] No new dependency; one nonce-tagged `<script>` and `<style>`; no external resource or `url(`.
- [ ] CSP, headers, XSS rules and the token storage rules unchanged.
- [ ] Connected pill with Disconnect; window switcher with exactly the `UptimeWindow` values.
- [ ] 30-tick heartbeat bar with tooltips; drawer chart with p50/p95/p99 above the 10 latest checks.
- [ ] Modal with three presets; severity pills, rule badges and drop zone; the forms still post
      the documented fields.
- [ ] Toasts, skeletons, beacons; motion off under `prefers-reduced-motion`.
- [ ] ARCHITECTURE §10.2, README and CHANGELOG updated.

---

### #46: Dashboard precision telemetry aesthetic, theme switcher and header cleanup

**Labels:** `enhancement` `area:api` `accessibility`
**Depends on:** #44
**Branch:** `feat/46-precision-telemetry-ui`
**Refs:** ARCHITECTURE §10.2, §15, §16.

**Scope**
- Restyle `api/static/dashboard.html` as a precision console: 3–6 px radii and 1 px hairlines
  instead of pills; flat KPI cells with uppercase monospace labels, 6 px square indicators and
  no glows, rings or meter bars; monochrome primary actions; colour for telemetry state only.
- Technical section headers (`MONITORS · 1 TOTAL · 24H`, `INCIDENTS · 0 OPEN`).
- Header **Dark / Light** toggle: OS default, the choice kept in `localStorage["pulseops.theme"]`.
- Compact icon+label **Refresh** that spins while loading, segmented window bar, `Auto 10s`.
- Fix the placeholder square drawn under an empty table: one full-width line of text instead.

**Out of scope:** new API routes or schemas, layout restructuring, new dependencies.

**Acceptance criteria**
- [ ] No new dependency; one nonce-tagged `<script>` and `<style>`; no external resource, `url(`
      or `style=` attribute; CSP and XSS rules unchanged.
- [ ] No `999px` radius; radii 3–6 px; no radial glows, pulsing rings or KPI meters.
- [ ] Monochrome primary buttons and switch in both themes; no indigo accent.
- [ ] `MONITORS · N TOTAL · WINDOW` and `INCIDENTS · N OPEN` headers.
- [ ] Theme toggle switches `data-theme` at once, defaults to the OS, persists under
      `pulseops.theme`; `localStorage` holds only the opted-in token and the theme.
- [ ] Refresh icon spins while a fetch is in flight; `Auto 10s` switch; segmented window bar.
- [ ] Empty tables show one full-width line (`No incidents recorded`).
- [ ] Checked in headless Chromium, both themes, 1366 and 1440 px, zero CSP violations.
- [ ] ARCHITECTURE §10.2 / §15 / §16, README and CHANGELOG updated.

---

## v0.3.0

### #48: TLS certificate expiry tracking and warning alerts

**Labels:** `enhancement` `area:probes` `area:incidents` `area:db` `area:api`
**Depends on:** #40, #46
**Branch:** `feat/48-tls-expiry`
**Refs:** ARCHITECTURE §1, §2, §3, §5, §6.3, §6.4, §7.3, §8.6, §9.3, §10.1, §10.2, §11, §14, §15,
§16, ADR-12.

**Scope**
- No new dependency: stdlib `ssl`, `socket` and `asyncio` for the handshake (the CA bundle is
  httpx's, as for the HTTP prober), so the image stays well under 300 MB.
- `probes/tls.py`: `TlsInspector` reads the leaf certificate's `notAfter` over an SNI handshake
  with `CERT_REQUIRED` and hostname checking under the monitor's timeout, concurrently with each
  **scheduled** probe of an `https` monitor with `verify_tls=true`. `http` targets are skipped
  and cleared. Failures are non-fatal (`tls.inspection_failed`, state unchanged).
- `domain/tls_policy.py`: `> 14 d` → `none`, `≤ 14 d` → `warning`, `≤ 7 d` → `critical`,
  `≤ 0` → `expired`; alert only on a move to a worse level; a renewal resets silently.
- Alembic revision `ec4f3bb1b9e7`: nullable `monitors.tls_expires_at`, `monitors.tls_alert_level`
  (`none | warning | critical | expired`, default `none`, CHECK `ck_monitors_tls_alert_level`).
- `MonitorRead` (API) and `pulseops monitor show` (table and `--json`) expose both fields; a
  `tls.expiry` webhook alert with a `tls` payload block, sent after the commit.
- Dashboard: a compact `TLS` column (`64d`, amber ≤ 14 d, crimson ≤ 7 d / `exp`, `—` for HTTP or
  unknown) and the exact UTC expiry in the **Checks** drawer header.

**Out of scope:** `verify_tls=false` monitors, intermediate certificates, OCSP/CRL, configurable
thresholds, inspecting less often than every scheduled probe.

**Acceptance criteria**
- [ ] No new runtime or dev dependency.
- [ ] `notAfter` parsed to aware UTC; SNI, `CERT_REQUIRED` and hostname checking; bounded deadline.
- [ ] `http://` targets never inspected and cleared.
- [ ] Inspection errors log a warning and leave the probe run, status, streaks, incidents and
      stored TLS state unchanged.
- [ ] Migration with a working downgrade; round trip and `alembic check` pass.
- [ ] API and `monitor show` (table and `--json`) include `tls_expires_at` and `tls_alert_level`.
- [ ] Thresholds as above; alerts only on escalation, after the commit; no repeat at the same
      level; renewal resets to `none` without an alert; manual probes never touch TLS state.
- [ ] Dashboard TLS column and drawer expiry; the table fits at 1366 and 1440 px; CSP/XSS rules
      unchanged.
- [ ] ARCHITECTURE, README, BACKLOG and CHANGELOG updated.

### #50: Webhook retries, delivery history, test alert, and KPI subtitle polish

**Labels:** `enhancement` `area:db` `area:api` `area:cli` `area:worker`
**Depends on:** #40, #46, #48
**Branch:** `feat/50-reliable-alerts`
**Refs:** ARCHITECTURE §1, §2, §5, §6.1, §6.3, §6.4, §8.6, §9.1, §10, §10.2, §11, §13, §14, §15,
§16, ADR-11, ADR-13.

**Scope**
- No new dependency (httpx, stdlib, SQLAlchemy, Alembic, FastAPI, Typer).
- Bounded retries: up to 3 attempts per alert, 5 s each, with 1 s and 2 s of backoff, only for
  network and timeout errors, HTTP 429 and 5xx. Dispatch stays after the commit and off the
  caller's path; closing the notifier wakes a pending backoff at once.
- Alembic revision `575d9f726d17`: `alert_deliveries` (`event_type` incl. `alert.test`,
  `severity`, `title`, `monitor_id` FK `ON DELETE SET NULL`, `monitor_name` snapshot, `status`
  `delivered | failed`, `attempts`, `http_status`, sanitized `error_summary`, `created_at`,
  `completed_at`), one row per finished delivery, pruned by the daily retention job.
- `GET /api/v1/alerts/deliveries` (`status?`, `limit`, `offset`) and `POST /api/v1/alerts/test`
  (`409 webhook_not_configured` without a webhook); `pulseops alert test` and
  `pulseops alert deliveries` with `--json`.
- Dashboard `ALERTS · <N> RECENT` panel with a **Test alert** button and a delivery log; KPI
  captions that never clip mid-word at 1366 and 1440 px.

**Out of scope:** a durable retry queue, honouring `Retry-After`, re-sending a delivery from the
history, several webhooks, per-monitor routing, signed payloads.

**Acceptance criteria**
- [x] No new runtime or dev dependency.
- [x] At most 3 attempts with 1 s / 2 s backoff; only network/timeout errors, 429 and 5xx retry;
      other 4xx fail after one attempt; tests use an injected sleep (no real waits).
- [x] Shutdown interrupts a pending backoff at once and still records the delivery as failed.
- [x] Probe, incident, TLS and audit transactions are unaffected by webhook failures and never
      wait on a delivery.
- [x] The webhook URL and its tokens never appear in logs, `error_summary` or API/CLI output.
- [x] Migration with a working downgrade; round trip and `alembic check` pass; deleting a
      monitor sets `monitor_id` to `NULL` and keeps the name snapshot.
- [x] Retention prunes delivery rows older than the retention window.
- [x] `GET /api/v1/alerts/deliveries` lists newest first with an optional `status` filter.
- [x] `POST /api/v1/alerts/test` delivers and records an `alert.test`; `409
      webhook_not_configured` (problem+json) when no webhook is set.
- [x] `pulseops alert test` / `pulseops alert deliveries` with `--json` and documented exit codes.
- [x] Dashboard Alerts panel, Test alert busy state and toasts, delivery table and empty state;
      KPI captions fit at 1366 and 1440 px; CSP/XSS dashboard tests green.
- [x] ARCHITECTURE, README, BACKLOG and CHANGELOG updated.

### #52: Public status page, mobile responsive layout, favicon, and typography polish

**Labels:** `enhancement` `area:api` `accessibility`
**Depends on:** #38, #46, #50
**Branch:** `feat/52-status-page-and-ui-polish`
**Refs:** ARCHITECTURE §1, §2, §5, §9.1, §10, §10.2, §10.3, §13, §15, §16, ADR-14.

**Scope**
- No new dependency (FastAPI, SQLAlchemy, the standard library); the image stays well under
  300 MB.
- `GET /api/v1/public/status`: anonymous (the only `/api/v1/public/*` route), sanitized
  `PublicStatusRead`: overall `operational | degraded | major_outage`, `generated_at`, enabled
  monitors' `name`, `status`, `uptime_24h`, `uptime_7d` and last 30 scheduled checks
  (`status` + `checked_at`), and open incidents (`monitor_name`, `status`, `opened_at`, a
  name-only `title`). Paused monitors and their incidents left out; at most five statements.
- `PULSEOPS_PUBLIC_STATUS_ENABLED` (default `true`); `false` → `404 status_page_not_found`.
- `GET /status`: self-contained page in the precision telemetry design, Dark / Light toggle,
  30 s auto-refresh, the dashboard's CSP and headers, `textContent` only, theme-only storage.
- `GET /favicon.svg` (not in OpenAPI) linked by both pages; the dashboard drops the version
  subtitle, gets a 19 px / 700 wordmark, `<title>PulseOps</title>`, a Status page link and
  stronger heading, label, header, tab, filter and name weights.
- Responsive breakpoints at 1100 px (4-column KPI strip) and 768 px (stacked, labelled table
  rows), and 2-column KPI cells on phones (≤ 560 px), on both pages.

**Out of scope:** per-monitor opt-in to the public page, custom branding or domains, incident
updates and maintenance windows, rate limiting of the public route, other uptime windows.

**Acceptance criteria**
- [x] No new runtime or dev dependency.
- [x] `GET /api/v1/public/status` answers without a token even when `PULSEOPS_API_TOKEN` is set,
      and returns exactly the documented fields; overall state follows the documented rule.
- [x] Leakage tests: no monitor URL, keyword, probe error text, HTTP status code, latency,
      incident `last_error`, audit report, alert delivery, webhook URL or API token; paused
      monitors and their incidents are absent.
- [x] A constant number of SQL statements whatever the number of monitors.
- [x] `PULSEOPS_PUBLIC_STATUS_ENABLED=false` → `404 status_page_not_found` on both routes.
- [x] `GET /status` with the `/dashboard` CSP and headers, a fresh nonce, no inline handlers,
      `style` attributes, HTML sinks or `url(`, theme-only `localStorage`, 30 s refresh.
- [x] `GET /favicon.svg` as `image/svg+xml` with cache and `nosniff` headers, outside OpenAPI,
      referenced by both pages.
- [x] Dashboard header without the version subtitle, 19 px / 700 wordmark, `<title>PulseOps</title>`,
      Status page link; `<title>PulseOps · Status</title>`.
- [x] Breakpoints at 1100 and 768 px; headless Chromium, dark and light, at 390, 768, 1366 and
      1440 px: favicon loads, no CSP violation, no horizontal overflow, no clipped KPI caption
      at 1366 and 1440 px.
- [x] ARCHITECTURE, README, BACKLOG and CHANGELOG updated.

### #54: Edit monitor modal, persistent log watcher offsets, and Dependabot cleanup

**Labels:** `enhancement` `area:api` `area:worker` `area:ci`
**Depends on:** #36, #38, #52
**Branch:** `feat/54-edit-monitor-and-watcher-offsets`
**Refs:** ARCHITECTURE §1, §2, §5, §6.1, §6.3, §6.4, §10.2, §11, §12.5, §13, §14, §15, §16,
ADR-9, ADR-15.

**Scope**
- No new dependency; the image stays well under 300 MB.
- Dashboard **Edit** action on every monitor row and stacked mobile card, between **Pause /
  Resume** and **Checks**. It reuses the monitor modal in edit mode, pre-filled from
  `MonitorRead` (name, URL, method, interval, timeout, expected codes, keyword and a new
  **Verify TLS certificate** switch), and sends only the changed fields through the unchanged
  `PATCH /api/v1/monitors/{monitor_id}`; a cleared keyword is `null`, no change sends nothing.
  `422` / `409` / `404` stay in the modal; success toasts and refreshes. History, incidents and
  alert deliveries are kept. No API contract change.
- Alembic revision `e53e3a965238`: table `log_watch_offsets` (`path_key` unique, `file_device`
  and `file_inode` as decimal strings or both `NULL`, `byte_offset` BIGINT ≥ 0, optional
  `monitor_id` FK `ON DELETE SET NULL`, `updated_at`).
- Worker watches resume from the saved offset when the file identity matches (or is unknown)
  and the file is not shorter; restart at byte 0 after a rotation or truncation; start at EOF
  when nothing was saved. The offset is saved after each handled batch and never past an
  unfinished trailing line. `audit watch` keeps no position.
- Dependabot ignores `postgres` semver-major bumps in `docker-compose`; README cleanup (release
  badge, beta note, Dependabot ecosystems, project tree, watcher and dashboard text). The
  version in `pyproject.toml` stays `0.2.0` until the release PR.

**Out of scope:** pruning offset rows of paths no longer watched, a CLI to reset a watch's
offset, persisting `audit watch` positions, content fingerprints against inode reuse, editing
thresholds, redirects or the cooldown from the dashboard, and the v0.3.0 version bump.

**Acceptance criteria**
- [x] An **Edit** button between **Pause / Resume** and **Checks** on desktop rows and mobile
      cards.
- [x] The modal opens as **Edit monitor**, pre-filled, presets hidden, **Save changes**.
- [x] `PATCH` with only the changed fields (`keyword: null` to clear); no request when unchanged.
- [x] `422`, `409 monitor_name_taken` and `404` shown in the modal; success toasts and refreshes;
      probe runs, incidents and deliveries kept.
- [x] Headless Chromium, dark and light, at 390, 768, 1366 and 1440 px: no sideways scroll, the
      monitors table fits at 1366 and 1440 px, zero CSP violations.
- [x] Migration creates `log_watch_offsets` and downgrades cleanly; `alembic check` is clean.
- [x] Restart resumes from the saved offset (identity match, size ≥ offset) and audits the lines
      written meanwhile; rotation and truncation restart at byte 0; no saved row starts at EOF.
- [x] The offset is saved only after a handled batch and never past a partial line; a crash
      mid-batch re-audits the batch after a restart.
- [x] Dependabot ignores `postgres` majors; README aligned; `pyproject.toml` version unchanged.
- [x] ARCHITECTURE (§12.5, ADR-15 amending ADR-9), README, BACKLOG and CHANGELOG updated.

---

## Unreleased

### Worker heartbeat and freshness (no GitHub issue)

**Goal:** a dead worker, a late check or an installation with nothing checked never looks healthy on
`/status` or `/dashboard`.

**Scope** (ARCHITECTURE §8.7, §10.2, §10.3, ADR-16)
- Alembic revision `62d7c614ebdd`: single-row table `worker_heartbeats`; a `heartbeat` worker job
  every 15 s.
- `/readyz` reports the worker (still 200), `MonitorRead.overdue`, `PublicStatusRead.stale`,
  `PublicMonitor.overdue`, and the overall public status `unknown`.
- Stale, overdue, unknown and empty states on both pages; the status page drops its last view
  after 90 s without an answer; timeouts are red on both pages.

**Out of scope:** alerting on a dead worker, detecting duplicate workers, a CLI view of the
heartbeat, a `pulseops db downgrade` command and configurable thresholds.

**Acceptance criteria**
- [x] A stale or missing worker never reads `operational`, `Ready` or `Updated`.
- [x] Zero monitors and all-unknown monitors read `unknown`.
- [x] **Last check** marks a check that is late for its monitor's own interval.
- [x] The heartbeat runs while every probe slot is busy.
- [x] The migration downgrades cleanly; `alembic check` is clean.

### Bounded audit data, interrupted audits and the overview endpoint (no GitHub issue)

**Goal:** no table grows without limit, no audit stays `running` forever, and a dashboard refresh costs
the same few requests however many monitors there are.

**Branch:** `feat/bounded-data-overview`

**Scope** (ARCHITECTURE §8.5, §10 row 24, §10.2, §12.1, §13, ADR-17)
- Alembic revision `d8420885423b`: four indexes, no table or column.
- `PULSEOPS_AUDIT_RETENTION_DAYS` and an `audit_retention` job; every prune in batches of 500.
- An `audit_recovery` job: audits still `running` after 15 min become `failed`; a late result wins.
- `GET /api/v1/overview`, used by the dashboard instead of two requests per monitor.

**Out of scope:** the `alert_deliveries` schema, a durable alert queue and dead-worker alerts (the
next change, which must amend ADR-13 and keep the prune away from pending rows); `webhook_configured`
in the API, which belongs with that change; the `request(s)` wording of AUD002, AUD004 and AUD005; a
browser smoke test in CI.

**Acceptance criteria**
- [x] Audit reports past their retention are pruned; a failed or stopped prune keeps its finished
      batches and the next run continues.
- [x] Every batch finds its rows through an index (SQLite query plan).
- [x] An interrupted audit reads `failed` with its reason; a late result clears it.
- [x] The overview equals `UptimeService` in all four windows, in four statements per page.
- [x] The dashboard makes no per-monitor request except for open **Checks** drawers.
- [x] The migration's downgrade drops only the four indexes; `alembic check` is clean.
- [ ] `EXPLAIN (ANALYZE, BUFFERS)` of the `30d` overview on a PostgreSQL with production-sized
      history (measured on SQLite only so far).

### Durable alert outbox and webhook visibility (no GitHub issue)

**Goal:** an incident that was recorded is also announced, whatever happens to the worker or the webhook
in between, and the dashboard never suggests that alerts work when they cannot go out.

**Branch:** `feat/durable-alert-outbox`

**Scope** (ARCHITECTURE §8.6, §10 row 25, §10.2, ADR-18, which amends ADR-11 and ADR-13)
- Alembic revision `19b00d2d55d5`: table `alert_outbox` and the nullable
  `worker_heartbeats.alert_webhook_configured`. `alert_deliveries` is unchanged.
- Alerts queued in the probe's or audit's own transaction; an `alert_dispatch` job every 5 s with a
  30 s claim, 10 attempts, `Retry-After` for the whole queue and per-monitor order.
- `GET /api/v1/alerts/status` and the Alerts panel's states.
- Moved here from the Icebox: the durable retry queue and honouring `Retry-After`.

**Out of scope:** alerting on a dead worker, repeat reminders while a monitor stays down, several
webhooks, re-sending from the history (all in the Icebox), and detecting that the API and the worker
have different URLs.

**Acceptance criteria**
- [x] A rolled-back probe or audit leaves no alert; a committed one leaves exactly one.
- [x] An alert survives a restart, and one whose sender died is sent again after 30 s with the same `id`.
- [x] Two senders never send one claimed alert twice; a sender that lost its claim changes nothing.
- [x] `Retry-After` only ever moves alerts later; `created_at` ties go by `id`; alerts without a monitor
      never wait for each other.
- [x] Nothing is queued without a webhook; alerts waiting when the URL is removed are kept.
- [x] The prune never deletes a waiting alert.
- [x] The downgrade keeps `alert_deliveries`; `alembic check` is clean.
- [ ] The outbox tests on PostgreSQL (the CI job; not run locally).

### Bug: `/status` fails with more than 500 enabled monitors (no GitHub issue)

`ProbeRunRepository.latest_outcomes` builds one `UNION ALL` branch per enabled monitor, and SQLite
refuses more than 500 (`too many terms in compound SELECT`), so `GET /api/v1/public/status` fails. The
overview is safe: it reads at most 200 monitors per page. Not fixed yet; found while planning the
overview.

- [ ] The public status answers with 501 enabled monitors on SQLite, for example by splitting the
      monitors into chunks, with a regression test.

---

## Icebox (post-v0.1; not scheduled)

- Notifications beyond the #40 webhook: email, several targets, per-monitor routing and alert
  cooldowns, signed (HMAC) payloads.
- Alert follow-ups to #50 and ADR-18: re-sending a failed delivery from the history, repeat reminders
  while a monitor stays down, and a test alert sent through the worker.
- Dead-worker alerts: an outgoing heartbeat ping from the worker to an external dead man's switch.
- Prometheus `/metrics` (probe latency histogram, incident gauges) and OpenTelemetry traces.
- Custom request headers and bodies (with secret masking), TCP/DNS probes.
- TLS follow-ups to #48: expiry for `verify_tls=false` monitors, intermediate-certificate expiry,
  configurable thresholds, and inspecting less often than every scheduled probe.
- A Postgres advisory-lock leader election so several worker replicas can run safely.
- A `pulseops status` live dashboard (`rich.live`) and `DELETE /api/v1/audit-reports/{id}`.
- Configurable audit rule thresholds per monitor, and additional formats (Apache, Caddy JSON).
- Multi-arch (arm64) images and a Helm chart.
- Long-range probe history in the web dashboard (#44 charts the latest 30 checks).
- Status page follow-ups to #52: per-monitor opt-in and display names, incident updates and
  maintenance windows, resolved-incident history, and rate limiting of the anonymous route.
- Live watcher follow-ups to #54: prune `log_watch_offsets` rows of paths no longer watched, a
  CLI to reset a watch's offset, and a content fingerprint to tell a reused inode apart.
