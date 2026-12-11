# PulseOps

[![CI](https://github.com/Caleb-Aheto/pulseops/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/Caleb-Aheto/pulseops/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![uv](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/uv/main/assets/badge/v0.json)](https://github.com/astral-sh/uv)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Self-hosted Service Telemetry, Log Audit & Synthetic Uptime Engine.**

PulseOps probes your HTTP services on a schedule and records every result. It opens and resolves
incidents with flap protection, reports uptime and latency percentiles, and audits access logs
against deterministic rules. You drive it from a CLI (`typer` + `rich`), a REST API (FastAPI), or
a background worker (APScheduler). All three share one async service layer over SQLite or
PostgreSQL.

> 🚧 **Status: pre-alpha.** The engineering foundation is in place, and features land issue by
> issue from [`BACKLOG.md`](BACKLOG.md). Commands below work once the issue noted beside them is
> merged. See the [roadmap](#roadmap).

## Architecture

```text
  ┌──────────────┐              ┌──────────────────────────┐
  │   Operator   │              │  API consumers (curl,    │
  │   (shell)    │              │  scripts, dashboards)    │
  └──────┬───────┘              └────────────┬─────────────┘
         │ argv                              │ HTTP/JSON  (Bearer token,
         │                                   │ RFC 9457 problem+json errors)
         ▼                                   ▼
  ┌──────────────┐   ┌──────────────────────────────┐   ┌───────────────────────────────┐
  │ pulseops CLI │   │ pulseops serve               │   │ pulseops worker               │
  │ typer + rich │   │ FastAPI + uvicorn            │   │ APScheduler AsyncIOScheduler  │
  │              │   │ routers ─► services          │   │  ├─ reconcile   (every 15 s)  │
  │              │   │ (optional embedded worker)   │   │  ├─ probe:<id>  (per monitor) │
  └──────┬───────┘   └──────────────┬───────────────┘   │  └─ retention   (daily)       │
         │ in-process               │ in-process        └───────────────┬───────────────┘
         └──────────────┬───────────┴───────────────────────────────────┘
                        ▼
  ┌──────────────────────────────────────────────────────────────────────────────────┐
  │ Service layer: pulseops.services  (async, framework-free, unit-of-work per call) │
  │  MonitorService · ProbeService · IncidentService · UptimeService ·               │
  │  AuditService · RetentionService                                                 │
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

Full design: [`ARCHITECTURE.md`](ARCHITECTURE.md), covering layering rules, the data model, probe
semantics, the incident state machine, the API contract and the decision log.

## Features

- **Synthetic uptime probes**: per-monitor interval, timeout, expected status codes and an
  optional body keyword. A hard per-probe deadline, retries for transient network errors only,
  and every outcome classified (`success`, `failure`, `timeout`, `error`) with a precise
  `error_type`.
- **Incident lifecycle**: opens after *N* consecutive failures and resolves after *M*
  consecutive successes. A **reopen cooldown** suppresses flapping by reopening the last
  incident instead of creating a new one. The database guarantees at most one open incident
  per monitor.
- **Telemetry**: uptime %, p50/p95/p99 latency, incident count and downtime over `1h`, `24h`,
  `7d` and `30d` windows.
- **Log audit**: upload nginx `combined` or JSON Lines access logs and get status and latency
  aggregates plus rule-based findings (5xx rate, error bursts, slow p95, sensitive-path
  scanning, noisy clients, auth failures). Streaming and memory-bounded, and raw lines are never
  stored.
- **One codebase, three entry points**: CLI, REST API (RFC 9457 problem+json errors, bearer-token
  auth) and a singleton scheduler worker.
- **Portable persistence**: SQLite for development, PostgreSQL for production, and Alembic
  migrations shipped inside the package.

## Roadmap

| Phase | Issues | Delivers |
|---|---|---|
| 1. Foundation | #2–#4 | Package skeleton and CLI, settings/errors/clock/logging, database and migrations (`pulseops db`) |
| 2. Synthetic uptime engine | #5–#8 | Monitors (`pulseops monitor`), HTTP prober, incident pipeline, scheduler worker (`pulseops worker`) |
| 3. Telemetry and log audit | #9–#11 | Uptime and latency stats, audit engine, `pulseops audit` |
| 4. HTTP API and release | #12–#14 | API (`pulseops serve`), all endpoints, container image, v0.1.0 |

## Quickstart (local, uv)

Requires [uv](https://docs.astral.sh/uv/) ≥ 0.13. It installs Python 3.12+ for you if needed.

```bash
git clone https://github.com/Caleb-Aheto/pulseops.git && cd pulseops
uv sync                                         # runtime + dev dependencies in .venv

uv run pulseops db upgrade                      # create ./pulseops.db (SQLite)        [#4]
uv run pulseops serve --embedded-worker         # API + scheduler on 127.0.0.1:8000   [#12]
```

In a second terminal:

```bash
uv run pulseops monitor add example https://example.com --interval 60 --expect 200   # [#5]
uv run pulseops monitor list                                                          # [#5]
uv run pulseops monitor check example        # manual probe; exit code 10 if not up    [#7]
uv run pulseops audit run access.log --format nginx_combined                          # [#11]
curl -s http://127.0.0.1:8000/healthz                                                 # [#12]
```

Without `PULSEOPS_API_TOKEN` the API is open, which is why it binds to loopback only. `serve`
refuses a non-loopback `--host` unless a token is set.

## Docker Compose

`compose.yaml` runs **postgres** (`postgres:17-alpine`), **api** (`pulseops serve --host 0.0.0.0
--port 8000`, published on `127.0.0.1:8000`) and **worker** (`pulseops worker`). The api applies
migrations before it starts serving. The worker starts once the api reports ready.

```bash
# 1. Secrets (.env is git-ignored; Compose refuses to start without both values)
cat > .env <<ENV
POSTGRES_PASSWORD=$(openssl rand -hex 24)
PULSEOPS_API_TOKEN=$(openssl rand -hex 32)
ENV

# 2. Build and start, waiting for health checks
docker compose up -d --build --wait

# 3. Use the API
export PULSEOPS_API_TOKEN=$(grep PULSEOPS_API_TOKEN .env | cut -d= -f2)
curl -s -H "Authorization: Bearer $PULSEOPS_API_TOKEN" http://127.0.0.1:8000/api/v1/monitors

# 4. Run CLI commands inside the stack
docker compose exec api pulseops monitor list

# Logs / stop / wipe
docker compose logs -f api worker
docker compose down          # keep data
docker compose down -v       # also delete the Postgres volume
```

The containers run as non-root uid 10001 with a read-only root filesystem, all capabilities
dropped and `no-new-privileges`. Run **one** worker only. The stack becomes CI-verified in #14.
Until then, treat it as a preview.

## Configuration

All settings are environment variables prefixed `PULSEOPS_` (a `.env` file is also read). The
full table is in [ARCHITECTURE §13](ARCHITECTURE.md#13-configuration). The most important ones:

| Variable | Default | Purpose |
|---|---|---|
| `PULSEOPS_DATABASE_URL` | `sqlite+aiosqlite:///./pulseops.db` | `postgresql://…` is accepted and normalised to asyncpg |
| `PULSEOPS_API_TOKEN` | *(unset)* | Bearer token for `/api/v1/*`. Required to bind a non-loopback host. |
| `PULSEOPS_MAX_CONCURRENT_PROBES` | `20` | Global probe concurrency |
| `PULSEOPS_RETENTION_DAYS` | `30` | Probe history kept |
| `PULSEOPS_AUDIT_MAX_UPLOAD_BYTES` | `52428800` | Log upload cap (50 MiB) |

## Development

```bash
uv sync
uv tool install pre-commit && pre-commit install
uv run ruff format . && uv run ruff check .
uv run pytest --cov
```

Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a PR. The complete coding and workflow
rules, which Claude Code follows too, are in [`CLAUDE.md`](CLAUDE.md).

## Project documents

| Document | Purpose |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System design, data model, API contract, error and cooldown rules |
| [`BACKLOG.md`](BACKLOG.md) | The sequenced issues to v0.1.0 |
| [`CLAUDE.md`](CLAUDE.md) | Mandatory workflow and coding rules (Claude Code and humans) |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | How to set up, branch, commit and open PRs |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting and security model |

## Security

Please report vulnerabilities privately. See [`SECURITY.md`](SECURITY.md).

## License

[MIT](LICENSE) © Caleb Kwaku Aheto
