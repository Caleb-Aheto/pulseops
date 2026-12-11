# PulseOps

**Self-hosted Service Telemetry, Log Audit & Synthetic Uptime Engine.**

PulseOps probes your HTTP services on a schedule and records every result. It opens and resolves
incidents with flap protection, reports uptime and latency percentiles, and audits access logs
against deterministic rules. You can drive it from a CLI (`typer` + `rich`), a REST API
(FastAPI), or a background worker (APScheduler).

> 🚧 **Status: pre-alpha.** The engineering foundation is in place, and features are delivered
> issue by issue from [`BACKLOG.md`](BACKLOG.md).

## Documentation

| Document | Purpose |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | System design, data model, API contract, error and cooldown rules |
| [`BACKLOG.md`](BACKLOG.md) | The 12 sequenced issues to v0.1.0 |
| [`CLAUDE.md`](CLAUDE.md) | Mandatory workflow and coding rules for Claude Code and contributors |

## Tech stack

Python 3.12+ · uv · Typer + Rich · FastAPI + pydantic-settings · SQLAlchemy 2 (asyncio) with
aiosqlite / asyncpg · Alembic · APScheduler 3 · httpx · pytest + pytest-asyncio + respx · Ruff

## Development

```bash
uv sync                                  # create .venv with runtime + dev dependencies
uv run ruff format . && uv run ruff check .
uv run pytest
```

## License

MIT
