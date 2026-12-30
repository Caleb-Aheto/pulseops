# Contributing to PulseOps

Thanks for your interest in PulseOps! This guide covers how to set up, how work flows from an
issue to a merged PR, and what "done" means here.

> **[`CLAUDE.md`](CLAUDE.md) is the full rulebook for coding and workflow.** It is written for
> Claude Code but applies to every contributor, human or AI. This document is the friendly
> summary. If they ever disagree, `CLAUDE.md` wins.

## Ground rules

- **Issue first.** Every change starts from a GitHub issue with acceptance criteria. Planned
  work is in [`BACKLOG.md`](BACKLOG.md). For anything else, open an issue using one of the
  templates before writing code.
- **One issue → one branch → one PR.**
- **Design lives in [`ARCHITECTURE.md`](ARCHITECTURE.md).** A PR that changes a public contract
  (API paths or schemas, error `code`s, CLI flags, exit codes, enum values, config variables)
  updates that document in the same PR.
- **Security problems are never filed publicly.** See [`SECURITY.md`](SECURITY.md).

## Development setup

Prerequisites: [uv](https://docs.astral.sh/uv/) ≥ 0.13 (it will fetch Python 3.12+ if needed),
Git, and optionally Docker with Compose v2.

```bash
git clone https://github.com/Caleb-Aheto/pulseops.git
cd pulseops
uv sync                                   # .venv with runtime + dev dependencies
uv tool install pre-commit                # once per machine
pre-commit install                        # ruff, uv-lock and hygiene hooks on every commit
uv run pytest -q                          # sanity check
```

Always run tools through `uv run …`. Do not use `pip`, an activated venv or a bare `pytest`.

## Workflow

1. **Pick an issue** and make sure every issue in its *Depends on* line is merged.
2. **Branch** from an up-to-date `main`:
   ```bash
   git switch main && git pull --ff-only
   git switch -c feat/<issue-number>-<short-slug>     # e.g. feat/6-http-prober
   ```
3. **Implement with tests.** Every acceptance criterion maps to at least one named test.
4. **Commit** with [Conventional Commits](https://www.conventionalcommits.org/):
   `feat(probes): add HttpProber with outcome classification (#6)`.
   Types are `feat`, `fix`, `refactor`, `test`, `docs`, `chore`, `ci` and `build`. The scope is the
   package name.
5. **Run the Verification Gate** (also in `CLAUDE.md` §3). Every step must pass:
   ```bash
   uv lock --check
   uv run ruff format .
   uv run ruff check . --fix
   uv run ruff format --check .
   uv run ruff check .
   uv run pytest --cov --cov-report=term-missing     # coverage gate: 85 %
   ```
6. **Open a PR** against `main`. The body must contain `Closes #<n>`, the issue's acceptance
   criteria with each box ticked, and the tail of the gate output under `## Verification`.
7. **CI must be green.** Branch protection requires the `ci-ok` check (lint, tests on Python
   3.12/3.13/3.14, PostgreSQL tests, the Docker and browser smoke tests). PRs are squash-merged,
   so the PR title becomes the commit message and must itself be a Conventional Commit.

## Standards at a glance

| Topic | Rule |
|---|---|
| Layout | `src/pulseops/`. Absolute imports only (`from pulseops.x import y`). Respect the layer table in ARCHITECTURE §4 (enforced by `tests/test_architecture.py`). |
| Types | Fully annotated, Python 3.12 syntax, no `from __future__ import annotations`, `Any` only with a justified `noqa` |
| Async | Async SQLAlchemy only. Never block the event loop. Time comes from `pulseops.core.clock` (aware UTC). |
| Errors | Services raise `pulseops.core.errors` types only. Narrow `except`s. No swallowed errors. |
| Tests | No real network (`respx`). Real SQLite/Postgres, no mocked sessions. No sleeping (frozen clock). Warnings are errors. |
| Migrations | Alembic autogenerate, then review. Never edit a merged migration. Every revision has a `downgrade()`. |
| Dependencies | `uv add` / `uv add --dev` only when the issue needs them. Never hand-edit `uv.lock`. |
| Lint and format | Ruff is the only style authority. Don't weaken its config to pass. |

`CLAUDE.md` §6 lists the shortcuts that fail review (blanket `noqa`, skipped tests, lowered
coverage, edited merged migrations, and so on).

## Working with Claude Code

`CLAUDE.md` loads automatically in Claude Code sessions. A good starting prompt is:

> Implement issue #6 following CLAUDE.md. Confirm its dependencies are merged, create the
> branch, and run the Verification Gate before opening the PR.

Review AI-authored PRs exactly like human ones: check the tests against the acceptance criteria,
not just the green tick.

## Docker

```bash
docker compose up -d --build --wait      # needs .env; see README → Docker Compose
docker compose logs -f api worker
docker compose down                      # add -v to also delete the Postgres volume
```

CI's `docker` job builds the image and smoke-tests the Compose stack. Run the same checks
locally (needs `.env`):

```bash
docker build -t pulseops:local .
.github/scripts/docker-checks.sh image pulseops:local
.github/scripts/docker-checks.sh config
docker compose up -d --wait
set -a; . ./.env; set +a; .github/scripts/docker-checks.sh stack
docker compose down -v
```

## Browser smoke test

CI's `browser` job opens `/dashboard` and `/status` in headless Chromium. To run it locally, start a
server on a throwaway database the way the job in `.github/workflows/ci.yml` does, then use an
installed Chrome or Edge:

```bash
uv run --script .github/scripts/browser_smoke.py http://127.0.0.1:8000 --channel chrome
```

## Reporting bugs and requesting features

Use the issue forms (**Bug report** or **Feature request**). They ask for the version,
component and reproduction steps we need. Remove secrets and client IPs from any logs you paste.

## License

By contributing, you agree that your contributions are licensed under the
[MIT License](LICENSE) that covers this project.
