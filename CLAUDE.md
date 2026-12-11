# CLAUDE.md: Repository Instructions for Claude Code

These rules are **mandatory**. They override general habits and defaults. If a rule blocks you,
stop and ask. Do not work around it.

## 0. Orientation (read before every task)

- **What this is:** `pulseops`, a self-hosted Service Telemetry, Log Audit & Synthetic Uptime
  Engine. Python 3.12+, `src/` layout, managed by `uv`.
- **Source of truth, in priority order:**
  1. The GitHub issue (and its entry in `BACKLOG.md`): scope and acceptance criteria.
  2. `ARCHITECTURE.md`: layering (§4), data model (§6), probe semantics (§7), incident rules (§8),
     errors (§9), API contract (§10), CLI (§11), audit engine (§12), config (§13).
  3. This file: how to work.
- If the issue and `ARCHITECTURE.md` disagree, **stop and ask**. Do not pick one silently. If the
  agreed change alters the architecture, update `ARCHITECTURE.md` in the same PR.
- Work on **one issue at a time**. Implement only what that issue's scope lists.

## 1. Commands (always through `uv run`)

| Purpose | Command |
|---|---|
| Install / sync env (incl. dev group) | `uv sync` |
| Verify lockfile matches `pyproject.toml` | `uv lock --check` |
| Add a runtime dependency | `uv add "<pkg>>=X.Y"` (only if the issue requires it) |
| Add a dev dependency | `uv add --dev "<pkg>>=X.Y"` |
| Run the CLI | `uv run pulseops --help` |
| Format | `uv run ruff format .` |
| Lint (with safe autofix) | `uv run ruff check . --fix` |
| Test (fast, local) | `uv run pytest -q` |
| Test one area | `uv run pytest tests/services -q -k incident` |
| Test with coverage (as CI) | `uv run pytest --cov --cov-report=term-missing` |
| Apply migrations | `uv run pulseops db upgrade` (after #4) or `uv run alembic upgrade head` |
| New migration | `uv run alembic revision --autogenerate -m "<imperative summary>"` |
| Check models vs migrations drift | `uv run alembic check` |
| Run API (dev) | `uv run pulseops serve --embedded-worker` |
| Run worker | `uv run pulseops worker` |

**Never** use `pip`, `python -m pip`, `poetry`, `pipenv`, bare `python`, bare `pytest` or
`source .venv/bin/activate`. **Never** edit `uv.lock` by hand. **Never** downgrade or loosen a
pinned lower bound to make something pass.

## 2. Git workflow: one branch per issue

```bash
git switch main && git pull --ff-only
git switch -c feat/<issue-number>-<short-kebab-slug>     # e.g. feat/6-http-prober
# ... implement + tests ...
# run the Verification Gate (§3), then:
git add -A && git commit -m "feat(probes): add HttpProber with outcome classification (#6)"
git push -u origin HEAD
# write the PR body (template below) to a temp file OUTSIDE the repo, then:
gh pr create --base main --title "feat(probes): add HttpProber (#6)" --body-file /tmp/pr-6.md
```

- Branch name: **exactly** `feat/<issue-number>-<slug>`. The slug is 2–5 lowercase words joined
  by hyphens. Use the `feat/` prefix even for chores and fixes, so branches map 1:1 to issues.
- Commits use Conventional Commits: `type(scope): summary (#n)`. Types: `feat`, `fix`, `refactor`,
  `test`, `docs`, `chore`, `ci`, `build`. Scopes are the package names (`core`, `db`, `probes`,
  `worker`, `api`, `cli`, `audit`, `services`, `domain`).
- Keep commits small and logical. Each commit should pass `ruff` on its own.
- The PR body **must** include: `Closes #<n>`, a summary, an acceptance-criteria checklist copied
  from the issue with each item ticked, and the **Verification Gate output** (the last lines of
  each command).
- **Never** commit to `main`, force-push to `main`, rebase shared history, merge your own PR
  without being asked, or open a PR that spans two issues.
- Before starting issue N, confirm that every issue it depends on has been merged to `main`
  (`git log --oneline main`). If not, stop and say so.

## 3. Verification Gate (mandatory before every commit that opens or updates a PR)

Run **in this order**. Every step must pass. Do not open or update a PR otherwise.

```bash
uv lock --check
uv run ruff format .
uv run ruff check . --fix
uv run ruff format --check .
uv run ruff check .
uv run pytest --cov --cov-report=term-missing
```

- Coverage must stay ≥ 85 % (enforced by `fail_under`). New code must come with tests that
  exercise it. Do not lower the threshold.
- If a step fails, fix the **cause**. Re-run the **whole** gate after any fix.
- Ruff also formats the ```` ```python ```` blocks inside `*.md` files. When you edit code
  snippets in `ARCHITECTURE.md` or another doc, run the formatter before committing.
- If a migration changed: `uv run alembic upgrade head && uv run alembic check` on a fresh SQLite
  file, plus the downgrade/upgrade round-trip test.
- Paste the tail of each command's output into the PR body under `## Verification`.

## 4. Code conventions

### Imports and layout
- Code lives in `src/pulseops/`. Tests live in `tests/`, mirroring the package path
  (`src/pulseops/probes/http.py` → `tests/probes/test_http.py`).
- **Absolute imports only:** `from pulseops.services.monitors import MonitorService`. Relative
  imports are banned (ruff `TID252`). Never `import src...`, never touch `sys.path`, never add
  `conftest.py` path hacks. The package is installed editable by `uv sync`.
- Respect the layer table in `ARCHITECTURE.md` §4. `tests/test_architecture.py` enforces it:
  services never import FastAPI, Typer, Rich or APScheduler, and `domain` never does I/O.
- Do not import transitive dependencies (e.g. `starlette`, `anyio`, `greenlet`) directly unless
  they are declared in `pyproject.toml`. Exception: `starlette` types that FastAPI re-exports
  through `fastapi.*`; import them from `fastapi`.
- `__init__.py` files stay empty except for `pulseops/__init__.py` (`__version__`). No
  re-export barrels.

### Type hints (strict)
- **Every** function and method has fully annotated parameters and an explicit return type,
  including `-> None`. Ruff `ANN` enforces this. Tests may omit `-> None` on test functions only.
- Use Python 3.12 syntax: `X | None`, `list[int]`, `collections.abc` for `Iterable`/`Iterator`/
  `AsyncIterator`/`Callable`, PEP 695 generics (`def f[T](x: T) -> T`) and the `type Alias = ...`
  statement.
- **No** `from __future__ import annotations` (ADR-7).
- `Any` only at true boundaries (raw JSON, third-party callbacks), with a `# noqa: ANN401 - <reason>`.
- SQLAlchemy: `Mapped[...]` plus `mapped_column()` for every column. Relationships use
  `lazy="raise"`.
- Pydantic v2 only: `model_config = ConfigDict(...)`, `field_validator`/`model_validator`.
  Request models use `extra="forbid"`. Response models use `from_attributes=True`.
- FastAPI and Typer parameters use `Annotated[...]` style:
  `limit: Annotated[int, Query(ge=1, le=200)] = 50`.
- Value objects are `@dataclass(frozen=True, slots=True)`. Enums are `enum.StrEnum` in
  `pulseops.domain.enums`.

### Async, time, I/O
- All DB access is async (`AsyncSession`). One unit of work per service call:
  `async with session_factory() as session, session.begin():`. No sync engine anywhere.
- Never block the event loop: no `time.sleep`, `requests` or large sync file reads in
  coroutines. CPU-bound or sync work goes through `asyncio.to_thread`.
- Never swallow `asyncio.CancelledError`.
- **Time** comes only from `pulseops.core.clock` (`Clock`, `utcnow()`). Every datetime is
  timezone-aware UTC. `datetime.now()` without `tz`, `utcnow()` from `datetime` and naive
  datetimes are bugs (ruff `DTZ`).
- Services take a `Clock` (and a `sleep` callable where they wait) by injection, so tests freeze
  time.
- Outbound HTTP uses `httpx.AsyncClient` only.

### Errors and logging
- Raise only `pulseops.core.errors` exceptions from services (`ARCHITECTURE.md` §9). Never raise
  `HTTPException` outside `api/`, and never `typer.Exit` outside `cli/`.
- Catch the narrowest exception type. Bare `except:` and `except Exception:` are allowed **only**
  in the worker job wrapper and the prober's final fallback, as §9.3 specifies. Each must log with
  `exc_info=True`.
- Use `logging.getLogger(__name__)` with an `event` name and structured `extra=`. No `print()`.
  The CLI prints through its `rich.Console`.
- Never log secrets, tokens, full DB URLs with passwords, or raw uploaded log lines.

### Database and migrations
- Schema changes **only** through Alembic revisions in `src/pulseops/db/migrations/versions/`,
  autogenerated and then reviewed. Post-write hooks run ruff on new revisions automatically.
- **Never edit a migration that is already on `main`.** Add a new revision instead.
- Every revision must have a working `downgrade()`.
- `Base.metadata.create_all()` appears **only** in tests.
- Constraint names come from the naming convention. Do not hand-name them, except where §6
  already does.

## 5. Testing rules

- Use `pytest` plain functions and fixtures (no `unittest.TestCase`). `asyncio_mode = "auto"`,
  so write `async def test_...` with no decorator.
- **No real network.** Mock every outbound HTTP call with `respx` (`assert_all_mocked=True`). Do
  not use `localhost` services.
- **Real database, not mocks:** use the shared fixtures in `tests/conftest.py` (a fresh SQLite
  file under `tmp_path`, or Postgres when `PULSEOPS_TEST_DATABASE_URL` is set). Never mock
  `AsyncSession`.
- **No sleeping:** use the frozen clock and an injected fake `sleep`. A test that takes over 1 s
  needs `@pytest.mark.slow` and a justification in the PR.
- API tests: `httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")`
  with `create_app(settings)`. Assert on status, body **and** `code` for errors.
- CLI tests: sync tests with `typer.testing.CliRunner`. Assert on exit codes from §9.1.
- Every acceptance criterion in the issue maps to at least one test. Name tests after the
  behaviour: `test_reopens_incident_within_cooldown`.
- Warnings are errors (`filterwarnings = ["error"]`). Fix the cause. Add a targeted, commented
  `filterwarnings` entry only for a third-party warning you cannot fix, and mention it in the PR.

## 6. Forbidden shortcuts (any one of these fails review)

1. Committing or pushing without a green Verification Gate, or pasting fabricated output.
2. `# noqa` without a specific code **and** a reason. Blanket `# noqa`, `# type: ignore` without
   a code and reason, `# pragma: no cover` on reachable logic, `# fmt: off`.
3. Weakening tooling: editing `[tool.ruff]`, `[tool.pytest.ini_options]`, `[tool.coverage]` or the
   CI workflow to make a failure go away.
4. Deleting, skipping (`skip`, `skipif` without a real environmental reason), `xfail`-ing or
   loosening assertions in existing tests to get green.
5. Mocking the thing under test, mocking SQLAlchemy sessions, or real network calls in tests.
6. `time.sleep` or real-time `asyncio.sleep` delays in tests or async code paths.
7. Swallowing errors (`except ...: pass`), broad excepts outside the two sanctioned places, or
   returning `None` to hide a failure.
8. Editing merged migrations, using `create_all` at runtime, raw string-built SQL, or a sync
   SQLAlchemy engine.
9. Adding dependencies the issue does not need, importing undeclared transitive deps, or using
   `requests`.
10. Hardcoding secrets, tokens or URLs of real services. Committing `.env`, `*.db` or `uv.lock`
    edits made by hand.
11. Scope creep: features, refactors or "drive-by" changes outside the issue. Note them in the PR
    under `## Follow-ups` instead.
12. Changing public contracts (API paths, schemas, error `code`s, CLI flags, exit codes, enum
    values) without updating `ARCHITECTURE.md` in the same PR **and** flagging it in the PR
    summary.
13. Leaving `TODO`/`FIXME` without an issue reference (`# TODO(#13): ...`).
14. Using `git commit --no-verify`, `git push --force` to shared branches, or committing directly
    to `main`.

## 7. Definition of Done (per issue)

- [ ] Branch `feat/<n>-<slug>` from an up-to-date `main`. Only this issue's scope changed.
- [ ] Every acceptance criterion is implemented **and** covered by a named test.
- [ ] Verification Gate (§3) is green locally. Coverage ≥ 85 %.
- [ ] Public functions and classes have one-line docstrings. Complex rules cite the
      `ARCHITECTURE.md` section.
- [ ] `ARCHITECTURE.md` / `README.md` are updated if behaviour or contracts changed.
- [ ] The PR is opened with `Closes #<n>`, the AC checklist, the verification output and any
      follow-ups.
- [ ] CI is green on the PR (both the SQLite and Postgres jobs).

## 8. When unsure

Stop and ask a specific question, offering 2–3 options and a recommendation. Asking is
always cheaper than guessing on: schema changes, public contract changes, new dependencies,
security-relevant behaviour, or anything irreversible.
