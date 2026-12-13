## Summary

<!-- What changed and why, in a few lines. Flag any public-contract change (API paths or schemas,
error codes, CLI flags, exit codes, enum values, config variables) and link the ARCHITECTURE.md
section you updated. -->

Closes #<!-- issue number -->

## Acceptance criteria

<!-- Copy the checklist from the issue and tick each item. Every item maps to a named test. -->

- [ ] ...

## Verification

<!-- Tail of each Verification Gate command (CLAUDE.md §3), run in this order. -->

```text
$ uv lock --check

$ uv run ruff format .

$ uv run ruff check . --fix

$ uv run ruff format --check .

$ uv run ruff check .

$ uv run pytest --cov --cov-report=term-missing

```

## Follow-ups

<!-- Out-of-scope work noticed along the way (link new issues), or "None". -->

- None
