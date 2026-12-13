"""Smoke test: every runtime dependency imports cleanly with warnings promoted to errors."""

import importlib.metadata
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"

# Extras whose features live in a submodule that the bare top-level import does not load.
EXTRA_MODULES: dict[tuple[str, str], tuple[str, ...]] = {
    ("sqlalchemy", "asyncio"): ("sqlalchemy.ext.asyncio",),
}

_REQUIREMENT = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[(?P<extras>[^\]]*)\])?")


def _normalize(name: str) -> str:
    """PEP 503 name normalisation."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _runtime_requirements() -> list[tuple[str, frozenset[str]]]:
    """Return ``(normalized name, extras)`` for each ``[project].dependencies`` entry."""
    with PYPROJECT.open("rb") as fh:
        dependencies: list[str] = tomllib.load(fh)["project"]["dependencies"]
    parsed: list[tuple[str, frozenset[str]]] = []
    for requirement in dependencies:
        match = _REQUIREMENT.match(requirement)
        assert match, f"cannot parse requirement {requirement!r}"
        extras = match["extras"] or ""
        parsed.append(
            (
                _normalize(match["name"]),
                frozenset(e.strip() for e in extras.split(",") if e.strip()),
            )
        )
    return parsed


def _modules_to_import() -> list[str]:
    """Map every runtime distribution to the top-level modules it installs."""
    top_levels: dict[str, set[str]] = {}
    for module, distributions in importlib.metadata.packages_distributions().items():
        if module.startswith("_") or not module.isidentifier():
            continue
        for distribution in distributions:
            top_levels.setdefault(_normalize(distribution), set()).add(module)

    modules: list[str] = []
    for name, extras in _runtime_requirements():
        found = top_levels.get(name)
        assert found, f"runtime dependency {name!r} is not installed (run `uv sync`)"
        modules.extend(sorted(found))
        for extra in sorted(extras):
            modules.extend(EXTRA_MODULES.get((name, extra), ()))
    return modules


def test_runtime_dependencies_are_parsed_from_pyproject():
    names = {name for name, _ in _runtime_requirements()}

    assert {"typer", "fastapi", "sqlalchemy", "httpx", "apscheduler"} <= names


@pytest.mark.slow  # Fresh interpreter importing FastAPI, SQLAlchemy, Alembic... (seconds).
def test_every_runtime_dependency_imports_with_warnings_as_errors():
    modules = _modules_to_import()
    script = "import importlib, sys\nfor m in sys.argv[1:]:\n    importlib.import_module(m)\n"

    # A fresh interpreter, so modules already imported by this test session cannot mask a
    # warning raised at import time.
    completed = subprocess.run(  # noqa: S603 - argv is this interpreter plus module names from pyproject
        [sys.executable, "-W", "error", "-c", script, *modules],
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
