"""Tests for the package root: ``__version__``, ``python -m pulseops`` and the built wheel."""

import importlib.metadata
import os
import runpy
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

import pulseops

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_dunder_version_matches_installed_distribution():
    assert pulseops.__version__ == importlib.metadata.version("pulseops")


def test_installed_version_matches_pyproject():
    project = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert importlib.metadata.version("pulseops") == project["project"]["version"]


def test_python_dash_m_runs_the_cli(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setattr(sys, "argv", ["pulseops", "version"])

    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("pulseops", run_name="__main__", alter_sys=False)

    assert exc_info.value.code == 0
    assert capsys.readouterr().out == f"{importlib.metadata.version('pulseops')}\n"


def _uv_executable() -> str:
    """Locate uv: ``uv run`` exports ``UV``; otherwise fall back to ``PATH``."""
    uv = os.environ.get("UV") or shutil.which("uv")
    assert uv, "uv must be available to build the wheel (run tests via `uv run pytest`)"
    return uv


@pytest.fixture(scope="module")
def wheel_names(tmp_path_factory: pytest.TempPathFactory) -> set[str]:
    """Build the wheel once with ``uv build`` and return the paths it contains."""
    out_dir = tmp_path_factory.mktemp("wheel")
    completed = subprocess.run(  # noqa: S603 - fixed argv; uv is the project's own build tool
        [_uv_executable(), "build", "--wheel", "--offline", "--out-dir", str(out_dir)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr

    wheels = list(out_dir.glob("pulseops-*.whl"))
    assert len(wheels) == 1, wheels
    with zipfile.ZipFile(wheels[0]) as wheel:
        return set(wheel.namelist())


@pytest.mark.slow  # Builds a real wheel with `uv build` (~1-3 s, once per module).
def test_built_wheel_ships_py_typed_marker(wheel_names: set[str]):
    assert "pulseops/py.typed" in wheel_names
    assert "pulseops/__init__.py" in wheel_names
    assert "pulseops/__main__.py" in wheel_names
    assert "pulseops/cli/main.py" in wheel_names


@pytest.mark.slow  # Shares the wheel built for the test above.
def test_built_wheel_ships_alembic_environment_and_every_revision(wheel_names: set[str]):
    # The container installs the wheel (non-editable), so `pulseops db upgrade` needs these (#14).
    migrations = PROJECT_ROOT / "src" / "pulseops" / "db" / "migrations"
    revisions = sorted(
        f"pulseops/db/migrations/versions/{revision.name}"
        for revision in (migrations / "versions").glob("*.py")
    )

    assert revisions, "expected at least one Alembic revision in the source tree"
    assert "pulseops/db/migrations/env.py" in wheel_names
    assert "pulseops/db/migrations/script.py.mako" in wheel_names
    assert set(revisions) <= wheel_names, sorted(set(revisions) - wheel_names)


@pytest.mark.slow  # Shares the wheel built for the tests above.
def test_built_wheel_ships_the_dashboard_page(wheel_names: set[str]):
    # `GET /dashboard` reads this file from the installed package (#38).
    assert "pulseops/api/static/dashboard.html" in wheel_names
