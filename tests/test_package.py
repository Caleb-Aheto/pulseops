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


@pytest.mark.slow  # Builds a real wheel with `uv build` (~1-3 s).
def test_built_wheel_ships_py_typed_marker(tmp_path: Path):
    completed = subprocess.run(  # noqa: S603 - fixed argv; uv is the project's own build tool
        [_uv_executable(), "build", "--wheel", "--offline", "--out-dir", str(tmp_path)],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr

    wheels = list(tmp_path.glob("pulseops-*.whl"))
    assert len(wheels) == 1, wheels
    with zipfile.ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())

    assert "pulseops/py.typed" in names
    assert "pulseops/__init__.py" in names
    assert "pulseops/__main__.py" in names
    assert "pulseops/cli/main.py" in names
