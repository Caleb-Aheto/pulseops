"""Import-layer enforcement for ARCHITECTURE §4, parsed statically with ``ast``.

Each layer lists the ``pulseops`` modules it may import (as dotted prefixes relative to
``pulseops``) and the third-party top-level packages it must not import. An import of a
``pulseops`` layer that is not on the allow-list is a violation, so every "Must NOT import"
entry for an internal package in §4 is covered implicitly.
"""

import ast
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

SRC_ROOT = Path(__file__).resolve().parents[1] / "src"
ROOT_PACKAGE = "pulseops"


@dataclass(frozen=True, slots=True)
class LayerRule:
    """What one top-level ``pulseops`` package may import (ARCHITECTURE §4)."""

    allowed: frozenset[str]
    forbidden_external: frozenset[str] = frozenset()


def _rule(allowed: set[str], forbidden_external: set[str] | None = None) -> LayerRule:
    return LayerRule(frozenset(allowed), frozenset(forbidden_external or set()))


# ARCHITECTURE §4, row by row. A layer may always import itself.
LAYER_RULES: dict[str, LayerRule] = {
    "core": _rule(set()),
    "domain": _rule({"core"}, {"sqlalchemy", "httpx", "fastapi", "typer", "rich"}),
    "db": _rule({"core", "domain"}),
    "repositories": _rule({"core", "domain", "db"}),
    "probes": _rule({"core", "domain"}),
    "audit": _rule({"core", "domain"}, {"httpx"}),
    "schemas": _rule({"core", "domain"}),
    "services": _rule(
        {"core", "domain", "db", "repositories", "probes", "audit", "schemas"},
        {"fastapi", "typer", "rich", "apscheduler"},
    ),
    "worker": _rule({"core", "db", "services"}, {"fastapi", "typer"}),
    # `domain` is allowed for its shared enums (`domain/enums.py`, §6.2), e.g. CLI options and
    # API query parameters.
    "api": _rule({"core", "domain", "db.engine", "services", "schemas", "worker.runner"}),
    "cli": _rule({"core", "domain", "db", "services", "schemas", "worker", "api.app"}),
}


@dataclass(frozen=True, slots=True)
class Violation:
    """One import that breaks a layer rule."""

    path: str
    lineno: int
    layer: str
    imported: str
    reason: str

    def __str__(self) -> str:
        return f"{self.path}:{self.lineno}: [{self.layer}] {self.imported}: {self.reason}"


def _imported_names(tree: ast.Module) -> Iterator[tuple[int, str | None]]:
    """Yield ``(lineno, dotted name)`` for every import; ``None`` marks a relative import.

    ``from a.b import c`` yields ``a.b.c`` so that a submodule imported by name is checked
    against the allow-list. Prefix matching keeps ``a.b.some_function`` under ``a.b``.
    """
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield node.lineno, alias.name
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                yield node.lineno, None
                continue
            assert node.module is not None
            for alias in node.names:
                yield node.lineno, f"{node.module}.{alias.name}"


def _matches(relative: str, prefix: str) -> bool:
    return relative == prefix or relative.startswith(f"{prefix}.")


def check_module(source: str, path: str, layer: str) -> list[Violation]:
    """Check one module's source against the rule for ``layer``."""
    rule = LAYER_RULES[layer]
    violations: list[Violation] = []
    for lineno, name in _imported_names(ast.parse(source, filename=path)):
        if name is None:
            violations.append(
                Violation(path, lineno, layer, "<relative>", "relative imports are banned")
            )
            continue
        top, _, rest = name.partition(".")
        if top == ROOT_PACKAGE:
            target_layer = rest.partition(".")[0]
            if target_layer not in LAYER_RULES or target_layer == layer:
                continue  # package root (e.g. `__version__`) or the layer itself
            if not any(_matches(rest, allowed) for allowed in rule.allowed):
                violations.append(
                    Violation(path, lineno, layer, name, f"{layer} may not import {target_layer}")
                )
        elif top in rule.forbidden_external:
            violations.append(Violation(path, lineno, layer, name, f"{layer} may not import {top}"))
    return violations


def find_violations(src_root: Path) -> list[Violation]:
    """Check every module under ``src_root/pulseops`` that belongs to a layer."""
    package_dir = src_root / ROOT_PACKAGE
    violations: list[Violation] = []
    for path in sorted(package_dir.rglob("*.py")):
        relative = path.relative_to(package_dir)
        if len(relative.parts) < 2:
            continue  # pulseops/__init__.py and __main__.py sit above the layers
        layer = relative.parts[0]
        if layer not in LAYER_RULES:
            violations.append(
                Violation(relative.as_posix(), 0, layer, "-", "package has no rule in §4")
            )
            continue
        violations.extend(
            check_module(path.read_text(encoding="utf-8"), relative.as_posix(), layer)
        )
    return violations


def _write(root: Path, relative: str, source: str) -> None:
    target = root / ROOT_PACKAGE / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")


# --------------------------------------------------------------------------- the real tree


def test_source_tree_respects_layer_rules():
    assert (SRC_ROOT / ROOT_PACKAGE).is_dir()

    violations = find_violations(SRC_ROOT)

    assert not violations, "\n".join(map(str, violations))


def test_every_top_level_package_has_a_layer_rule():
    packages = {
        p.name for p in (SRC_ROOT / ROOT_PACKAGE).iterdir() if (p / "__init__.py").is_file()
    }

    assert packages == set(LAYER_RULES)


def _module_path(dotted: str) -> Path | None:
    """The source file of a ``pulseops`` module, or ``None`` for a non-module name."""
    base = SRC_ROOT.joinpath(*dotted.split("."))
    for candidate in (base.with_suffix(".py"), base / "__init__.py"):
        if candidate.is_file():
            return candidate
    return None


def transitive_imports(root: str) -> set[str]:
    """Every name imported, directly or through other ``pulseops`` modules, from ``root``."""
    seen: set[str] = set()
    pending = [root]
    names: set[str] = set()
    while pending:
        module = pending.pop()
        path = _module_path(module)
        if module in seen or path is None:
            continue
        seen.add(module)
        for _, name in _imported_names(ast.parse(path.read_text(encoding="utf-8"))):
            assert name is not None, f"relative import in {module}"
            names.add(name)
            if name.startswith(f"{ROOT_PACKAGE}."):
                # `from a.b import c` may name a submodule `a.b.c` or an attribute of `a.b`.
                pending.extend((name, name.rpartition(".")[0]))
    return names


def test_audit_engine_imports_nothing_from_db_httpx_or_services():
    names = transitive_imports("pulseops.audit.engine")

    assert "pulseops.audit.parsers.nginx" in names  # the walk follows pulseops imports
    forbidden = [
        name
        for name in names
        if name.partition(".")[0] in {"httpx", "sqlalchemy"}
        or any(
            _matches(name, f"{ROOT_PACKAGE}.{layer}")
            for layer in ("db", "services", "repositories")
        )
    ]
    assert forbidden == []


# --------------------------------------------------------------------------- self-tests


def test_transitive_walk_reaches_indirect_imports():
    # services.uptime never imports pulseops.db itself: it reaches it through repositories.
    names = transitive_imports("pulseops.services.uptime")

    assert any(name.startswith("pulseops.db.") for name in names)


def test_checker_flags_synthetic_violation(tmp_path: Path):
    _write(tmp_path, "domain/__init__.py", "")
    _write(
        tmp_path,
        "domain/bad.py",
        "import sqlalchemy\nfrom pulseops.db import models\nfrom pulseops.core import clock\n",
    )

    violations = find_violations(tmp_path)

    assert [(v.path, v.lineno, v.imported) for v in violations] == [
        ("domain/bad.py", 1, "sqlalchemy"),
        ("domain/bad.py", 2, "pulseops.db.models"),
    ]


def test_checker_passes_a_clean_synthetic_tree(tmp_path: Path):
    _write(tmp_path, "__init__.py", "")
    _write(tmp_path, "services/ok.py", "import asyncio\nfrom pulseops.domain.enums import X\n")
    _write(tmp_path, "cli/ok.py", "from pulseops import __version__\nimport typer\n")

    assert find_violations(tmp_path) == []


def test_checker_flags_a_package_missing_from_the_table(tmp_path: Path):
    _write(tmp_path, "plugins/__init__.py", "")

    violations = find_violations(tmp_path)

    assert [v.reason for v in violations] == ["package has no rule in §4"]


@pytest.mark.parametrize(
    ("layer", "source", "expected"),
    [
        ("core", "from pulseops.domain import enums\n", ["pulseops.domain.enums"]),
        ("core", "import pulseops.db.engine\n", ["pulseops.db.engine"]),
        ("core", "from pulseops.core.errors import PulseOpsError\n", []),
        (
            "services",
            "import fastapi\nfrom rich.console import Console\n",
            ["fastapi", "rich.console.Console"],
        ),
        (
            "services",
            "from apscheduler.schedulers.asyncio import X\n",
            ["apscheduler.schedulers.asyncio.X"],
        ),
        ("services", "from pulseops.api import app\n", ["pulseops.api.app"]),
        ("worker", "import typer\nfrom pulseops.services import probing\n", ["typer"]),
        ("audit", "import httpx\n", ["httpx"]),
        ("audit", "from pulseops.db import models\n", ["pulseops.db.models"]),
        ("audit", "from pulseops.services import audits\n", ["pulseops.services.audits"]),
        ("audit", "from pulseops.domain.stats import percentile\n", []),
        ("api", "from pulseops.db.engine import create_engine\n", []),
        ("api", "from pulseops.db import models\n", ["pulseops.db.models"]),
        # `/readyz` reaches `db.migrate` through `services.health`, never directly.
        ("api", "from pulseops.db import migrate\n", ["pulseops.db.migrate"]),
        ("api", "from pulseops.services.health import check_readiness\n", []),
        ("api", "from pulseops.repositories import monitors\n", ["pulseops.repositories.monitors"]),
        ("api", "from pulseops.worker.runner import run_worker\n", []),
        ("api", "from pulseops.worker import reconciler\n", ["pulseops.worker.reconciler"]),
        ("cli", "from pulseops.api.app import create_app\n", []),
        ("cli", "from pulseops.domain.enums import HttpMethod\n", []),
        ("api", "from pulseops.domain.enums import MonitorStatus\n", []),
        ("cli", "from pulseops.api.routers import health\n", ["pulseops.api.routers.health"]),
        (
            "cli",
            "from pulseops.repositories.monitors import X\n",
            ["pulseops.repositories.monitors.X"],
        ),
        ("domain", "from . import stats\n", ["<relative>"]),
    ],
)
def test_checker_applies_each_layer_rule(layer: str, source: str, expected: list[str]):
    violations = check_module(source, f"{layer}/x.py", layer)

    assert [v.imported for v in violations] == expected
