"""Resolve the named constraint behind an ``IntegrityError`` (ARCHITECTURE §9.3).

Repositories translate an ``IntegrityError`` only when it violates a *named* constraint, and
they match on that name, never on prose. PostgreSQL (asyncpg) reports the constraint name.
SQLite does not report a name for a UNIQUE violation: it reports the ``table.column`` list in a
fixed format, which is mapped back to the named unique constraint (or unique index) in the
model metadata, so callers still compare constraint names.
"""

import re

from sqlalchemy import Index, MetaData, UniqueConstraint
from sqlalchemy.exc import IntegrityError

_SQLITE_UNIQUE = re.compile(r"^UNIQUE constraint failed: (?P<columns>[\w.]+(?:, [\w.]+)*)$")


def _sqlite_unique_constraint(message: str, metadata: MetaData) -> str | None:
    """Map SQLite's ``UNIQUE constraint failed: t.a, t.b`` to the matching named constraint."""
    match = _SQLITE_UNIQUE.match(message)
    if match is None:
        return None
    qualified = [column.split(".", 1) for column in match["columns"].split(", ")]
    tables = {table for table, _ in qualified}
    if len(tables) != 1 or (table := metadata.tables.get(tables.pop())) is None:
        return None
    columns = {column for _, column in qualified}
    candidates: list[UniqueConstraint | Index] = [
        constraint for constraint in table.constraints if isinstance(constraint, UniqueConstraint)
    ]
    candidates.extend(index for index in table.indexes if index.unique)
    for candidate in candidates:
        if {column.name for column in candidate.columns} == columns and candidate.name:
            return str(candidate.name)
    return None


def violated_constraint(exc: IntegrityError, metadata: MetaData) -> str | None:
    """Return the name of the constraint ``exc`` violated, or ``None`` if it is not known."""
    name = getattr(exc.orig.__cause__, "constraint_name", None) if exc.orig else None
    if isinstance(name, str):
        return name
    return _sqlite_unique_constraint(str(exc.orig), metadata)
