"""Bounded bulk deletes shared by the retention queries (ARCHITECTURE §13)."""

import uuid
from typing import Any, cast

from sqlalchemy import ColumnElement, CursorResult, delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

from pulseops.db.base import Base


async def delete_batch(
    session: AsyncSession,
    model: type[Base],
    key: InstrumentedAttribute[uuid.UUID],
    *criteria: ColumnElement[bool],
    order_by: InstrumentedAttribute[Any],
    limit: int,
) -> int:
    """Delete the ``limit`` first rows of ``model`` matching ``criteria``; return how many.

    ``DELETE`` has no portable ``LIMIT``, so a subquery picks the ids. ``order_by`` names the
    indexed column the criteria bound, so each batch walks that index and stops at ``limit``.
    """
    batch = select(key).where(*criteria).order_by(order_by).limit(limit)
    result = await session.execute(
        delete(model).where(key.in_(batch)).execution_options(synchronize_session=False)
    )
    # A bulk DELETE always returns a cursor result, which carries the row count.
    return cast(CursorResult[Any], result).rowcount
