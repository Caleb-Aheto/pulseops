"""Schemas shared by every resource: pagination (ARCHITECTURE §10)."""

from pydantic import BaseModel, ConfigDict

DEFAULT_PAGE_LIMIT = 50
MAX_PAGE_LIMIT = 200


class Page[T](BaseModel):
    """One page of a list endpoint: ``{"items", "total", "limit", "offset"}``."""

    model_config = ConfigDict(from_attributes=True)

    items: list[T]
    total: int
    limit: int
    offset: int
