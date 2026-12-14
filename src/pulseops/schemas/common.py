"""Schemas shared by every resource: pagination and problem details (ARCHITECTURE §9.2, §10)."""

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


class ValidationIssue(BaseModel):
    """One request-validation failure in a 422 problem: ``{"loc", "msg", "type"}`` (§9.2)."""

    loc: list[str | int]
    msg: str
    type: str


class ProblemDetail(BaseModel):
    """The RFC 9457 ``application/problem+json`` error envelope (ARCHITECTURE §9.2, ADR-6)."""

    type: str
    title: str
    status: int
    detail: str
    instance: str
    code: str
    request_id: str | None
    errors: list[ValidationIssue] | None = None
