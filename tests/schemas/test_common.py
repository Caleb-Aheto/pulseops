"""Tests for the shared ``Page[T]`` envelope and ``ProblemDetail`` (ARCHITECTURE §9.2, §10)."""

import pytest
from pydantic import ValidationError

from pulseops.schemas.common import Page, ProblemDetail, ValidationIssue


def test_page_round_trips_through_json():
    page = Page[int](items=[1, 2], total=5, limit=2, offset=0)

    assert Page[int].model_validate_json(page.model_dump_json()) == page
    assert page.model_dump() == {"items": [1, 2], "total": 5, "limit": 2, "offset": 0}


def test_page_validates_its_item_type():
    with pytest.raises(ValidationError):
        Page[int].model_validate({"items": ["x"], "total": 1, "limit": 50, "offset": 0})


def test_problem_detail_serializes_the_rfc_9457_envelope():
    problem = ProblemDetail(
        type="https://pulseops.dev/problems/validation_error",
        title="Unprocessable Entity",
        status=422,
        detail="The request is invalid.",
        instance="/api/v1/monitors",
        code="validation_error",
        request_id="abc",
        errors=[ValidationIssue(loc=["body", "name"], msg="bad", type="string_pattern_mismatch")],
    )

    dumped = problem.model_dump(mode="json", exclude_none=True)

    assert dumped["errors"] == [
        {"loc": ["body", "name"], "msg": "bad", "type": "string_pattern_mismatch"}
    ]
    assert ProblemDetail.model_validate(dumped) == problem


def test_validation_issue_keeps_integer_locations():
    assert ValidationIssue(loc=["body", 3], msg="m", type="t").loc == ["body", 3]
