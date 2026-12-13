"""Tests for the shared ``Page[T]`` envelope (ARCHITECTURE §10 pagination)."""

import pytest
from pydantic import ValidationError

from pulseops.schemas.common import Page


def test_page_round_trips_through_json():
    page = Page[int](items=[1, 2], total=5, limit=2, offset=0)

    assert Page[int].model_validate_json(page.model_dump_json()) == page
    assert page.model_dump() == {"items": [1, 2], "total": 5, "limit": 2, "offset": 0}


def test_page_validates_its_item_type():
    with pytest.raises(ValidationError):
        Page[int].model_validate({"items": ["x"], "total": 1, "limit": 50, "offset": 0})
