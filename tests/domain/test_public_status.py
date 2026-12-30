"""Pure rules of the public status page (ARCHITECTURE §10.3, ADR-14)."""

import pytest

from pulseops.domain.enums import MonitorStatus, ProbeOutcome, SystemStatus
from pulseops.domain.public_status import check_status, overall_status

UP, DOWN, UNKNOWN = MonitorStatus.UP, MonitorStatus.DOWN, MonitorStatus.UNKNOWN


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([], SystemStatus.UNKNOWN),
        ([UNKNOWN], SystemStatus.UNKNOWN),
        ([UNKNOWN, UNKNOWN], SystemStatus.UNKNOWN),
        ([UP], SystemStatus.OPERATIONAL),
        ([UP, UP, UNKNOWN], SystemStatus.OPERATIONAL),
        ([UP, DOWN], SystemStatus.DEGRADED),
        ([UP, DOWN, DOWN, UNKNOWN], SystemStatus.DEGRADED),
        ([DOWN], SystemStatus.MAJOR_OUTAGE),
        ([DOWN, DOWN], SystemStatus.MAJOR_OUTAGE),
        ([DOWN, UNKNOWN], SystemStatus.MAJOR_OUTAGE),
    ],
)
def test_overall_status_follows_the_documented_rule(
    statuses: list[MonitorStatus], expected: SystemStatus
):
    assert overall_status(statuses, current=True) is expected


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        ([], SystemStatus.UNKNOWN),
        ([UNKNOWN], SystemStatus.UNKNOWN),
        ([UP], SystemStatus.UNKNOWN),
        ([UP, UNKNOWN], SystemStatus.UNKNOWN),
        # An outage that was already found stays visible.
        ([UP, DOWN], SystemStatus.DEGRADED),
        ([DOWN, UNKNOWN], SystemStatus.MAJOR_OUTAGE),
    ],
)
def test_data_that_is_not_current_is_never_operational_and_never_hides_an_outage(
    statuses: list[MonitorStatus], expected: SystemStatus
):
    assert overall_status(statuses, current=False) is expected


def test_overall_status_accepts_any_iterable_once():
    statuses = (status for status in (UP, DOWN))

    assert overall_status(statuses, current=True) is SystemStatus.DEGRADED


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (ProbeOutcome.SUCCESS, UP),
        (ProbeOutcome.FAILURE, DOWN),
        (ProbeOutcome.TIMEOUT, DOWN),
        (ProbeOutcome.ERROR, DOWN),
    ],
)
def test_a_check_is_up_only_when_it_succeeded(outcome: ProbeOutcome, expected: MonitorStatus):
    assert check_status(outcome) is expected


def test_system_status_values_are_the_public_contract():
    assert [status.value for status in SystemStatus] == [
        "operational",
        "degraded",
        "major_outage",
        "unknown",
    ]
