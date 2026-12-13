"""The pure incident state machine: every row of the ARCHITECTURE §8.3 decision table."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from pulseops.domain.enums import MonitorStatus, ProbeOutcome
from pulseops.domain.incident_policy import (
    Action,
    Decision,
    MonitorState,
    evaluate,
    within_reopen_cooldown,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
NON_SUCCESS = [ProbeOutcome.FAILURE, ProbeOutcome.TIMEOUT, ProbeOutcome.ERROR]

# F = 3, R = 2, cooldown = 300 s; each row overrides only what its condition needs.
BASE = MonitorState(
    status=MonitorStatus.UP,
    consecutive_failures=0,
    consecutive_successes=0,
    failure_threshold=3,
    recovery_threshold=2,
    reopen_cooldown_seconds=300,
    has_open_incident=False,
    last_resolved_at=None,
)
WITHIN_COOLDOWN = NOW - timedelta(seconds=299)
AFTER_COOLDOWN = NOW - timedelta(seconds=300)


@pytest.mark.parametrize(
    ("row", "state", "outcome", "expected"),
    [
        (
            "1: success, no incident -> NONE, UP",
            replace(BASE, status=MonitorStatus.UNKNOWN, consecutive_failures=2),
            ProbeOutcome.SUCCESS,
            Decision(Action.NONE, MonitorStatus.UP, 0, 1),
        ),
        (
            "2: success, incident open, succ+1 < R -> NONE, DOWN",
            replace(
                BASE, status=MonitorStatus.DOWN, consecutive_failures=5, has_open_incident=True
            ),
            ProbeOutcome.SUCCESS,
            Decision(Action.NONE, MonitorStatus.DOWN, 0, 1),
        ),
        (
            "3: success, incident open, succ+1 >= R -> RESOLVE, UP",
            replace(
                BASE,
                status=MonitorStatus.DOWN,
                consecutive_successes=1,
                has_open_incident=True,
            ),
            ProbeOutcome.SUCCESS,
            Decision(Action.RESOLVE, MonitorStatus.UP, 0, 2),
        ),
        (
            "4: non-success, incident open -> EXTEND, DOWN",
            replace(
                BASE, status=MonitorStatus.DOWN, consecutive_successes=1, has_open_incident=True
            ),
            ProbeOutcome.FAILURE,
            Decision(Action.EXTEND, MonitorStatus.DOWN, 1, 0),
        ),
        (
            "5: non-success, no incident, fail+1 < F -> NONE, status unchanged",
            replace(BASE, consecutive_failures=1, consecutive_successes=0),
            ProbeOutcome.TIMEOUT,
            Decision(Action.NONE, MonitorStatus.UP, 2, 0),
        ),
        (
            "6: non-success, no incident, fail+1 >= F, resolved within cooldown -> REOPEN",
            replace(BASE, consecutive_failures=2, last_resolved_at=WITHIN_COOLDOWN),
            ProbeOutcome.ERROR,
            Decision(Action.REOPEN, MonitorStatus.DOWN, 3, 0),
        ),
        (
            "7: non-success, no incident, fail+1 >= F otherwise -> OPEN",
            replace(BASE, consecutive_failures=2, last_resolved_at=AFTER_COOLDOWN),
            ProbeOutcome.FAILURE,
            Decision(Action.OPEN, MonitorStatus.DOWN, 3, 0),
        ),
    ],
    ids=lambda value: value if isinstance(value, str) else "",
)
def test_decision_table_row(
    row: str, state: MonitorState, outcome: ProbeOutcome, expected: Decision
):
    assert evaluate(state, outcome, NOW) == expected


@pytest.mark.parametrize("outcome", NON_SUCCESS)
def test_every_non_success_outcome_counts_as_a_failure(outcome: ProbeOutcome):
    state = replace(BASE, consecutive_failures=2)

    assert evaluate(state, outcome, NOW).action is Action.OPEN


def test_status_is_kept_while_failures_stay_below_the_threshold_from_unknown():
    state = replace(BASE, status=MonitorStatus.UNKNOWN)

    assert evaluate(state, ProbeOutcome.FAILURE, NOW).status is MonitorStatus.UNKNOWN


def test_never_resolved_monitor_opens_a_new_incident():
    state = replace(BASE, consecutive_failures=2, last_resolved_at=None)

    assert evaluate(state, ProbeOutcome.FAILURE, NOW).action is Action.OPEN


def test_zero_cooldown_disables_reopening():
    state = replace(BASE, consecutive_failures=2, reopen_cooldown_seconds=0, last_resolved_at=NOW)

    assert evaluate(state, ProbeOutcome.FAILURE, NOW).action is Action.OPEN


@pytest.mark.parametrize(
    ("elapsed", "expected"),
    [(0, True), (299.999, True), (300, False), (301, False)],
)
def test_reopen_cooldown_is_strict(elapsed: float, expected: bool):
    state = replace(BASE, last_resolved_at=NOW - timedelta(seconds=elapsed))

    assert within_reopen_cooldown(state, NOW) is expected


@pytest.mark.parametrize("failure_threshold", [1, 2, 10])
def test_incident_opens_exactly_at_the_failure_threshold(failure_threshold: int):
    state = replace(BASE, failure_threshold=failure_threshold)
    actions = []
    for _ in range(failure_threshold):
        decision = evaluate(state, ProbeOutcome.FAILURE, NOW)
        actions.append(decision.action)
        state = replace(
            state,
            status=decision.status,
            consecutive_failures=decision.consecutive_failures,
            consecutive_successes=decision.consecutive_successes,
        )

    assert actions == [Action.NONE] * (failure_threshold - 1) + [Action.OPEN]


@pytest.mark.parametrize(
    "state",
    [
        replace(BASE, consecutive_failures=4),
        replace(BASE, consecutive_successes=4, has_open_incident=True, status=MonitorStatus.DOWN),
        replace(BASE, consecutive_failures=1, has_open_incident=True, status=MonitorStatus.DOWN),
    ],
)
@pytest.mark.parametrize("outcome", [ProbeOutcome.SUCCESS, *NON_SUCCESS])
def test_streaks_are_mutually_exclusive_after_every_decision(
    state: MonitorState, outcome: ProbeOutcome
):
    decision = evaluate(state, outcome, NOW)

    # Invariant I5 (§6.4).
    assert decision.consecutive_failures == 0 or decision.consecutive_successes == 0
    assert decision.consecutive_failures + decision.consecutive_successes > 0
