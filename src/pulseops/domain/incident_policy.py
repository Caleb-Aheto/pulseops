"""Pure incident state machine: ``evaluate(state, outcome, now) -> Decision`` (ARCHITECTURE §8).

No I/O and no frameworks. Only **scheduled** probes reach this module (ADR-5). The caller
applies the returned ``Decision`` (``IncidentService.apply``) and writes the new status and
streaks to the monitor in the same transaction (invariant I3, §6.4).
"""

import enum
from dataclasses import dataclass
from datetime import datetime, timedelta

from pulseops.domain.enums import MonitorStatus, ProbeOutcome


class Action(enum.StrEnum):
    """What a probe outcome does to the monitor's incidents (§8.3)."""

    NONE = "none"
    OPEN = "open"
    REOPEN = "reopen"
    EXTEND = "extend"
    RESOLVE = "resolve"


@dataclass(frozen=True, slots=True)
class MonitorState:
    """A monitor's runtime state and thresholds before a probe outcome is applied."""

    status: MonitorStatus
    consecutive_failures: int
    consecutive_successes: int
    failure_threshold: int
    recovery_threshold: int
    reopen_cooldown_seconds: int
    has_open_incident: bool
    last_resolved_at: datetime | None  # most recent RESOLVED incident, if any


@dataclass(frozen=True, slots=True)
class Decision:
    """The incident action and the monitor's new status and streaks."""

    action: Action
    status: MonitorStatus
    consecutive_failures: int
    consecutive_successes: int


def within_reopen_cooldown(state: MonitorState, now: datetime) -> bool:
    """Whether ``now`` falls strictly inside the cooldown after the last resolution (§8.4).

    A cooldown of ``0`` disables reopening.
    """
    if state.last_resolved_at is None:
        return False
    return now - state.last_resolved_at < timedelta(seconds=state.reopen_cooldown_seconds)


def evaluate(state: MonitorState, outcome: ProbeOutcome, now: datetime) -> Decision:
    """Apply one scheduled probe ``outcome`` to ``state``: the decision table of §8.3.

    Streaks are mutually exclusive after every decision (invariant I5).
    """
    if outcome is ProbeOutcome.SUCCESS:
        successes = state.consecutive_successes + 1
        if not state.has_open_incident:
            return Decision(Action.NONE, MonitorStatus.UP, 0, successes)
        if successes < state.recovery_threshold:
            return Decision(Action.NONE, MonitorStatus.DOWN, 0, successes)
        return Decision(Action.RESOLVE, MonitorStatus.UP, 0, successes)

    failures = state.consecutive_failures + 1
    if state.has_open_incident:
        return Decision(Action.EXTEND, MonitorStatus.DOWN, failures, 0)
    if failures < state.failure_threshold:
        return Decision(Action.NONE, state.status, failures, 0)
    if within_reopen_cooldown(state, now):
        return Decision(Action.REOPEN, MonitorStatus.DOWN, failures, 0)
    return Decision(Action.OPEN, MonitorStatus.DOWN, failures, 0)
