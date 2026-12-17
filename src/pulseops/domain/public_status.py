"""Pure rules of the public status page (ARCHITECTURE §10.3, ADR-14)."""

from collections.abc import Iterable

from pulseops.domain.enums import MonitorStatus, ProbeOutcome, SystemStatus


def overall_status(statuses: Iterable[MonitorStatus]) -> SystemStatus:
    """The page's overall state from the listed monitors' statuses.

    ``major_outage`` when at least one monitor is down and none is up, ``degraded`` when some
    are down and at least one is up, ``operational`` otherwise (none listed, or none down).
    Monitors with an ``unknown`` status count neither way.
    """
    seen = set(statuses)
    if MonitorStatus.DOWN not in seen:
        return SystemStatus.OPERATIONAL
    if MonitorStatus.UP in seen:
        return SystemStatus.DEGRADED
    return SystemStatus.MAJOR_OUTAGE


def check_status(outcome: ProbeOutcome) -> MonitorStatus:
    """A check as the public sees it: ``up`` when it succeeded, ``down`` for any other outcome."""
    return MonitorStatus.UP if outcome is ProbeOutcome.SUCCESS else MonitorStatus.DOWN
