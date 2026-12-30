"""Pure rules of the public status page (ARCHITECTURE §10.3, ADR-14)."""

from collections.abc import Iterable

from pulseops.domain.enums import MonitorStatus, ProbeOutcome, SystemStatus


def overall_status(statuses: Iterable[MonitorStatus], *, current: bool) -> SystemStatus:
    """The page's overall state from the listed monitors' statuses.

    ``current`` is ``False`` when the worker is not reporting or a listed monitor's check is
    overdue (§8.7). First match wins: ``major_outage`` when at least one monitor is down and
    none is up, ``degraded`` when some are down and at least one is up (an outage already found
    is never hidden by stale data), ``unknown`` when the data is not current or no monitor is
    up (none listed included), else ``operational``. Monitors with an ``unknown`` status count
    neither way.
    """
    seen = set(statuses)
    if MonitorStatus.DOWN in seen:
        return SystemStatus.DEGRADED if MonitorStatus.UP in seen else SystemStatus.MAJOR_OUTAGE
    if current and MonitorStatus.UP in seen:
        return SystemStatus.OPERATIONAL
    return SystemStatus.UNKNOWN


def check_status(outcome: ProbeOutcome) -> MonitorStatus:
    """A check as the public sees it: ``up`` when it succeeded, ``down`` for any other outcome."""
    return MonitorStatus.UP if outcome is ProbeOutcome.SUCCESS else MonitorStatus.DOWN
