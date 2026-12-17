"""Pure TLS certificate expiry policy: thresholds and alert deduplication (ARCHITECTURE §7.3).

No I/O and no frameworks. ``ProbeService`` feeds it what one inspection learnt and writes the
returned ``TlsDecision`` to the monitor in the probe transaction, so the stored level is the
deduplication state: an alert fires only when the level moves to a worse one.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from pulseops.domain.enums import TlsAlertLevel

WARNING_WITHIN: Final = timedelta(days=14)
CRITICAL_WITHIN: Final = timedelta(days=7)

# Least to most severe; an alert fires only on a move to the right.
_RANK: Final[dict[TlsAlertLevel, int]] = {
    TlsAlertLevel.NONE: 0,
    TlsAlertLevel.WARNING: 1,
    TlsAlertLevel.CRITICAL: 2,
    TlsAlertLevel.EXPIRED: 3,
}


@dataclass(frozen=True, slots=True)
class TlsObservation:
    """What one TLS inspection of a monitor's target learnt (§7.3).

    ``applicable`` is false for targets that are never inspected (plain ``http``, or TLS
    verification disabled). ``expires_at`` is the leaf certificate's ``notAfter``; it is
    ``None`` with ``rejected_as_expired`` when verification refused an expired certificate,
    which reveals the expiry but not its date.
    """

    applicable: bool
    expires_at: datetime | None = None
    rejected_as_expired: bool = False


NOT_APPLICABLE: Final = TlsObservation(applicable=False)


@dataclass(frozen=True, slots=True)
class TlsDecision:
    """The monitor's new TLS state, and whether it is worth an alert."""

    expires_at: datetime | None
    level: TlsAlertLevel
    alert: bool


def alert_level(expires_at: datetime, now: datetime) -> TlsAlertLevel:
    """Map the time left before ``expires_at`` to its level (inclusive thresholds, §7.3)."""
    remaining = expires_at - now
    if remaining <= timedelta(0):
        return TlsAlertLevel.EXPIRED
    if remaining <= CRITICAL_WITHIN:
        return TlsAlertLevel.CRITICAL
    if remaining <= WARNING_WITHIN:
        return TlsAlertLevel.WARNING
    return TlsAlertLevel.NONE


def is_worse(level: TlsAlertLevel, than: TlsAlertLevel) -> bool:
    """Whether ``level`` is more severe than ``than``."""
    return _RANK[level] > _RANK[than]


def evaluate(
    previous_level: TlsAlertLevel,
    previous_expires_at: datetime | None,
    observation: TlsObservation,
    now: datetime,
) -> TlsDecision:
    """The new TLS state after ``observation``; ``alert`` only on a move to a worse level.

    A target that is not inspected is cleared to ``none`` without an alert. A renewed
    certificate lowers the level (to ``none`` once more than 14 days are left) without an
    alert, so the next approach to expiry alerts again.
    """
    if not observation.applicable:
        return TlsDecision(expires_at=None, level=TlsAlertLevel.NONE, alert=False)
    if observation.rejected_as_expired:
        expires_at = observation.expires_at or previous_expires_at
        level = TlsAlertLevel.EXPIRED
    elif observation.expires_at is not None:
        expires_at = observation.expires_at
        level = alert_level(expires_at, now)
    else:
        # Nothing learnt: keep what is stored.
        return TlsDecision(previous_expires_at, previous_level, alert=False)
    return TlsDecision(expires_at, level, alert=is_worse(level, previous_level))
