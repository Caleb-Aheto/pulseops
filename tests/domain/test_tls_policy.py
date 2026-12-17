"""The pure TLS expiry policy: thresholds and transition-based alerting (ARCHITECTURE §7.3)."""

from datetime import UTC, datetime, timedelta
from itertools import pairwise

import pytest

from pulseops.domain.enums import TlsAlertLevel
from pulseops.domain.tls_policy import (
    NOT_APPLICABLE,
    TlsDecision,
    TlsObservation,
    alert_level,
    evaluate,
    is_worse,
)

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=UTC)
LEVELS = list(TlsAlertLevel)


def seen(expires_in: timedelta) -> TlsObservation:
    """An inspection that read a certificate expiring ``expires_in`` from ``NOW``."""
    return TlsObservation(applicable=True, expires_at=NOW + expires_in)


@pytest.mark.parametrize(
    ("expires_in", "level"),
    [
        (timedelta(days=90), TlsAlertLevel.NONE),
        (timedelta(days=14, seconds=1), TlsAlertLevel.NONE),
        (timedelta(days=14), TlsAlertLevel.WARNING),  # thresholds are inclusive
        (timedelta(days=7, seconds=1), TlsAlertLevel.WARNING),
        (timedelta(days=7), TlsAlertLevel.CRITICAL),
        (timedelta(seconds=1), TlsAlertLevel.CRITICAL),
        (timedelta(0), TlsAlertLevel.EXPIRED),
        (timedelta(days=-3), TlsAlertLevel.EXPIRED),
    ],
)
def test_alert_level_maps_time_left_to_the_documented_thresholds(
    expires_in: timedelta, level: TlsAlertLevel
):
    assert alert_level(NOW + expires_in, NOW) is level


def test_levels_are_ordered_from_none_to_expired():
    for lower, higher in pairwise(LEVELS):
        assert is_worse(higher, lower)
        assert not is_worse(lower, higher)
    for level in LEVELS:
        assert not is_worse(level, level)


@pytest.mark.parametrize(
    ("previous", "expires_in", "level"),
    [
        (TlsAlertLevel.NONE, timedelta(days=12), TlsAlertLevel.WARNING),
        (TlsAlertLevel.NONE, timedelta(days=5), TlsAlertLevel.CRITICAL),
        (TlsAlertLevel.WARNING, timedelta(days=6), TlsAlertLevel.CRITICAL),
        (TlsAlertLevel.CRITICAL, timedelta(hours=-1), TlsAlertLevel.EXPIRED),
        (TlsAlertLevel.NONE, timedelta(days=-1), TlsAlertLevel.EXPIRED),
    ],
)
def test_a_move_to_a_worse_level_alerts(
    previous: TlsAlertLevel, expires_in: timedelta, level: TlsAlertLevel
):
    decision = evaluate(previous, NOW + timedelta(days=60), seen(expires_in), NOW)

    assert decision == TlsDecision(NOW + expires_in, level, alert=True)


@pytest.mark.parametrize("level", LEVELS)
def test_staying_at_the_same_level_never_alerts_again(level: TlsAlertLevel):
    expires_in = {
        TlsAlertLevel.NONE: timedelta(days=40),
        TlsAlertLevel.WARNING: timedelta(days=10),
        TlsAlertLevel.CRITICAL: timedelta(days=3),
        TlsAlertLevel.EXPIRED: timedelta(days=-2),
    }[level]

    decision = evaluate(level, NOW + expires_in, seen(expires_in), NOW)

    assert decision.level is level
    assert decision.alert is False


@pytest.mark.parametrize(
    "previous", [TlsAlertLevel.WARNING, TlsAlertLevel.CRITICAL, TlsAlertLevel.EXPIRED]
)
def test_a_renewed_certificate_resets_to_none_without_an_alert(previous: TlsAlertLevel):
    renewed = seen(timedelta(days=90))

    decision = evaluate(previous, NOW - timedelta(days=1), renewed, NOW)

    assert decision == TlsDecision(NOW + timedelta(days=90), TlsAlertLevel.NONE, alert=False)


def test_after_a_renewal_the_next_approach_to_expiry_alerts_again():
    renewed = evaluate(TlsAlertLevel.CRITICAL, NOW, seen(timedelta(days=90)), NOW)
    later = NOW + timedelta(days=80)

    decision = evaluate(renewed.level, renewed.expires_at, seen(timedelta(days=90)), later)

    assert decision.level is TlsAlertLevel.WARNING
    assert decision.alert is True


def test_a_partial_improvement_lowers_the_level_without_an_alert():
    decision = evaluate(TlsAlertLevel.CRITICAL, NOW, seen(timedelta(days=10)), NOW)

    assert decision.level is TlsAlertLevel.WARNING
    assert decision.alert is False


@pytest.mark.parametrize("previous", LEVELS)
def test_a_target_that_is_not_inspected_is_cleared_without_an_alert(previous: TlsAlertLevel):
    decision = evaluate(previous, NOW + timedelta(days=3), NOT_APPLICABLE, NOW)

    assert decision == TlsDecision(None, TlsAlertLevel.NONE, alert=False)


def test_a_certificate_rejected_as_expired_is_expired_and_keeps_the_last_known_date():
    rejected = TlsObservation(applicable=True, rejected_as_expired=True)
    known = NOW - timedelta(hours=2)

    decision = evaluate(TlsAlertLevel.CRITICAL, known, rejected, NOW)

    assert decision == TlsDecision(known, TlsAlertLevel.EXPIRED, alert=True)


def test_a_certificate_rejected_as_expired_twice_alerts_once():
    rejected = TlsObservation(applicable=True, rejected_as_expired=True)

    first = evaluate(TlsAlertLevel.NONE, None, rejected, NOW)
    second = evaluate(first.level, first.expires_at, rejected, NOW)

    assert first == TlsDecision(None, TlsAlertLevel.EXPIRED, alert=True)
    assert second.alert is False


def test_an_observation_without_a_date_keeps_the_stored_state():
    stored = NOW + timedelta(days=9)

    decision = evaluate(
        TlsAlertLevel.WARNING, stored, TlsObservation(applicable=True), NOW + timedelta(days=5)
    )

    assert decision == TlsDecision(stored, TlsAlertLevel.WARNING, alert=False)
