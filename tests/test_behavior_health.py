"""Behavior overload health regression tests."""

from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.behavior_health import BehaviorHealth

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_initial_health():
    health = BehaviorHealth()

    assert health.snapshot(START) == {
        "status": "healthy",
        "window_complete": True,
        "rejected_total": 0,
        "last_rejected_at": None,
        "simulation_mode": True,
    }


def test_first_rejection():
    health = BehaviorHealth()

    assert health.reject(START) is True

    result = health.snapshot(START)

    assert result["status"] == "degraded"
    assert result["window_complete"] is False
    assert result["rejected_total"] == 1
    assert result["last_rejected_at"] == START.isoformat()


def test_notification_rate_limit():
    health = BehaviorHealth(notification_seconds=30)

    assert health.reject(START) is True

    for i in range(1, 30):
        assert health.reject(
            START + timedelta(seconds=i)
        ) is False

    assert health.reject(
        START + timedelta(seconds=30)
    ) is True

    assert health.rejected_total == 31


def test_recovery_boundary():
    health = BehaviorHealth(window_seconds=60)
    health.reject(START)

    assert health.snapshot(
        START + timedelta(seconds=60, microseconds=-1)
    )["window_complete"] is False

    result = health.snapshot(
        START + timedelta(seconds=60)
    )

    assert result["window_complete"] is True
    assert result["status"] == "healthy"
    assert result["rejected_total"] == 1


def test_latest_rejection_extends_degradation():
    health = BehaviorHealth()
    health.reject(START)

    health.reject(
        START + timedelta(seconds=50)
    )

    assert health.snapshot(
        START + timedelta(seconds=60)
    )["status"] == "degraded"

    assert health.snapshot(
        START + timedelta(seconds=110)
    )["status"] == "healthy"


def test_new_overload_notifies_after_recovery():
    health = BehaviorHealth(
        window_seconds=10,
        notification_seconds=30,
    )

    assert health.reject(START) is True

    assert health.reject(
        START + timedelta(seconds=10)
    ) is True


def test_large_rejection_burst():
    health = BehaviorHealth()
    notifications = 0

    for _ in range(100000):
        notifications += health.reject(START)

    assert notifications == 1
    assert health.rejected_total == 100000
    assert health.snapshot(START)["status"] == "degraded"


@pytest.mark.parametrize("value", [
    0, -1, True, None, "60", 1.5, 86401,
])
def test_invalid_window(value):
    with pytest.raises(ValueError):
        BehaviorHealth(window_seconds=value)


@pytest.mark.parametrize("value", [
    0, -1, True, None, "30", 1.5, 3601,
])
def test_invalid_notification_interval(value):
    with pytest.raises(ValueError):
        BehaviorHealth(notification_seconds=value)


@pytest.mark.parametrize("value", [
    None, True, "invalid", datetime(2026, 1, 1),
])
def test_invalid_timestamp(value):
    health = BehaviorHealth()

    with pytest.raises(ValueError):
        health.reject(value)

    assert health.rejected_total == 0
    assert health.last_timestamp is None


def test_out_of_order_preserves_state():
    health = BehaviorHealth()
    health.reject(START)

    before = vars(health).copy()

    with pytest.raises(ValueError, match="Out-of-order"):
        health.reject(
            START - timedelta(seconds=1)
        )

    assert vars(health) == before


def test_snapshot_order_validation():
    health = BehaviorHealth()
    health.snapshot(START)

    with pytest.raises(ValueError, match="Out-of-order"):
        health.snapshot(
            START - timedelta(seconds=1)
        )


def test_timezone_normalization():
    health = BehaviorHealth()

    local = START.astimezone(
        timezone(timedelta(hours=5, minutes=30))
    )

    health.reject(local)

    assert health.last_rejected_at == START
    assert health.last_rejected_at.tzinfo == timezone.utc
