"""Exact bounded behavior counter regression tests."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.behavior_counter_window import (
    BehaviorCounterWindow,
    BehaviorCapacityError,
)

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_empty_window():
    window = BehaviorCounterWindow()
    assert window.snapshot(START) == {
        "total_events": 0,
        "modifications": 0,
        "renames": 0,
        "extension_changes": 0,
    }


def test_equal_timestamp_compression():
    window = BehaviorCounterWindow(max_records=1)

    for _ in range(10000):
        window.observe("modified", False, START)

    for _ in range(1000):
        window.observe("moved", True, START)

    assert len(window.records) == 1
    assert window.snapshot(START) == {
        "total_events": 11000,
        "modifications": 10000,
        "renames": 1000,
        "extension_changes": 1000,
    }


def test_exact_expiration():
    window = BehaviorCounterWindow()
    window.observe("modified", False, START)

    assert window.snapshot(
        START + timedelta(seconds=60, microseconds=-1)
    )["modifications"] == 1

    assert window.snapshot(
        START + timedelta(seconds=60)
    )["modifications"] == 0


def test_capacity_preserves_state():
    window = BehaviorCounterWindow(max_records=1)
    window.observe("modified", False, START)

    before = deepcopy(window.records)
    totals = window.totals.copy()

    with pytest.raises(BehaviorCapacityError):
        window.observe(
            "created", False,
            START + timedelta(microseconds=1),
        )

    assert window.records == before
    assert window.totals == totals
    assert window.last_timestamp == START


def test_capacity_recovers_after_expiration():
    window = BehaviorCounterWindow(max_records=1)
    window.observe("modified", False, START)

    now = START + timedelta(seconds=60)
    window.observe("moved", True, now)

    assert len(window.records) == 1
    assert window.snapshot(now) == {
        "total_events": 1,
        "modifications": 0,
        "renames": 1,
        "extension_changes": 1,
    }


def test_unrelated_events_preserve_counters():
    window = BehaviorCounterWindow(max_records=2)

    for _ in range(20):
        window.observe("modified", False, START)

    now = START + timedelta(seconds=1)

    for _ in range(50000):
        window.observe("created", False, now)

    assert len(window.records) == 2
    assert window.snapshot(now)["modifications"] == 20
    assert window.snapshot(now)["total_events"] == 50020


def test_partial_expiration():
    window = BehaviorCounterWindow()

    window.observe("modified", False, START)
    window.observe(
        "moved", True,
        START + timedelta(seconds=1),
    )

    assert window.snapshot(
        START + timedelta(seconds=60)
    ) == {
        "total_events": 1,
        "modifications": 0,
        "renames": 1,
        "extension_changes": 1,
    }


@pytest.mark.parametrize("value", [
    0, -1, True, 1.5, "10", None, 1000001,
])
def test_invalid_capacity(value):
    with pytest.raises(ValueError):
        BehaviorCounterWindow(max_records=value)


@pytest.mark.parametrize("value", [
    0, -1, True, 1.5, "60", None, 86401,
])
def test_invalid_window(value):
    with pytest.raises(ValueError):
        BehaviorCounterWindow(window_seconds=value)


@pytest.mark.parametrize("kind,changed", [
    ("invalid", False),
    ("modified", True),
    ("created", True),
    ("moved", 1),
])
def test_invalid_event(kind, changed):
    window = BehaviorCounterWindow()

    with pytest.raises(ValueError):
        window.observe(kind, changed, START)

    assert not window.records
    assert window.last_timestamp is None


@pytest.mark.parametrize("value", [
    None, "invalid", True, datetime(2026, 1, 1),
])
def test_invalid_timestamp(value):
    window = BehaviorCounterWindow()

    with pytest.raises(ValueError):
        window.observe("modified", False, value)

    assert not window.records


def test_out_of_order_preserves_state():
    window = BehaviorCounterWindow()
    window.observe("modified", False, START)

    with pytest.raises(ValueError, match="Out-of-order"):
        window.observe(
            "created", False,
            START - timedelta(seconds=1),
        )

    assert window.snapshot(START)["total_events"] == 1


def test_timezone_normalization():
    window = BehaviorCounterWindow()

    local = START.astimezone(
        timezone(timedelta(hours=5, minutes=30))
    )

    window.observe("modified", False, local)
    window.observe("moved", True, START)

    assert len(window.records) == 1
    assert window.last_timestamp == START
    assert window.last_timestamp.tzinfo == timezone.utc
    assert window.snapshot(START)["total_events"] == 2
