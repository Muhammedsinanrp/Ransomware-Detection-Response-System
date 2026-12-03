"""Bounded behavior detector integration tests."""

from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.behavior import BehaviorDetector
from app.detectors.bounded_behavior import (
    BoundedBehaviorDetector,
)

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_empty_detector():
    detector = BoundedBehaviorDetector()
    legacy = BehaviorDetector()

    assert detector.analyze(START) == legacy.analyze(START)


def test_legacy_counter_equivalence():
    detector = BoundedBehaviorDetector()
    legacy = BehaviorDetector()

    for i in range(100):
        now = START + timedelta(seconds=i)

        kind = (
            "created", "modified", "moved", "deleted"
        )[i % 4]

        destination = (
            "sample.locked" if kind == "moved" else None
        )

        for item in (detector, legacy):
            item.add_event(
                kind,
                "sample.txt",
                timestamp=now,
                destination_path=destination,
            )

        assert detector.analyze(now) == legacy.analyze(now)


def test_modification_threshold():
    detector = BoundedBehaviorDetector()

    for _ in range(20):
        assert detector.add_event(
            "modified", "sample.txt", START
        ) is True

    assert detector.analyze(START)["rapid_modifications"]


def test_extension_threshold():
    detector = BoundedBehaviorDetector()

    for _ in range(10):
        detector.add_event(
            "moved",
            "sample.txt",
            START,
            destination_path="sample.locked",
        )

    result = detector.analyze(START)

    assert result["mass_renames"]
    assert result["mass_extension_changes"]


def test_same_extension_rename():
    detector = BoundedBehaviorDetector()

    for _ in range(10):
        detector.add_event(
            "moved",
            "sample.TXT",
            START,
            destination_path="renamed.txt",
        )

    result = detector.analyze(START)

    assert result["mass_renames"]
    assert not result["mass_extension_changes"]


def test_move_without_destination():
    detector = BoundedBehaviorDetector()
    detector.add_event("moved", "sample.txt", START)

    assert detector.analyze(START)["extension_changes"] == 0


def test_overload_preserves_accepted_counts():
    detector = BoundedBehaviorDetector(max_records=1)

    for _ in range(20):
        detector.add_event("modified", "sample.txt", START)

    now = START + timedelta(seconds=1)

    assert detector.add_event(
        "modified", "sample.txt", now
    ) is False

    result = detector.analyze(now)

    assert result["modifications"] == 20
    assert result["total_events"] == 20
    assert result["rapid_modifications"]
    assert detector.health_snapshot(now)["status"] == "degraded"


def test_overload_notification_rate_limit():
    notifications = []

    detector = BoundedBehaviorDetector(
        max_records=1,
        overload_callback=notifications.append,
    )

    detector.add_event("created", "sample.txt", START)

    for i in range(1, 32):
        detector.add_event(
            "modified",
            "sample.txt",
            START + timedelta(seconds=i),
        )

    assert len(notifications) == 2
    assert notifications[0]["rejected_total"] == 1
    assert notifications[1]["rejected_total"] == 31


def test_exact_recovery_boundary():
    detector = BoundedBehaviorDetector(max_records=1)

    detector.add_event("created", "sample.txt", START)

    detector.add_event(
        "modified",
        "sample.txt",
        START + timedelta(seconds=1),
    )

    now = START + timedelta(seconds=60)

    for _ in range(20):
        assert detector.add_event(
            "modified", "sample.txt", now
        )

    assert detector.analyze(now)["rapid_modifications"]

    recovered = START + timedelta(seconds=61)

    assert detector.health_snapshot(
        recovered
    )["window_complete"]

    assert detector.analyze(
        recovered
    )["rapid_modifications"]


def test_degraded_rename_conditions():
    detector = BoundedBehaviorDetector(max_records=1)

    for _ in range(10):
        detector.add_event(
            "moved", "sample.txt", START,
            destination_path="sample.locked",
        )

    now = START + timedelta(seconds=1)

    detector.add_event("created", "sample.txt", now)

    result = detector.analyze(now)

    assert result["renames"] == 10
    assert result["extension_changes"] == 10
    assert result["mass_renames"]
    assert result["mass_extension_changes"]


def test_invalid_event():
    detector = BoundedBehaviorDetector()

    with pytest.raises(ValueError):
        detector.add_event("invalid", "sample.txt", START)

    assert detector.health.rejected_total == 0
    assert not detector.counter.records


def test_out_of_order_rejected():
    detector = BoundedBehaviorDetector()
    detector.add_event("created", "sample.txt", START)

    with pytest.raises(ValueError):
        detector.add_event(
            "modified",
            "sample.txt",
            START - timedelta(seconds=1),
        )


def test_default_timestamp():
    detector = BoundedBehaviorDetector()
    assert detector.add_event("created", "sample.txt")
    assert detector.analyze()["total_events"] == 1


@pytest.mark.parametrize("name", [
    "rapid_modifications_threshold",
    "mass_renames_threshold",
    "extension_changes_threshold",
])
@pytest.mark.parametrize("value", [0, -1, True, 1.5, None])
def test_invalid_threshold(name, value):
    with pytest.raises(ValueError):
        BoundedBehaviorDetector(**{name: value})


def test_invalid_callback():
    with pytest.raises(ValueError):
        BoundedBehaviorDetector(overload_callback=True)


def test_capacity_stress():
    detector = BoundedBehaviorDetector(max_records=100)

    for i in range(10000):
        detector.add_event(
            "modified",
            "sample.txt",
            START + timedelta(microseconds=i),
        )

    assert len(detector.counter.records) == 100
    assert detector.health.rejected_total == 9900

    result = detector.analyze(
        START + timedelta(microseconds=9999)
    )

    assert result["total_events"] == 100
    assert result["rapid_modifications"]


def test_callback_failure_does_not_interrupt_detection():
    def failing_callback(result):
        raise OSError("Simulated logging failure")

    detector = BoundedBehaviorDetector(
        max_records=1,
        overload_callback=failing_callback,
    )

    detector.add_event("created", "sample.txt", START)

    now = START + timedelta(seconds=1)

    assert detector.add_event(
        "modified", "sample.txt", now
    ) is False

    health = detector.health_snapshot(now)

    assert health["status"] == "degraded"
    assert health["notification_failures"] == 1
    assert health["rejected_total"] == 1

    assert detector.analyze(now)["total_events"] == 1


def test_overload_does_not_fabricate_threshold_crossing():
    detector = BoundedBehaviorDetector(max_records=1)

    for _ in range(19):
        detector.add_event("modified", "sample.txt", START)

    now = START + timedelta(seconds=1)

    assert detector.add_event(
        "modified", "sample.txt", now
    ) is False

    result = detector.analyze(now)

    assert result["modifications"] == 19
    assert not result["rapid_modifications"]
    assert not detector.health_snapshot(now)["window_complete"]


def test_notification_failure_counter_initially_zero():
    detector = BoundedBehaviorDetector()

    assert detector.health_snapshot(
        START
    )["notification_failures"] == 0


def test_callback_failure_remains_rate_limited():
    calls = []

    def failing_callback(result):
        calls.append(result)
        raise RuntimeError("Simulated callback failure")

    detector = BoundedBehaviorDetector(
        max_records=1,
        overload_callback=failing_callback,
    )

    detector.add_event("created", "sample.txt", START)

    for i in range(1, 32):
        assert detector.add_event(
            "modified",
            "sample.txt",
            START + timedelta(seconds=i),
        ) is False

    assert len(calls) == 2
    assert detector.notification_failures == 2
    assert detector.health.rejected_total == 31
