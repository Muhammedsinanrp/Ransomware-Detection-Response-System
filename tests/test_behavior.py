
from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.behavior import BehaviorDetector


def test_empty_window():
    detector = BehaviorDetector()

    result = detector.analyze()

    assert result["total_events"] == 0
    assert result["rapid_modifications"] is False
    assert result["mass_renames"] is False


def test_rapid_modifications():
    detector = BehaviorDetector(
        rapid_modifications_threshold=5
    )

    for i in range(5):
        detector.add_event("modified", f"test_{i}.txt")

    result = detector.analyze()

    assert result["modifications"] == 5
    assert result["rapid_modifications"] is True


def test_mass_renames():
    detector = BehaviorDetector(
        mass_renames_threshold=3
    )

    for i in range(3):
        detector.add_event("moved", f"renamed_{i}.txt")

    result = detector.analyze()

    assert result["renames"] == 3
    assert result["mass_renames"] is True


def test_below_threshold():
    detector = BehaviorDetector(
        rapid_modifications_threshold=5,
        mass_renames_threshold=3,
    )

    detector.add_event("modified", "file1.txt")
    detector.add_event("moved", "file2.txt")

    result = detector.analyze()

    assert result["rapid_modifications"] is False
    assert result["mass_renames"] is False


def test_expired_events():
    detector = BehaviorDetector(window_seconds=60)

    now = datetime.now(timezone.utc)
    old_time = now - timedelta(seconds=120)

    detector.add_event(
        "modified",
        "old_file.txt",
        timestamp=old_time,
    )

    result = detector.analyze(now=now)

    assert result["total_events"] == 0


def test_invalid_window():
    with pytest.raises(ValueError):
        BehaviorDetector(window_seconds=0)


def test_naive_timestamp_rejected():
    detector = BehaviorDetector()

    with pytest.raises(ValueError):
        detector.add_event(
            "modified",
            "test.txt",
            timestamp=datetime(2026, 1, 1),
        )


def test_naive_analysis_time_rejected():
    detector = BehaviorDetector()

    with pytest.raises(ValueError):
        detector.analyze(now=datetime(2026, 1, 1))
