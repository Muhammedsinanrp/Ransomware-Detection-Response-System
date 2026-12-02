
from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.behavior import BehaviorDetector


@pytest.fixture
def detector():
    return BehaviorDetector(
        window_seconds=60,
        rapid_modifications_threshold=20,
        mass_renames_threshold=10,
        extension_changes_threshold=10,
    )


def test_single_extension_change(detector):
    detector.add_event(
        "moved",
        "report.txt",
        destination_path="report.locked",
    )

    result = detector.analyze()

    assert result["extension_changes"] == 1
    assert result["mass_extension_changes"] is False


def test_mass_extension_changes(detector):
    for i in range(10):
        detector.add_event(
            "moved",
            f"file_{i}.txt",
            destination_path=f"file_{i}.locked",
        )

    result = detector.analyze()

    assert result["extension_changes"] == 10
    assert result["mass_extension_changes"] is True


def test_below_extension_threshold(detector):
    for i in range(9):
        detector.add_event(
            "moved",
            f"file_{i}.txt",
            destination_path=f"file_{i}.locked",
        )

    result = detector.analyze()

    assert result["extension_changes"] == 9
    assert result["mass_extension_changes"] is False


def test_same_extension_ignored(detector):
    detector.add_event(
        "moved",
        "report.txt",
        destination_path="backup.txt",
    )

    result = detector.analyze()

    assert result["extension_changes"] == 0
    assert result["renames"] == 1


def test_case_insensitive_extension(detector):
    detector.add_event(
        "moved",
        "report.TXT",
        destination_path="report.txt",
    )

    assert detector.analyze()["extension_changes"] == 0


def test_extension_added(detector):
    detector.add_event(
        "moved",
        "document",
        destination_path="document.locked",
    )

    assert detector.analyze()["extension_changes"] == 1


def test_extension_removed(detector):
    detector.add_event(
        "moved",
        "document.txt",
        destination_path="document",
    )

    assert detector.analyze()["extension_changes"] == 1


def test_missing_destination(detector):
    detector.add_event("moved", "report.txt")

    assert detector.analyze()["extension_changes"] == 0


def test_modified_event_ignored(detector):
    detector.add_event(
        "modified",
        "report.txt",
        destination_path="report.locked",
    )

    assert detector.analyze()["extension_changes"] == 0


def test_extension_events_expire(detector):
    now = datetime.now(timezone.utc)

    for i in range(10):
        detector.add_event(
            "moved",
            f"file_{i}.txt",
            timestamp=now,
            destination_path=f"file_{i}.locked",
        )

    assert detector.analyze(
        now=now
    )["mass_extension_changes"] is True

    result = detector.analyze(
        now=now + timedelta(seconds=61)
    )

    assert result["extension_changes"] == 0
    assert result["mass_extension_changes"] is False


@pytest.mark.parametrize("threshold", [0, -1])
def test_invalid_extension_threshold(threshold):
    with pytest.raises(ValueError):
        BehaviorDetector(
            extension_changes_threshold=threshold
        )
