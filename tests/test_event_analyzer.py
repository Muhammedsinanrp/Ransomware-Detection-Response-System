
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.detectors.event_analyzer import EventAnalyzer


def create_analyzer(modifications=3, renames=2):
    config = MagicMock()

    config.monitoring.window_seconds = 60
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = modifications
    config.thresholds.mass_renames = renames
    config.thresholds.extension_changes = 10

    return EventAnalyzer(config)


def test_alert_reactivation_after_expiry():
    analyzer = create_analyzer(modifications=1)
    now = datetime.now(timezone.utc)

    first = analyzer.process_event(
        "modified", "data/sandbox/test.txt", now
    )

    assert len(first) == 1

    duplicate = analyzer.process_event(
        "modified",
        "data/sandbox/test.txt",
        now + timedelta(seconds=1),
    )

    assert duplicate == []

    second = analyzer.process_event(
        "modified",
        "data/sandbox/test.txt",
        now + timedelta(seconds=62),
    )

    assert len(second) == 1
    assert second[0]["type"] == "rapid_modifications"


def test_mass_rename_reactivation():
    analyzer = create_analyzer(renames=1)
    now = datetime.now(timezone.utc)

    first = analyzer.process_event(
        "moved", "data/sandbox/test.txt", now
    )

    assert len(first) == 1

    second = analyzer.process_event(
        "moved",
        "data/sandbox/test2.txt",
        now + timedelta(seconds=61),
    )

    assert len(second) == 1
    assert second[0]["type"] == "mass_renames"


def test_duplicate_alert_suppression():
    analyzer = create_analyzer(modifications=1)
    now = datetime.now(timezone.utc)

    alerts = []

    for i in range(10):
        alerts.extend(
            analyzer.process_event(
                "modified",
                f"data/sandbox/test_{i}.txt",
                now + timedelta(seconds=i),
            )
        )

    assert len(alerts) == 1


def test_below_threshold():
    analyzer = create_analyzer()
    now = datetime.now(timezone.utc)

    alerts = analyzer.process_event(
        "modified", "data/sandbox/normal.txt", now
    )

    assert alerts == []


def test_simulation_mode_preserved():
    analyzer = create_analyzer(modifications=1)

    alerts = analyzer.process_event(
        "modified", "data/sandbox/test.txt"
    )

    assert len(alerts) == 1
    assert alerts[0]["simulation_mode"] is True


def test_invalid_timestamp():
    analyzer = create_analyzer()

    with pytest.raises(ValueError, match="timezone-aware"):
        analyzer.process_event(
            "modified",
            "data/sandbox/test.txt",
            datetime.now(),
        )
