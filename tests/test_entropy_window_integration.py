"""Rolling entropy integration regression tests."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def detector():
    return MagicMock()


@pytest.fixture
def analyzer(detector):
    return EventAnalyzer(
        load_config(),
        entropy_detector=detector,
    )


def measurement(path, entropy):
    return {
        "type": "high_entropy",
        "file_path": path,
        "entropy": entropy,
        "threshold": 7.5,
        "detected": entropy >= 7.5,
        "simulation_mode": True,
    }


def observe(analyzer, detector, path, entropy,
            timestamp=START, event_type="modified"):
    detector.analyze.return_value = measurement(
        path, entropy
    )

    return analyzer.process_event(
        event_type,
        path,
        timestamp=timestamp,
    )


def test_empty_snapshot(analyzer):
    result = analyzer.entropy_snapshot(START)

    assert result["sample_count"] == 0
    assert result["average_entropy"] is None
    assert result["simulation_mode"] is True


def test_multiple_file_average(analyzer, detector):
    for index, entropy in enumerate([2.0, 6.0, 8.0]):
        observe(
            analyzer,
            detector,
            f"data/sandbox/file_{index}.txt",
            entropy,
        )

    result = analyzer.entropy_snapshot(START)

    assert result["sample_count"] == 3
    assert result["average_entropy"] == 5.3333
    assert result["minimum_entropy"] == 2.0
    assert result["maximum_entropy"] == 8.0
    assert detector.analyze.call_count == 3


def test_repeated_file_measurement(analyzer, detector):
    path = "data/sandbox/sample.txt"

    observe(analyzer, detector, path, 2.0)
    observe(analyzer, detector, path, 6.0)

    result = analyzer.entropy_snapshot(START)

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 6.0


@pytest.mark.parametrize("event_type", [
    "created", "modified",
])
def test_supported_measurement_events(
    analyzer, detector, event_type
):
    observe(
        analyzer,
        detector,
        "data/sandbox/sample.txt",
        5.0,
        event_type=event_type,
    )

    assert analyzer.entropy_snapshot(
        START
    )["sample_count"] == 1

    detector.analyze.assert_called_once()


@pytest.mark.parametrize("event_type", [
    "deleted", "moved",
])
def test_nonmeasurement_events(
    analyzer, detector, event_type
):
    analyzer.process_event(
        event_type,
        "data/sandbox/sample.txt",
        timestamp=START,
    )

    assert analyzer.entropy_snapshot(
        START
    )["sample_count"] == 0

    detector.analyze.assert_not_called()


def test_unavailable_measurement(analyzer, detector):
    detector.analyze.return_value = None

    analyzer.process_event(
        "modified",
        "data/sandbox/missing.txt",
        timestamp=START,
    )

    assert analyzer.entropy_snapshot(
        START
    )["average_entropy"] is None


def test_unavailable_refresh_preserves_previous(
    analyzer, detector
):
    path = "data/sandbox/sample.txt"

    observe(analyzer, detector, path, 6.0)

    detector.analyze.return_value = None

    analyzer.process_event(
        "modified",
        path,
        timestamp=START + timedelta(seconds=1),
    )

    result = analyzer.entropy_snapshot(
        START + timedelta(seconds=1)
    )

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 6.0


@pytest.mark.parametrize("offset,expected", [
    (-1, 1),
    (0, 0),
    (1, 0),
])
def test_exact_expiration(
    analyzer, detector, offset, expected
):
    observe(
        analyzer,
        detector,
        "data/sandbox/sample.txt",
        7.5,
    )

    now = START + timedelta(
        seconds=60,
        microseconds=offset,
    )

    assert analyzer.entropy_snapshot(
        now
    )["sample_count"] == expected


def test_partial_expiration(analyzer, detector):
    observe(
        analyzer, detector,
        "data/sandbox/old.txt", 2.0,
    )

    observe(
        analyzer, detector,
        "data/sandbox/new.txt", 8.0,
        START + timedelta(seconds=30),
    )

    result = analyzer.entropy_snapshot(
        START + timedelta(seconds=60)
    )

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 8.0


def test_high_entropy_alert_unchanged(
    analyzer, detector
):
    path = "data/sandbox/sample.txt"

    alerts = observe(
        analyzer, detector, path, 7.99
    )

    assert alerts == [measurement(path, 7.99)]

    assert analyzer.entropy_snapshot(
        START
    )["average_entropy"] == 7.99


def test_duplicate_alert_still_updates_average(
    analyzer, detector
):
    path = "data/sandbox/sample.txt"

    first = observe(
        analyzer, detector, path, 7.8
    )

    second = observe(
        analyzer, detector, path, 7.99
    )

    assert len(first) == 1
    assert second == []

    result = analyzer.entropy_snapshot(START)

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 7.99


def test_disabled_entropy_detector():
    analyzer = EventAnalyzer(load_config())

    analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
        timestamp=START,
    )

    assert analyzer.entropy_snapshot(
        START
    )["sample_count"] == 0


def test_callback_and_snapshot_consistency(
    analyzer, detector
):
    path = "data/sandbox/sample.txt"

    detector.analyze.return_value = measurement(
        path, 6.75
    )

    callback = MagicMock()

    analyzer.process_event(
        "modified",
        path,
        timestamp=START,
        entropy_callback=callback,
    )

    callback.assert_called_once_with(6.75)
    detector.analyze.assert_called_once()

    assert analyzer.entropy_snapshot(
        START
    )["average_entropy"] == 6.75


def test_custom_window(detector):
    config = load_config()
    config.monitoring.window_seconds = 5

    analyzer = EventAnalyzer(
        config,
        entropy_detector=detector,
    )

    observe(
        analyzer,
        detector,
        "data/sandbox/sample.txt",
        7.5,
    )

    result = analyzer.entropy_snapshot(
        START + timedelta(seconds=5)
    )

    assert result["window_seconds"] == 5
    assert result["sample_count"] == 0


def test_snapshot_output_isolation(analyzer, detector):
    observe(
        analyzer,
        detector,
        "data/sandbox/sample.txt",
        5.0,
    )

    result = analyzer.entropy_snapshot(START)
    result["average_entropy"] = 0.0

    assert analyzer.entropy_snapshot(
        START
    )["average_entropy"] == 5.0
