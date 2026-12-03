"""Sliding-window boundary and timestamp regression tests."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.behavior import BehaviorDetector
from app.detectors.event_analyzer import EventAnalyzer
from app.core.config import load_config


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("window", [1, 5, 60, 300])
@pytest.mark.parametrize("offset,expected", [
    (-1, 1),
    (0, 0),
    (1, 0),
])
def test_exact_expiration_boundary(window, offset, expected):
    detector = BehaviorDetector(window_seconds=window)

    detector.add_event(
        "modified", "sample.txt", timestamp=START
    )

    now = START + timedelta(
        seconds=window, microseconds=offset
    )

    assert detector.analyze(now=now)["total_events"] == expected


def test_equal_timestamps_accepted():
    detector = BehaviorDetector()

    for index in range(5):
        detector.add_event(
            "modified",
            f"sample_{index}.txt",
            timestamp=START,
        )

    assert detector.analyze(now=START)["modifications"] == 5


def test_out_of_order_event_preserves_state():
    detector = BehaviorDetector()

    detector.add_event(
        "modified", "current.txt", timestamp=START
    )

    before = deepcopy(detector.events)
    watermark = detector.last_timestamp

    with pytest.raises(ValueError, match="Out-of-order"):
        detector.add_event(
            "modified",
            "stale.txt",
            timestamp=START - timedelta(seconds=1),
        )

    assert detector.events == before
    assert detector.last_timestamp == watermark


def test_out_of_order_analysis_preserves_state():
    detector = BehaviorDetector()

    detector.add_event(
        "modified", "current.txt", timestamp=START
    )

    before = deepcopy(detector.events)
    watermark = detector.last_timestamp

    with pytest.raises(ValueError, match="Out-of-order"):
        detector.analyze(
            now=START - timedelta(microseconds=1)
        )

    assert detector.events == before
    assert detector.last_timestamp == watermark


def test_analysis_advances_watermark():
    detector = BehaviorDetector()

    detector.analyze(now=START)

    with pytest.raises(ValueError, match="Out-of-order"):
        detector.add_event(
            "modified",
            "stale.txt",
            timestamp=START - timedelta(seconds=1),
        )

    assert not detector.events


@pytest.mark.parametrize("offset", [-8, 0, 5.5, 12])
def test_timezone_normalization(offset):
    detector = BehaviorDetector()

    local_time = START.astimezone(
        timezone(timedelta(hours=offset))
    )

    detector.add_event(
        "modified", "sample.txt", timestamp=local_time
    )

    stored = detector.events[0]["timestamp"]

    assert stored == START
    assert stored.tzinfo == timezone.utc
    assert detector.last_timestamp.tzinfo == timezone.utc


@pytest.mark.parametrize("value", [
    "invalid",
    123,
    True,
    [],
    datetime(2026, 1, 1),
])
def test_invalid_timestamp_preserves_state(value):
    detector = BehaviorDetector()

    detector.add_event(
        "modified", "sample.txt", timestamp=START
    )

    before = deepcopy(detector.events)

    with pytest.raises(ValueError):
        detector.add_event(
            "modified", "invalid.txt", timestamp=value
        )

    with pytest.raises(ValueError):
        detector.analyze(now=value)

    assert detector.events == before
    assert detector.last_timestamp == START


def test_extension_change_exact_expiry():
    detector = BehaviorDetector(
        window_seconds=60,
        extension_changes_threshold=1,
    )

    detector.add_event(
        "moved",
        "sample.txt",
        timestamp=START,
        destination_path="sample.locked",
    )

    assert detector.analyze(
        now=START
    )["mass_extension_changes"] is True

    result = detector.analyze(
        now=START + timedelta(seconds=60)
    )

    assert result["extension_changes"] == 0
    assert result["mass_extension_changes"] is False


def test_alert_reactivation_at_exact_boundary():
    config = load_config()
    config.monitoring.window_seconds = 60
    config.thresholds.rapid_modifications = 1

    analyzer = EventAnalyzer(config)

    first = analyzer.process_event(
        "modified", "data/sandbox/sample.txt", START
    )

    second = analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
        START + timedelta(seconds=60),
    )

    assert len(first) == 1
    assert len(second) == 1
    assert second[0]["type"] == "rapid_modifications"
    assert second[0]["simulation_mode"] is True


def test_analyzer_rejects_stale_observation():
    analyzer = EventAnalyzer(load_config())

    analyzer.process_event(
        "modified", "data/sandbox/sample.txt", START
    )

    before = deepcopy(analyzer.detector.events)

    with pytest.raises(ValueError, match="Out-of-order"):
        analyzer.process_event(
            "modified",
            "data/sandbox/stale.txt",
            START - timedelta(seconds=1),
        )

    assert analyzer.detector.events == before
