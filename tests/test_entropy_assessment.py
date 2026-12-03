"""Aggregate entropy assessment regression tests."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def create_analyzer(
    minimum=5,
    maximum=10000,
    threshold=7.5,
    window=60,
):
    config = load_config()
    raw = config.model_dump()

    raw["monitoring"]["entropy_min_files"] = minimum
    raw["monitoring"]["entropy_max_files"] = maximum
    raw["monitoring"]["window_seconds"] = window
    raw["thresholds"]["average_entropy"] = threshold

    config = type(config).model_validate(raw)

    return EventAnalyzer(
        config,
        entropy_detector=MagicMock(),
    )


def observe(analyzer, index, entropy, timestamp=START):
    path = f"data/sandbox/sample_{index}.txt"

    analyzer.entropy_detector.analyze.return_value = {
        "type": "high_entropy",
        "file_path": path,
        "entropy": entropy,
        "threshold": 7.5,
        "detected": entropy >= 7.5,
        "simulation_mode": True,
    }

    return analyzer.process_event(
        "modified",
        path,
        timestamp=timestamp,
    )


def test_empty_assessment():
    analyzer = create_analyzer()
    result = analyzer.entropy_assessment(START)

    assert result["sample_count"] == 0
    assert result["average_entropy"] is None
    assert result["detected"] is False
    assert result["sufficient_samples"] is False
    assert result["threshold"] == 7.5
    assert result["minimum_files"] == 5
    assert result["maximum_files"] == 10000
    assert result["simulation_mode"] is True


@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_insufficient_samples(count):
    analyzer = create_analyzer()

    for index in range(count):
        observe(analyzer, index, 8.0)

    result = analyzer.entropy_assessment(START)

    assert result["sample_count"] == count
    assert result["average_entropy"] == 8.0
    assert result["sufficient_samples"] is False
    assert result["detected"] is False


@pytest.mark.parametrize("entropy,expected", [
    (0.0, False),
    (5.0, False),
    (7.4999, False),
    (7.5, True),
    (7.5001, True),
    (8.0, True),
])
def test_threshold_boundary(entropy, expected):
    analyzer = create_analyzer()

    for index in range(5):
        observe(analyzer, index, entropy)

    result = analyzer.entropy_assessment(START)

    assert result["sample_count"] == 5
    assert result["sufficient_samples"] is True
    assert result["detected"] is expected


@pytest.mark.parametrize("threshold", [
    1.0, 5.5, 7.0, 7.5, 8.0,
])
def test_custom_threshold(threshold):
    analyzer = create_analyzer(
        minimum=1,
        threshold=threshold,
    )

    observe(analyzer, 0, threshold)

    result = analyzer.entropy_assessment(START)

    assert result["threshold"] == threshold
    assert result["detected"] is True


@pytest.mark.parametrize("minimum", [1, 3, 5, 10])
def test_custom_minimum(minimum):
    analyzer = create_analyzer(minimum=minimum)

    for index in range(minimum - 1):
        observe(analyzer, index, 8.0)

    assert analyzer.entropy_assessment(
        START
    )["detected"] is False

    observe(analyzer, minimum - 1, 8.0)

    assert analyzer.entropy_assessment(
        START
    )["detected"] is True


@pytest.mark.parametrize("capacity", [1, 5, 10])
def test_configured_capacity(capacity):
    analyzer = create_analyzer(
        minimum=1,
        maximum=capacity,
    )

    for index in range(capacity * 3):
        observe(analyzer, index, 8.0)

    result = analyzer.entropy_assessment(START)

    assert result["sample_count"] == capacity
    assert result["maximum_files"] == capacity
    assert result["detected"] is True


def test_mixed_entropy_exact_threshold():
    analyzer = create_analyzer()

    for index, entropy in enumerate(
        [8.0, 8.0, 8.0, 8.0, 5.5]
    ):
        observe(analyzer, index, entropy)

    result = analyzer.entropy_assessment(START)

    assert result["average_entropy"] == 7.5
    assert result["detected"] is True


def test_repeated_writes_do_not_inflate_count():
    analyzer = create_analyzer()

    for _ in range(10):
        observe(analyzer, 0, 8.0)

    result = analyzer.entropy_assessment(START)

    assert result["sample_count"] == 1
    assert result["detected"] is False


def test_lower_entropy_clears_assessment():
    analyzer = create_analyzer()

    for index in range(5):
        observe(analyzer, index, 8.0)

    assert analyzer.entropy_assessment(
        START
    )["detected"] is True

    observe(analyzer, 0, 0.0)

    result = analyzer.entropy_assessment(START)

    assert result["average_entropy"] == 6.4
    assert result["detected"] is False


@pytest.mark.parametrize("window", [1, 5, 60, 120])
def test_exact_expiration(window):
    analyzer = create_analyzer(window=window)

    for index in range(5):
        observe(analyzer, index, 8.0)

    before = START + timedelta(
        seconds=window,
        microseconds=-1,
    )

    assert analyzer.entropy_assessment(
        before
    )["detected"] is True

    result = analyzer.entropy_assessment(
        START + timedelta(seconds=window)
    )

    assert result["sample_count"] == 0
    assert result["detected"] is False


def test_assessment_does_not_generate_alerts():
    analyzer = create_analyzer(
        minimum=1,
        threshold=5.0,
    )

    alerts = observe(analyzer, 0, 6.0)

    assert alerts == []
    assert analyzer.entropy_assessment(
        START
    )["detected"] is True

    assert analyzer.entropy_alerts == {}
    assert analyzer.active_alerts == set()


def test_individual_entropy_alert_preserved():
    analyzer = create_analyzer()

    alerts = observe(analyzer, 0, 8.0)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "high_entropy"

    assert analyzer.entropy_assessment(
        START
    )["detected"] is False


def test_assessment_requires_no_additional_reads():
    analyzer = create_analyzer()

    for index in range(5):
        observe(analyzer, index, 8.0)

    for _ in range(20):
        analyzer.entropy_assessment(START)

    assert analyzer.entropy_detector.analyze.call_count == 5


def test_assessment_output_isolation():
    analyzer = create_analyzer(minimum=1)

    observe(analyzer, 0, 8.0)

    result = analyzer.entropy_assessment(START)
    result["detected"] = False
    result["average_entropy"] = 0.0

    fresh = analyzer.entropy_assessment(START)

    assert fresh["detected"] is True
    assert fresh["average_entropy"] == 8.0


def test_stale_assessment_rejected():
    analyzer = create_analyzer()

    observe(analyzer, 0, 8.0)

    with pytest.raises(ValueError, match="Out-of-order"):
        analyzer.entropy_assessment(
            START - timedelta(seconds=1)
        )

    assert analyzer.entropy_assessment(
        START
    )["sample_count"] == 1


def test_rounded_average_threshold():
    analyzer = create_analyzer(
        minimum=3,
        threshold=7.5,
    )

    for index, entropy in enumerate(
        [7.4999, 7.5, 7.5]
    ):
        observe(analyzer, index, entropy)

    result = analyzer.entropy_assessment(START)

    assert result["average_entropy"] == 7.5
    assert result["detected"] is True
