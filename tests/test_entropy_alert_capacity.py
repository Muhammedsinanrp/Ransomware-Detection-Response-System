"""Capacity tests for individual entropy alert identities."""

from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_analyzer(capacity=3):
    config = load_config()

    config.monitoring.entropy_min_files = 1
    config.monitoring.entropy_max_files = capacity

    detector = Mock()

    detector.analyze.side_effect = lambda path: {
        "type": "high_entropy",
        "file_path": str(path),
        "entropy": 7.9,
        "threshold": 7.5,
        "detected": True,
        "simulation_mode": True,
    }

    return EventAnalyzer(config, entropy_detector=detector)


def observe(analyzer, path, seconds=0):
    return analyzer.process_event(
        "created",
        path,
        START + timedelta(seconds=seconds),
    )


def test_capacity_boundary():
    analyzer = make_analyzer()

    for index in range(3):
        assert len(observe(analyzer, f"{index}.txt")) == 1

    assert len(analyzer.entropy_alerts) == 3


def test_oldest_identity_evicted():
    analyzer = make_analyzer()

    for index in range(4):
        assert len(observe(analyzer, f"{index}.txt")) == 1

    assert list(analyzer.entropy_alerts) == [
        "1.txt", "2.txt", "3.txt"
    ]


def test_retained_identity_deduplicated():
    analyzer = make_analyzer()

    for index in range(4):
        observe(analyzer, f"{index}.txt")

    assert observe(analyzer, "3.txt") == []
    assert len(analyzer.entropy_alerts) == 3


def test_evicted_identity_can_alert_again():
    analyzer = make_analyzer()

    for index in range(4):
        observe(analyzer, f"{index}.txt")

    alerts = observe(analyzer, "0.txt")

    assert len(alerts) == 1
    assert alerts[0]["type"] == "high_entropy"
    assert len(analyzer.entropy_alerts) == 3


def test_capacity_one():
    analyzer = make_analyzer(1)

    observe(analyzer, "first.txt")
    observe(analyzer, "second.txt")

    assert list(analyzer.entropy_alerts) == ["second.txt"]


def test_expired_records_removed():
    analyzer = make_analyzer()

    observe(analyzer, "old.txt")

    observe(
        analyzer,
        "new.txt",
        analyzer.detector.window_seconds,
    )

    assert list(analyzer.entropy_alerts) == ["new.txt"]


def test_normal_entropy_clears_identity():
    analyzer = make_analyzer()

    observe(analyzer, "sample.txt")

    analyzer.entropy_detector.analyze.side_effect = None
    analyzer.entropy_detector.analyze.return_value = {
        "file_path": "sample.txt",
        "entropy": 1.0,
        "detected": False,
    }

    assert observe(analyzer, "sample.txt") == []
    assert analyzer.entropy_alerts == {}


def test_entropy_telemetry_continues_at_capacity():
    analyzer = make_analyzer(1)
    measurements = []

    observe(analyzer, "first.txt")

    alerts = analyzer.process_event(
        "created",
        "second.txt",
        START,
        entropy_callback=measurements.append,
    )

    assert len(alerts) == 1
    assert measurements == [7.9]
    assert len(analyzer.entropy_alerts) == 1

    assessment = analyzer.entropy_assessment(START)

    assert assessment["sample_count"] == 1
    assert assessment["average_entropy"] == 7.9


def test_high_cardinality_stress():
    analyzer = make_analyzer(100)

    for index in range(10000):
        alerts = observe(analyzer, f"file-{index}.txt")

        assert len(alerts) == 1
        assert len(analyzer.entropy_alerts) <= 100

    assert len(analyzer.entropy_alerts) == 100
    assert "file-9999.txt" in analyzer.entropy_alerts
    assert "file-0.txt" not in analyzer.entropy_alerts
