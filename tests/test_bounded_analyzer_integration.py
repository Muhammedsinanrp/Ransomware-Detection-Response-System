"""Safe bounded behavior integration with event analysis."""

from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from pydantic import ValidationError

from app.core.config import load_config, MonitoringSettings
from app.detectors.behavior import BehaviorDetector
from app.detectors.bounded_behavior import BoundedBehaviorDetector
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_analyzer(capacity=1, entropy_detector=None, callback=None):
    config = load_config()

    detector = BoundedBehaviorDetector(
        window_seconds=config.monitoring.window_seconds,
        rapid_modifications_threshold=(
            config.thresholds.rapid_modifications
        ),
        mass_renames_threshold=config.thresholds.mass_renames,
        extension_changes_threshold=config.thresholds.extension_changes,
        max_records=capacity,
        overload_callback=callback,
    )

    return EventAnalyzer(
        config,
        entropy_detector=entropy_detector,
        behavior_detector=detector,
    )


def test_legacy_default_preserved():
    analyzer = EventAnalyzer(load_config())
    assert isinstance(analyzer.detector, BehaviorDetector)


def test_injected_detector():
    analyzer = make_analyzer()
    assert isinstance(
        analyzer.detector, BoundedBehaviorDetector
    )


def test_accepted_threshold_crossing():
    analyzer = make_analyzer()

    for _ in range(19):
        assert analyzer.process_event(
            "modified", "sample.txt", START
        ) == []

    alerts = analyzer.process_event(
        "modified", "sample.txt", START
    )

    assert len(alerts) == 1
    assert alerts[0]["type"] == "rapid_modifications"
    assert alerts[0]["modifications"] == 20


def test_rejected_event_cannot_generate_behavior_alert():
    analyzer = make_analyzer()

    # Seed confirmed counts without emitting an analyzer alert.
    for _ in range(20):
        analyzer.detector.add_event(
            "modified", "accepted.txt", START
        )

    now = START + timedelta(seconds=1)

    alerts = analyzer.process_event(
        "modified", "rejected.txt", now
    )

    assert alerts == []
    assert analyzer.active_alerts == set()

    assert analyzer.detector.analyze(
        now
    )["rapid_modifications"] is True

    assert analyzer.detector.health_snapshot(
        now
    )["status"] == "degraded"


def test_rejected_event_preserves_existing_deduplication():
    analyzer = make_analyzer()

    for _ in range(20):
        analyzer.process_event(
            "modified", "sample.txt", START
        )

    assert "rapid_modifications" in analyzer.active_alerts

    assert analyzer.process_event(
        "modified",
        "rejected.txt",
        START + timedelta(seconds=1),
    ) == []

    assert "rapid_modifications" in analyzer.active_alerts


def test_entropy_continues_during_overload():
    entropy = Mock()

    entropy.analyze.return_value = {
        "type": "high_entropy",
        "file_path": "sample.txt",
        "entropy": 7.9,
        "threshold": 7.5,
        "detected": True,
        "simulation_mode": True,
    }

    analyzer = make_analyzer(entropy_detector=entropy)

    analyzer.process_event(
        "deleted", "old.txt", START
    )

    measurements = []
    now = START + timedelta(seconds=1)

    alerts = analyzer.process_event(
        "modified",
        "sample.txt",
        now,
        entropy_callback=measurements.append,
    )

    assert len(alerts) == 1
    assert alerts[0]["type"] == "high_entropy"
    assert measurements == [7.9]

    entropy.analyze.assert_called_once_with("sample.txt")

    assessment = analyzer.entropy_assessment(now)

    assert assessment["sample_count"] == 1
    assert assessment["average_entropy"] == 7.9

    assert analyzer.detector.health_snapshot(
        now
    )["rejected_total"] == 1


def test_callback_failure_does_not_interrupt_analyzer():
    callback = Mock(side_effect=OSError("Logging failure"))

    analyzer = make_analyzer(callback=callback)

    analyzer.process_event(
        "deleted", "old.txt", START
    )

    measurements = []
    now = START + timedelta(seconds=1)

    assert analyzer.process_event(
        "modified",
        "sample.txt",
        now,
        entropy_callback=measurements.append,
    ) == []

    assert measurements == [None]
    assert analyzer.detector.health_snapshot(
        now
    )["notification_failures"] == 1


def test_recovery_restores_normal_detection():
    analyzer = make_analyzer()

    analyzer.process_event(
        "created", "old.txt", START
    )

    analyzer.process_event(
        "modified",
        "rejected.txt",
        START + timedelta(seconds=1),
    )

    now = START + timedelta(seconds=61)

    for _ in range(19):
        assert analyzer.process_event(
            "modified", "sample.txt", now
        ) == []

    alerts = analyzer.process_event(
        "modified", "sample.txt", now
    )

    assert len(alerts) == 1
    assert alerts[0]["type"] == "rapid_modifications"
    assert analyzer.detector.health_snapshot(
        now
    )["window_complete"] is True


def test_project_capacity_configuration():
    config = load_config()

    assert config.monitoring.behavior_max_records == 10000
    assert config.monitoring.behavior_notification_seconds == 30


def test_legacy_capacity_defaults():
    data = load_config().monitoring.model_dump()

    data.pop("behavior_max_records")
    data.pop("behavior_notification_seconds")

    settings = MonitoringSettings.model_validate(data)

    assert settings.behavior_max_records == 10000
    assert settings.behavior_notification_seconds == 30


@pytest.mark.parametrize("field,maximum", [
    ("behavior_max_records", 1000000),
    ("behavior_notification_seconds", 3600),
])
@pytest.mark.parametrize("value", [0, -1, True, "10", 1.5, None])
def test_invalid_capacity_configuration(field, maximum, value):
    data = load_config().monitoring.model_dump()
    data[field] = value

    with pytest.raises(ValidationError):
        MonitoringSettings.model_validate(data)


@pytest.mark.parametrize("field,maximum", [
    ("behavior_max_records", 1000000),
    ("behavior_notification_seconds", 3600),
])
def test_capacity_upper_boundary(field, maximum):
    data = load_config().monitoring.model_dump()
    data[field] = maximum

    result = MonitoringSettings.model_validate(data)
    assert getattr(result, field) == maximum

    data[field] = maximum + 1

    with pytest.raises(ValidationError):
        MonitoringSettings.model_validate(data)
