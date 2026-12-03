
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.detectors.event_analyzer import EventAnalyzer


@pytest.fixture
def analyzer():
    config = MagicMock()

    config.monitoring.window_seconds = 60
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = 20
    config.thresholds.mass_renames = 10
    config.thresholds.extension_changes = 3

    return EventAnalyzer(config)


def extension_alerts(alerts):
    return [
        alert for alert in alerts
        if alert["type"] == "mass_extension_changes"
    ]


def test_extension_alert_generation(analyzer):
    alerts = []

    for i in range(3):
        alerts.extend(
            analyzer.process_event(
                "moved",
                f"file_{i}.txt",
                destination_path=f"file_{i}.locked",
            )
        )

    detected = extension_alerts(alerts)

    assert len(detected) == 1
    assert detected[0]["extension_changes"] == 3
    assert detected[0]["simulation_mode"] is True


def test_below_extension_threshold(analyzer):
    alerts = []

    for i in range(2):
        alerts.extend(
            analyzer.process_event(
                "moved",
                f"file_{i}.txt",
                destination_path=f"file_{i}.locked",
            )
        )

    assert extension_alerts(alerts) == []


def test_duplicate_extension_alert_prevention(analyzer):
    alerts = []
    now = datetime.now(timezone.utc)

    for i in range(8):
        alerts.extend(
            analyzer.process_event(
                "moved",
                f"file_{i}.txt",
                timestamp=now + timedelta(seconds=i),
                destination_path=f"file_{i}.locked",
            )
        )

    assert len(extension_alerts(alerts)) == 1


def test_extension_alert_reactivation(analyzer):
    now = datetime.now(timezone.utc)
    first_alerts = []

    for i in range(3):
        first_alerts.extend(
            analyzer.process_event(
                "moved",
                f"first_{i}.txt",
                timestamp=now,
                destination_path=f"first_{i}.locked",
            )
        )

    assert len(extension_alerts(first_alerts)) == 1

    later = now + timedelta(seconds=61)
    second_alerts = []

    for i in range(3):
        second_alerts.extend(
            analyzer.process_event(
                "moved",
                f"second_{i}.txt",
                timestamp=later,
                destination_path=f"second_{i}.locked",
            )
        )

    assert len(extension_alerts(second_alerts)) == 1


def test_same_extension_no_alert(analyzer):
    alerts = []

    for i in range(5):
        alerts.extend(
            analyzer.process_event(
                "moved",
                f"file_{i}.txt",
                destination_path=f"backup_{i}.txt",
            )
        )

    assert extension_alerts(alerts) == []


def test_extension_alert_metadata(analyzer):
    alerts = []

    for i in range(3):
        alerts.extend(
            analyzer.process_event(
                "moved",
                f"file_{i}.txt",
                destination_path=f"file_{i}.locked",
            )
        )

    alert = extension_alerts(alerts)[0]

    assert alert["file_path"] == "file_2.txt"
    assert alert["destination_path"] == "file_2.locked"
    assert alert["extension_changes"] == 3
    assert alert["renames"] == 3
    assert alert["total_events"] == 3
    assert alert["simulation_mode"] is True


def test_missing_destination_no_extension_alert(analyzer):
    alerts = []

    for i in range(5):
        alerts.extend(
            analyzer.process_event(
                "moved",
                f"file_{i}.txt",
            )
        )

    assert extension_alerts(alerts) == []


def test_modified_events_no_extension_alert(analyzer):
    alerts = []

    for i in range(5):
        alerts.extend(
            analyzer.process_event(
                "modified",
                f"file_{i}.txt",
                destination_path=f"file_{i}.locked",
            )
        )

    assert extension_alerts(alerts) == []
