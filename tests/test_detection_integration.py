
from unittest.mock import MagicMock, patch

from watchdog.events import (
    FileModifiedEvent,
    FileMovedEvent,
    DirModifiedEvent,
)

from app.core.file_monitor import RDRSFileHandler
from app.detectors.event_analyzer import EventAnalyzer


def create_handler():
    config = MagicMock()

    config.monitoring.window_seconds = 60
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = 5
    config.thresholds.mass_renames = 3
    config.thresholds.extension_changes = 10

    analyzer = EventAnalyzer(config)

    return RDRSFileHandler(analyzer=analyzer)


def test_rapid_modification_alert():
    handler = create_handler()

    with patch("app.core.file_monitor.log_event") as log:
        for i in range(5):
            event = FileModifiedEvent(
                f"data/sandbox/test_{i}.txt"
            )
            handler.on_modified(event)

        alerts = [
            call.args[1]
            for call in log.call_args_list
            if call.args[0] == "alerts"
        ]

    assert len(alerts) == 1
    assert "rapid_modifications" in alerts[0]


def test_mass_rename_alert():
    handler = create_handler()

    with patch("app.core.file_monitor.log_event") as log:
        for i in range(3):
            event = FileMovedEvent(
                f"data/sandbox/test_{i}.txt",
                f"data/sandbox/test_{i}.renamed",
            )
            handler.on_moved(event)

        alerts = [
            call.args[1]
            for call in log.call_args_list
            if call.args[0] == "alerts"
        ]

    assert len(alerts) == 1
    assert "mass_renames" in alerts[0]


def test_duplicate_alert_prevention():
    handler = create_handler()

    with patch("app.core.file_monitor.log_event") as log:
        for i in range(15):
            handler.on_modified(
                FileModifiedEvent(
                    f"data/sandbox/test_{i}.txt"
                )
            )

        alerts = [
            call.args[1]
            for call in log.call_args_list
            if call.args[0] == "alerts"
        ]

    assert len(alerts) == 1


def test_normal_activity_no_alert():
    handler = create_handler()

    with patch("app.core.file_monitor.log_event") as log:
        handler.on_modified(
            FileModifiedEvent("data/sandbox/normal.txt")
        )

        alerts = [
            call.args[1]
            for call in log.call_args_list
            if call.args[0] == "alerts"
        ]

    assert alerts == []


def test_directory_activity_ignored():
    handler = create_handler()

    with patch("app.core.file_monitor.log_event") as log:
        for i in range(10):
            handler.on_modified(
                DirModifiedEvent("data/sandbox")
            )

        log.assert_not_called()

    assert handler.analyzer.detector.analyze()[
        "total_events"
    ] == 0
