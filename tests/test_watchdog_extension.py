
from unittest.mock import MagicMock, patch

import pytest

from watchdog.events import (
    FileMovedEvent,
    DirMovedEvent,
)

from app.core.file_monitor import RDRSFileHandler
from app.detectors.event_analyzer import EventAnalyzer


@pytest.fixture
def handler():
    config = MagicMock()

    config.monitoring.window_seconds = 60
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = 20
    config.thresholds.mass_renames = 10
    config.thresholds.extension_changes = 3

    analyzer = EventAnalyzer(config)

    return RDRSFileHandler(analyzer=analyzer)


def test_destination_path_forwarding():
    analyzer = MagicMock()
    analyzer.process_event.return_value = []

    handler = RDRSFileHandler(analyzer=analyzer)

    event = FileMovedEvent(
        "data/sandbox/report.txt",
        "data/sandbox/report.locked",
    )

    with patch("app.core.file_monitor.log_event"):
        handler.on_moved(event)

    analyzer.process_event.assert_called_once_with(
        "moved",
        "data/sandbox/report.txt",
        destination_path="data/sandbox/report.locked",
    )


def test_watchdog_extension_alert(handler):
    with patch("app.core.file_monitor.log_event") as logger:
        for i in range(3):
            event = FileMovedEvent(
                f"data/sandbox/file_{i}.txt",
                f"data/sandbox/file_{i}.locked",
            )

            handler.on_moved(event)

    alerts = [
        call.args[1]
        for call in logger.call_args_list
        if call.args[0] == "alerts"
    ]

    assert len(alerts) == 1
    assert "mass_extension_changes" in alerts[0]
    assert "'extension_changes': 3" in alerts[0]
    assert "'simulation_mode': True" in alerts[0]


def test_watchdog_same_extension_no_alert(handler):
    with patch("app.core.file_monitor.log_event") as logger:
        for i in range(5):
            event = FileMovedEvent(
                f"data/sandbox/file_{i}.txt",
                f"data/sandbox/backup_{i}.txt",
            )

            handler.on_moved(event)

    alerts = [
        call.args[1]
        for call in logger.call_args_list
        if call.args[0] == "alerts"
    ]

    assert alerts == []


def test_watchdog_duplicate_extension_alert(handler):
    with patch("app.core.file_monitor.log_event") as logger:
        for i in range(8):
            event = FileMovedEvent(
                f"data/sandbox/file_{i}.txt",
                f"data/sandbox/file_{i}.locked",
            )

            handler.on_moved(event)

    alerts = [
        call.args[1]
        for call in logger.call_args_list
        if call.args[0] == "alerts"
        and "mass_extension_changes" in call.args[1]
    ]

    assert len(alerts) == 1


def test_directory_rename_ignored():
    analyzer = MagicMock()

    handler = RDRSFileHandler(analyzer=analyzer)

    event = DirMovedEvent(
        "data/sandbox/folder",
        "data/sandbox/folder.locked",
    )

    with patch("app.core.file_monitor.log_event") as logger:
        handler.on_moved(event)

    analyzer.process_event.assert_not_called()
    logger.assert_not_called()


def test_watchdog_below_threshold(handler):
    with patch("app.core.file_monitor.log_event") as logger:
        for i in range(2):
            event = FileMovedEvent(
                f"data/sandbox/file_{i}.txt",
                f"data/sandbox/file_{i}.locked",
            )

            handler.on_moved(event)

    alerts = [
        call.args[1]
        for call in logger.call_args_list
        if call.args[0] == "alerts"
    ]

    assert alerts == []
