
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.entropy_detector import EntropyDetector


@pytest.fixture
def sandbox(tmp_path):
    directory = tmp_path / "sandbox"
    directory.mkdir()
    return directory


@pytest.fixture
def analyzer(sandbox):
    config = MagicMock()

    config.monitoring.window_seconds = 60
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = 20
    config.thresholds.mass_renames = 10
    config.thresholds.extension_changes = 10

    detector = EntropyDetector(
        threshold=7.5,
        sample_size=65536,
        sandbox_path=sandbox,
    )

    return EventAnalyzer(
        config,
        entropy_detector=detector,
    )


def test_high_entropy_alert(analyzer, sandbox):
    path = sandbox / "sample.bin"
    path.write_bytes(bytes(range(256)) * 256)

    alerts = analyzer.process_event("modified", path)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "high_entropy"
    assert alerts[0]["entropy"] == 8.0
    assert alerts[0]["simulation_mode"] is True


def test_low_entropy_no_alert(analyzer, sandbox):
    path = sandbox / "normal.txt"
    path.write_bytes(b"A" * 65536)

    alerts = analyzer.process_event("modified", path)

    assert alerts == []


def test_duplicate_entropy_alert(analyzer, sandbox):
    path = sandbox / "sample.bin"
    path.write_bytes(bytes(range(256)) * 256)

    now = datetime.now(timezone.utc)

    first = analyzer.process_event(
        "modified", path, now
    )

    second = analyzer.process_event(
        "modified",
        path,
        now + timedelta(seconds=1),
    )

    assert len(first) == 1
    assert second == []


def test_entropy_alert_expiry(analyzer, sandbox):
    path = sandbox / "sample.bin"
    path.write_bytes(bytes(range(256)) * 256)

    now = datetime.now(timezone.utc)

    first = analyzer.process_event(
        "modified", path, now
    )

    second = analyzer.process_event(
        "modified",
        path,
        now + timedelta(seconds=61),
    )

    assert len(first) == 1
    assert len(second) == 1


def test_entropy_alert_reset(analyzer, sandbox):
    path = sandbox / "sample.bin"

    path.write_bytes(bytes(range(256)) * 256)
    first = analyzer.process_event("modified", path)

    path.write_bytes(b"A" * 65536)
    second = analyzer.process_event("modified", path)

    path.write_bytes(bytes(range(256)) * 256)
    third = analyzer.process_event("modified", path)

    assert len(first) == 1
    assert second == []
    assert len(third) == 1


def test_missing_file_no_alert(analyzer, sandbox):
    alerts = analyzer.process_event(
        "modified", sandbox / "missing.txt"
    )

    assert alerts == []


def test_outside_sandbox_no_alert(analyzer, tmp_path):
    path = tmp_path / "outside.bin"
    path.write_bytes(bytes(range(256)) * 256)

    alerts = analyzer.process_event("modified", path)

    assert alerts == []


def test_created_file_entropy_alert(analyzer, sandbox):
    path = sandbox / "created.bin"
    path.write_bytes(bytes(range(256)) * 256)

    alerts = analyzer.process_event("created", path)

    assert len(alerts) == 1
    assert alerts[0]["type"] == "high_entropy"


def test_deleted_event_ignored(analyzer, sandbox):
    path = sandbox / "sample.bin"
    path.write_bytes(bytes(range(256)) * 256)

    alerts = analyzer.process_event("deleted", path)

    assert alerts == []
