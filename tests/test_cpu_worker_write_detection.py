"""Shared process snapshot and disk-write integration tests."""

from unittest.mock import Mock, patch

import pytest

from app.core.cpu_worker import CPUWorker
from app.detectors.process_write_detector import ProcessWriteDetector


def sample(counter):
    return {
        "pid": 1234,
        "create_time": 1700000000.0,
        "name": "simulated-process",
        "executable": "/usr/bin/python3",
        "cpu_percent": 95.0,
        "memory_percent": 2.0,
        "parent_pid": 1,
        "write_bytes": counter,
    }


@pytest.mark.parametrize("invalid", [True, 1, "invalid", object()])
def test_invalid_detector(invalid):
    with pytest.raises(ValueError, match="Invalid process write detector"):
        CPUWorker(write_detector=invalid)


def test_shared_snapshot():
    detector = Mock()
    detector.scan_new_alerts.return_value = []

    factory = Mock()

    worker = CPUWorker(
        session_factory=factory,
        write_detector=detector,
    )

    snapshot = [sample(1000)]

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=snapshot,
    ) as collector, patch(
        "app.detectors.cpu_detector.list_processes"
    ) as duplicate, patch(
        "app.core.cpu_worker.persist_process_snapshot"
    ) as storage, patch(
        "app.core.cpu_worker.log_event"
    ):
        alerts = worker.scan_once()

    collector.assert_called_once_with()
    duplicate.assert_not_called()

    detector.scan_new_alerts.assert_called_once_with(snapshot)

    storage.assert_called_once_with(
        factory, snapshot, max_records=None
    )

    assert len(alerts) == 1
    assert alerts[0]["type"] == "cpu_spike"


def test_sustained_anomaly_logged_without_correlation():
    detector = ProcessWriteDetector(
        threshold=1000,
        consecutive_samples=2,
    )

    correlator = Mock()

    worker = CPUWorker(
        write_detector=detector,
        correlator=correlator,
    )

    snapshots = [
        [sample(0)],
        [sample(2000)],
        [sample(4000)],
        [sample(6000)],
    ]

    with patch(
        "app.core.cpu_worker.list_processes",
        side_effect=snapshots,
    ) as collector, patch(
        "app.detectors.process_write_tracker.monotonic",
        side_effect=[10, 11, 12, 13],
    ), patch(
        "app.core.cpu_worker.log_event"
    ) as logger, patch(
        "app.core.cpu_worker.persist_process_snapshot"
    ) as storage:
        assert len(worker.scan_once()) == 1

        for _ in range(3):
            assert worker.scan_once() == []

    assert collector.call_count == 4

    write_logs = [
        call for call in logger.call_args_list
        if call.args[0] == "alerts"
        and "SIMULATED DISK WRITE ANOMALY:" in call.args[1]
    ]

    assert len(write_logs) == 1
    assert "disk_write_spike" in write_logs[0].args[1]

    correlator.ingest.assert_called_once()

    assert correlator.ingest.call_args.args[0]["type"] == "cpu_spike"

    storage.assert_not_called()


def test_detector_failure_does_not_block_cpu_or_storage():
    detector = Mock()
    detector.scan_new_alerts.side_effect = ValueError(
        "Invalid snapshot"
    )

    worker = CPUWorker(
        write_detector=detector,
        session_factory=Mock(),
    )

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=[sample(1000)],
    ), patch(
        "app.core.cpu_worker.persist_process_snapshot"
    ) as storage, patch(
        "app.core.cpu_worker.log_event"
    ) as logger:
        alerts = worker.scan_once()

    assert len(alerts) == 1

    storage.assert_called_once()

    logger.assert_any_call(
        "errors",
        "Disk-write detection failed: Invalid snapshot",
    )


def test_empty_snapshot_clears_write_state():
    detector = ProcessWriteDetector()

    worker = CPUWorker(write_detector=detector)

    with patch(
        "app.core.cpu_worker.list_processes",
        side_effect=[[sample(1000)], []],
    ), patch(
        "app.core.cpu_worker.log_event"
    ):
        worker.scan_once()

        assert detector.tracker.previous

        worker.scan_once()

    assert detector.tracker.previous == {}
    assert detector.streaks == {}
    assert detector.active_alerts == set()
