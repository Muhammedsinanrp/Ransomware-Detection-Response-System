"""Integration tests for shared CPU sampling and telemetry."""

from unittest.mock import patch

import pytest
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.core.cpu_worker import CPUWorker
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import ProcessRecord


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(tmp_path / "telemetry.db")

    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


@pytest.fixture
def sample():
    return {
        "pid": 1001,
        "name": "simulated_process",
        "executable": "/usr/bin/python3",
        "cpu_percent": 95.0,
        "memory_percent": 2.5,
        "parent_pid": 1000,
        "create_time": 1700000000.0,
        "write_bytes": 65536,
    }


def records(factory):
    with factory() as session:
        return session.scalars(
            select(ProcessRecord).order_by(ProcessRecord.id)
        ).all()


def test_shared_sampling(factory, sample):
    worker = CPUWorker(session_factory=factory)

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=[sample],
    ) as collector, patch(
        "app.detectors.cpu_detector.list_processes"
    ) as duplicate:

        alerts = worker.scan_once()

        collector.assert_called_once_with()
        duplicate.assert_not_called()

    assert len(alerts) == 1
    assert alerts[0]["pid"] == sample["pid"]

    stored = records(factory)
    assert len(stored) == 1

    for key, value in sample.items():
        assert getattr(stored[0], key) == value


def test_deduplicated_alerts_still_store_telemetry(factory, sample):
    worker = CPUWorker(session_factory=factory)

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=[sample],
    ):
        assert len(worker.scan_once()) == 1
        assert worker.scan_once() == []

    assert len(records(factory)) == 2


def test_empty_snapshot(factory):
    worker = CPUWorker(session_factory=factory)

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=[],
    ) as collector, patch(
        "app.detectors.cpu_detector.list_processes"
    ) as duplicate:

        assert worker.scan_once() == []

        collector.assert_called_once_with()
        duplicate.assert_not_called()

    assert records(factory) == []


def test_storage_failure_isolation(factory, sample):
    worker = CPUWorker(session_factory=factory)

    error = OperationalError(
        "INSERT", {}, RuntimeError("database unavailable")
    )

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=[sample],
    ), patch(
        "app.core.cpu_worker.persist_process_snapshot",
        side_effect=error,
    ), patch(
        "app.core.cpu_worker.log_event"
    ) as logger:

        alerts = worker.scan_once()

        assert len(alerts) == 1
        assert alerts[0]["pid"] == sample["pid"]

        assert any(
            call.args[0] == "errors"
            and "Process telemetry persistence failed"
            in call.args[1]
            for call in logger.call_args_list
        )

    assert records(factory) == []


def test_storage_recovery(factory, sample):
    worker = CPUWorker(session_factory=factory)

    with patch(
        "app.core.cpu_worker.list_processes",
        return_value=[sample],
    ):
        with patch(
            "app.core.cpu_worker.persist_process_snapshot",
            side_effect=RuntimeError("temporary failure"),
        ):
            assert len(worker.scan_once()) == 1

        assert worker.scan_once() == []

    assert len(records(factory)) == 1


def test_legacy_worker_compatibility(sample):
    worker = CPUWorker()

    with patch(
        "app.detectors.cpu_detector.list_processes",
        return_value=[sample],
    ) as collector, patch(
        "app.core.cpu_worker.persist_process_snapshot"
    ) as storage:

        assert len(worker.scan_once()) == 1

        collector.assert_called_once_with()
        storage.assert_not_called()
