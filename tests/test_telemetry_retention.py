"""Tests for telemetry scheduling and bounded retention."""

from unittest.mock import patch

import pytest
from sqlalchemy import select

from app.core.cpu_worker import CPUWorker
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import ProcessRecord
from app.database.process_storage import persist_process_snapshot


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(tmp_path / "retention.db")
    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def sample(pid=1001):
    return {
        "pid": pid,
        "name": "simulated_process",
        "executable": "/usr/bin/python3",
        "cpu_percent": 95.0,
        "memory_percent": 2.5,
        "parent_pid": 1000,
        "create_time": 1700000000.0,
        "write_bytes": 65536,
    }


def stored_pids(factory):
    with factory() as session:
        return list(session.scalars(
            select(ProcessRecord.pid)
            .order_by(ProcessRecord.id)
        ))


def test_retention_keeps_newest(factory):
    for pid in range(1, 7):
        persist_process_snapshot(
            factory, [sample(pid)], max_records=3
        )

    assert stored_pids(factory) == [4, 5, 6]


def test_exact_retention_boundary(factory):
    persist_process_snapshot(
        factory,
        [sample(1), sample(2), sample(3)],
        max_records=3,
    )

    assert stored_pids(factory) == [1, 2, 3]


def test_oversized_snapshot_rejected(factory):
    persist_process_snapshot(factory, [sample(1)])

    with pytest.raises(ValueError):
        persist_process_snapshot(
            factory,
            [sample(2), sample(3)],
            max_records=1,
        )

    assert stored_pids(factory) == [1]


@pytest.mark.parametrize(
    "limit", [0, -1, True, False, 1.5, "100", 2**63]
)
def test_invalid_retention_limit(factory, limit):
    with pytest.raises(ValueError):
        persist_process_snapshot(
            factory, [sample()], max_records=limit
        )

    with pytest.raises(ValueError):
        CPUWorker(telemetry_max_records=limit)


@pytest.mark.parametrize(
    "interval",
    [-1, True, False, None, "30", float("nan"), float("inf")],
)
def test_invalid_telemetry_interval(interval):
    with pytest.raises(ValueError):
        CPUWorker(telemetry_interval=interval)


def test_persistence_frequency(factory):
    worker = CPUWorker(
        session_factory=factory,
        telemetry_interval=30,
        telemetry_max_records=10,
    )

    with patch(
        "app.core.cpu_worker.monotonic"
    ) as clock, patch(
        "app.core.cpu_worker.list_processes"
    ) as collector:

        clock.return_value = 100.0
        collector.return_value = [sample(1)]
        assert len(worker.scan_once()) == 1

        clock.return_value = 129.0
        collector.return_value = [sample(2)]
        assert len(worker.scan_once()) == 1
        assert stored_pids(factory) == [1]

        clock.return_value = 130.0
        collector.return_value = [sample(3)]
        assert len(worker.scan_once()) == 1

        assert collector.call_count == 3

    assert stored_pids(factory) == [1, 3]


def test_failed_write_rate_limit(factory):
    worker = CPUWorker(
        session_factory=factory,
        telemetry_interval=30,
    )

    with patch(
        "app.core.cpu_worker.monotonic"
    ) as clock, patch(
        "app.core.cpu_worker.list_processes",
        return_value=[sample()],
    ), patch(
        "app.core.cpu_worker.persist_process_snapshot",
        side_effect=RuntimeError("temporary failure"),
    ) as storage:

        clock.return_value = 100.0
        assert len(worker.scan_once()) == 1
        assert storage.call_count == 1

        clock.return_value = 110.0
        assert worker.scan_once() == []
        assert storage.call_count == 1

        clock.return_value = 130.0
        assert worker.scan_once() == []
        assert storage.call_count == 2


def test_worker_enforces_retention(factory):
    worker = CPUWorker(
        session_factory=factory,
        telemetry_interval=0,
        telemetry_max_records=2,
    )

    with patch(
        "app.core.cpu_worker.list_processes"
    ) as collector:

        for pid in range(1, 5):
            collector.return_value = [sample(pid)]
            worker.scan_once()

    assert stored_pids(factory) == [3, 4]


def test_retention_transaction_rollback(factory):
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    persist_process_snapshot(
        factory,
        [sample(1), sample(2), sample(3)],
        max_records=3,
    )

    with factory() as session:
        session.execute(text("""
            CREATE TRIGGER reject_process_pruning
            BEFORE DELETE ON process_records
            BEGIN
                SELECT RAISE(ABORT, 'simulated pruning failure');
            END
        """))
        session.commit()

    with pytest.raises(IntegrityError):
        persist_process_snapshot(
            factory,
            [sample(4)],
            max_records=3,
        )

    assert stored_pids(factory) == [1, 2, 3]

    with factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_process_pruning"
        ))
        session.commit()

    persist_process_snapshot(
        factory,
        [sample(4)],
        max_records=3,
    )

    assert stored_pids(factory) == [2, 3, 4]
