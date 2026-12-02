"""Regression tests for process snapshot transactions."""

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import ProcessRecord
from app.database.process_storage import persist_process_snapshot


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(tmp_path / "snapshot.db")

    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


@pytest.fixture
def sample():
    return {
        "pid": 1001,
        "name": "python",
        "executable": "/usr/bin/python3",
        "cpu_percent": 25.0,
        "memory_percent": 2.5,
        "parent_pid": 1000,
        "create_time": 1700000000.0,
        "write_bytes": 65536,
    }


def read_records(factory):
    with factory() as session:
        return session.scalars(
            select(ProcessRecord).order_by(ProcessRecord.id)
        ).all()


def test_snapshot_persistence(factory, sample):
    assert persist_process_snapshot(
        factory, [sample, dict(sample, pid=1002)]
    ) == 2

    records = read_records(factory)

    assert len(records) == 2
    assert records[0].timestamp == records[1].timestamp

    for key, value in sample.items():
        assert getattr(records[0], key) == value


def test_empty_snapshot(factory):
    assert persist_process_snapshot(factory, []) == 0
    assert read_records(factory) == []


def test_atomic_rollback(factory, sample):
    assert persist_process_snapshot(factory, [sample]) == 1

    valid = dict(sample, pid=2001)
    invalid = dict(sample, pid=2002, name=None)

    with pytest.raises(IntegrityError):
        persist_process_snapshot(factory, [valid, invalid])

    records = read_records(factory)

    assert len(records) == 1
    assert records[0].pid == 1001

    assert persist_process_snapshot(factory, [valid]) == 1
    assert len(read_records(factory)) == 2


def test_missing_required_field_rollback(factory, sample):
    invalid = dict(sample)
    del invalid["name"]

    with pytest.raises(KeyError):
        persist_process_snapshot(factory, [sample, invalid])

    assert read_records(factory) == []


def test_generator_snapshot(factory, sample):
    processes = (
        dict(sample, pid=pid)
        for pid in (1001, 1002, 1003)
    )

    assert persist_process_snapshot(factory, processes) == 3
    assert len(read_records(factory)) == 3
