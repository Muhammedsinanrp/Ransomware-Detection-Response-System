"""Tests for extended process telemetry."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.process_monitor import (
    _collect_process_info,
    _get_parent_pid,
    _get_write_bytes,
)
from app.database.connection import initialize_database
from app.database.models import ProcessRecord
from app.database.process_storage import save_process_snapshot


@pytest.fixture
def process():
    item = MagicMock()
    item.pid = 1001
    item.is_running.return_value = True
    item.create_time.return_value = 1700000000.0
    item.name.return_value = "python"
    item.exe.return_value = "/usr/bin/python3"
    item.memory_percent.return_value = 2.5
    item.ppid.return_value = 1000
    item.io_counters.return_value = SimpleNamespace(
        write_bytes=65536
    )
    return item


def test_extended_metadata_collection(process):
    result = _collect_process_info(process, 25.0)

    assert result["pid"] == 1001
    assert result["parent_pid"] == 1000
    assert result["create_time"] == 1700000000.0
    assert result["write_bytes"] == 65536
    assert result["cpu_percent"] == 25.0


def test_parent_pid_access_denied(process):
    process.ppid.side_effect = psutil.AccessDenied(pid=1001)

    assert _get_parent_pid(process) is None


@pytest.mark.parametrize(
    "value",
    [0, 1, 65536, 2**63 - 1],
)
def test_valid_write_counters(process, value):
    process.io_counters.return_value.write_bytes = value

    assert _get_write_bytes(process) == value


@pytest.mark.parametrize(
    "value",
    [-1, True, False, None, "100", 1.5, 2**63, 2**64],
)
def test_invalid_write_counters(process, value):
    process.io_counters.return_value.write_bytes = value

    assert _get_write_bytes(process) is None


@pytest.mark.parametrize(
    "error",
    [
        psutil.AccessDenied(pid=1001),
        psutil.NoSuchProcess(pid=1001),
        psutil.ZombieProcess(pid=1001),
        NotImplementedError(),
        AttributeError(),
        OSError(),
        ValueError(),
    ],
)
def test_unavailable_write_counters(process, error):
    process.io_counters.side_effect = error

    assert _get_write_bytes(process) is None


def test_missing_write_counter_attribute(process):
    process.io_counters.return_value = SimpleNamespace()

    assert _get_write_bytes(process) is None


def test_optional_metadata_failure_preserves_snapshot(process):
    process.ppid.side_effect = psutil.AccessDenied(pid=1001)
    process.io_counters.side_effect = psutil.AccessDenied(pid=1001)

    result = _collect_process_info(process, 25.0)

    assert result is not None
    assert result["pid"] == 1001
    assert result["parent_pid"] is None
    assert result["write_bytes"] is None
    assert result["cpu_percent"] == 25.0


@pytest.mark.parametrize("extended", [True, False])
def test_telemetry_database_round_trip(tmp_path, extended):
    database = tmp_path / "telemetry.db"

    sample = {
        "pid": 1001,
        "name": "python",
        "executable": "/usr/bin/python3",
        "cpu_percent": 25.0,
        "memory_percent": 2.5,
    }

    metadata = {
        "parent_pid": 1000,
        "create_time": 1700000000.0,
        "write_bytes": 65536,
    }

    if extended:
        sample.update(metadata)

    with patch(
        "app.database.process_storage.list_processes",
        return_value=[sample],
    ):
        assert save_process_snapshot(database) == 1

    engine = initialize_database(database)

    try:
        with Session(engine) as session:
            record = session.scalars(
                select(ProcessRecord)
            ).one()

            assert record.pid == 1001
            assert record.name == "python"
            assert record.cpu_percent == 25.0
            assert record.memory_percent == 2.5

            for key, value in metadata.items():
                expected = value if extended else None
                assert getattr(record, key) == expected
    finally:
        engine.dispose()
