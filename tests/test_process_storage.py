
from unittest.mock import patch

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.connection import initialize_database
from app.database.models import ProcessRecord
from app.database.process_storage import save_process_snapshot


def test_save_process_snapshot(tmp_path):
    """Verify that process snapshots are stored correctly."""

    database_path = tmp_path / "process_test.db"

    sample_processes = [
        {
            "pid": 1001,
            "name": "python",
            "executable": "/usr/bin/python3",
            "cpu_percent": 12.5,
            "memory_percent": 2.0,
        },
        {
            "pid": 1002,
            "name": "bash",
            "executable": "/usr/bin/bash",
            "cpu_percent": 5.0,
            "memory_percent": 1.0,
        },
    ]

    with patch(
        "app.database.process_storage.list_processes",
        return_value=sample_processes,
    ):
        count = save_process_snapshot(database_path)

    assert count == 2

    engine = initialize_database(database_path)

    try:
        with Session(engine) as session:
            records = session.scalars(
                select(ProcessRecord).order_by(ProcessRecord.pid)
            ).all()

            assert len(records) == 2
            assert records[0].pid == 1001
            assert records[0].name == "python"
            assert records[0].cpu_percent == 12.5
            assert records[1].pid == 1002
            assert records[1].name == "bash"
    finally:
        engine.dispose()


def test_empty_process_snapshot(tmp_path):
    """Verify that an empty process list is handled safely."""

    database_path = tmp_path / "empty_test.db"

    with patch(
        "app.database.process_storage.list_processes",
        return_value=[],
    ):
        count = save_process_snapshot(database_path)

    assert count == 0

    engine = initialize_database(database_path)

    try:
        with Session(engine) as session:
            stored = session.scalar(
                select(func.count()).select_from(ProcessRecord)
            )

            assert stored == 0
    finally:
        engine.dispose()
