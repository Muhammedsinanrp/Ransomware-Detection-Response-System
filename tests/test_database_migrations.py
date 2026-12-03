"""Regression tests for versioned database migrations."""

import sqlite3
from contextlib import closing

import pytest
from sqlalchemy import inspect

from app.database.connection import (
    create_database_engine,
    initialize_database,
)
from app.database.migrations import migrate_database


def test_fresh_database(tmp_path):
    path = tmp_path / "fresh.db"
    engine = initialize_database(path)

    try:
        assert "threat_scores" in inspect(engine).get_table_names()

        with engine.connect() as conn:
            assert conn.exec_driver_sql(
                "PRAGMA user_version"
            ).scalar_one() == 4

            assert conn.exec_driver_sql(
                "PRAGMA integrity_check"
            ).scalar_one() == "ok"
    finally:
        engine.dispose()


def test_legacy_migration_preserves_records(tmp_path):
    path = tmp_path / "legacy.db"

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("""
            CREATE TABLE process_records (
                id INTEGER PRIMARY KEY,
                timestamp DATETIME NOT NULL,
                pid INTEGER NOT NULL,
                name VARCHAR(255) NOT NULL,
                executable TEXT,
                cpu_percent FLOAT NOT NULL,
                memory_percent FLOAT NOT NULL
            )
        """)

        conn.execute("""
            INSERT INTO process_records VALUES (
                1, '2026-12-01 12:00:00',
                1234, 'test-process', '/test',
                15.0, 2.0
            )
        """)

        before = conn.execute(
            "SELECT * FROM process_records"
        ).fetchall()

    for _ in range(2):
        engine = initialize_database(path)
        engine.dispose()

    with closing(sqlite3.connect(path)) as conn, conn:
        after = conn.execute("""
            SELECT id, timestamp, pid, name,
                   executable, cpu_percent, memory_percent
            FROM process_records
        """).fetchall()

        assert before == after

        assert conn.execute("""
            SELECT parent_pid, create_time, write_bytes
            FROM process_records
        """).fetchone() == (None, None, None)

        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)


def test_unsupported_schema_version(tmp_path):
    path = tmp_path / "future.db"

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("PRAGMA user_version = 999")

    with pytest.raises(
        RuntimeError, match="Unsupported database schema version"
    ):
        initialize_database(path)

    with closing(sqlite3.connect(path)) as conn, conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (999,)

        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall() == []


def test_migration_rolls_back_on_failure(tmp_path):
    path = tmp_path / "rollback.db"
    engine = create_database_engine(path)

    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "CREATE TABLE parent (id INTEGER PRIMARY KEY)"
            )
            conn.exec_driver_sql("""
                CREATE TABLE child (
                    id INTEGER PRIMARY KEY,
                    parent_id INTEGER REFERENCES parent(id)
                    DEFERRABLE INITIALLY DEFERRED
                )
            """)

        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("PRAGMA foreign_keys = OFF")
            conn.execute("INSERT INTO child VALUES (1, 999)")

        with pytest.raises(
            RuntimeError, match="foreign key violations"
        ):
            migrate_database(engine)

        with engine.connect() as conn:
            assert conn.exec_driver_sql(
                "PRAGMA user_version"
            ).scalar_one() == 0

            tables = set(inspect(conn).get_table_names())
            assert tables == {"parent", "child"}

    finally:
        engine.dispose()
