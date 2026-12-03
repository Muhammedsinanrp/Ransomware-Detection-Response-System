"""Persistent detection recovery journal schema tests."""

import sqlite3
from contextlib import closing

import pytest

from app.database.connection import initialize_database
from app.database.migrations import SCHEMA_VERSION


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "pending.db"
    engine = initialize_database(path)
    engine.dispose()
    return path


def insert_pending(conn, fingerprint="a" * 64):
    conn.execute(
        "INSERT INTO detection_pending "
        "(id, fingerprint, created_at, simulation_mode) "
        "VALUES (?, ?, ?, ?)",
        (1, fingerprint, "2026-12-03 00:00:00", 1),
    )


def test_schema_version(database):
    assert SCHEMA_VERSION == 4

    with closing(sqlite3.connect(database)) as conn, conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)


def test_fresh_journal_empty(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM detection_pending"
        ).fetchone() == (0,)


def test_valid_pending_identity(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        insert_pending(conn)
        conn.commit()

        assert conn.execute(
            "SELECT id, fingerprint, simulation_mode "
            "FROM detection_pending"
        ).fetchall() == [(1, "a" * 64, 1)]


@pytest.mark.parametrize("identity", [0, 2, -1, 100])
def test_invalid_singleton(database, identity):
    with closing(sqlite3.connect(database)) as conn, conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO detection_pending "
                "VALUES (?, ?, ?, ?)",
                (
                    identity,
                    "a" * 64,
                    "2026-12-03 00:00:00",
                    1,
                ),
            )


def test_duplicate_singleton(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        insert_pending(conn)
        conn.commit()

        with pytest.raises(sqlite3.IntegrityError):
            insert_pending(conn, "b" * 64)

        conn.rollback()

        assert conn.execute(
            "SELECT fingerprint FROM detection_pending"
        ).fetchall() == [("a" * 64,)]


@pytest.mark.parametrize(
    "fingerprint",
    [
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        " " * 64,
        None,
    ],
)
def test_invalid_fingerprint(database, fingerprint):
    with closing(sqlite3.connect(database)) as conn, conn:
        with pytest.raises(sqlite3.IntegrityError):
            insert_pending(conn, fingerprint)


@pytest.mark.parametrize("simulation", [0, 2, -1, None])
def test_invalid_simulation_flag(database, simulation):
    with closing(sqlite3.connect(database)) as conn, conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO detection_pending "
                "VALUES (?, ?, ?, ?)",
                (
                    1,
                    "a" * 64,
                    "2026-12-03 00:00:00",
                    simulation,
                ),
            )


def test_missing_creation_timestamp(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO detection_pending "
                "VALUES (?, ?, ?, ?)",
                (1, "a" * 64, None, 1),
            )


def test_pending_rollback(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        insert_pending(conn)
        conn.rollback()

        assert conn.execute(
            "SELECT COUNT(*) FROM detection_pending"
        ).fetchone() == (0,)


def test_pending_survives_reopen(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        insert_pending(conn)
        conn.commit()

    engine = initialize_database(database)
    engine.dispose()

    with closing(sqlite3.connect(database)) as conn, conn:
        assert conn.execute(
            "SELECT fingerprint FROM detection_pending"
        ).fetchall() == [("a" * 64,)]


def test_v3_upgrade(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute("DROP TABLE detection_pending")
        conn.execute("PRAGMA user_version = 3")
        conn.commit()

        before = dict(conn.execute(
            "SELECT name, sql FROM sqlite_master "
            "WHERE type = 'table'"
        ).fetchall())

    engine = initialize_database(database)
    engine.dispose()

    with closing(sqlite3.connect(database)) as conn, conn:
        after = dict(conn.execute(
            "SELECT name, sql FROM sqlite_master "
            "WHERE type = 'table'"
        ).fetchall())

        assert after.pop("detection_pending")
        assert after == before

        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)


@pytest.mark.parametrize(
    "statement",
    [
        "DROP TABLE detection_pending",
        "ALTER TABLE detection_pending ADD COLUMN unexpected TEXT",
        "CREATE INDEX unexpected_pending_idx "
        "ON detection_pending(fingerprint)",
        "CREATE TRIGGER unexpected_pending_trigger "
        "AFTER INSERT ON detection_pending BEGIN SELECT 1; END",
    ],
)
def test_malformed_v4_schema_rejected(database, statement):
    with closing(sqlite3.connect(database)) as conn, conn:
        conn.execute(statement)
        conn.commit()

    with pytest.raises(RuntimeError):
        initialize_database(database)

    with closing(sqlite3.connect(database)) as conn, conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)


def test_database_integrity(database):
    with closing(sqlite3.connect(database)) as conn, conn:
        insert_pending(conn)
        conn.commit()

        assert conn.execute(
            "PRAGMA integrity_check"
        ).fetchone() == ("ok",)

        assert conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []
