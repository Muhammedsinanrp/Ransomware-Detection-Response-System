"""Permanent detection receipt schema regression tests."""

import sqlite3
from contextlib import closing

import pytest
from sqlalchemy.exc import IntegrityError

from app.database.connection import initialize_database
from app.database.migrations import migrate_database


A = "a" * 64
B = "b" * 64


@pytest.fixture
def engine(tmp_path):
    engine = initialize_database(
        tmp_path / "receipts.db"
    )

    try:
        yield engine
    finally:
        engine.dispose()


def insert_receipt(conn, **overrides):
    values = {
        "incoming_fingerprint": A,
        "effective_fingerprint": A,
        "outcome": "persisted",
        "incident_id": None,
        "committed_at": "2026-12-03 09:00:00",
        "simulation_mode": 1,
    }

    values.update(overrides)

    conn.exec_driver_sql("""
        INSERT INTO detection_receipts (
            incoming_fingerprint,
            effective_fingerprint,
            outcome,
            incident_id,
            committed_at,
            simulation_mode
        ) VALUES (?, ?, ?, ?, ?, ?)
    """, tuple(values.values()))


def receipt_count(engine):
    with engine.connect() as conn:
        return conn.exec_driver_sql(
            "SELECT COUNT(*) FROM detection_receipts"
        ).scalar_one()


def test_schema_version(engine):
    with engine.connect() as conn:
        assert conn.exec_driver_sql(
            "PRAGMA user_version"
        ).scalar_one() == 4

        assert conn.exec_driver_sql(
            "PRAGMA foreign_keys"
        ).scalar_one() == 1


def test_valid_receipt(engine):
    with engine.begin() as conn:
        insert_receipt(conn)

    with engine.connect() as conn:
        assert conn.exec_driver_sql("""
            SELECT incoming_fingerprint,
                   effective_fingerprint,
                   outcome,
                   simulation_mode
            FROM detection_receipts
        """).one() == (A, A, "persisted", 1)


@pytest.mark.parametrize("overrides", [
    {"incoming_fingerprint": ""},
    {"incoming_fingerprint": "a" * 63},
    {"incoming_fingerprint": "a" * 65},
    {"incoming_fingerprint": "A" * 64},
    {"incoming_fingerprint": "g" * 64},
    {"incoming_fingerprint": None},
    {"effective_fingerprint": ""},
    {"effective_fingerprint": "b" * 63},
    {"effective_fingerprint": "b" * 65},
    {"effective_fingerprint": "B" * 64},
    {"effective_fingerprint": "z" * 64},
    {"effective_fingerprint": None},
    {"outcome": "unknown"},
    {"outcome": ""},
    {"outcome": None},
    {"simulation_mode": 0},
    {"simulation_mode": 2},
    {"simulation_mode": -1},
    {"simulation_mode": None},
    {"committed_at": None},
    {"effective_fingerprint": B},
    {"outcome": "merged"},
    {
        "outcome": "merged",
        "effective_fingerprint": B,
    },
    {"incident_id": 999999},
    {
        "outcome": "merged",
        "effective_fingerprint": B,
        "incident_id": 999999,
    },
])
def test_invalid_receipt_rejected(engine, overrides):
    with pytest.raises(IntegrityError):
        with engine.begin() as conn:
            insert_receipt(conn, **overrides)

    assert receipt_count(engine) == 0


def test_duplicate_identity_rejected(engine):
    with engine.begin() as conn:
        insert_receipt(conn)

    with pytest.raises(IntegrityError):
        with engine.begin() as conn:
            insert_receipt(conn)

    assert receipt_count(engine) == 1


def test_transaction_rollback(engine):
    with pytest.raises(RuntimeError, match="Injected"):
        with engine.begin() as conn:
            insert_receipt(conn)
            raise RuntimeError("Injected failure")

    assert receipt_count(engine) == 0


def test_repeated_migration_preserves_receipt(engine):
    with engine.begin() as conn:
        insert_receipt(conn)

    for _ in range(3):
        migrate_database(engine)

    assert receipt_count(engine) == 1

    with engine.connect() as conn:
        assert conn.exec_driver_sql(
            "SELECT incoming_fingerprint "
            "FROM detection_receipts"
        ).scalar_one() == A


def test_receipt_independent_of_score_retention(engine):
    with engine.begin() as conn:
        conn.exec_driver_sql("""
            INSERT INTO threat_scores (
                timestamp, score, severity,
                scope, scope_key, indicators_json,
                simulation_mode, fingerprint
            ) VALUES (
                '2026-12-03 09:00:00',
                25, 'low', 'filesystem',
                '["/sandbox"]', '["high_entropy"]',
                1, ?
            )
        """, (A,))

        insert_receipt(conn)

        conn.exec_driver_sql(
            "DELETE FROM threat_scores"
        )

    assert receipt_count(engine) == 1

    with engine.connect() as conn:
        assert conn.exec_driver_sql(
            "SELECT COUNT(*) FROM threat_scores"
        ).scalar_one() == 0


def test_populated_v2_upgrade(tmp_path):
    path = tmp_path / "populated-v2.db"

    engine = initialize_database(path)

    try:
        with engine.begin() as conn:
            conn.exec_driver_sql("""
                INSERT INTO threat_scores (
                    timestamp, score, severity,
                    scope, scope_key, indicators_json,
                    simulation_mode, fingerprint
                ) VALUES (
                    '2026-12-03 09:00:00',
                    25, 'low', 'filesystem',
                    '["/sandbox"]', '["high_entropy"]',
                    1, ?
                )
            """, (A,))
    finally:
        engine.dispose()

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE detection_pending")
        conn.execute("DROP TABLE detection_receipts")
        conn.execute("PRAGMA user_version = 2")

        tables = dict(conn.execute("""
            SELECT name, sql FROM sqlite_master
            WHERE type = 'table'
        """))

        before = {
            name: conn.execute(
                f'SELECT * FROM "{name}"'
            ).fetchall()
            for name in tables
        }

    for _ in range(2):
        engine = initialize_database(path)
        engine.dispose()

    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)

        after = dict(conn.execute("""
            SELECT name, sql FROM sqlite_master
            WHERE type = 'table'
        """))

        assert set(after) == set(tables) | {
            "detection_receipts",
            "detection_pending",
        }

        for name, ddl in tables.items():
            assert after[name] == ddl

            assert conn.execute(
                f'SELECT * FROM "{name}"'
            ).fetchall() == before[name]

        assert conn.execute(
            "SELECT COUNT(*) FROM detection_receipts"
        ).fetchone() == (0,)

        assert conn.execute(
            "PRAGMA integrity_check"
        ).fetchone() == ("ok",)

        assert conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


def test_missing_v3_receipt_table_rejected(tmp_path):
    path = tmp_path / "missing-receipts.db"

    engine = initialize_database(path)
    engine.dispose()

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE detection_pending")
        conn.execute("DROP TABLE detection_receipts")
        conn.execute("PRAGMA user_version = 3")

    with pytest.raises(
        RuntimeError, match="Missing schema tables"
    ):
        initialize_database(path)

    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (3,)

        assert conn.execute("""
            SELECT name FROM sqlite_master
            WHERE name = 'detection_receipts'
        """).fetchall() == []


def test_invalid_receipt_columns_rejected(tmp_path):
    path = tmp_path / "invalid-receipts.db"

    engine = initialize_database(path)
    engine.dispose()

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE detection_receipts")

        conn.execute("""
            CREATE TABLE detection_receipts (
                incoming_fingerprint TEXT PRIMARY KEY
            )
        """)

    with pytest.raises(
        RuntimeError,
        match="Invalid detection receipt columns",
    ):
        initialize_database(path)


def test_receipt_survives_database_reopen(tmp_path):
    path = tmp_path / "restart.db"

    engine = initialize_database(path)

    try:
        with engine.begin() as conn:
            insert_receipt(conn)
    finally:
        engine.dispose()

    engine = initialize_database(path)

    try:
        assert receipt_count(engine) == 1

        with engine.connect() as conn:
            assert conn.exec_driver_sql(
                "SELECT incoming_fingerprint "
                "FROM detection_receipts"
            ).scalar_one() == A
    finally:
        engine.dispose()
