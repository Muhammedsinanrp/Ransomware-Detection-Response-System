"""Regression tests for schema version 2 fingerprint migration."""

import sqlite3
from contextlib import closing

import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from unittest.mock import Mock

from app.database.connection import initialize_database
from app.database.migrations import migrate_database


INDEX = "ix_threat_scores_fingerprint"


def fresh_database(tmp_path):
    path = tmp_path / "migration.db"
    engine = initialize_database(path)
    engine.dispose()
    return path


def downgrade_to_v1(path):
    """Construct the previous schema using a disposable database."""
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE detection_pending")
        conn.execute("DROP TABLE detection_receipts")
        conn.execute(f"DROP INDEX {INDEX}")
        conn.execute(
            "ALTER TABLE threat_scores DROP COLUMN fingerprint"
        )
        conn.execute("PRAGMA user_version = 1")


def insert_score(conn, fingerprint=None):
    conn.execute("""
        INSERT INTO threat_scores (
            timestamp, score, severity,
            scope, scope_key, indicators_json,
            simulation_mode, fingerprint
        )
        VALUES (
            '2026-12-02 10:00:00',
            25, 'low', 'filesystem',
            '["/sandbox"]', '["high_entropy"]',
            1, ?
        )
    """, (fingerprint,))


def test_v1_upgrade_preserves_records(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        insert_score(conn)
        insert_score(conn)

    downgrade_to_v1(path)

    with closing(sqlite3.connect(path)) as conn:
        before = conn.execute(
            "SELECT * FROM threat_scores ORDER BY id"
        ).fetchall()

        authorization_before = conn.execute("""
            SELECT sql FROM sqlite_master
            WHERE name = 'response_authorizations'
        """).fetchone()

    for _ in range(2):
        engine = initialize_database(path)
        engine.dispose()

    with closing(sqlite3.connect(path)) as conn:
        after = conn.execute(
            "SELECT * FROM threat_scores ORDER BY id"
        ).fetchall()

        assert before == [
            row[:-1] for row in after
        ]

        assert all(row[-1] is None for row in after)

        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)

        assert conn.execute(
            "PRAGMA integrity_check"
        ).fetchone() == ("ok",)

        assert conn.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []

        assert conn.execute("""
            SELECT sql FROM sqlite_master
            WHERE name = 'response_authorizations'
        """).fetchone() == authorization_before


def test_unique_fingerprint(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        insert_score(conn, "a" * 64)

        with pytest.raises(sqlite3.IntegrityError):
            insert_score(conn, "a" * 64)

        insert_score(conn, "b" * 64)

        assert conn.execute(
            "SELECT COUNT(*) FROM threat_scores"
        ).fetchone() == (2,)


def test_multiple_legacy_null_fingerprints(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        insert_score(conn)
        insert_score(conn)

        assert conn.execute("""
            SELECT COUNT(*) FROM threat_scores
            WHERE fingerprint IS NULL
        """).fetchone() == (2,)


def test_unique_index_definition(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn:
        indexes = {
            row[1]: row
            for row in conn.execute(
                "PRAGMA index_list(threat_scores)"
            )
        }

        assert indexes[INDEX][2] == 1
        assert indexes[INDEX][4] == 0

        columns = [
            row[2]
            for row in conn.execute(
                f"PRAGMA index_info({INDEX})"
            )
        ]

        assert columns == ["fingerprint"]


@pytest.mark.parametrize("version", [1, 2])
def test_missing_table_rejected(tmp_path, version):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("DROP TABLE threat_scores")
        conn.execute(f"PRAGMA user_version = {version}")

    with pytest.raises(RuntimeError, match="Missing schema tables"):
        initialize_database(path)

    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (version,)


@pytest.mark.parametrize("version", [1, 2])
def test_missing_v1_column_rejected(tmp_path, version):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("""
            ALTER TABLE process_records
            DROP COLUMN parent_pid
        """)
        conn.execute(f"PRAGMA user_version = {version}")

    with pytest.raises(RuntimeError, match="Missing schema column"):
        initialize_database(path)


def test_missing_v2_fingerprint_rejected(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"DROP INDEX {INDEX}")
        conn.execute("""
            ALTER TABLE threat_scores
            DROP COLUMN fingerprint
        """)

    with pytest.raises(RuntimeError, match="fingerprint"):
        initialize_database(path)


def test_missing_v2_index_rejected(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"DROP INDEX {INDEX}")

    with pytest.raises(RuntimeError, match="fingerprint index"):
        initialize_database(path)


@pytest.mark.parametrize("definition", [
    "CREATE INDEX ix_threat_scores_fingerprint "
    "ON threat_scores(fingerprint)",

    "CREATE UNIQUE INDEX ix_threat_scores_fingerprint "
    "ON threat_scores(score)",

    "CREATE UNIQUE INDEX ix_threat_scores_fingerprint "
    "ON threat_scores(fingerprint) WHERE score > 50",
])
def test_invalid_index_rejected(tmp_path, definition):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"DROP INDEX {INDEX}")
        conn.execute(definition)

    with pytest.raises(
        RuntimeError,
        match="Invalid threat score fingerprint index",
    ):
        initialize_database(path)


def test_duplicate_migration_rollback(tmp_path):
    path = fresh_database(tmp_path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(f"DROP INDEX {INDEX}")
        conn.execute("PRAGMA user_version = 1")

        insert_score(conn, "c" * 64)
        insert_score(conn, "c" * 64)

    with pytest.raises(IntegrityError):
        initialize_database(path)

    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (1,)

        assert conn.execute(
            "SELECT COUNT(*) FROM threat_scores"
        ).fetchone() == (2,)

        indexes = [
            row[1]
            for row in conn.execute(
                "PRAGMA index_list(threat_scores)"
            )
        ]

        assert INDEX not in indexes


def test_non_sqlite_engine_rejected():
    engine = Mock()
    engine.dialect.name = "postgresql"

    with pytest.raises(RuntimeError, match="Only SQLite"):
        migrate_database(engine)

    engine.connect.assert_not_called()
