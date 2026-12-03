"""Reject malformed detection receipt schemas."""

import sqlite3
from contextlib import closing

import pytest
from sqlalchemy.exc import IntegrityError

from app.database.connection import initialize_database


def prepare_database(path):
    engine = initialize_database(path)
    engine.dispose()


def get_ddl(conn):
    return conn.execute(
        "SELECT sql FROM sqlite_master "
        "WHERE type='table' "
        "AND name='detection_receipts'"
    ).fetchone()[0]


@pytest.mark.parametrize("old,new,message", [
    (
        "PRIMARY KEY (incoming_fingerprint)",
        "PRIMARY KEY (effective_fingerprint)",
        "Invalid detection receipt primary key",
    ),
    (
        "effective_fingerprint VARCHAR(64) NOT NULL",
        "effective_fingerprint VARCHAR(64)",
        "Nullable detection receipt column",
    ),
    (
        "effective_fingerprint VARCHAR(64)",
        "effective_fingerprint TEXT",
        "Invalid detection receipt table definition",
    ),
    (
        "CHECK (simulation_mode = 1)",
        "CHECK (1 = 1)",
        "Invalid detection receipt table definition",
    ),
    (
        "CHECK (outcome IN ('persisted', 'merged'))",
        "CHECK (1 = 1)",
        "Invalid detection receipt table definition",
    ),
    (
        "ON DELETE RESTRICT",
        "ON DELETE CASCADE",
        "Invalid detection receipt table definition",
    ),
    (
        "incident_id INTEGER,",
        "incident_id INTEGER NOT NULL,",
        "Invalid detection receipt table definition",
    ),
    (
        "PRIMARY KEY (incoming_fingerprint)",
        "PRIMARY KEY (incoming_fingerprint, outcome)",
        "Invalid detection receipt table definition",
    ),
    (
        "incoming_fingerprint NOT GLOB",
        "incoming_fingerprint GLOB",
        "Invalid detection receipt table definition",
    ),
])
def test_malformed_table_rejected(
    tmp_path, old, new, message
):
    path = tmp_path / "malformed.db"
    prepare_database(path)

    with closing(sqlite3.connect(path)) as conn, conn:
        ddl = get_ddl(conn)
        assert ddl.count(old) == 1

        conn.execute("DROP TABLE detection_receipts")
        conn.execute(ddl.replace(old, new, 1))

        conn.execute(
            "CREATE INDEX ix_detection_receipts_incident_id "
            "ON detection_receipts (incident_id)"
        )

        before = get_ddl(conn)

    with pytest.raises(RuntimeError, match=message):
        initialize_database(path)

    with closing(sqlite3.connect(path)) as conn:
        assert get_ddl(conn) == before

        assert conn.execute(
            "PRAGMA user_version"
        ).fetchone() == (4,)


@pytest.mark.parametrize("replacement,message", [
    (
        None,
        "Invalid detection receipt indexes",
    ),
    (
        "CREATE UNIQUE INDEX "
        "ix_detection_receipts_incident_id "
        "ON detection_receipts (incident_id)",
        "Invalid detection receipt index properties",
    ),
    (
        "CREATE INDEX "
        "ix_detection_receipts_incident_id "
        "ON detection_receipts (outcome)",
        "Invalid detection receipt index definition",
    ),
    (
        "CREATE INDEX "
        "ix_detection_receipts_incident_id "
        "ON detection_receipts (incident_id) "
        "WHERE incident_id IS NOT NULL",
        "Invalid detection receipt index properties",
    ),
])
def test_malformed_index_rejected(
    tmp_path, replacement, message
):
    path = tmp_path / "index.db"
    prepare_database(path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute(
            "DROP INDEX ix_detection_receipts_incident_id"
        )

        if replacement is not None:
            conn.execute(replacement)

    with pytest.raises(RuntimeError, match=message):
        initialize_database(path)


def test_unexpected_trigger_rejected(tmp_path):
    path = tmp_path / "trigger.db"
    prepare_database(path)

    with closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("""
            CREATE TRIGGER unexpected_receipt_trigger
            BEFORE INSERT ON detection_receipts
            BEGIN
                SELECT RAISE(IGNORE);
            END
        """)

    with pytest.raises(
        RuntimeError,
        match="Unexpected detection receipt triggers",
    ):
        initialize_database(path)


def test_merged_receipt_and_restrict_delete(tmp_path):
    path = tmp_path / "merged.db"
    engine = initialize_database(path)

    try:
        with engine.begin() as conn:
            incident_id = conn.exec_driver_sql("""
                INSERT INTO incidents (
                    timestamp, severity, threat_score,
                    description, status, simulation_mode
                ) VALUES (
                    '2026-12-03 09:00:00',
                    'warning', 65,
                    'Synthetic receipt test',
                    'open', 1
                )
            """).lastrowid

            conn.exec_driver_sql("""
                INSERT INTO detection_receipts (
                    incoming_fingerprint,
                    effective_fingerprint,
                    outcome,
                    incident_id,
                    committed_at,
                    simulation_mode
                ) VALUES (?, ?, 'merged', ?,
                    '2026-12-03 09:00:00', 1)
            """, ("a" * 64, "b" * 64, incident_id))

        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.exec_driver_sql(
                    "DELETE FROM incidents WHERE id = ?",
                    (incident_id,),
                )

        with engine.connect() as conn:
            assert conn.exec_driver_sql("""
                SELECT incoming_fingerprint,
                       effective_fingerprint,
                       outcome,
                       incident_id
                FROM detection_receipts
            """).one() == (
                "a" * 64,
                "b" * 64,
                "merged",
                incident_id,
            )

            assert conn.exec_driver_sql(
                "PRAGMA foreign_key_check"
            ).fetchall() == []

    finally:
        engine.dispose()
