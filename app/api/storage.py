"""Read-only storage for the local SOC interface."""

import sqlite3
from pathlib import Path
from contextlib import contextmanager

from app.core.config import load_config


@contextmanager
def read_database():
    config = load_config()

    if config.app.simulation_mode is not True:
        raise RuntimeError("Simulation mode required")

    if config.storage.database != "data/rdrs.db":
        raise RuntimeError("Unexpected database path")

    root = Path.cwd().resolve()
    path = root / "data" / "rdrs.db"

    if (
        path.resolve() != path
        or not path.is_file()
    ):
        raise RuntimeError("Database unavailable")

    connection = sqlite3.connect(
        path.as_uri() + "?mode=ro",
        uri=True,
        timeout=5,
    )

    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("BEGIN")
        yield connection
    finally:
        connection.close()


INCIDENT_COLUMNS = """
    id, timestamp, severity, threat_score,
    description, status, simulation_mode,
    scope, last_seen, event_count
"""


def get_summary():
    with read_database() as db:
        row = db.execute("""
            SELECT
                COUNT(*) AS total,
                COUNT(CASE WHEN severity = 'critical'
                    THEN 1 END) AS critical,
                COUNT(CASE WHEN severity = 'warning'
                    THEN 1 END) AS warning,
                COUNT(CASE WHEN status = 'open'
                    THEN 1 END) AS open
            FROM incidents
            WHERE simulation_mode = 1
        """).fetchone()

        return dict(row)


def get_incidents(limit=50):
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("Invalid incident limit")

    with read_database() as db:
        rows = db.execute(
            f"""
            SELECT {INCIDENT_COLUMNS}
            FROM incidents
            WHERE simulation_mode = 1
            ORDER BY id DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()

        return [dict(row) for row in rows]


def get_incident(incident_id):
    with read_database() as db:
        row = db.execute(
            f"""
            SELECT {INCIDENT_COLUMNS}
            FROM incidents
            WHERE id = ? AND simulation_mode = 1
            """,
            (incident_id,),
        ).fetchone()

        return dict(row) if row else None
