"""Versioned SQLite schema migrations for RDRS."""

from sqlalchemy.engine import Engine

from app.database.models import Base


SCHEMA_VERSION = 2

NEW_COLUMNS = {
    "file_events": {
        "file_extension": "VARCHAR(255)",
    },
    "process_records": {
        "parent_pid": "INTEGER",
        "create_time": "FLOAT",
        "write_bytes": "INTEGER",
    },
}


def migrate_database(engine: Engine) -> None:
    """Upgrade the SQLite schema without deleting existing records."""

    if engine.dialect.name != "sqlite":
        raise RuntimeError("Only SQLite migrations are supported")

    with engine.connect() as connection:
        try:
            connection.exec_driver_sql("BEGIN IMMEDIATE")

            version = connection.exec_driver_sql(
                "PRAGMA user_version"
            ).scalar_one()

            if version not in (0, 1, SCHEMA_VERSION):
                raise RuntimeError(
                    f"Unsupported database schema version: {version}"
                )

            if version >= 1:
                existing_tables = {
                    row[0]
                    for row in connection.exec_driver_sql(
                        "SELECT name FROM sqlite_master "
                        "WHERE type = 'table'"
                    )
                }

                missing_tables = (
                    set(Base.metadata.tables) - existing_tables
                )

                if missing_tables:
                    raise RuntimeError(
                        f"Missing schema tables: {sorted(missing_tables)}"
                    )

            Base.metadata.create_all(connection)

            for table, columns in NEW_COLUMNS.items():
                existing = {
                    row[1]
                    for row in connection.exec_driver_sql(
                        f"PRAGMA table_info({table})"
                    )
                }

                for name, definition in columns.items():
                    if name not in existing:
                        if version >= 1:
                            raise RuntimeError(
                                f"Missing schema column: {table}.{name}"
                            )

                        connection.exec_driver_sql(
                            f"ALTER TABLE {table} "
                            f"ADD COLUMN {name} {definition}"
                        )

            score_columns = {
                row[1]: row
                for row in connection.exec_driver_sql(
                    "PRAGMA table_info(threat_scores)"
                )
            }

            if "fingerprint" not in score_columns:
                if version >= 2:
                    raise RuntimeError(
                        "Missing schema column: threat_scores.fingerprint"
                    )

                connection.exec_driver_sql(
                    "ALTER TABLE threat_scores "
                    "ADD COLUMN fingerprint VARCHAR(64)"
                )

            index_name = "ix_threat_scores_fingerprint"

            indexes = {
                row[1]: row
                for row in connection.exec_driver_sql(
                    "PRAGMA index_list(threat_scores)"
                )
            }

            if index_name not in indexes:
                if version >= 2:
                    raise RuntimeError(
                        "Missing threat score fingerprint index"
                    )

                connection.exec_driver_sql(
                    "CREATE UNIQUE INDEX "
                    "ix_threat_scores_fingerprint "
                    "ON threat_scores (fingerprint)"
                )

            indexes = {
                row[1]: row
                for row in connection.exec_driver_sql(
                    "PRAGMA index_list(threat_scores)"
                )
            }

            index = indexes[index_name]

            index_columns = [
                row[2]
                for row in connection.exec_driver_sql(
                    "PRAGMA index_info(ix_threat_scores_fingerprint)"
                )
            ]

            if (
                index[2] != 1
                or index[4] != 0
                or index_columns != ["fingerprint"]
            ):
                raise RuntimeError(
                    "Invalid threat score fingerprint index"
                )

            violations = connection.exec_driver_sql(
                "PRAGMA foreign_key_check"
            ).fetchall()

            if violations:
                raise RuntimeError(
                    "Database contains foreign key violations"
                )

            connection.exec_driver_sql(
                f"PRAGMA user_version = {SCHEMA_VERSION}"
            )

            connection.commit()

        except BaseException:
            connection.rollback()
            raise
