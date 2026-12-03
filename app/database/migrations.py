"""Versioned SQLite schema migrations for RDRS."""

from sqlalchemy.engine import Engine
from sqlalchemy.schema import CreateTable, CreateIndex

from app.database.models import Base


SCHEMA_VERSION = 4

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



def _validate_receipt_schema(connection) -> None:
    """Require the canonical simulation receipt schema."""

    table = Base.metadata.tables["detection_receipts"]

    expected_sql = str(
        CreateTable(table).compile(
            dialect=connection.dialect
        )
    ).strip()

    actual_sql = connection.exec_driver_sql(
        "SELECT sql FROM sqlite_master "
        "WHERE type = 'table' "
        "AND name = 'detection_receipts'"
    ).scalar_one()

    if actual_sql.strip() != expected_sql:
        raise RuntimeError(
            "Invalid detection receipt table definition"
        )

    foreign_keys = [
        tuple(row)
        for row in connection.exec_driver_sql(
            "PRAGMA foreign_key_list(detection_receipts)"
        )
    ]

    if foreign_keys != [
        (
            0, 0, "incidents", "incident_id", "id",
            "NO ACTION", "RESTRICT", "NONE",
        )
    ]:
        raise RuntimeError(
            "Invalid detection receipt foreign key"
        )

    indexes = {
        row[1]: tuple(row)
        for row in connection.exec_driver_sql(
            "PRAGMA index_list(detection_receipts)"
        )
    }

    index_name = "ix_detection_receipts_incident_id"
    primary_name = "sqlite_autoindex_detection_receipts_1"

    if set(indexes) != {index_name, primary_name}:
        raise RuntimeError(
            "Invalid detection receipt indexes"
        )

    if (
        indexes[index_name][2:] != (0, "c", 0)
        or indexes[primary_name][2:] != (1, "pk", 0)
    ):
        raise RuntimeError(
            "Invalid detection receipt index properties"
        )

    index = next(
        item for item in table.indexes
        if item.name == index_name
    )

    expected_index_sql = str(
        CreateIndex(index).compile(
            dialect=connection.dialect
        )
    ).strip()

    actual_index_sql = connection.exec_driver_sql(
        "SELECT sql FROM sqlite_master "
        "WHERE type = 'index' AND name = ?",
        (index_name,),
    ).scalar_one()

    if actual_index_sql.strip() != expected_index_sql:
        raise RuntimeError(
            "Invalid detection receipt index definition"
        )

    primary_columns = [
        row[2]
        for row in connection.exec_driver_sql(
            "PRAGMA index_info("
            "sqlite_autoindex_detection_receipts_1)"
        )
    ]

    if primary_columns != ["incoming_fingerprint"]:
        raise RuntimeError(
            "Invalid detection receipt primary index"
        )

    triggers = connection.exec_driver_sql(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'trigger' "
        "AND tbl_name = 'detection_receipts'"
    ).fetchall()

    if triggers:
        raise RuntimeError(
            "Unexpected detection receipt triggers"
        )


def _validate_pending_schema(connection) -> None:
    """Require the canonical singleton recovery journal."""

    table = Base.metadata.tables["detection_pending"]

    expected_sql = str(
        CreateTable(table).compile(
            dialect=connection.dialect
        )
    ).strip()

    actual_sql = connection.exec_driver_sql(
        "SELECT sql FROM sqlite_master "
        "WHERE type = 'table' "
        "AND name = 'detection_pending'"
    ).scalar_one()

    if actual_sql.strip() != expected_sql:
        raise RuntimeError(
            "Invalid detection pending table definition"
        )

    for pragma in (
        "PRAGMA foreign_key_list(detection_pending)",
        "PRAGMA index_list(detection_pending)",
    ):
        if connection.exec_driver_sql(pragma).fetchall():
            raise RuntimeError(
                "Unexpected detection pending schema objects"
            )

    triggers = connection.exec_driver_sql(
        "SELECT name FROM sqlite_master "
        "WHERE type = 'trigger' "
        "AND tbl_name = 'detection_pending'"
    ).fetchall()

    if triggers:
        raise RuntimeError(
            "Unexpected detection pending triggers"
        )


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

            if version not in (0, 1, 2, 3, SCHEMA_VERSION):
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

                required_tables = set(Base.metadata.tables)

                if version < 3:
                    required_tables.discard("detection_receipts")

                if version < 4:
                    required_tables.discard("detection_pending")

                missing_tables = required_tables - existing_tables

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

            receipt_columns = {
                row[1]: row
                for row in connection.exec_driver_sql(
                    "PRAGMA table_info(detection_receipts)"
                )
            }

            expected_receipt_columns = {
                "incoming_fingerprint",
                "effective_fingerprint",
                "outcome",
                "incident_id",
                "committed_at",
                "simulation_mode",
            }

            if set(receipt_columns) != expected_receipt_columns:
                raise RuntimeError(
                    "Invalid detection receipt columns"
                )

            if receipt_columns["incoming_fingerprint"][5] != 1:
                raise RuntimeError(
                    "Invalid detection receipt primary key"
                )

            for name in expected_receipt_columns - {"incident_id"}:
                if receipt_columns[name][3] != 1:
                    raise RuntimeError(
                        f"Nullable detection receipt column: {name}"
                    )

            _validate_receipt_schema(connection)
            _validate_pending_schema(connection)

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
