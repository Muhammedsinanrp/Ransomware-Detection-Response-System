"""Restricted SQLite identity checks for simulation-only response."""

import os
import stat
from pathlib import Path

from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker


class DatabaseIdentityError(RuntimeError):
    """Database identity validation failed."""


class DatabaseIdentityGuard:
    """Pin database identity and verify the actual reading session.

    These checks detect ordinary configuration and identity substitution.
    They are not authentication against arbitrary in-process code.
    """

    def __init__(self, config, root, manager):
        from app.core.incident_manager import IncidentManager

        if type(manager) is not IncidentManager:
            raise DatabaseIdentityError(
                "Valid incident manager required"
            )

        if type(root) is not type(Path()):
            raise DatabaseIdentityError(
                "Valid project root required"
            )

        if not root.is_absolute() or root.resolve() != root:
            raise DatabaseIdentityError(
                "Invalid project root"
            )

        self._config = config
        self._root = root
        self._manager = manager

        self._validate_configuration()

        self._path = root / "data/rdrs.db"

        self._factory = manager.session_factory

        if type(self._factory) is not sessionmaker:
            raise DatabaseIdentityError(
                "Invalid session factory"
            )

        self._engine = self._factory.kw.get("bind")

        self._validate_engine()

        self._identity = self._file_identity()

        self.validate(manager)

    def _validate_configuration(self):
        if (
            self._config.app.simulation_mode is not True
            or self._config.monitoring.directories
                != ["data/sandbox"]
            or self._config.storage.database != "data/rdrs.db"
            or self._config.storage.quarantine
                != "data/quarantine"
        ):
            raise DatabaseIdentityError(
                "Invalid restricted database configuration"
            )

    def _validate_engine(self):
        engine = self._engine

        if type(engine) is not Engine:
            raise DatabaseIdentityError(
                "Invalid database engine"
            )

        if (
            engine.dialect.name != "sqlite"
            or engine.url.drivername not in (
                "sqlite", "sqlite+pysqlite"
            )
            or engine.url.database != str(self._path)
            or engine.url.query
            or engine.url.username is not None
            or engine.url.password is not None
            or engine.url.host is not None
            or engine.url.port is not None
        ):
            raise DatabaseIdentityError(
                "Unexpected SQLite engine identity"
            )

    def _file_identity(self):
        try:
            for directory in (
                self._root,
                self._root / "data",
            ):
                info = directory.lstat()

                if (
                    not stat.S_ISDIR(info.st_mode)
                    or directory.resolve() != directory
                    or info.st_uid != os.geteuid()
                ):
                    raise DatabaseIdentityError(
                        "Invalid database directory identity"
                    )

            info = self._path.lstat()

            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or self._path.resolve() != self._path
            ):
                raise DatabaseIdentityError(
                    "Invalid database file identity"
                )

            return info.st_dev, info.st_ino

        except OSError as error:
            raise DatabaseIdentityError(
                "Database filesystem verification failed"
            ) from error

    def validate(self, manager):
        """Revalidate pinned manager, factory, engine and file."""

        self._validate_configuration()

        if manager is not self._manager:
            raise DatabaseIdentityError(
                "Incident manager identity changed"
            )

        if manager.session_factory is not self._factory:
            raise DatabaseIdentityError(
                "Session factory identity changed"
            )

        if self._factory.kw.get("bind") is not self._engine:
            raise DatabaseIdentityError(
                "Session factory engine changed"
            )

        if self._factory.kw.get("binds"):
            raise DatabaseIdentityError(
                "Additional session bindings rejected"
            )

        self._validate_engine()

        if self._file_identity() != self._identity:
            raise DatabaseIdentityError(
                "Database file identity changed"
            )

    def validate_session(self, manager, session):
        """Verify the session that performs incident verification."""

        from app.database.models import (
            Incident,
            ResponseAuthorizationRecord,
        )

        self.validate(manager)

        if not isinstance(session, Session):
            raise DatabaseIdentityError(
                "Invalid database session"
            )

        try:
            if (
                session.get_bind() is not self._engine
                or session.get_bind(mapper=Incident)
                    is not self._engine
                or session.get_bind(
                    mapper=ResponseAuthorizationRecord
                ) is not self._engine
            ):
                raise DatabaseIdentityError(
                    "Unexpected session engine"
                )

            connection = session.connection(
                bind_arguments={"mapper": Incident}
            )

            if connection.engine is not self._engine:
                raise DatabaseIdentityError(
                    "Unexpected connection engine"
                )

            authorization_connection = session.connection(
                bind_arguments={
                    "mapper": ResponseAuthorizationRecord
                }
            )

            if authorization_connection is not connection:
                raise DatabaseIdentityError(
                    "Unexpected authorization connection"
                )

            rows = connection.execute(
                text("PRAGMA database_list")
            ).all()

            main = [
                row for row in rows
                if row[1] == "main"
            ]

            if (
                len(main) != 1
                or main[0][2] != str(self._path)
                or any(
                    row[1] not in ("main", "temp")
                    for row in rows
                )
            ):
                raise DatabaseIdentityError(
                    "Unexpected SQLite database connection"
                )

            temporary_objects = connection.execute(
                text(
                    "SELECT COUNT(*) "
                    "FROM sqlite_temp_master"
                )
            ).scalar_one()

            if (
                type(temporary_objects) is not int
                or temporary_objects != 0
            ):
                raise DatabaseIdentityError(
                    "Temporary schema objects rejected"
                )

            foreign_keys = connection.execute(
                text("PRAGMA foreign_keys")
            ).scalar_one()

            if foreign_keys != 1:
                raise DatabaseIdentityError(
                    "SQLite foreign keys disabled"
                )

        except SQLAlchemyError as error:
            raise DatabaseIdentityError(
                "Database session verification failed"
            ) from error

        self.validate(manager)
