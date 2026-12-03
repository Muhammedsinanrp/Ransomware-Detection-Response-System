"""Database connection safety and configuration tests."""

from types import SimpleNamespace
from unittest.mock import MagicMock, call

import pytest

from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError

from app.database import connection
from app.database.models import Alert


@pytest.fixture
def configured_database(tmp_path, monkeypatch):
    database = tmp_path / "isolated" / "test.db"

    config = SimpleNamespace(
        storage=SimpleNamespace(
            database=str(database)
        )
    )

    loader = MagicMock(return_value=config)

    monkeypatch.setattr(
        connection, "load_config", loader
    )

    return database, loader


def test_engine_default_database_path(
    configured_database
):
    database, loader = configured_database

    engine = connection.create_database_engine()

    try:
        loader.assert_called_once_with()

        assert engine.url.database == str(
            database.resolve()
        )

        with engine.connect() as conn:
            assert conn.execute(
                text("SELECT 1")
            ).scalar_one() == 1

        assert database.is_file()

    finally:
        engine.dispose()


def test_initialize_default_database_path(
    configured_database
):
    database, loader = configured_database

    engine = connection.initialize_database()

    try:
        loader.assert_called_once_with()

        assert database.is_file()

        assert set(
            inspect(engine).get_table_names()
        ) == {
            "file_events",
            "process_records",
            "incidents",
            "alerts",
            "response_authorizations",
            "threat_scores",
            "detection_receipts",
            "detection_pending",
        }

    finally:
        engine.dispose()


def test_explicit_database_bypasses_configuration(
    tmp_path, monkeypatch
):
    loader = MagicMock(
        side_effect=AssertionError(
            "Configuration must not be loaded"
        )
    )

    monkeypatch.setattr(
        connection, "load_config", loader
    )

    database = tmp_path / "explicit.db"

    engine = connection.create_database_engine(
        database
    )

    try:
        loader.assert_not_called()

        assert engine.url.database == str(
            database.resolve()
        )

        with engine.connect() as conn:
            assert conn.execute(
                text("SELECT 1")
            ).scalar_one() == 1

    finally:
        engine.dispose()


def test_default_configuration_failure(
    monkeypatch
):
    loader = MagicMock(
        side_effect=ValueError(
            "Injected configuration failure"
        )
    )

    creator = MagicMock()

    monkeypatch.setattr(
        connection, "load_config", loader
    )

    monkeypatch.setattr(
        connection, "create_engine", creator
    )

    with pytest.raises(
        ValueError,
        match="Injected configuration failure",
    ):
        connection.create_database_engine()

    creator.assert_not_called()


@pytest.fixture
def sqlite_callback(tmp_path, monkeypatch):
    callbacks = []

    def capture_listener(engine, event_name):
        assert event_name == "connect"

        def register(callback):
            callbacks.append(callback)
            return callback

        return register

    monkeypatch.setattr(
        connection.event,
        "listens_for",
        capture_listener,
    )

    engine = connection.create_database_engine(
        tmp_path / "callback.db"
    )

    try:
        assert len(callbacks) == 1
        yield callbacks[0]

    finally:
        engine.dispose()


@pytest.mark.parametrize(
    "previous_autocommit", [False, True, -1]
)
def test_foreign_key_enforcement_failure(
    sqlite_callback, previous_autocommit
):
    dbapi = MagicMock()
    dbapi.autocommit = previous_autocommit

    cursor = dbapi.cursor.return_value
    cursor.fetchone.return_value = (0,)

    with pytest.raises(
        RuntimeError,
        match="SQLite foreign key enforcement failed",
    ):
        sqlite_callback(dbapi, None)

    assert cursor.execute.call_args_list == [
        call("PRAGMA foreign_keys = ON"),
        call("PRAGMA busy_timeout = 5000"),
        call("PRAGMA foreign_keys"),
    ]

    cursor.fetchone.assert_called_once()
    cursor.close.assert_called_once()

    assert dbapi.autocommit is previous_autocommit


def test_sqlite_callback_success(
    sqlite_callback
):
    dbapi = MagicMock()
    dbapi.autocommit = False

    cursor = dbapi.cursor.return_value
    cursor.fetchone.return_value = (1,)

    sqlite_callback(dbapi, None)

    cursor.close.assert_called_once()

    assert dbapi.autocommit is False


def test_sqlite_pragma_failure_restores_state(
    sqlite_callback
):
    dbapi = MagicMock()
    dbapi.autocommit = False

    cursor = dbapi.cursor.return_value

    cursor.execute.side_effect = RuntimeError(
        "Injected PRAGMA failure"
    )

    with pytest.raises(
        RuntimeError,
        match="Injected PRAGMA failure",
    ):
        sqlite_callback(dbapi, None)

    cursor.close.assert_called_once()

    assert dbapi.autocommit is False


def test_sqlite_cursor_failure_restores_state(
    sqlite_callback
):
    dbapi = MagicMock()
    dbapi.autocommit = False

    dbapi.cursor.side_effect = RuntimeError(
        "Injected cursor failure"
    )

    with pytest.raises(
        RuntimeError,
        match="Injected cursor failure",
    ):
        sqlite_callback(dbapi, None)

    assert dbapi.autocommit is False


def test_real_sqlite_connection_pragmas(
    tmp_path
):
    engine = connection.initialize_database(
        tmp_path / "pragmas.db"
    )

    try:
        with engine.connect() as first:
            with engine.connect() as second:
                for conn in (first, second):
                    assert conn.execute(
                        text("PRAGMA foreign_keys")
                    ).scalar_one() == 1

                    assert conn.execute(
                        text("PRAGMA busy_timeout")
                    ).scalar_one() == 5000

                    assert conn.execute(
                        text("PRAGMA integrity_check")
                    ).scalar_one() == "ok"

                    assert conn.execute(
                        text("PRAGMA foreign_key_check")
                    ).all() == []

    finally:
        engine.dispose()


def test_real_sqlite_rejects_orphan_alert(
    tmp_path
):
    engine = connection.initialize_database(
        tmp_path / "foreign_keys.db"
    )

    factory = connection.create_session_factory(
        engine
    )

    try:
        with factory() as session:
            session.add(
                Alert(
                    incident_id=999999,
                    severity="warning",
                    message="Synthetic orphan alert",
                )
            )

            with pytest.raises(IntegrityError):
                session.commit()

            session.rollback()

            assert session.execute(
                text("SELECT COUNT(*) FROM alerts")
            ).scalar_one() == 0

            assert session.execute(
                text("PRAGMA foreign_key_check")
            ).all() == []

    finally:
        engine.dispose()


def test_session_factory_configuration(
    tmp_path
):
    engine = connection.initialize_database(
        tmp_path / "sessions.db"
    )

    try:
        factory = connection.create_session_factory(
            engine
        )

        with factory() as session:
            assert session.bind is engine
            assert session.autoflush is False
            assert session.expire_on_commit is False

    finally:
        engine.dispose()


def test_database_initialization_failure_cleanup(
    tmp_path, monkeypatch
):
    engine = MagicMock()

    creator = MagicMock(return_value=engine)

    monkeypatch.setattr(
        connection, "create_database_engine", creator
    )

    monkeypatch.setattr(
        connection,
        "migrate_database",
        MagicMock(
            side_effect=RuntimeError(
                "Injected schema creation failure"
            )
        ),
    )

    database = tmp_path / "failed.db"

    with pytest.raises(
        RuntimeError,
        match="Injected schema creation failure",
    ):
        connection.initialize_database(database)

    creator.assert_called_once_with(database)
    engine.dispose.assert_called_once()

    assert not database.exists()
