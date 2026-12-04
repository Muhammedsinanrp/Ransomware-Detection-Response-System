
"""Authorization startup safety guard tests."""

import pytest

from sqlalchemy import create_engine, text

from app.core.authorization_startup_guard import (
    AuthorizationStartupGuard,
    AuthorizationStartupError,
)


@pytest.fixture
def engine(tmp_path):
    database = tmp_path / "startup-guard.db"

    engine = create_engine(
        f"sqlite:///{database}"
    )

    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE response_authorizations ("
            "status TEXT, simulation_mode INTEGER)"
        ))

    try:
        yield engine
    finally:
        engine.dispose()


def insert(engine, status, simulation_mode=1):
    with engine.begin() as connection:
        connection.execute(
            text(
                "INSERT INTO response_authorizations "
                "(status, simulation_mode) "
                "VALUES (:status, :simulation_mode)"
            ),
            {
                "status": status,
                "simulation_mode": simulation_mode,
            },
        )


def test_empty_database(engine):
    guard = AuthorizationStartupGuard(engine)
    result = guard.require_clear()

    assert result["safe_to_initialize"] is True
    assert result["unresolved_count"] == 0
    assert result["simulation_mode"] is True
    assert sum(result["status_counts"].values()) == 0


@pytest.mark.parametrize(
    "status",
    ["claimed", "executing", "recovery_required"],
)
def test_unresolved_authorization_blocks(engine, status):
    insert(engine, status)

    guard = AuthorizationStartupGuard(engine)
    result = guard.assess()

    assert result["safe_to_initialize"] is False
    assert result["unresolved_count"] == 1
    assert result["status_counts"][status] == 1

    with pytest.raises(
        AuthorizationStartupError,
        match="Unresolved",
    ):
        guard.require_clear()


@pytest.mark.parametrize(
    "status",
    ["completed", "failed"],
)
def test_terminal_authorization_allowed(engine, status):
    insert(engine, status)

    result = AuthorizationStartupGuard(
        engine
    ).require_clear()

    assert result["safe_to_initialize"] is True
    assert result["unresolved_count"] == 0
    assert result["status_counts"][status] == 1


def test_mixed_authorization_states(engine):
    for status in (
        "claimed",
        "claimed",
        "executing",
        "recovery_required",
        "completed",
        "failed",
    ):
        insert(engine, status)

    result = AuthorizationStartupGuard(engine).assess()

    assert result["safe_to_initialize"] is False
    assert result["unresolved_count"] == 4

    assert result["status_counts"] == {
        "claimed": 2,
        "executing": 1,
        "recovery_required": 1,
        "completed": 1,
        "failed": 1,
    }


@pytest.mark.parametrize(
    "status,simulation_mode",
    [
        ("unknown", 1),
        ("CLAIMED", 1),
        ("", 1),
        (None, 1),
        ("completed", 0),
        ("claimed", 2),
        ("failed", None),
        ("executing", "invalid"),
    ],
)
def test_invalid_persisted_state(
    engine, status, simulation_mode
):
    insert(engine, status, simulation_mode)

    with pytest.raises(AuthorizationStartupError):
        AuthorizationStartupGuard(
            engine
        ).require_clear()


def test_missing_table(engine):
    with engine.begin() as connection:
        connection.execute(
            text("DROP TABLE response_authorizations")
        )

    with pytest.raises(
        AuthorizationStartupError,
        match="assessment failed",
    ):
        AuthorizationStartupGuard(engine).assess()


def test_invalid_engine():
    with pytest.raises(AuthorizationStartupError):
        AuthorizationStartupGuard(object())


def test_non_sqlite_engine(engine, monkeypatch):
    monkeypatch.setattr(
        engine.dialect,
        "name",
        "postgresql",
    )

    with pytest.raises(
        AuthorizationStartupError,
        match="SQLite",
    ):
        AuthorizationStartupGuard(engine)


def test_database_connection_failure(engine, monkeypatch):
    def unavailable():
        raise OSError("Synthetic connection failure")

    monkeypatch.setattr(
        engine,
        "connect",
        unavailable,
    )

    with pytest.raises(
        AuthorizationStartupError,
        match="assessment failed",
    ):
        AuthorizationStartupGuard(engine).assess()


def test_unresolved_state_survives_restart(engine):
    insert(engine, "executing")

    restarted = create_engine(engine.url)

    try:
        guard = AuthorizationStartupGuard(restarted)

        assert guard.assess()["unresolved_count"] == 1

        with pytest.raises(AuthorizationStartupError):
            guard.require_clear()

    finally:
        restarted.dispose()


def test_assessment_does_not_modify_database(engine):
    from hashlib import sha256
    from pathlib import Path

    insert(engine, "claimed")
    insert(engine, "completed")

    database = Path(engine.url.database)

    before = sha256(database.read_bytes()).hexdigest()

    guard = AuthorizationStartupGuard(engine)

    for _ in range(5):
        assert guard.assess()["unresolved_count"] == 1

    after = sha256(database.read_bytes()).hexdigest()

    assert before == after

    with engine.connect() as connection:
        assert connection.execute(
            text(
                "SELECT status FROM response_authorizations "
                "ORDER BY rowid"
            )
        ).fetchall() == [
            ("claimed",),
            ("completed",),
        ]


def test_assessment_refreshes_state(engine):
    guard = AuthorizationStartupGuard(engine)

    assert guard.require_clear()["safe_to_initialize"]

    insert(engine, "claimed")

    with pytest.raises(AuthorizationStartupError):
        guard.require_clear()
