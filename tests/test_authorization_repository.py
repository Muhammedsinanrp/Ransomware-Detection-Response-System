"""Security tests for the authorization repository foundation."""

from pathlib import Path
from hashlib import sha256
from types import SimpleNamespace
from copy import deepcopy

import pytest

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.core.response_coordinator import ResponseCoordinator
from app.core.authorization_repository import (
    AuthorizationRepository,
    AuthorizationRepositoryError,
)
from app.database.connection import initialize_database


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = load_config()
    project = Path.cwd().resolve()
    root = tmp_path.resolve()

    assert not root.is_relative_to(project)
    assert config.app.simulation_mode is True

    monkeypatch.chdir(root)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
        "logs",
    ):
        Path(name).mkdir(mode=0o700)

    trusted = root / "data/rdrs.db"
    alternate = root / "data/alternate.db"

    engine = initialize_database(str(trusted))
    alternate_engine = None

    try:
        alternate_engine = initialize_database(str(alternate))

        trusted.chmod(0o600)
        alternate.chmod(0o600)

        manager = IncidentManager(config, engine)
        alternate_manager = IncidentManager(
            config, alternate_engine
        )

        coordinator = ResponseCoordinator(config, manager)
        repository = AuthorizationRepository(config, coordinator)

        trusted_hash = sha256(trusted.read_bytes()).hexdigest()
        alternate_hash = sha256(alternate.read_bytes()).hexdigest()

        yield SimpleNamespace(
            config=config,
            root=root,
            engine=engine,
            alternate_engine=alternate_engine,
            manager=manager,
            alternate_manager=alternate_manager,
            coordinator=coordinator,
            repository=repository,
            trusted=trusted,
            alternate=alternate,
        )

        assert sha256(trusted.read_bytes()).hexdigest() == trusted_hash
        assert sha256(alternate.read_bytes()).hexdigest() == alternate_hash
        assert not list(Path("data/quarantine").iterdir())

    finally:
        engine.dispose()
        if alternate_engine is not None:
            alternate_engine.dispose()


def test_valid_repository(environment):
    env = environment
    env.repository._validate_dependencies()

    assert env.repository._manager is env.manager
    assert env.repository._coordinator is env.coordinator
    assert env.repository._factory is env.manager.session_factory
    assert env.repository._config is env.config
    assert env.repository._root == env.root


@pytest.mark.parametrize("invalid", [
    None, True, 1, "coordinator", {}, object(),
])
def test_invalid_coordinator(environment, invalid):
    with pytest.raises(AuthorizationRepositoryError):
        AuthorizationRepository(environment.config, invalid)


def test_configuration_identity_mismatch(environment):
    with pytest.raises(AuthorizationRepositoryError):
        AuthorizationRepository(
            deepcopy(environment.config),
            environment.coordinator,
        )


@pytest.mark.parametrize("section,field,value", [
    ("app", "simulation_mode", False),
    ("monitoring", "directories", ["data"]),
    ("storage", "database", "data/alternate.db"),
    ("storage", "quarantine", "data/other"),
])
def test_configuration_drift(
    environment, monkeypatch, section, field, value
):
    target = getattr(environment.config, section)
    monkeypatch.setattr(target, field, value)

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_coordinator_root_substitution(environment, monkeypatch):
    monkeypatch.setattr(
        environment.coordinator,
        "root",
        environment.root / "other",
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_manager_substitution(environment, monkeypatch):
    monkeypatch.setattr(
        environment.coordinator,
        "incident_manager",
        environment.alternate_manager,
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_session_factory_substitution(environment, monkeypatch):
    monkeypatch.setattr(
        environment.manager,
        "session_factory",
        environment.alternate_manager.session_factory,
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_coordinator_guard_substitution(environment, monkeypatch):
    monkeypatch.setattr(
        environment.coordinator,
        "_database_identity_guard",
        object(),
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_validator_substitution(environment, monkeypatch):
    monkeypatch.setattr(
        environment.repository,
        "_validator",
        object(),
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_working_directory_change(environment, monkeypatch):
    with monkeypatch.context() as context:
        context.chdir(environment.root / "data")

        with pytest.raises(AuthorizationRepositoryError):
            environment.repository._validate_dependencies()


def test_alternate_engine_substitution(environment, monkeypatch):
    monkeypatch.setitem(
        environment.manager.session_factory.kw,
        "bind",
        environment.alternate_engine,
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


def test_coordinator_config_substitution(environment, monkeypatch):
    monkeypatch.setattr(
        environment.coordinator,
        "config",
        deepcopy(environment.config),
    )

    with pytest.raises(AuthorizationRepositoryError):
        environment.repository._validate_dependencies()


@pytest.mark.parametrize("invalid", [
    None, True, 1, "manager", {}, object(),
])
def test_constructor_invalid_manager(
    environment, monkeypatch, invalid
):
    monkeypatch.setattr(
        environment.coordinator,
        "incident_manager",
        invalid,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Valid incident manager required",
    ):
        AuthorizationRepository(
            environment.config,
            environment.coordinator,
        )


def test_constructor_root_mismatch(
    environment, monkeypatch
):
    monkeypatch.setattr(
        environment.coordinator,
        "root",
        environment.root / "other",
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Coordinator root mismatch",
    ):
        AuthorizationRepository(
            environment.config,
            environment.coordinator,
        )


@pytest.mark.parametrize("invalid", [
    None, True, object(),
])
def test_constructor_invalid_database_guard(
    environment, monkeypatch, invalid
):
    monkeypatch.setattr(
        environment.coordinator,
        "_database_identity_guard",
        invalid,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid coordinator database guard",
    ):
        AuthorizationRepository(
            environment.config,
            environment.coordinator,
        )


def test_constructor_database_identity_rejection(
    environment, monkeypatch
):
    from app.core.database_identity import DatabaseIdentityError

    monkeypatch.setattr(
        environment.coordinator,
        "incident_manager",
        environment.alternate_manager,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Repository database identity rejected",
    ) as captured:
        AuthorizationRepository(
            environment.config,
            environment.coordinator,
        )

    assert isinstance(
        captured.value.__cause__,
        DatabaseIdentityError,
    )


def test_constructor_simulation_disabled(
    environment, monkeypatch
):
    from app.core.database_identity import DatabaseIdentityError

    monkeypatch.setattr(
        environment.config.app,
        "simulation_mode",
        False,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Repository database identity rejected",
    ) as captured:
        AuthorizationRepository(
            environment.config,
            environment.coordinator,
        )

    assert isinstance(
        captured.value.__cause__,
        DatabaseIdentityError,
    )


from datetime import datetime, timedelta, timezone

import app.core.authorization_repository as repository_module


FRESHNESS_REFERENCE = datetime(
    2026, 12, 1, 10, 0, 0,
    tzinfo=timezone.utc,
)


@pytest.mark.parametrize("microseconds", [
    0,
    1,
    1000000,
    2500000,
    4999999,
    5000000,
])
def test_claim_freshness_valid_boundary(microseconds):
    correlated_at = FRESHNESS_REFERENCE
    claimed_at = correlated_at + timedelta(
        microseconds=microseconds
    )

    AuthorizationRepository._validate_claim_freshness(
        correlated_at,
        claimed_at,
    )


@pytest.mark.parametrize("microseconds", [
    -1,
    -1000000,
    -5000000,
])
def test_claim_freshness_future_correlation(microseconds):
    correlated_at = FRESHNESS_REFERENCE
    claimed_at = correlated_at + timedelta(
        microseconds=microseconds
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Claim precedes correlation",
    ):
        AuthorizationRepository._validate_claim_freshness(
            correlated_at,
            claimed_at,
        )


@pytest.mark.parametrize("microseconds", [
    5000001,
    6000000,
    60000000,
    3600000000,
])
def test_claim_freshness_expired(microseconds):
    correlated_at = FRESHNESS_REFERENCE
    claimed_at = correlated_at + timedelta(
        microseconds=microseconds
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Authorization claim expired",
    ):
        AuthorizationRepository._validate_claim_freshness(
            correlated_at,
            claimed_at,
        )


@pytest.mark.parametrize("invalid", [
    None,
    True,
    1,
    1.5,
    "2026-12-01T10:00:00+00:00",
    {},
    [],
    object(),
    FRESHNESS_REFERENCE.replace(tzinfo=None),
    FRESHNESS_REFERENCE.astimezone(
        timezone(timedelta(hours=5, minutes=30))
    ),
])
@pytest.mark.parametrize("position", [
    "correlated_at",
    "claimed_at",
])
def test_claim_freshness_invalid_timestamp(
    invalid, position
):
    correlated_at = FRESHNESS_REFERENCE
    claimed_at = FRESHNESS_REFERENCE

    if position == "correlated_at":
        correlated_at = invalid
    else:
        claimed_at = invalid

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Claim timestamp must use UTC",
    ):
        AuthorizationRepository._validate_claim_freshness(
            correlated_at,
            claimed_at,
        )


@pytest.mark.parametrize("microseconds,expected_error", [
    (0, None),
    (5000000, None),
    (5000001, "Authorization claim expired"),
    (-1, "Claim precedes correlation"),
])
def test_internal_claim_timestamp(
    environment, monkeypatch,
    microseconds, expected_error
):
    correlated_at = FRESHNESS_REFERENCE
    expected = correlated_at + timedelta(
        microseconds=microseconds
    )

    class ControlledDateTimeMeta(type):
        def __instancecheck__(cls, instance):
            return isinstance(instance, datetime)

    class ControlledDateTime(
        datetime,
        metaclass=ControlledDateTimeMeta,
    ):
        @classmethod
        def now(cls, tz=None):
            assert tz is timezone.utc
            return cls(
                expected.year,
                expected.month,
                expected.day,
                expected.hour,
                expected.minute,
                expected.second,
                expected.microsecond,
                tzinfo=timezone.utc,
            )

    # Preserve exact-type validation in the production helper.
    # Supply controlled timestamps of the patched datetime type.
    controlled_correlation = ControlledDateTime(
        correlated_at.year,
        correlated_at.month,
        correlated_at.day,
        correlated_at.hour,
        correlated_at.minute,
        correlated_at.second,
        correlated_at.microsecond,
        tzinfo=timezone.utc,
    )

    monkeypatch.setattr(
        repository_module,
        "datetime",
        ControlledDateTime,
    )

    if expected_error is None:
        result = environment.repository._fresh_claim_timestamp(
            controlled_correlation
        )

        assert result == expected
        assert result.tzinfo is timezone.utc
    else:
        with pytest.raises(
            AuthorizationRepositoryError,
            match=expected_error,
        ):
            environment.repository._fresh_claim_timestamp(
                controlled_correlation
            )


from sqlalchemy import text as schema_text


@pytest.mark.parametrize("begin", [
    "BEGIN",
    "BEGIN IMMEDIATE",
])
def test_storage_schema_valid(environment, begin):
    with environment.manager.session_factory() as session:
        session.execute(schema_text(begin))

        environment.repository._validate_storage_schema(
            session
        )

        assert session.is_active
        assert session.in_transaction()
        assert not session.in_nested_transaction()

        session.rollback()


def test_storage_schema_missing_transaction(environment):
    with environment.manager.session_factory() as session:
        with pytest.raises(
            AuthorizationRepositoryError,
            match="Active storage transaction required",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_nested_transaction(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        with session.begin_nested():
            with pytest.raises(
                AuthorizationRepositoryError,
                match="Active storage transaction required",
            ):
                environment.repository._validate_storage_schema(
                    session
                )

        session.rollback()


def test_storage_schema_missing_table(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        session.execute(schema_text(
            "DROP TABLE response_authorizations"
        ))

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Authorization storage table missing",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_modified_table(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        session.execute(schema_text(
            "ALTER TABLE response_authorizations "
            "ADD COLUMN unexpected TEXT"
        ))

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Authorization storage schema mismatch",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_missing_constraints(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        session.execute(schema_text(
            "DROP TABLE response_authorizations"
        ))

        session.execute(schema_text(
            "CREATE TABLE response_authorizations "
            "(authorization_id TEXT PRIMARY KEY)"
        ))

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Authorization storage schema mismatch",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_unexpected_trigger(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        session.execute(schema_text(
            "CREATE TRIGGER unexpected_authorization_trigger "
            "AFTER INSERT ON response_authorizations "
            "BEGIN SELECT 1; END"
        ))

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Unexpected authorization storage trigger",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_partial_unique_index(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        session.execute(schema_text(
            "CREATE UNIQUE INDEX unexpected_partial_index "
            "ON response_authorizations(status) "
            "WHERE simulation_mode = 1"
        ))

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Partial authorization unique index",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_extra_unique_index(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        session.execute(schema_text(
            "CREATE UNIQUE INDEX unexpected_unique_index "
            "ON response_authorizations(status)"
        ))

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Authorization unique indexes mismatch",
        ):
            environment.repository._validate_storage_schema(
                session
            )

        session.rollback()


def test_storage_schema_disabled_checks(environment):
    with environment.manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        try:
            session.execute(schema_text(
                "PRAGMA ignore_check_constraints=ON"
            ))

            with pytest.raises(
                AuthorizationRepositoryError,
                match="Check constraint enforcement required",
            ):
                environment.repository._validate_storage_schema(
                    session
                )
        finally:
            session.execute(schema_text(
                "PRAGMA ignore_check_constraints=OFF"
            ))

            session.rollback()


def test_storage_schema_disabled_foreign_keys(environment):
    from app.core.database_identity import DatabaseIdentityError

    with environment.manager.session_factory() as session:
        try:
            session.execute(schema_text(
                "PRAGMA foreign_keys=OFF"
            ))

            assert session.execute(schema_text(
                "PRAGMA foreign_keys"
            )).scalar_one() == 0

            session.execute(schema_text("BEGIN IMMEDIATE"))

            with pytest.raises(
                DatabaseIdentityError,
                match="SQLite foreign keys disabled",
            ):
                environment.repository._validate_storage_schema(
                    session
                )

        finally:
            session.rollback()

            session.execute(schema_text(
                "PRAGMA foreign_keys=ON"
            ))

            assert session.execute(schema_text(
                "PRAGMA foreign_keys"
            )).scalar_one() == 1

            session.rollback()


def test_storage_schema_alternate_database(environment):
    from app.core.database_identity import DatabaseIdentityError

    with environment.alternate_manager.session_factory() as session:
        session.execute(schema_text("BEGIN IMMEDIATE"))

        try:
            with pytest.raises(
                DatabaseIdentityError,
                match="Unexpected session engine",
            ):
                environment.repository._validate_storage_schema(
                    session
                )
        finally:
            session.rollback()
