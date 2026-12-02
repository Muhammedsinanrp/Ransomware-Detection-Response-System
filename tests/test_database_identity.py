from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import os

import pytest
from sqlalchemy import text

from app.core.config import load_config
from app.core.database_identity import (
    DatabaseIdentityError,
    DatabaseIdentityGuard,
)
from app.core.incident_manager import IncidentManager
from app.database.connection import initialize_database


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = load_config()

    assert config.app.simulation_mode is True
    assert config.monitoring.directories == ["data/sandbox"]
    assert config.storage.database == "data/rdrs.db"
    assert config.storage.quarantine == "data/quarantine"

    root = tmp_path.resolve()
    production = Path("/home/kali/rdrs")

    assert root != production
    assert not root.is_relative_to(production)

    monkeypatch.chdir(root)

    data = root / "data"
    data.mkdir(mode=0o700)
    (data / "sandbox").mkdir(mode=0o700)
    (data / "quarantine").mkdir(mode=0o700)
    (root / "logs").mkdir(mode=0o700)

    trusted = data / "rdrs.db"
    alternate = data / "alternate.db"

    engines = []

    try:
        engine = initialize_database(trusted)
        engines.append(engine)

        alternate_engine = initialize_database(alternate)
        engines.append(alternate_engine)

        trusted.chmod(0o600)
        alternate.chmod(0o600)

        manager = IncidentManager(config, engine)
        alternate_manager = IncidentManager(
            config, alternate_engine
        )

        guard = DatabaseIdentityGuard(
            config, root, manager
        )

        trusted_hash = digest(trusted)
        alternate_hash = digest(alternate)

        yield SimpleNamespace(
            root=root,
            config=config,
            engine=engine,
            alternate_engine=alternate_engine,
            manager=manager,
            alternate_manager=alternate_manager,
            guard=guard,
            trusted=trusted,
            alternate=alternate,
        )

        assert digest(trusted) == trusted_hash
        assert digest(alternate) == alternate_hash
        assert not list((data / "quarantine").iterdir())
        assert not (data / "evidence_metadata").exists()

    finally:
        for item in engines:
            item.dispose()


def validate_session(env):
    with env.manager.session_factory() as session:
        env.guard.validate_session(env.manager, session)


def test_trusted_database_accepted(environment):
    env = environment
    env.guard.validate(env.manager)
    validate_session(env)


def test_alternate_engine_rejected(environment):
    env = environment

    with pytest.raises(
        DatabaseIdentityError,
        match="Unexpected SQLite engine identity",
    ):
        DatabaseIdentityGuard(
            env.config,
            env.root,
            env.alternate_manager,
        )


def test_alternate_manager_rejected(environment):
    env = environment

    with pytest.raises(
        DatabaseIdentityError,
        match="Incident manager identity changed",
    ):
        env.guard.validate(env.alternate_manager)


def test_substituted_factory_rejected(environment):
    env = environment
    original = env.manager.session_factory

    try:
        env.manager.session_factory = (
            env.alternate_manager.session_factory
        )

        with pytest.raises(
            DatabaseIdentityError,
            match="Session factory identity changed",
        ):
            env.guard.validate(env.manager)

    finally:
        env.manager.session_factory = original

    validate_session(env)


def test_alternate_session_rejected(environment):
    env = environment

    with env.alternate_manager.session_factory() as session:
        with pytest.raises(
            DatabaseIdentityError,
            match="Unexpected session engine",
        ):
            env.guard.validate_session(
                env.manager, session
            )


@pytest.mark.parametrize(
    "statements, expected_type",
    [
        (
            ["CREATE TEMP TABLE probe (value INTEGER)"],
            "table",
        ),
        (
            ["CREATE TEMP VIEW probe AS SELECT 1 AS value"],
            "view",
        ),
        (
            [
                "CREATE TEMP TABLE probe (value INTEGER)",
                "CREATE INDEX temp.probe_index ON probe(value)",
            ],
            "index",
        ),
        (
            [
                "CREATE TEMP TABLE probe (value INTEGER)",
                "CREATE TEMP TRIGGER probe_trigger "
                "AFTER INSERT ON probe BEGIN SELECT 1; END",
            ],
            "trigger",
        ),
    ],
)
def test_temporary_objects_rejected(
    environment, statements, expected_type
):
    env = environment

    try:
        with env.manager.session_factory() as session:
            env.guard.validate_session(env.manager, session)

            for statement in statements:
                session.execute(text(statement))

            types = session.execute(
                text("SELECT type FROM temp.sqlite_master")
            ).scalars().all()

            assert expected_type in types

            with pytest.raises(
                DatabaseIdentityError,
                match="Temporary schema objects rejected",
            ):
                env.guard.validate_session(
                    env.manager, session
                )

    finally:
        env.engine.dispose()

    validate_session(env)


def test_empty_temporary_schema_accepted(environment):
    env = environment

    with env.manager.session_factory() as session:
        session.execute(
            text("CREATE TEMP TABLE probe (value INTEGER)")
        )

        with pytest.raises(DatabaseIdentityError):
            env.guard.validate_session(
                env.manager, session
            )

        session.execute(text("DROP TABLE temp.probe"))

        assert session.execute(
            text("SELECT COUNT(*) FROM temp.sqlite_master")
        ).scalar_one() == 0

        env.guard.validate_session(env.manager, session)


def test_contaminated_pool_rejected(environment):
    env = environment

    try:
        with env.engine.begin() as connection:
            raw = connection.connection.driver_connection

            connection.execute(
                text("CREATE TEMP TABLE probe (value INTEGER)")
            )

        with env.manager.session_factory() as session:
            assert (
                session.connection()
                .connection.driver_connection is raw
            )

            with pytest.raises(
                DatabaseIdentityError,
                match="Temporary schema objects rejected",
            ):
                env.guard.validate_session(
                    env.manager, session
                )

    finally:
        env.engine.dispose()

    validate_session(env)


def test_attached_database_rejected(environment):
    env = environment

    try:
        with env.engine.begin() as connection:
            connection.execute(
                text("ATTACH DATABASE :path AS extra"),
                {"path": str(env.alternate)},
            )

        with pytest.raises(
            DatabaseIdentityError,
            match="Unexpected SQLite database connection",
        ):
            validate_session(env)

    finally:
        env.engine.dispose()

    validate_session(env)


def test_disabled_foreign_keys_rejected(environment):
    env = environment

    try:
        with env.engine.connect() as connection:
            connection.execute(
                text("PRAGMA foreign_keys=OFF")
            )

            assert connection.execute(
                text("PRAGMA foreign_keys")
            ).scalar_one() == 0

        with pytest.raises(DatabaseIdentityError):
            validate_session(env)

    finally:
        env.engine.dispose()

    validate_session(env)


def test_database_inode_replacement_rejected(environment):
    env = environment
    env.engine.dispose()

    original = env.trusted.with_suffix(".original")
    env.trusted.rename(original)

    try:
        env.trusted.write_bytes(original.read_bytes())
        env.trusted.chmod(0o600)

        assert (
            env.trusted.stat().st_ino
            != original.stat().st_ino
        )

        with pytest.raises(DatabaseIdentityError):
            env.guard.validate(env.manager)

    finally:
        if env.trusted.exists():
            env.trusted.unlink()

        original.rename(env.trusted)

    validate_session(env)


def test_database_hardlink_rejected(environment):
    env = environment
    alias = env.trusted.with_suffix(".hardlink")

    os.link(env.trusted, alias)

    try:
        assert env.trusted.stat().st_nlink == 2

        with pytest.raises(DatabaseIdentityError):
            env.guard.validate(env.manager)

    finally:
        alias.unlink()

    validate_session(env)


def test_database_symlink_rejected(environment):
    env = environment
    env.engine.dispose()

    original = env.trusted.with_suffix(".original")
    env.trusted.rename(original)

    try:
        env.trusted.symlink_to(original)

        assert env.trusted.is_symlink()

        with pytest.raises(DatabaseIdentityError):
            env.guard.validate(env.manager)

    finally:
        if env.trusted.is_symlink():
            env.trusted.unlink()

        original.rename(env.trusted)

    validate_session(env)


@pytest.mark.parametrize(
    "section, field, replacement",
    [
        ("app", "simulation_mode", False),
        ("storage", "database", "data/alternate.db"),
        ("storage", "quarantine", "data/other"),
        ("monitoring", "directories", ["data/other"]),
    ],
)
def test_configuration_mutation_rejected(
    environment, section, field, replacement
):
    env = environment
    settings = getattr(env.config, section)
    original = getattr(settings, field)

    try:
        setattr(settings, field, replacement)

        with pytest.raises(DatabaseIdentityError):
            env.guard.validate(env.manager)

    finally:
        setattr(settings, field, original)

    validate_session(env)


def test_invalid_manager_type_rejected(environment):
    env = environment

    with pytest.raises(
        DatabaseIdentityError,
        match="Valid incident manager required",
    ):
        DatabaseIdentityGuard(
            env.config, env.root, object()
        )


def test_invalid_root_type_rejected(environment):
    env = environment

    with pytest.raises(
        DatabaseIdentityError,
        match="Valid project root required",
    ):
        DatabaseIdentityGuard(
            env.config, str(env.root), env.manager
        )


@pytest.mark.parametrize(
    "kind", ["relative", "unresolved"]
)
def test_invalid_project_root_rejected(
    environment, kind
):
    env = environment

    root = (
        Path("data")
        if kind == "relative"
        else env.root / "data" / ".."
    )

    with pytest.raises(
        DatabaseIdentityError,
        match="Invalid project root",
    ):
        DatabaseIdentityGuard(
            env.config, root, env.manager
        )


def test_invalid_factory_type_rejected(environment):
    env = environment
    original = env.manager.session_factory

    try:
        env.manager.session_factory = object()

        with pytest.raises(
            DatabaseIdentityError,
            match="Invalid session factory",
        ):
            DatabaseIdentityGuard(
                env.config, env.root, env.manager
            )

    finally:
        env.manager.session_factory = original

    validate_session(env)


def test_invalid_engine_type_rejected(environment):
    from sqlalchemy.orm import sessionmaker

    env = environment
    original = env.manager.session_factory

    try:
        env.manager.session_factory = sessionmaker()

        with pytest.raises(
            DatabaseIdentityError,
            match="Invalid database engine",
        ):
            DatabaseIdentityGuard(
                env.config, env.root, env.manager
            )

    finally:
        env.manager.session_factory = original

    validate_session(env)


def test_symlink_database_directory_rejected(environment):
    env = environment
    env.engine.dispose()
    env.alternate_engine.dispose()

    data = env.root / "data"
    moved = env.root / "data-original"

    data.rename(moved)

    try:
        data.symlink_to(moved, target_is_directory=True)

        assert data.is_symlink()

        with pytest.raises(
            DatabaseIdentityError,
            match="Invalid database directory identity",
        ):
            env.guard.validate(env.manager)

    finally:
        if data.is_symlink():
            data.unlink()

        moved.rename(data)

    validate_session(env)


def test_missing_database_file_rejected(environment):
    env = environment
    env.engine.dispose()

    original = env.trusted.with_suffix(".missing")
    env.trusted.rename(original)

    try:
        assert not env.trusted.exists()

        with pytest.raises(
            DatabaseIdentityError,
            match="Database filesystem verification failed",
        ) as captured:
            env.guard.validate(env.manager)

        assert isinstance(
            captured.value.__cause__, FileNotFoundError
        )

    finally:
        original.rename(env.trusted)

    validate_session(env)


def test_factory_engine_mutation_rejected(environment):
    env = environment
    factory = env.manager.session_factory

    original = factory.kw["bind"]

    try:
        factory.configure(bind=env.alternate_engine)

        assert env.manager.session_factory is factory

        with pytest.raises(
            DatabaseIdentityError,
            match="Session factory engine changed",
        ):
            env.guard.validate(env.manager)

    finally:
        factory.configure(bind=original)

    validate_session(env)


def test_additional_mapper_bindings_rejected(environment):
    from app.database.models import Incident

    env = environment
    factory = env.manager.session_factory

    existed = "binds" in factory.kw
    original = factory.kw.get("binds")

    try:
        factory.configure(
            binds={Incident: env.alternate_engine}
        )

        with pytest.raises(
            DatabaseIdentityError,
            match="Additional session bindings rejected",
        ):
            env.guard.validate(env.manager)

    finally:
        if existed:
            factory.configure(binds=original)
        else:
            factory.kw.pop("binds", None)

    validate_session(env)


def test_invalid_session_type_rejected(environment):
    env = environment

    with pytest.raises(
        DatabaseIdentityError,
        match="Invalid database session",
    ):
        env.guard.validate_session(
            env.manager, object()
        )

    validate_session(env)


def test_mapper_specific_session_bind_rejected(environment):
    from app.database.models import Incident
    from sqlalchemy.orm import Session

    env = environment

    with Session(
        bind=env.engine,
        binds={Incident: env.alternate_engine},
    ) as session:

        assert session.get_bind() is env.engine

        assert (
            session.get_bind(mapper=Incident)
            is env.alternate_engine
        )

        with pytest.raises(
            DatabaseIdentityError,
            match="Unexpected session engine",
        ):
            env.guard.validate_session(
                env.manager, session
            )

    validate_session(env)


def test_connection_engine_mismatch_rejected(
    environment, monkeypatch
):
    env = environment

    with env.alternate_engine.connect() as alternate:
        with env.manager.session_factory() as session:

            assert session.get_bind() is env.engine
            assert alternate.engine is env.alternate_engine

            with monkeypatch.context() as patch:
                patch.setattr(
                    session,
                    "connection",
                    lambda **kwargs: alternate,
                )

                with pytest.raises(
                    DatabaseIdentityError,
                    match="Unexpected connection engine",
                ):
                    env.guard.validate_session(
                        env.manager, session
                    )

    validate_session(env)


def test_sqlalchemy_exception_wrapped(environment):
    from sqlalchemy.exc import SQLAlchemyError
    from sqlalchemy.orm import Session

    env = environment

    with Session() as session:

        with pytest.raises(
            DatabaseIdentityError,
            match="Database session verification failed",
        ) as captured:
            env.guard.validate_session(
                env.manager, session
            )

        assert isinstance(
            captured.value.__cause__, SQLAlchemyError
        )

    validate_session(env)


def test_authorization_shared_connection_accepted(environment):
    from app.database.models import (
        Incident,
        ResponseAuthorizationRecord,
    )

    env = environment

    with env.manager.session_factory() as session:
        incident_connection = session.connection(
            bind_arguments={"mapper": Incident}
        )
        authorization_connection = session.connection(
            bind_arguments={"mapper": ResponseAuthorizationRecord}
        )

        assert incident_connection is authorization_connection
        assert incident_connection.engine is env.engine

        env.guard.validate_session(env.manager, session)


def test_authorization_mapper_bind_rejected(environment):
    from sqlalchemy.orm import Session
    from app.database.models import (
        Incident,
        ResponseAuthorizationRecord,
    )

    env = environment

    with Session(
        bind=env.engine,
        binds={ResponseAuthorizationRecord: env.alternate_engine},
    ) as session:

        assert session.get_bind() is env.engine
        assert session.get_bind(mapper=Incident) is env.engine
        assert (
            session.get_bind(mapper=ResponseAuthorizationRecord)
            is env.alternate_engine
        )

        with pytest.raises(
            DatabaseIdentityError,
            match="Unexpected session engine",
        ):
            env.guard.validate_session(env.manager, session)

    validate_session(env)


@pytest.mark.parametrize("connection_type", [
    "alternate_engine",
    "same_engine",
])
def test_authorization_connection_substitution_rejected(
    environment, monkeypatch, connection_type
):
    from app.database.models import (
        Incident,
        ResponseAuthorizationRecord,
    )

    env = environment

    engine = (
        env.alternate_engine
        if connection_type == "alternate_engine"
        else env.engine
    )

    with env.manager.session_factory() as session:
        original_connection = session.connection

        trusted = original_connection(
            bind_arguments={"mapper": Incident}
        )

        with engine.connect() as substituted:
            assert substituted is not trusted

            def substituted_connection(**kwargs):
                mapper = kwargs.get(
                    "bind_arguments", {}
                ).get("mapper")

                if mapper is ResponseAuthorizationRecord:
                    return substituted

                return original_connection(**kwargs)

            with monkeypatch.context() as patch:
                patch.setattr(
                    session,
                    "connection",
                    substituted_connection,
                )

                with pytest.raises(
                    DatabaseIdentityError,
                    match="Unexpected authorization connection",
                ):
                    env.guard.validate_session(
                        env.manager, session
                    )

        env.guard.validate_session(env.manager, session)

    validate_session(env)


def test_authorization_factory_binding_rejected(environment):
    from app.database.models import ResponseAuthorizationRecord

    env = environment
    factory = env.manager.session_factory

    existed = "binds" in factory.kw
    original = factory.kw.get("binds")

    try:
        factory.configure(
            binds={
                ResponseAuthorizationRecord: env.alternate_engine
            }
        )

        with pytest.raises(
            DatabaseIdentityError,
            match="Additional session bindings rejected",
        ):
            env.guard.validate(env.manager)

    finally:
        if existed:
            factory.configure(binds=original)
        else:
            factory.kw.pop("binds", None)

    validate_session(env)
