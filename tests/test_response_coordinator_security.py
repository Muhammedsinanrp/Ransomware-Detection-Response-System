from copy import deepcopy
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import event, text

from app.core.config import load_config
from app.core.database_identity import DatabaseIdentityError
from app.core.incident_manager import IncidentManager
from app.core.response_coordinator import ResponseCoordinator
from app.core.response_manager import ResponseSecurityError
from app.database.connection import initialize_database
from app.detectors.alert_correlator import AlertCorrelator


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

    sandbox = data / "sandbox"
    sandbox.mkdir(mode=0o700)

    quarantine = data / "quarantine"
    quarantine.mkdir(mode=0o700)

    (root / "logs").mkdir(mode=0o700)

    trusted = data / "rdrs.db"
    alternate = data / "alternate.db"

    source = sandbox / "sample.txt"
    destination = sandbox / "sample.simulated"

    source.write_text("Harmless synthetic source\\n")
    destination.write_text("Harmless synthetic destination\\n")

    source_hash = digest(source)
    destination_hash = digest(destination)

    engines = []

    try:
        engine = initialize_database(str(trusted))
        engines.append(engine)

        alternate_engine = initialize_database(str(alternate))
        engines.append(alternate_engine)

        trusted.chmod(0o600)
        alternate.chmod(0o600)

        manager = IncidentManager(config, engine)
        alternate_manager = IncidentManager(
            config, alternate_engine
        )

        coordinator = ResponseCoordinator(config, manager)
        correlator = AlertCorrelator(config)

        rapid = {
            "type": "rapid_modifications",
            "file_path": str(source),
            "destination_path": None,
            "total_events": 20,
            "modifications": 20,
            "renames": 0,
            "extension_changes": 0,
            "simulation_mode": True,
        }

        rename = {
            "type": "mass_renames",
            "file_path": str(source),
            "destination_path": str(destination),
            "total_events": 10,
            "modifications": 0,
            "renames": 10,
            "extension_changes": 0,
            "simulation_mode": True,
        }

        start = datetime.now(timezone.utc)

        warning = correlator.ingest(rapid, start)

        critical = correlator.ingest(
            rename, start + timedelta(seconds=2)
        )

        assert warning["threat_score"] == 40
        assert critical["threat_score"] == 70

        yield SimpleNamespace(
            root=root,
            config=config,
            engine=engine,
            alternate_engine=alternate_engine,
            manager=manager,
            alternate_manager=alternate_manager,
            coordinator=coordinator,
            trusted=trusted,
            alternate=alternate,
            warning=warning,
            critical=critical,
        )

        assert digest(source) == source_hash
        assert digest(destination) == destination_hash
        assert not list(quarantine.iterdir())
        assert not (data / "evidence_metadata").exists()

    finally:
        for item in engines:
            item.dispose()


def commit_incident(env, manager=None):
    if manager is None:
        manager = env.manager

    first = manager.process(deepcopy(env.warning))
    second = manager.process(deepcopy(env.critical))

    assert first["action"] == "created"
    assert second["action"] == "updated"
    assert first["incident_id"] == second["incident_id"]
    assert second["severity"] == "critical"
    assert second["threat_score"] == 70
    assert second["event_count"] == 2

    return second


def verify_incident(env, response):
    return env.coordinator._verify_committed_incident(
        deepcopy(env.critical),
        deepcopy(response),
    )


def assert_guard_cause(captured, message):
    cause = captured.value.__cause__

    assert isinstance(cause, DatabaseIdentityError)
    assert str(cause) == message


def test_legitimate_committed_incident_accepted(environment):
    env = environment
    response = commit_incident(env)

    before = digest(env.trusted)
    snapshot = verify_incident(env, response)

    assert snapshot["incident_id"] == response["incident_id"]
    assert snapshot["event_count"] == 2
    assert snapshot["current_score"] == 70
    assert snapshot["peak_score"] == 70
    assert snapshot["severity"] == "critical"
    assert snapshot["simulation_mode"] is True
    assert len(snapshot["evidence"]) == 2

    assert digest(env.trusted) == before


def test_alternate_coordinator_rejected(environment):
    env = environment

    with pytest.raises(
        ResponseSecurityError,
        match="Database identity initialization failed",
    ) as captured:
        ResponseCoordinator(
            env.config, env.alternate_manager
        )

    assert_guard_cause(
        captured, "Unexpected SQLite engine identity"
    )


def test_alternate_only_commit_rejected(environment):
    env = environment

    response = commit_incident(
        env, env.alternate_manager
    )

    before = digest(env.trusted)
    alternate_before = digest(env.alternate)

    with env.engine.connect() as connection:
        assert connection.execute(
            text("SELECT COUNT(*) FROM incidents")
        ).scalar_one() == 0

    with pytest.raises(
        ResponseSecurityError,
        match="Committed incident not found",
    ):
        verify_incident(env, response)

    assert digest(env.trusted) == before
    assert digest(env.alternate) == alternate_before


def test_substituted_factory_rejected(environment):
    env = environment
    response = commit_incident(env)
    before = digest(env.trusted)

    original = env.manager.session_factory

    try:
        env.manager.session_factory = (
            env.alternate_manager.session_factory
        )

        with pytest.raises(
            ResponseSecurityError,
            match="Database identity verification failed",
        ) as captured:
            verify_incident(env, response)

        assert_guard_cause(
            captured, "Session factory identity changed"
        )

    finally:
        env.manager.session_factory = original

    verify_incident(env, response)
    assert digest(env.trusted) == before


def test_substituted_manager_rejected(environment):
    env = environment
    response = commit_incident(env)
    before = digest(env.trusted)

    original = env.coordinator.incident_manager

    try:
        env.coordinator.incident_manager = (
            env.alternate_manager
        )

        with pytest.raises(
            ResponseSecurityError,
            match="Database identity verification failed",
        ) as captured:
            verify_incident(env, response)

        assert_guard_cause(
            captured, "Incident manager identity changed"
        )

    finally:
        env.coordinator.incident_manager = original

    verify_incident(env, response)
    assert digest(env.trusted) == before


def test_temporary_schema_blocks_incident_select(environment):
    env = environment
    response = commit_incident(env)

    before = digest(env.trusted)
    statements = []

    def trace(
        connection, cursor, statement,
        parameters, context, executemany
    ):
        statements.append(
            (
                connection.connection.driver_connection,
                statement.lower(),
            )
        )

    try:
        with env.engine.begin() as connection:
            raw = connection.connection.driver_connection

            connection.execute(
                text("CREATE TEMP TABLE guard_probe (value INTEGER)")
            )

        event.listen(
            env.engine, "before_cursor_execute", trace
        )

        try:
            with pytest.raises(
                ResponseSecurityError,
                match="Database session identity verification failed",
            ) as captured:
                verify_incident(env, response)

            assert_guard_cause(
                captured, "Temporary schema objects rejected"
            )

        finally:
            event.remove(
                env.engine, "before_cursor_execute", trace
            )

        assert statements

        assert all(
            connection is raw
            for connection, statement in statements
        )

        assert any(
            "sqlite_temp_master" in statement
            for connection, statement in statements
        )

        assert not any(
            "select" in statement
            and "incidents" in statement
            for connection, statement in statements
        )

    finally:
        env.engine.dispose()

    verify_incident(env, response)
    assert digest(env.trusted) == before


def test_attached_database_rejected(environment):
    env = environment
    response = commit_incident(env)

    before = digest(env.trusted)
    alternate_before = digest(env.alternate)

    try:
        with env.engine.begin() as connection:
            connection.execute(
                text("ATTACH DATABASE :path AS extra"),
                {"path": str(env.alternate)},
            )

        with pytest.raises(
            ResponseSecurityError,
            match="Database session identity verification failed",
        ) as captured:
            verify_incident(env, response)

        assert_guard_cause(
            captured, "Unexpected SQLite database connection"
        )

    finally:
        env.engine.dispose()

    verify_incident(env, response)

    assert digest(env.trusted) == before
    assert digest(env.alternate) == alternate_before


def test_verification_uses_same_connection(environment):
    env = environment
    response = commit_incident(env)
    before = digest(env.trusted)

    statements = []

    def trace(
        connection, cursor, statement,
        parameters, context, executemany
    ):
        statements.append(
            (
                connection.connection.driver_connection,
                statement.lower().strip(),
            )
        )

    event.listen(
        env.engine, "before_cursor_execute", trace
    )

    try:
        verify_incident(env, response)

    finally:
        event.remove(
            env.engine, "before_cursor_execute", trace
        )

    assert statements

    raw = statements[0][0]

    assert all(
        connection is raw
        for connection, statement in statements
    )

    queries = [
        statement
        for connection, statement in statements
    ]

    database_checks = [
        index
        for index, statement in enumerate(queries)
        if "pragma database_list" in statement
    ]

    temporary_checks = [
        index
        for index, statement in enumerate(queries)
        if "sqlite_temp_master" in statement
    ]

    foreign_key_checks = [
        index
        for index, statement in enumerate(queries)
        if "pragma foreign_keys" in statement
    ]

    incident_queries = [
        index
        for index, statement in enumerate(queries)
        if "select" in statement
        and "incidents" in statement
    ]

    assert len(database_checks) == 2
    assert len(temporary_checks) == 2
    assert len(foreign_key_checks) == 2
    assert len(incident_queries) == 1

    assert queries[0] == "begin"

    position = incident_queries[0]

    assert database_checks[0] < position < database_checks[1]
    assert temporary_checks[0] < position < temporary_checks[1]
    assert foreign_key_checks[0] < position < foreign_key_checks[1]

    assert digest(env.trusted) == before


def test_final_guard_rejects_late_temporary_schema(environment):
    env = environment
    response = commit_incident(env)

    before = digest(env.trusted)
    alternate_before = digest(env.alternate)

    snapshot = verify_incident(env, response)
    assert snapshot["current_score"] == 70

    statements = []
    injections = []

    def trace(
        connection, cursor, statement,
        parameters, context, executemany
    ):
        statements.append(
            (
                connection.connection.driver_connection,
                statement.lower().strip(),
            )
        )

    def inject(
        connection, cursor, statement,
        parameters, context, executemany
    ):
        query = statement.lower().strip()

        if (
            query.startswith("select")
            and "from incidents" in query
            and not injections
        ):
            raw = connection.connection.driver_connection

            probe = raw.cursor()

            try:
                probe.execute(
                    "CREATE TEMP TABLE final_guard_probe "
                    "(value INTEGER)"
                )

                probe.execute(
                    "SELECT COUNT(*) FROM sqlite_temp_master"
                )

                assert probe.fetchone()[0] == 1

            finally:
                probe.close()

            injections.append(raw)

    event.listen(
        env.engine, "before_cursor_execute", trace
    )

    event.listen(
        env.engine, "after_cursor_execute", inject
    )

    try:
        with pytest.raises(
            ResponseSecurityError,
            match="^Final database identity verification failed$",
        ) as captured:
            verify_incident(env, response)

        assert_guard_cause(
            captured, "Temporary schema objects rejected"
        )

        assert len(injections) == 1
        assert statements

        raw = injections[0]

        assert all(
            connection is raw
            for connection, statement in statements
        )

        queries = [
            statement
            for connection, statement in statements
        ]

        incident_positions = [
            index
            for index, statement in enumerate(queries)
            if statement.startswith("select")
            and "from incidents" in statement
        ]

        temp_positions = [
            index
            for index, statement in enumerate(queries)
            if "sqlite_temp_master" in statement
        ]

        assert len(incident_positions) == 1
        assert len(temp_positions) == 2

        assert (
            temp_positions[0]
            < incident_positions[0]
            < temp_positions[1]
        )

    finally:
        event.remove(
            env.engine, "after_cursor_execute", inject
        )

        event.remove(
            env.engine, "before_cursor_execute", trace
        )

        env.engine.dispose()

    restored = verify_incident(env, response)

    assert restored == snapshot
    assert digest(env.trusted) == before
    assert digest(env.alternate) == alternate_before


def test_public_response_execution_remains_disabled(environment):
    env = environment
    response = commit_incident(env)

    before = digest(env.trusted)

    with pytest.raises(
        ResponseSecurityError,
        match="^Response integration is not enabled$",
    ):
        env.coordinator.process(
            deepcopy(env.critical),
            deepcopy(response),
        )

    assert digest(env.trusted) == before


def prepare_session_verification(env, response):
    return env.coordinator._prepare_committed_verification(
        deepcopy(env.critical),
        deepcopy(response),
    )


@pytest.mark.parametrize("begin", ["BEGIN", "BEGIN IMMEDIATE"])
def test_session_bound_valid_transaction(environment, begin):
    env = environment
    response = commit_incident(env)
    before = digest(env.trusted)
    prepared = prepare_session_verification(env, response)

    with env.manager.session_factory() as session:
        session.execute(text(begin))

        snapshot = (
            env.coordinator._verify_committed_incident_in_session(
                session, *prepared
            )
        )

        assert snapshot["incident_id"] == response["incident_id"]
        assert snapshot["event_count"] == 2
        assert snapshot["current_score"] == 70
        assert snapshot["simulation_mode"] is True
        assert session.in_transaction()
        assert session.connection().connection.driver_connection.in_transaction

        session.rollback()

    assert digest(env.trusted) == before


def test_session_bound_missing_sqlite_transaction(environment):
    env = environment
    response = commit_incident(env)
    prepared = prepare_session_verification(env, response)
    before = digest(env.trusted)

    with env.manager.session_factory() as session:
        with pytest.raises(
            ResponseSecurityError,
            match="Active SQLite transaction required",
        ):
            env.coordinator._verify_committed_incident_in_session(
                session, *prepared
            )

    assert digest(env.trusted) == before


def test_session_bound_nested_transaction_rejected(environment):
    env = environment
    response = commit_incident(env)
    prepared = prepare_session_verification(env, response)
    before = digest(env.trusted)

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with session.begin_nested():
            with pytest.raises(
                ResponseSecurityError,
                match="Active non-nested transaction required",
            ):
                env.coordinator._verify_committed_incident_in_session(
                    session, *prepared
                )

        session.rollback()

    assert digest(env.trusted) == before


@pytest.mark.parametrize(
    "state",
    ["pending", "dirty", "deleted", "cached"],
)
def test_session_bound_unclean_session_rejected(environment, state):
    from app.database.models import Incident

    env = environment
    response = commit_incident(env)
    prepared = prepare_session_verification(env, response)
    before = digest(env.trusted)

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        if state == "pending":
            session.add(
                Incident(
                    severity="critical",
                    threat_score=90,
                    description="Synthetic pending incident",
                    simulation_mode=True,
                )
            )
            assert session.new

        else:
            incident = session.get(
                Incident, response["incident_id"]
            )
            assert incident is not None

            if state == "dirty":
                incident.status = "closed"
                assert session.dirty

            elif state == "deleted":
                session.delete(incident)
                assert session.deleted

            else:
                assert session.identity_map

        with pytest.raises(
            ResponseSecurityError,
            match="Clean verification session required",
        ):
            env.coordinator._verify_committed_incident_in_session(
                session, *prepared
            )

        session.rollback()

    assert digest(env.trusted) == before


def test_session_bound_alternate_database_rejected(environment):
    env = environment
    response = commit_incident(env)
    prepared = prepare_session_verification(env, response)

    trusted_before = digest(env.trusted)
    alternate_before = digest(env.alternate)

    with env.alternate_manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            ResponseSecurityError,
            match="Database session identity verification failed",
        ):
            env.coordinator._verify_committed_incident_in_session(
                session, *prepared
            )

        session.rollback()

    assert digest(env.trusted) == trusted_before
    assert digest(env.alternate) == alternate_before


def test_aggregate_candidate_selection(environment):
    env = environment
    correlator = AlertCorrelator(env.config)
    start = datetime.now(timezone.utc)

    source = env.root / "data/sandbox/sample.txt"
    destination = env.root / "data/sandbox/sample.simulated"

    aggregate = {
        "type": "average_high_entropy",
        "window_seconds": env.config.monitoring.window_seconds,
        "sample_count": env.config.monitoring.entropy_min_files,
        "average_entropy": 7.9,
        "maximum_entropy": 7.9,
        "minimum_entropy": 7.9,
        "simulation_mode": True,
        "threshold": env.manager.thresholds["average_entropy"],
        "minimum_files": env.config.monitoring.entropy_min_files,
        "maximum_files": env.config.monitoring.entropy_max_files,
        "sufficient_samples": True,
        "detected": True,
    }

    individual = {
        "type": "high_entropy",
        "file_path": str(source),
        "entropy": 7.9,
        "threshold": env.manager.thresholds["high_entropy"],
        "detected": True,
        "simulation_mode": True,
    }

    rapid = {
        "type": "rapid_modifications",
        "file_path": str(source),
        "destination_path": None,
        "total_events": 20,
        "modifications": 20,
        "renames": 0,
        "extension_changes": 0,
        "simulation_mode": True,
    }

    rename = dict(
        rapid,
        type="mass_renames",
        destination_path=str(destination),
        total_events=20,
        modifications=0,
        renames=20,
        extension_changes=20,
    )

    correlator.ingest(aggregate, start)
    correlator.ingest(individual, start)
    correlator.ingest(rapid, start)
    correlator.ingest(rename, start)

    result = correlator.ingest(
        dict(rename, type="mass_extension_changes"),
        start + timedelta(seconds=1),
    )

    assert result["evidence_count"] == 5
    assert result["threat_score"] == 95
    assert result["severity"] == "critical"

    response = env.manager.process(deepcopy(result))

    assert response["action"] == "created"
    assert response["severity"] == "critical"

    before = deepcopy(result)
    response_before = deepcopy(response)
    database_hash = digest(env.trusted)

    selected = env.coordinator._select_evidence_candidates(
        result,
        response,
    )

    assert selected["simulation_mode"] is True
    assert selected["current_score"] == 95
    assert selected["incident_id"] == response["incident_id"]
    assert selected["rejected"] == []

    assert {
        item["type"]: item["reason"]
        for item in selected["skipped"]
    } == {
        "average_high_entropy":
            "Aggregate evidence has no file provenance",
        "high_entropy":
            "Original path provenance unavailable",
    }

    candidates = {
        item["source_relative_path"]: item
        for item in selected["candidates"]
    }

    assert len(candidates) == 2

    assert set(candidates) == {
        "data/sandbox/sample.txt",
        "data/sandbox/sample.simulated",
    }

    assert candidates[
        "data/sandbox/sample.txt"
    ]["evidence_types"] == ["rapid_modifications"]

    assert set(candidates[
        "data/sandbox/sample.simulated"
    ]["evidence_types"]) == {
        "mass_renames",
        "mass_extension_changes",
    }

    for candidate in candidates.values():
        assert candidate["simulation_mode"] is True
        assert len(candidate["source_signature"]) == 7
        assert "average_high_entropy" not in candidate["evidence_types"]
        assert "high_entropy" not in candidate["evidence_types"]

    assert result == before
    assert response == response_before
    assert digest(env.trusted) == database_hash

    assert not list(
        (env.root / "data/quarantine").iterdir()
    )


@pytest.mark.parametrize("unsafe_kind", [
    "symlink",
    "hardlink",
])
def test_candidate_selection_rejects_unsafe_file(
    environment,
    unsafe_kind,
):
    env = environment
    response = commit_incident(env)

    source = env.root / "data/sandbox/sample.txt"
    destination = env.root / "data/sandbox/sample.simulated"

    original_bytes = destination.read_bytes()
    backup = env.root / "data/sandbox/backup.simulated"

    destination.rename(backup)

    try:
        if unsafe_kind == "symlink":
            destination.symlink_to(source)
        else:
            destination.hardlink_to(source)

        database_hash = digest(env.trusted)

        selected = env.coordinator._select_evidence_candidates(
            deepcopy(env.critical),
            deepcopy(response),
        )

        assert selected["simulation_mode"] is True
        assert selected["candidates"] == []
        assert selected["rejected"]
        assert digest(env.trusted) == database_hash

        assert not list(
            (env.root / "data/quarantine").iterdir()
        )

    finally:
        if destination.is_symlink() or destination.exists():
            destination.unlink()

        backup.rename(destination)

    assert destination.read_bytes() == original_bytes


def test_candidate_selection_missing_file_is_safe(
    environment,
):
    env = environment
    response = commit_incident(env)

    destination = env.root / "data/sandbox/sample.simulated"
    backup = env.root / "data/sandbox/backup.simulated"

    destination.rename(backup)

    try:
        database_hash = digest(env.trusted)

        selected = env.coordinator._select_evidence_candidates(
            deepcopy(env.critical),
            deepcopy(response),
        )

        assert selected["simulation_mode"] is True

        assert all(
            item["source_relative_path"]
            != "data/sandbox/sample.simulated"
            for item in selected["candidates"]
        )

        assert selected["skipped"] or selected["rejected"]

        if selected["rejected"]:
            assert selected["candidates"] == []

        assert digest(env.trusted) == database_hash

        assert not list(
            (env.root / "data/quarantine").iterdir()
        )

    finally:
        backup.rename(destination)
