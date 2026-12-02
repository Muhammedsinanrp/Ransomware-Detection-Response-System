from copy import deepcopy
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.config import load_config
from app.core.event_alert_binding import (
    EventAlertBindingError,
    EventAlertBindingValidator,
)
from app.core.event_observation_capture import EventObservationCapture
from app.core.incident_manager import IncidentManager
from app.core.response_coordinator import ResponseCoordinator
from app.database.connection import initialize_database
from app.detectors.alert_correlator import AlertCorrelator


@pytest.fixture
def committed_environment(tmp_path, monkeypatch):
    config = load_config()
    assert config.app.simulation_mode is True
    assert not tmp_path.resolve().is_relative_to(
        Path("/home/kali/rdrs")
    )

    monkeypatch.chdir(tmp_path)

    for name in ("data", "data/sandbox", "data/quarantine", "logs"):
        Path(name).mkdir(mode=0o700)

    source = tmp_path / "data/sandbox/sample.txt"
    destination = tmp_path / "data/sandbox/sample.simulated"

    source.write_bytes(b"Harmless RDRS test evidence")
    original_digest = sha256(source.read_bytes()).hexdigest()

    engine = initialize_database(str(tmp_path / "data/rdrs.db"))
    (tmp_path / "data/rdrs.db").chmod(0o600)

    try:
        manager = IncidentManager(config, engine)
        coordinator = ResponseCoordinator(config, manager)
        correlator = AlertCorrelator(config)
        validator = EventAlertBindingValidator(config)
        capture = EventObservationCapture(config)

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

        source.rename(destination)

        observation = capture.capture(
            "moved",
            str(source),
            destination_path=str(destination),
        )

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

        timestamp = observation.observed_at

        warning = correlator.ingest(
            rapid,
            timestamp - timedelta(seconds=2),
        )

        critical = correlator.ingest(rename, timestamp)

        assert warning["threat_score"] == 40
        assert critical["threat_score"] == 70

        binding = validator.bind(
            observation,
            rename,
            correlated_at=timestamp,
        )

        yield SimpleNamespace(
            config=config,
            engine=engine,
            manager=manager,
            coordinator=coordinator,
            validator=validator,
            correlator=correlator,
            binding=binding,
            warning=warning,
            critical=critical,
            destination=destination,
        )

    finally:
        engine.dispose()
        assert not source.exists()
        assert sha256(destination.read_bytes()).hexdigest() == original_digest
        assert not list(Path("data/quarantine").iterdir())
        assert not Path("data/evidence_metadata").exists()


def commit_pair(env):
    first = env.manager.process(deepcopy(env.warning))
    second = env.manager.process(deepcopy(env.critical))

    assert first["action"] == "created"
    assert second["action"] == "updated"
    assert first["incident_id"] == second["incident_id"]
    assert second["event_count"] == 2
    assert second["threat_score"] == 70

    return second


def associate(env, response):
    return env.validator.validate_committed_incident(
        env.binding,
        deepcopy(env.critical),
        deepcopy(response),
        coordinator=env.coordinator,
    )


def test_real_committed_association(committed_environment):
    env = committed_environment
    response = commit_pair(env)
    result = associate(env, response)

    assert result["incident_id"] == response["incident_id"]
    assert result["event_count"] == 2
    assert result["current_score"] == 70
    assert result["peak_score"] == 70
    assert result["simulation_mode"] is True
    assert result["binding"] == env.binding
    assert result["binding"] is not env.binding


def test_uncommitted_association_rejected(committed_environment):
    env = committed_environment

    response = {
        "action": "created",
        "incident_id": 1,
        "severity": "critical",
        "threat_score": 70,
        "event_count": 1,
        "simulation_mode": True,
    }

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


def test_matching_replay_current_limitation(committed_environment):
    env = committed_environment
    response = commit_pair(env)

    first = associate(env, response)
    second = associate(env, response)

    assert first == second
    assert first is not second



@pytest.mark.parametrize(
    "value",
    [None, [], True, 1, "invalid"],
)
def test_invalid_incident_response_type(
    committed_environment,
    value,
):
    env = committed_environment
    commit_pair(env)

    with pytest.raises(EventAlertBindingError):
        associate(env, value)


@pytest.mark.parametrize(
    "field",
    [
        "action",
        "incident_id",
        "severity",
        "threat_score",
        "event_count",
        "simulation_mode",
    ],
)
def test_missing_incident_response_field(
    committed_environment,
    field,
):
    env = committed_environment
    response = commit_pair(env)
    del response[field]

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


def test_extra_incident_response_field(committed_environment):
    env = committed_environment
    response = commit_pair(env)
    response["unexpected"] = True

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


@pytest.mark.parametrize(
    "field,value",
    [
        ("action", None),
        ("action", "ignored"),
        ("action", "deleted"),
        ("action", True),
        ("simulation_mode", False),
        ("simulation_mode", 1),
        ("severity", "warning"),
        ("severity", "low"),
        ("severity", None),
        ("incident_id", 0),
        ("incident_id", -1),
        ("incident_id", True),
        ("incident_id", 1.0),
        ("incident_id", "1"),
        ("event_count", 0),
        ("event_count", -1),
        ("event_count", True),
        ("event_count", 2.0),
        ("event_count", "2"),
        ("threat_score", 69),
        ("threat_score", 101),
        ("threat_score", True),
        ("threat_score", 70.0),
        ("threat_score", "70"),
    ],
)
def test_invalid_incident_response_values(
    committed_environment,
    field,
    value,
):
    env = committed_environment
    response = commit_pair(env)
    response[field] = value

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


@pytest.mark.parametrize(
    "field,value",
    [
        ("incident_id", 999999),
        ("event_count", 3),
        ("threat_score", 80),
        ("action", "created"),
    ],
)
def test_committed_incident_response_tampering(
    committed_environment,
    field,
    value,
):
    env = committed_environment
    response = commit_pair(env)
    response[field] = value

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


@pytest.mark.parametrize(
    "coordinator",
    [None, {}, [], object()],
)
def test_invalid_coordinator_type(
    committed_environment,
    coordinator,
):
    env = committed_environment
    response = commit_pair(env)

    with pytest.raises(EventAlertBindingError):
        env.validator.validate_committed_incident(
            env.binding,
            env.critical,
            response,
            coordinator=coordinator,
        )


def test_coordinator_root_identity_mismatch(
    committed_environment,
    monkeypatch,
):
    env = committed_environment
    response = commit_pair(env)

    monkeypatch.setattr(
        env.coordinator,
        "root",
        Path("/"),
    )

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


def test_coordinator_configuration_identity_mismatch(
    committed_environment,
    monkeypatch,
):
    env = committed_environment
    response = commit_pair(env)

    monkeypatch.setattr(
        env.coordinator,
        "config",
        deepcopy(env.config),
    )

    with pytest.raises(EventAlertBindingError):
        associate(env, response)


@pytest.mark.parametrize(
    "value",
    [None, [], True, 1, "invalid"],
)
def test_invalid_committed_correlation_type(
    committed_environment,
    value,
):
    env = committed_environment
    response = commit_pair(env)

    with pytest.raises(EventAlertBindingError):
        env.validator.validate_committed_incident(
            env.binding,
            value,
            response,
            coordinator=env.coordinator,
        )


def test_noncritical_committed_association_rejected(
    committed_environment,
):
    env = committed_environment

    correlator = AlertCorrelator(env.config)

    warning = correlator.ingest(
        env.binding.alert_snapshot(),
        env.binding.correlated_at,
    )

    assert warning["threat_score"] == 30
    assert warning["severity"] != "critical"

    response = commit_pair(env)

    with pytest.raises(EventAlertBindingError):
        env.validator.validate_committed_incident(
            env.binding,
            warning,
            response,
            coordinator=env.coordinator,
        )


def test_invalid_response_does_not_modify_database(
    committed_environment,
):
    env = committed_environment
    response = commit_pair(env)

    database = Path("data/rdrs.db")
    before = sha256(database.read_bytes()).hexdigest()

    invalid = dict(response, incident_id=999999)

    with pytest.raises(EventAlertBindingError):
        associate(env, invalid)

    assert sha256(database.read_bytes()).hexdigest() == before

    verified = associate(env, response)
    assert verified["incident_id"] == response["incident_id"]


def test_association_snapshot_independence(
    committed_environment,
):
    env = committed_environment
    response = commit_pair(env)

    original_response = deepcopy(response)
    original_correlation = deepcopy(env.critical)

    first = associate(env, response)

    first["incident_id"] = 999999

    second = associate(env, response)

    assert second["incident_id"] == response["incident_id"]
    assert first["binding"] is not second["binding"]
    assert response == original_response
    assert env.critical == original_correlation


# Transaction rollback and persisted evidence security regression.

from sqlalchemy import event, select
from app.database.models import Incident


def incident_rows(env):
    with env.manager.session_factory() as session:
        return [
            {
                column.name: getattr(row, column.name)
                for column in Incident.__table__.columns
            }
            for row in session.scalars(
                select(Incident).order_by(Incident.id)
            ).all()
        ]


def assert_association_rejected(env, response, cause):
    database = Path("data/rdrs.db")
    before = sha256(database.read_bytes()).hexdigest()

    with pytest.raises(EventAlertBindingError) as captured:
        associate(env, response)

    assert str(captured.value) == (
        "Committed incident verification failed"
    )
    assert str(captured.value.__cause__) == cause

    assert sha256(database.read_bytes()).hexdigest() == before


@pytest.mark.parametrize("existing", [False, True])
def test_real_transaction_rollback(
    committed_environment,
    existing,
):
    env = committed_environment

    if existing:
        first = env.manager.process(deepcopy(env.warning))
        assert first["action"] == "created"

    before = incident_rows(env)
    observed = []

    def reject_commit(session):
        observed.append(True)
        raise RuntimeError("Controlled precommit failure")

    event.listen(
        env.manager.session_factory,
        "before_commit",
        reject_commit,
    )

    try:
        with pytest.raises(
            RuntimeError,
            match="Controlled precommit failure",
        ):
            env.manager.process(deepcopy(env.critical))
    finally:
        event.remove(
            env.manager.session_factory,
            "before_commit",
            reject_commit,
        )

    assert observed == [True]
    assert incident_rows(env) == before

    response = {
        "action": "updated" if existing else "created",
        "incident_id": before[0]["id"] if existing else 1,
        "severity": "critical",
        "threat_score": 70,
        "event_count": 2 if existing else 1,
        "simulation_mode": True,
    }

    assert_association_rejected(
        env,
        response,
        "Committed timestamp mismatch"
        if existing else "Committed incident not found",
    )

    recovered = env.manager.process(deepcopy(env.critical))

    assert recovered["action"] == response["action"]
    assert recovered["event_count"] == response["event_count"]

    verified = associate(env, recovered)
    assert verified["current_score"] == 70


@pytest.mark.parametrize(
    "payload",
    ["{", "null", "{}", "[]", "[null]", "[{}]"],
)
def test_invalid_persisted_evidence_json(
    committed_environment,
    payload,
):
    env = committed_environment
    response = commit_pair(env)

    with env.manager.session_factory() as session:
        row = session.get(Incident, response["incident_id"])
        row.evidence_json = payload
        session.commit()

    assert_association_rejected(
        env,
        response,
        "Invalid committed evidence",
    )


def test_noncanonical_persisted_evidence(
    committed_environment,
):
    env = committed_environment
    response = commit_pair(env)

    with env.manager.session_factory() as session:
        row = session.get(Incident, response["incident_id"])
        row.evidence_json += " "
        session.commit()

    assert_association_rejected(
        env,
        response,
        "Noncanonical committed evidence",
    )


def test_changed_historical_persisted_evidence(
    committed_environment,
):
    import json

    env = committed_environment
    response = commit_pair(env)

    with env.manager.session_factory() as session:
        row = session.get(Incident, response["incident_id"])
        records = json.loads(row.evidence_json)

        historical = next(
            record for record in records
            if record["alert"]["type"] == "rapid_modifications"
        )

        historical["alert"]["total_events"] = 21
        historical["alert"]["modifications"] = 21

        row.evidence_json = env.manager._json(records)
        session.commit()

    assert_association_rejected(
        env,
        response,
        "Incoming evidence not committed",
    )


@pytest.mark.parametrize(
    "field,value,cause",
    [
        ("status", "closed", "Committed incident is not open"),
        ("simulation_mode", False, "Committed incident not found"),
        ("event_count", 3, "Committed event count mismatch"),
        ("threat_score", 80, "Committed peak score mismatch"),
        ("severity", "warning", "Committed severity mismatch"),
        ("last_seen", None, "Committed timestamp mismatch"),
    ],
)
def test_persisted_incident_identity_tampering(
    committed_environment,
    field,
    value,
    cause,
):
    env = committed_environment
    response = commit_pair(env)

    with env.manager.session_factory() as session:
        row = session.get(Incident, response["incident_id"])
        setattr(row, field, value)
        session.commit()

    assert_association_rejected(env, response, cause)


# Defensive validation of coordinator output after real SQLite commit.


@pytest.mark.parametrize(
    "fault,expected",
    [
        ("invalid_type", "Invalid committed incident snapshot"),
        ("missing_field", "Invalid committed incident snapshot"),
        ("extra_field", "Invalid committed incident snapshot"),
        ("simulation_flag", "Committed incident identity mismatch"),
        ("scope", "Committed incident identity mismatch"),
        ("scope_key", "Committed incident identity mismatch"),
        ("timestamp", "Committed incident identity mismatch"),
        ("severity", "Committed incident identity mismatch"),
        ("incident_id", "Committed incident identity mismatch"),
        ("incident_id_type", "Committed incident identity mismatch"),
        ("event_count", "Committed incident identity mismatch"),
        ("event_count_type", "Committed incident identity mismatch"),
        ("peak_score", "Committed incident identity mismatch"),
        ("peak_score_type", "Committed incident identity mismatch"),
        ("current_score", "Committed incident identity mismatch"),
        ("current_score_type", "Committed incident identity mismatch"),
        ("evidence_none", "Invalid committed evidence container"),
        ("evidence_tuple", "Invalid committed evidence container"),
        ("historical_evidence", "Committed evidence snapshot mismatch"),
        ("database_drift", "Association configuration changed"),
        ("root_drift", "Association configuration changed"),
        ("config_identity_drift", "Association configuration changed"),
    ],
)
def test_defensive_committed_snapshot_rejection(
    committed_environment,
    monkeypatch,
    fault,
    expected,
):
    env = committed_environment
    response = commit_pair(env)

    database = Path("data/rdrs.db")
    before_hash = sha256(database.read_bytes()).hexdigest()
    before_rows = incident_rows(env)

    real_verify = env.coordinator._verify_committed_incident

    original_snapshot = real_verify(
        deepcopy(env.critical),
        deepcopy(response),
    )

    assert original_snapshot["current_score"] == 70
    assert original_snapshot["event_count"] == 2

    calls = []

    def injected(correlation, incident_response):
        committed = real_verify(correlation, incident_response)

        assert committed == original_snapshot
        calls.append(fault)

        if fault == "invalid_type":
            return None

        if fault == "missing_field":
            committed.pop("scope")

        elif fault == "extra_field":
            committed["unexpected"] = True

        elif fault == "simulation_flag":
            committed["simulation_mode"] = False

        elif fault == "scope":
            committed["scope"] = "process"

        elif fault == "scope_key":
            committed["scope_key"] = "invalid"

        elif fault == "timestamp":
            committed["last_seen"] = "invalid"

        elif fault == "severity":
            committed["severity"] = "warning"

        elif fault == "incident_id":
            committed["incident_id"] += 1

        elif fault == "incident_id_type":
            committed["incident_id"] = True

        elif fault == "event_count":
            committed["event_count"] += 1

        elif fault == "event_count_type":
            committed["event_count"] = 2.0

        elif fault == "peak_score":
            committed["peak_score"] = 80

        elif fault == "peak_score_type":
            committed["peak_score"] = 70.0

        elif fault == "current_score":
            committed["current_score"] = 80

        elif fault == "current_score_type":
            committed["current_score"] = 70.0

        elif fault == "evidence_none":
            committed["evidence"] = None

        elif fault == "evidence_tuple":
            committed["evidence"] = tuple(committed["evidence"])

        elif fault == "historical_evidence":
            historical = next(
                record for record in committed["evidence"]
                if record["alert"]["type"] == "rapid_modifications"
            )

            historical["alert"]["total_events"] = 21
            historical["alert"]["modifications"] = 21

        elif fault == "database_drift":
            monkeypatch.setattr(
                env.config.storage,
                "database",
                "data/alternate.db",
            )

        elif fault == "root_drift":
            monkeypatch.setattr(
                env.coordinator,
                "root",
                Path.cwd() / "alternate",
            )

        elif fault == "config_identity_drift":
            monkeypatch.setattr(
                env.coordinator,
                "config",
                deepcopy(env.config),
            )

        else:
            raise AssertionError("Unknown defensive test fault")

        return committed

    with monkeypatch.context() as patch:
        patch.setattr(
            env.coordinator,
            "_verify_committed_incident",
            injected,
        )

        try:
            with pytest.raises(EventAlertBindingError) as captured:
                associate(env, response)

            assert str(captured.value) == expected

        finally:
            env.config.storage.database = "data/rdrs.db"
            env.coordinator.root = Path.cwd().resolve()
            env.coordinator.config = env.config

    assert calls == [fault]
    assert incident_rows(env) == before_rows
    assert sha256(database.read_bytes()).hexdigest() == before_hash

    assert not Path("data/alternate.db").exists()
    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()

    recovered = associate(env, response)

    assert recovered["incident_id"] == response["incident_id"]
    assert recovered["current_score"] == 70
    assert recovered["event_count"] == 2

    assert sha256(database.read_bytes()).hexdigest() == before_hash


def test_defensive_snapshot_evidence_order_independent(
    committed_environment,
    monkeypatch,
):
    env = committed_environment
    response = commit_pair(env)

    expected = associate(env, response)

    real_verify = env.coordinator._verify_committed_incident
    database = Path("data/rdrs.db")
    before_hash = sha256(database.read_bytes()).hexdigest()

    def reordered(correlation, incident_response):
        committed = real_verify(correlation, incident_response)
        assert len(committed["evidence"]) == 2
        committed["evidence"].reverse()
        return committed

    with monkeypatch.context() as patch:
        patch.setattr(
            env.coordinator,
            "_verify_committed_incident",
            reordered,
        )

        result = associate(env, response)

    assert result == expected
    assert result is not expected
    assert sha256(database.read_bytes()).hexdigest() == before_hash


# Transaction-bound event binding security regression.

from sqlalchemy import text


def binding_database_digest():
    return sha256(
        Path("data/rdrs.db").read_bytes()
    ).hexdigest()


def associate_in_session(env, response, session):
    return env.validator._validate_committed_incident_in_session(
        env.binding,
        deepcopy(env.critical),
        deepcopy(response),
        coordinator=env.coordinator,
        session=session,
    )


@pytest.mark.parametrize("begin", ["BEGIN", "BEGIN IMMEDIATE"])
def test_binding_session_valid_transaction(
    committed_environment,
    monkeypatch,
    begin,
):
    env = committed_environment
    response = commit_pair(env)
    expected = associate(env, response)
    before = binding_database_digest()

    def reject_independent_verification(*args, **kwargs):
        raise AssertionError(
            "Independent verification must not be used"
        )

    monkeypatch.setattr(
        env.coordinator,
        "_verify_committed_incident",
        reject_independent_verification,
    )

    with env.manager.session_factory() as session:
        session.execute(text(begin))

        transaction = session.get_transaction()
        connection = session.connection()
        raw = connection.connection.driver_connection

        commits = []

        def observe_commit(session):
            commits.append(True)

        event.listen(session, "before_commit", observe_commit)

        try:
            result = associate_in_session(
                env, response, session
            )

            assert result == expected
            assert result is not expected
            assert result["binding"] is not env.binding
            assert session.get_transaction() is transaction
            assert session.connection() is connection
            assert raw.in_transaction is True
            assert commits == []

        finally:
            event.remove(
                session, "before_commit", observe_commit
            )

        session.rollback()

    assert binding_database_digest() == before


def test_binding_session_none_rejected(committed_environment):
    env = committed_environment
    response = commit_pair(env)
    before = binding_database_digest()

    with pytest.raises(
        EventAlertBindingError,
        match="Database session required",
    ):
        associate_in_session(env, response, None)

    assert binding_database_digest() == before


def test_binding_session_missing_transaction(
    committed_environment,
):
    env = committed_environment
    response = commit_pair(env)
    before = binding_database_digest()

    with env.manager.session_factory() as session:
        with pytest.raises(
            EventAlertBindingError,
            match="Committed incident verification failed",
        ) as captured:
            associate_in_session(env, response, session)

        assert str(captured.value.__cause__) == (
            "Active SQLite transaction required"
        )

    assert binding_database_digest() == before


def test_binding_session_nested_transaction(
    committed_environment,
):
    env = committed_environment
    response = commit_pair(env)
    before = binding_database_digest()

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with session.begin_nested():
            with pytest.raises(
                EventAlertBindingError,
                match="Committed incident verification failed",
            ) as captured:
                associate_in_session(env, response, session)

            assert str(captured.value.__cause__) == (
                "Active non-nested transaction required"
            )

        session.rollback()

    assert binding_database_digest() == before


def test_binding_session_alternate_database(
    committed_environment,
):
    from sqlalchemy.orm import Session

    env = committed_environment
    response = commit_pair(env)
    before = binding_database_digest()

    alternate = Path("data/alternate.db")
    engine = initialize_database(str(alternate.resolve()))

    try:
        alternate_before = sha256(
            alternate.read_bytes()
        ).hexdigest()

        with Session(engine) as session:
            session.execute(text("BEGIN IMMEDIATE"))

            with pytest.raises(
                EventAlertBindingError,
                match="Committed incident verification failed",
            ) as captured:
                associate_in_session(env, response, session)

            assert str(captured.value.__cause__) == (
                "Database session identity verification failed"
            )

            session.rollback()

        assert sha256(
            alternate.read_bytes()
        ).hexdigest() == alternate_before

    finally:
        engine.dispose()

    assert binding_database_digest() == before


@pytest.mark.parametrize(
    "state",
    ["pending", "dirty", "deleted", "cached"],
)
def test_binding_session_unclean_state(
    committed_environment,
    state,
):
    env = committed_environment
    response = commit_pair(env)
    before = binding_database_digest()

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
            row = session.get(
                Incident, response["incident_id"]
            )
            assert row is not None

            if state == "dirty":
                row.status = "closed"
                assert session.dirty

            elif state == "deleted":
                session.delete(row)
                assert session.deleted

            else:
                assert session.identity_map

        with pytest.raises(
            EventAlertBindingError,
            match="Committed incident verification failed",
        ) as captured:
            associate_in_session(env, response, session)

        assert str(captured.value.__cause__) == (
            "Clean verification session required"
        )

        session.rollback()

    assert binding_database_digest() == before


def test_binding_session_tampered_persisted_evidence(
    committed_environment,
):
    env = committed_environment
    response = commit_pair(env)

    with env.manager.session_factory() as session:
        row = session.get(
            Incident, response["incident_id"]
        )
        row.evidence_json += " "
        session.commit()

    before = binding_database_digest()

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            EventAlertBindingError,
            match="Committed incident verification failed",
        ) as captured:
            associate_in_session(env, response, session)

        assert str(captured.value.__cause__) == (
            "Noncanonical committed evidence"
        )

        session.rollback()

    assert binding_database_digest() == before


def test_authorization_construction_smoke(committed_environment):
    from datetime import timezone
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )
    from app.core.response_authorization import (
        ResponseAuthorization,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
        deserialize_authorization,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    before = binding_database_digest()
    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        transaction = session.get_transaction()
        connection = session.connection()

        authorization = repository._build_authorization(
            session,
            env.binding,
            env.critical,
            response,
        )

        assert type(authorization) is ResponseAuthorization

        assert authorization.authorization_id.version == 4

        assert authorization.event_id == (
            env.binding.observation.event_id
        )

        assert authorization.binding_id == (
            env.binding.binding_id
        )

        assert authorization.incident_id == (
            response["incident_id"]
        )

        assert authorization.incident_event_count == 2

        assert authorization.status == "claimed"
        assert authorization.simulation_mode is True

        assert authorization.source_relative_path == (
            env.binding.observation.observed_relative_path
        )

        assert authorization.source_signature == (
            env.binding.observation.source_signature
        )

        assert authorization.observed_at == (
            env.binding.observation.observed_at
        )

        assert authorization.correlated_at == (
            env.binding.correlated_at
        )

        assert authorization.claimed_at.tzinfo is timezone.utc

        assert timedelta(0) <= (
            authorization.claimed_at
            - authorization.correlated_at
        ) <= timedelta(seconds=5)

        for digest in (
            authorization.event_fingerprint,
            authorization.correlation_sha256,
        ):
            assert len(digest) == 64
            assert all(
                character in "0123456789abcdef"
                for character in digest
            )

        serialized = serialize_authorization(authorization)

        assert deserialize_authorization(
            serialized
        ) == authorization

        assert session.get_transaction() is transaction
        assert session.connection() is connection

        assert (
            connection.connection.driver_connection.in_transaction
            is True
        )

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 0

        assert not session.new
        assert not session.dirty
        assert not session.deleted

        session.rollback()

    assert binding_database_digest() == before
    assert env.critical == correlation_before
    assert response == response_before
    assert not list(Path("data/quarantine").iterdir())


@pytest.mark.parametrize(
    "mutation,message",
    [
        ("duplicate", "Invalid or duplicate evidence type"),
        ("missing", "Current bound alert missing from evidence"),
        ("timestamp", "Current evidence timestamp mismatch"),
        ("alert", "Current evidence identity mismatch"),
    ],
)
def test_authorization_rejects_invalid_evidence(
    committed_environment,
    mutation,
    message,
):
    from datetime import datetime
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )

    env = committed_environment
    response = commit_pair(env)
    repository = AuthorizationRepository(
        env.config, env.coordinator
    )

    correlation = deepcopy(env.critical)

    current = next(
        record for record in correlation["evidence"]
        if record["alert"]["type"] == env.binding.alert_type
    )

    if mutation == "duplicate":
        correlation["evidence"].append(deepcopy(current))

    elif mutation == "missing":
        correlation["evidence"].remove(current)

    elif mutation == "timestamp":
        current["timestamp"] = (
            datetime.fromisoformat(current["timestamp"])
            - timedelta(microseconds=1)
        ).isoformat()

    elif mutation == "alert":
        current["alert"]["total_events"] += 1

    correlation["evidence_count"] = len(
        correlation["evidence"]
    )

    before = binding_database_digest()

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            EventAlertBindingError,
            match=message,
        ):
            repository._build_authorization(
                session,
                env.binding,
                correlation,
                response,
            )

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 0

        session.rollback()

    assert binding_database_digest() == before


def test_authorization_deterministic_digests(
    committed_environment,
):
    import json
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )

    env = committed_environment
    response = commit_pair(env)
    repository = AuthorizationRepository(
        env.config, env.coordinator
    )

    def canonical(value):
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )

    correlation = deepcopy(env.critical)

    current = next(
        record for record in correlation["evidence"]
        if record["alert"]["type"] == env.binding.alert_type
    )

    payload = {
        "domain": "rdrs.response.event.v1",
        "incident_id": response["incident_id"],
        "scope": "filesystem",
        "scope_key": canonical(correlation["scope_id"]),
        "timestamp": current["timestamp"],
        "alert": current["alert"],
        "simulation_mode": True,
    }

    expected_fingerprint = sha256(
        canonical(payload).encode("ascii")
    ).hexdigest()

    correlation["evidence"] = sorted(
        correlation["evidence"],
        key=lambda record: record["alert"]["type"],
    )

    expected_digest = sha256(
        canonical(correlation).encode("ascii")
    ).hexdigest()

    reversed_correlation = deepcopy(correlation)
    reversed_correlation["evidence"].reverse()

    before = binding_database_digest()

    authorizations = []

    for candidate in (
        correlation,
        reversed_correlation,
    ):
        with env.manager.session_factory() as session:
            session.execute(text("BEGIN IMMEDIATE"))

            authorization = repository._build_authorization(
                session,
                env.binding,
                candidate,
                response,
            )

            assert authorization.event_fingerprint == (
                expected_fingerprint
            )

            assert authorization.correlation_sha256 == (
                expected_digest
            )

            assert session.execute(text(
                "SELECT count(*) FROM response_authorizations"
            )).scalar_one() == 0

            authorizations.append(authorization)
            session.rollback()

    first, second = authorizations

    assert first.authorization_id != second.authorization_id
    assert first.event_id == second.event_id
    assert first.binding_id == second.binding_id
    assert first.event_fingerprint == second.event_fingerprint
    assert first.correlation_sha256 == second.correlation_sha256

    assert binding_database_digest() == before


def test_atomic_authorization_insertion_smoke(
    committed_environment,
):
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
        deserialize_authorization,
    )
    from app.core.response_authorization import (
        ResponseAuthorization,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    def read_incidents():
        with env.manager.session_factory() as session:
            return [
                dict(row)
                for row in session.execute(text(
                    "SELECT * FROM incidents ORDER BY id"
                )).mappings()
            ]

    incidents_before = read_incidents()
    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 0

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    assert type(authorization) is ResponseAuthorization
    assert authorization.status == "claimed"
    assert authorization.simulation_mode is True

    assert authorization.event_id == (
        env.binding.observation.event_id
    )

    assert authorization.binding_id == (
        env.binding.binding_id
    )

    assert authorization.incident_id == (
        response["incident_id"]
    )

    assert authorization.incident_event_count == 2

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == 1

        persisted = dict(rows[0])

        assert persisted["simulation_mode"] == 1

        # SQLite raw queries return integer booleans.
        persisted["simulation_mode"] = bool(
            persisted["simulation_mode"]
        )

        assert persisted == serialize_authorization(
            authorization
        )

        assert deserialize_authorization(
            persisted
        ) == authorization

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert read_incidents() == incidents_before

    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize(
    "replay_kind",
    [
        "same_binding",
        "new_binding_id",
        "new_event_and_binding_ids",
    ],
)
def test_atomic_authorization_rejects_replay(
    committed_environment,
    replay_kind,
):
    from dataclasses import replace
    from uuid import uuid4
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    first = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    replay = env.binding

    if replay_kind == "new_binding_id":
        replay = replace(
            replay,
            binding_id=uuid4(),
        )

    elif replay_kind == "new_event_and_binding_ids":
        observation = replace(
            replay.observation,
            event_id=uuid4(),
        )

        replay = replace(
            replay,
            binding_id=uuid4(),
            observation=observation,
        )

    def read_claims():
        with env.manager.session_factory() as session:
            return [
                dict(row)
                for row in session.execute(text(
                    "SELECT * FROM response_authorizations "
                    "ORDER BY authorization_id"
                )).mappings()
            ]

    claims_before = read_claims()
    database_before = binding_database_digest()

    assert len(claims_before) == 1

    # Reconstruct the repository to verify that rejection
    # does not depend on repository-local memory.
    restarted_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Authorization storage constraint rejected claim",
    ) as rejected:
        restarted_repository._claim_authorization(
            replay,
            env.critical,
            response,
        )

    assert isinstance(
        rejected.value.__cause__,
        IntegrityError,
    )

    assert read_claims() == claims_before
    assert binding_database_digest() == database_before

    assert claims_before[0]["authorization_id"] == (
        str(first.authorization_id)
    )

    assert claims_before[0]["status"] == "claimed"

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize(
    "regenerate_ids",
    [False, True],
)
def test_atomic_authorization_concurrent_claims(
    committed_environment,
    regenerate_ids,
):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from dataclasses import replace
    from uuid import uuid4
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
    )

    env = committed_environment
    response = commit_pair(env)

    first_binding = env.binding
    second_binding = env.binding

    if regenerate_ids:
        second_binding = replace(
            env.binding,
            binding_id=uuid4(),
            observation=replace(
                env.binding.observation,
                event_id=uuid4(),
            ),
        )

    repositories = [
        AuthorizationRepository(
            env.config,
            env.coordinator,
        )
        for _ in range(2)
    ]

    barrier = Barrier(2, timeout=3)

    def read_incidents():
        with env.manager.session_factory() as session:
            return [
                dict(row)
                for row in session.execute(text(
                    "SELECT * FROM incidents ORDER BY id"
                )).mappings()
            ]

    incidents_before = read_incidents()

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    def worker(repository, binding):
        correlation = deepcopy(env.critical)
        incident_response = deepcopy(response)

        barrier.wait()

        try:
            authorization = repository._claim_authorization(
                binding,
                correlation,
                incident_response,
            )

            return ("accepted", authorization)

        except AuthorizationRepositoryError as error:
            return ("rejected", error)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [
            executor.submit(
                worker,
                repository,
                binding,
            )
            for repository, binding in zip(
                repositories,
                [first_binding, second_binding],
            )
        ]

        results = [
            future.result(timeout=15)
            for future in futures
        ]

    accepted = [
        value for status, value in results
        if status == "accepted"
    ]

    rejected = [
        value for status, value in results
        if status == "rejected"
    ]

    assert len(accepted) == 1
    assert len(rejected) == 1

    assert str(rejected[0]) == (
        "Authorization storage constraint rejected claim"
    )

    assert isinstance(
        rejected[0].__cause__,
        IntegrityError,
    )

    winner = accepted[0]

    assert winner.status == "claimed"
    assert winner.simulation_mode is True

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == 1

        persisted = dict(rows[0])

        assert persisted["simulation_mode"] == 1
        persisted["simulation_mode"] = True

        assert persisted == serialize_authorization(
            winner
        )

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert read_incidents() == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize(
    "failure_kind",
    [
        "schema",
        "freshness",
        "database",
        "unexpected",
        "interrupt",
    ],
)
def test_atomic_authorization_post_flush_rollback(
    committed_environment,
    monkeypatch,
    failure_kind,
):
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    original_schema = repository._validate_storage_schema
    original_freshness = repository._fresh_claim_timestamp

    state = {
        "schema_calls": 0,
        "freshness_calls": 0,
        "flushed_record_verified": False,
    }

    database_error = OperationalError(
        "Injected database operation",
        {},
        RuntimeError("Controlled database failure"),
    )

    def checked_schema(session):
        state["schema_calls"] += 1

        original_schema(session)

        if state["schema_calls"] != 2:
            return

        count = session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one()

        assert count == 1

        assert (
            session.connection()
            .connection.driver_connection.in_transaction
            is True
        )

        state["flushed_record_verified"] = True

        if failure_kind == "schema":
            raise AuthorizationRepositoryError(
                "Injected schema validation failure"
            )

        if failure_kind == "database":
            raise database_error

        if failure_kind == "unexpected":
            raise RuntimeError(
                "Injected unexpected failure"
            )

        if failure_kind == "interrupt":
            raise KeyboardInterrupt(
                "Injected transaction interruption"
            )

    def checked_freshness(correlated_at):
        state["freshness_calls"] += 1

        if (
            failure_kind == "freshness"
            and state["freshness_calls"] == 2
        ):
            assert state["flushed_record_verified"]

            repository._validate_claim_freshness(
                correlated_at,
                correlated_at + timedelta(seconds=6),
            )

        return original_freshness(correlated_at)

    monkeypatch.setattr(
        repository,
        "_validate_storage_schema",
        checked_schema,
    )

    monkeypatch.setattr(
        repository,
        "_fresh_claim_timestamp",
        checked_freshness,
    )

    expected = {
        "schema": (
            AuthorizationRepositoryError,
            "Injected schema validation failure",
        ),
        "freshness": (
            AuthorizationRepositoryError,
            "Authorization claim expired",
        ),
        "database": (
            AuthorizationRepositoryError,
            "Authorization transaction failed",
        ),
        "unexpected": (
            RuntimeError,
            "Injected unexpected failure",
        ),
        "interrupt": (
            KeyboardInterrupt,
            "Injected transaction interruption",
        ),
    }

    error_type, message = expected[failure_kind]

    with pytest.raises(
        error_type,
        match=message,
    ) as rejected:
        repository._claim_authorization(
            env.binding,
            env.critical,
            response,
        )

    assert state["flushed_record_verified"]
    assert state["schema_calls"] == 2

    if failure_kind == "freshness":
        assert state["freshness_calls"] == 2

    if failure_kind == "database":
        assert rejected.value.__cause__ is database_error

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 0

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before

    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize(
    "commit_completed",
    [False, True],
)
def test_atomic_authorization_commit_failure_boundary(
    committed_environment,
    monkeypatch,
    commit_completed,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from sqlalchemy.exc import OperationalError
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )
    from app.core.authorization_serialization import (
        deserialize_authorization,
        serialize_authorization,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    original_commit = Session.commit

    state = {
        "commit_calls": 0,
        "commit_completed": False,
    }

    injected_error = OperationalError(
        "Injected commit boundary failure",
        {},
        RuntimeError("Controlled commit failure"),
    )

    def failing_commit(session):
        state["commit_calls"] += 1

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert (
            session.connection()
            .connection.driver_connection.in_transaction
            is True
        )

        if commit_completed:
            original_commit(session)
            state["commit_completed"] = True

        raise injected_error

    with monkeypatch.context() as patch:
        patch.setattr(
            Session,
            "commit",
            failing_commit,
        )

        with pytest.raises(
            AuthorizationCommitUncertainError,
            match="Authorization commit outcome uncertain",
        ) as rejected:
            repository._claim_authorization(
                env.binding,
                env.critical,
                response,
            )

    assert rejected.value.__cause__ is injected_error

    uncertainty = rejected.value

    assert type(uncertainty) is (
        AuthorizationCommitUncertainError
    )

    assert isinstance(
        uncertainty,
        AuthorizationRepositoryError,
    )

    attempted = deserialize_authorization(
        uncertainty.attempted_values
    )

    assert attempted.status == "claimed"
    assert attempted.simulation_mode is True

    assert attempted.event_id == (
        env.binding.observation.event_id
    )

    assert attempted.binding_id == env.binding.binding_id

    assert attempted.incident_id == response["incident_id"]

    assert uncertainty.authorization_id == str(
        attempted.authorization_id
    )

    assert serialize_authorization(attempted) == (
        uncertainty.attempted_values
    )

    reconciliation_before = binding_database_digest()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    expected_outcome = (
        "matching" if commit_completed else "absent"
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == expected_outcome

    assert binding_database_digest() == reconciliation_before


    assert state["commit_calls"] == 1

    assert state["commit_completed"] is commit_completed

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == int(commit_completed)

        if commit_completed:
            assert rows[0]["status"] == "claimed"

            assert rows[0]["event_id"] == str(
                env.binding.observation.event_id
            )

            assert rows[0]["binding_id"] == str(
                env.binding.binding_id
            )

            assert rows[0]["incident_id"] == (
                response["incident_id"]
            )

            assert rows[0]["simulation_mode"] == 1

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    if not commit_completed:
        assert binding_database_digest() == database_before

    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


def test_recovery_exception_canonical_snapshot(
    committed_environment,
):
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
        deserialize_authorization,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        authorization = repository._build_authorization(
            session,
            env.binding,
            env.critical,
            response,
        )

        session.rollback()

    error = AuthorizationCommitUncertainError(
        authorization
    )

    expected = serialize_authorization(authorization)

    assert isinstance(
        error,
        AuthorizationRepositoryError,
    )

    assert str(error) == (
        "Authorization commit outcome uncertain"
    )

    assert error.authorization_id == str(
        authorization.authorization_id
    )

    assert error.attempted_values == expected

    assert deserialize_authorization(
        error.attempted_values
    ) == authorization

    detached = error.attempted_values

    detached["status"] = "completed"
    detached["simulation_mode"] = False
    detached["authorization_id"] = "invalid"
    detached.clear()

    assert error.attempted_values == expected

    assert error.authorization_id == str(
        authorization.authorization_id
    )

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 0

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


@pytest.mark.parametrize(
    "invalid_record",
    [None, {}, "invalid", 1, True, []],
)
def test_recovery_exception_rejects_invalid_record(
    invalid_record,
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid uncertain authorization record",
    ):
        AuthorizationCommitUncertainError(
            invalid_record
        )


@pytest.mark.parametrize(
    "status",
    [
        "executing",
        "completed",
        "failed",
        "recovery_required",
    ],
)
def test_recovery_exception_rejects_nonclaimed_state(
    committed_environment,
    status,
):
    from dataclasses import replace
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        authorization = repository._build_authorization(
            session,
            env.binding,
            env.critical,
            response,
        )

        session.rollback()

    invalid = replace(
        authorization,
        status=status,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid uncertain claim state",
    ):
        AuthorizationCommitUncertainError(invalid)

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


def test_recovery_exception_preserves_rollback_context():
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
        AuthorizationRollbackError,
    )

    operation_error = RuntimeError(
        "Original operation failed"
    )

    rollback_error = OSError(
        "Rollback failed"
    )

    error = AuthorizationRollbackError(
        operation_error,
        rollback_error,
    )

    assert isinstance(
        error,
        AuthorizationRepositoryError,
    )

    assert str(error) == (
        "Authorization rollback failed"
    )

    assert error.operation_error is operation_error
    assert error.rollback_error is rollback_error


@pytest.mark.parametrize(
    "operation_error,rollback_error",
    [
        (None, RuntimeError("rollback")),
        (RuntimeError("operation"), None),
        ("operation", RuntimeError("rollback")),
        (RuntimeError("operation"), "rollback"),
        (None, None),
    ],
)
def test_recovery_exception_rejects_invalid_rollback_context(
    operation_error,
    rollback_error,
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
        AuthorizationRollbackError,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid rollback failure context",
    ):
        AuthorizationRollbackError(
            operation_error,
            rollback_error,
        )


def test_recovery_exception_preserves_interrupt_context():
    from app.core.authorization_repository import (
        AuthorizationRollbackError,
    )

    operation_error = KeyboardInterrupt(
        "Operation interrupted"
    )

    rollback_error = SystemExit(
        "Cleanup interrupted"
    )

    error = AuthorizationRollbackError(
        operation_error,
        rollback_error,
    )

    assert error.operation_error is operation_error
    assert error.rollback_error is rollback_error


@pytest.mark.parametrize(
    "persisted",
    [False, True],
)
def test_claim_reconciliation_outcome(
    committed_environment,
    persisted,
):
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    if persisted:
        authorization = repository._claim_authorization(
            env.binding,
            env.critical,
            response,
        )
    else:
        with env.manager.session_factory() as session:
            session.execute(text("BEGIN IMMEDIATE"))

            authorization = repository._build_authorization(
                session,
                env.binding,
                env.critical,
                response,
            )

            session.rollback()

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)
    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    expected = "matching" if persisted else "absent"

    for _ in range(2):
        result = repository._reconcile_uncertain_claim(
            uncertainty
        )

        assert type(result) is str
        assert result == expected

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == int(persisted)

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before
    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize(
    "invalid",
    [None, {}, "invalid", True],
)
def test_claim_reconciliation_invalid_input(
    committed_environment,
    invalid,
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
    )

    env = committed_environment

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Valid commit uncertainty required",
    ):
        repository._reconcile_uncertain_claim(invalid)

    assert binding_database_digest() == database_before


@pytest.mark.parametrize(
    "field",
    [
        "authorization_id",
        "event_id",
        "binding_id",
        "event_fingerprint",
        "correlation_sha256",
    ],
)
def test_claim_reconciliation_conflicting_snapshot(
    committed_environment,
    field,
):
    from dataclasses import replace
    from uuid import uuid4
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    if field.endswith("_id"):
        replacement = uuid4()
    else:
        replacement = (
            "0" * 64
            if getattr(authorization, field) != "0" * 64
            else "1" * 64
        )

    conflicting = replace(
        authorization,
        **{field: replacement},
    )

    uncertainty = AuthorizationCommitUncertainError(
        conflicting
    )

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Persisted authorization mismatch",
    ):
        repository._reconcile_uncertain_claim(
            uncertainty
        )

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


@pytest.mark.parametrize(
    "field,value,message",
    [
        (
            "status",
            "completed",
            "Persisted authorization mismatch",
        ),
        (
            "source_signature",
            "invalid",
            "Invalid persisted authorization",
        ),
        (
            "claimed_at",
            "invalid",
            "Invalid persisted authorization",
        ),
    ],
)
def test_claim_reconciliation_modified_storage(
    committed_environment,
    field,
    value,
    message,
):
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    assert field in {
        "status",
        "source_signature",
        "claimed_at",
    }

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        session.execute(
            text(
                f"UPDATE response_authorizations "
                f"SET {field} = :value "
                "WHERE authorization_id = :identifier"
            ),
            {
                "value": value,
                "identifier": str(
                    authorization.authorization_id
                ),
            },
        )

        session.commit()

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match=message,
    ):
        repository._reconcile_uncertain_claim(
            uncertainty
        )

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


def test_claim_reconciliation_database_failure(
    committed_environment,
    monkeypatch,
):
    from sqlalchemy.orm import Session
    from sqlalchemy.exc import OperationalError
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()

    injected_error = OperationalError(
        "Controlled reconciliation failure",
        {},
        RuntimeError("Database unavailable"),
    )

    original_execute = Session.execute

    def failing_execute(session, statement, *args, **kwargs):
        if (
            "FROM main.response_authorizations"
            in str(statement)
        ):
            raise injected_error

        return original_execute(
            session,
            statement,
            *args,
            **kwargs,
        )

    with monkeypatch.context() as patch:
        patch.setattr(
            Session,
            "execute",
            failing_execute,
        )

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Authorization reconciliation unavailable",
        ) as rejected:
            repository._reconcile_uncertain_claim(
                uncertainty
            )

    assert rejected.value.__cause__ is injected_error

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


@pytest.mark.parametrize(
    "field,value,message",
    [
        (
            "authorization_id",
            "invalid",
            "Invalid reconciliation snapshot",
        ),
        (
            "source_signature",
            "invalid",
            "Invalid reconciliation snapshot",
        ),
        (
            "status",
            "completed",
            "Invalid reconciliation claim state",
        ),
        (
            "simulation_mode",
            False,
            "Invalid reconciliation snapshot",
        ),
    ],
)
def test_claim_reconciliation_tampered_snapshot(
    committed_environment,
    field,
    value,
    message,
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    values = uncertainty.attempted_values
    values[field] = value

    uncertainty._attempted_values = tuple(
        sorted(values.items())
    )

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match=message,
    ):
        repository._reconcile_uncertain_claim(
            uncertainty
        )

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


def test_claim_reconciliation_multiple_conflicts(
    committed_environment,
):
    from dataclasses import replace
    from uuid import uuid4
    from sqlalchemy import text
    from app.database.models import (
        ResponseAuthorizationRecord,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
    )
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    first = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    second = replace(
        first,
        authorization_id=uuid4(),
        event_id=uuid4(),
        binding_id=uuid4(),
        event_fingerprint=(
            "0" * 64
            if first.event_fingerprint != "0" * 64
            else "1" * 64
        ),
    )

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        session.add(
            ResponseAuthorizationRecord(
                **serialize_authorization(second)
            )
        )

        session.commit()

    conflicting = replace(
        first,
        event_id=second.event_id,
    )

    uncertainty = AuthorizationCommitUncertainError(
        conflicting
    )

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Conflicting reconciliation records",
    ):
        repository._reconcile_uncertain_claim(
            uncertainty
        )

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 2

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


def test_claim_reconciliation_unclean_session(
    committed_environment,
    monkeypatch,
):
    from app.database.models import (
        ResponseAuthorizationRecord,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
    )
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()

    original_validate = (
        repository._validate_storage_schema
    )

    def inject_pending_record(session):
        original_validate(session)

        session.add(
            ResponseAuthorizationRecord(
                **serialize_authorization(authorization)
            )
        )

        assert session.new

    with monkeypatch.context() as patch:
        patch.setattr(
            repository,
            "_validate_storage_schema",
            inject_pending_record,
        )

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Clean reconciliation session required",
        ):
            repository._reconcile_uncertain_claim(
                uncertainty
            )

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())


@pytest.mark.parametrize(
    "invalid_value",
    [0, 2, "invalid"],
)
def test_claim_reconciliation_invalid_simulation_storage(
    committed_environment,
    invalid_value,
):
    from sqlalchemy import text
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    assert not Path.cwd().resolve().is_relative_to(
        Path("/home/kali/rdrs")
    )

    with env.manager.session_factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        try:
            session.execute(text(
                "PRAGMA ignore_check_constraints = ON"
            ))

            session.execute(
                text(
                    "UPDATE response_authorizations "
                    "SET simulation_mode = :value "
                    "WHERE authorization_id = :identifier"
                ),
                {
                    "value": invalid_value,
                    "identifier": str(
                        authorization.authorization_id
                    ),
                },
            )

            session.execute(text(
                "PRAGMA ignore_check_constraints = OFF"
            ))

            session.commit()

        finally:
            session.rollback()

            session.execute(text(
                "PRAGMA ignore_check_constraints = OFF"
            ))

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid stored simulation state",
    ):
        repository._reconcile_uncertain_claim(
            uncertainty
        )

    assert binding_database_digest() == database_before
    assert not list(Path("data/quarantine").iterdir())



@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
)
@pytest.mark.parametrize(
    "commit_completed",
    [False, True],
)
def test_atomic_authorization_commit_interruption(
    committed_environment,
    monkeypatch,
    interrupt_type,
    commit_completed,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
    )
    from app.core.authorization_serialization import (
        deserialize_authorization,
        serialize_authorization,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    original_commit = Session.commit

    interruption = interrupt_type(
        "Controlled commit interruption"
    )

    state = {
        "commit_calls": 0,
        "commit_completed": False,
    }

    def interrupted_commit(session):
        state["commit_calls"] += 1

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert (
            session.connection()
            .connection.driver_connection.in_transaction
            is True
        )

        if commit_completed:
            original_commit(session)
            state["commit_completed"] = True

        raise interruption

    with monkeypatch.context() as patch:
        patch.setattr(
            Session,
            "commit",
            interrupted_commit,
        )

        with pytest.raises(
            interrupt_type
        ) as rejected:
            repository._claim_authorization(
                env.binding,
                env.critical,
                response,
            )

    assert rejected.value is interruption

    assert state["commit_calls"] == 1

    assert state["commit_completed"] is commit_completed

    uncertainty = rejected.value.authorization_uncertainty

    assert type(uncertainty) is (
        AuthorizationCommitUncertainError
    )

    assert any(
        "Authorization commit outcome uncertain" in note
        for note in rejected.value.__notes__
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in rejected.value.__notes__
    )

    attempted = deserialize_authorization(
        uncertainty.attempted_values
    )

    assert attempted.status == "claimed"
    assert attempted.simulation_mode is True

    assert attempted.event_id == (
        env.binding.observation.event_id
    )

    assert attempted.binding_id == env.binding.binding_id

    assert attempted.incident_id == response["incident_id"]

    assert serialize_authorization(attempted) == (
        uncertainty.attempted_values
    )

    reconciliation_before = binding_database_digest()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    expected_outcome = (
        "matching" if commit_completed else "absent"
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == expected_outcome

    assert binding_database_digest() == reconciliation_before

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == int(commit_completed)

        if commit_completed:
            stored = dict(rows[0])

            assert stored["simulation_mode"] == 1

            stored["simulation_mode"] = True

            assert stored == uncertainty.attempted_values

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    if not commit_completed:
        assert binding_database_digest() == database_before

    assert incident_rows(env) == incidents_before

    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()



@pytest.mark.parametrize(
    "failure_stage,operation_type,rollback_type",
    [
        ("precommit", RuntimeError, OSError),
        ("commit_before", RuntimeError, OSError),
        ("commit_after", RuntimeError, OSError),
        ("precommit", KeyboardInterrupt, OSError),
        ("commit_before", KeyboardInterrupt, OSError),
        ("commit_after", SystemExit, OSError),
        ("precommit", RuntimeError, KeyboardInterrupt),
        ("commit_before", RuntimeError, SystemExit),
        ("commit_after", RuntimeError, KeyboardInterrupt),
    ],
)
def test_atomic_authorization_rollback_failure(
    committed_environment,
    monkeypatch,
    failure_stage,
    operation_type,
    rollback_type,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRollbackError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    operation_error = operation_type(
        "Controlled operation failure"
    )

    rollback_error = rollback_type(
        "Controlled rollback failure"
    )

    original_schema = repository._validate_storage_schema
    original_commit = Session.commit
    original_rollback = Session.rollback

    state = {
        "schema_calls": 0,
        "commit_calls": 0,
        "rollback_calls": 0,
        "session": None,
        "flushed": False,
    }

    def checked_schema(session):
        state["schema_calls"] += 1

        original_schema(session)

        if state["schema_calls"] != 2:
            return

        state["session"] = session

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert (
            session.connection()
            .connection.driver_connection.in_transaction
            is True
        )

        state["flushed"] = True

        if failure_stage == "precommit":
            raise operation_error

    def failing_commit(session):
        state["commit_calls"] += 1

        assert session is state["session"]
        assert state["flushed"]

        if failure_stage == "commit_after":
            original_commit(session)

        raise operation_error

    def failing_rollback(session):
        if session is not state["session"]:
            return original_rollback(session)

        state["rollback_calls"] += 1

        raise rollback_error

    if not isinstance(operation_error, Exception):
        expected_type = operation_type

    elif not isinstance(rollback_error, Exception):
        expected_type = rollback_type

    else:
        expected_type = AuthorizationRollbackError

    with monkeypatch.context() as patch:
        patch.setattr(
            repository,
            "_validate_storage_schema",
            checked_schema,
        )

        patch.setattr(
            Session,
            "commit",
            failing_commit,
        )

        patch.setattr(
            Session,
            "rollback",
            failing_rollback,
        )

        with pytest.raises(expected_type) as rejected:
            repository._claim_authorization(
                env.binding,
                env.critical,
                response,
            )

    assert state["flushed"]
    assert state["schema_calls"] == 2
    assert state["rollback_calls"] == 1

    commit_attempted = failure_stage != "precommit"
    commit_completed = failure_stage == "commit_after"

    assert state["commit_calls"] == int(commit_attempted)

    if expected_type is AuthorizationRollbackError:
        recovery = rejected.value

        assert recovery.__cause__ is rollback_error

    else:
        if not isinstance(operation_error, Exception):
            assert rejected.value is operation_error
        else:
            assert rejected.value is rollback_error

        recovery = (
            rejected.value.authorization_rollback_failure
        )

    assert type(recovery) is AuthorizationRollbackError

    assert recovery.operation_error is operation_error
    assert recovery.rollback_error is rollback_error

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    if commit_attempted:
        uncertainty = recovery.authorization_uncertainty

        assert type(uncertainty) is (
            AuthorizationCommitUncertainError
        )

        assert uncertainty.__cause__ is operation_error

        if expected_type is not AuthorizationRollbackError:
            assert (
                rejected.value.authorization_uncertainty
                is uncertainty
            )

        reconciliation_before = binding_database_digest()

        independent_repository = AuthorizationRepository(
            env.config,
            env.coordinator,
        )

        expected_outcome = (
            "matching" if commit_completed else "absent"
        )

        assert independent_repository._reconcile_uncertain_claim(
            uncertainty
        ) == expected_outcome

        assert (
            binding_database_digest()
            == reconciliation_before
        )

    else:
        assert not hasattr(
            recovery,
            "authorization_uncertainty",
        )

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == int(commit_completed)

        if commit_completed:
            stored = dict(rows[0])

            assert stored["simulation_mode"] == 1

            stored["simulation_mode"] = True

            assert stored == uncertainty.attempted_values

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    if not commit_completed:
        assert binding_database_digest() == database_before

    assert incident_rows(env) == incidents_before

    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()



def test_session_cleanup_exception_preserves_context():
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
        AuthorizationSessionCleanupError,
    )

    operation = RuntimeError("Operation failed")
    cleanup = OSError("Cleanup failed")
    invalidation = RuntimeError("Invalidation failed")

    error = AuthorizationSessionCleanupError(
        cleanup,
        operation_error=operation,
        invalidation_error=invalidation,
    )

    assert isinstance(error, AuthorizationRepositoryError)

    assert str(error) == (
        "Authorization session cleanup failed"
    )

    assert error.operation_error is operation
    assert error.cleanup_error is cleanup
    assert error.invalidation_error is invalidation
    assert error.authorization_uncertainty is None
    assert error.commit_completed is False

    assert any(
        "automatic retry is prohibited" in note
        for note in error.__notes__
    )


def test_session_cleanup_exception_minimal_context():
    from app.core.authorization_repository import (
        AuthorizationSessionCleanupError,
    )

    cleanup = OSError("Cleanup failed")

    error = AuthorizationSessionCleanupError(cleanup)

    assert error.cleanup_error is cleanup
    assert error.operation_error is None
    assert error.invalidation_error is None
    assert error.authorization_uncertainty is None
    assert error.commit_completed is False


@pytest.mark.parametrize(
    "operation_type,cleanup_type,invalidation_type",
    [
        (KeyboardInterrupt, OSError, RuntimeError),
        (SystemExit, OSError, RuntimeError),
        (RuntimeError, KeyboardInterrupt, OSError),
        (RuntimeError, SystemExit, OSError),
        (RuntimeError, OSError, KeyboardInterrupt),
        (RuntimeError, OSError, SystemExit),
    ],
)
def test_session_cleanup_exception_interrupt_context(
    operation_type,
    cleanup_type,
    invalidation_type,
):
    from app.core.authorization_repository import (
        AuthorizationSessionCleanupError,
    )

    operation = operation_type("Operation failure")
    cleanup = cleanup_type("Cleanup failure")
    invalidation = invalidation_type("Invalidation failure")

    error = AuthorizationSessionCleanupError(
        cleanup,
        operation_error=operation,
        invalidation_error=invalidation,
    )

    assert error.operation_error is operation
    assert error.cleanup_error is cleanup
    assert error.invalidation_error is invalidation


@pytest.mark.parametrize(
    "cleanup",
    [None, "invalid", 1, True, {}],
)
def test_session_cleanup_exception_invalid_cleanup(cleanup):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
        AuthorizationSessionCleanupError,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid session cleanup failure context",
    ):
        AuthorizationSessionCleanupError(cleanup)


@pytest.mark.parametrize(
    "kwargs,message",
    [
        (
            {"operation_error": "invalid"},
            "Invalid session operation failure context",
        ),
        (
            {"operation_error": True},
            "Invalid session operation failure context",
        ),
        (
            {"invalidation_error": "invalid"},
            "Invalid session invalidation failure context",
        ),
        (
            {"invalidation_error": 1},
            "Invalid session invalidation failure context",
        ),
        (
            {"commit_completed": 1},
            "Invalid session commit completion state",
        ),
        (
            {"commit_completed": None},
            "Invalid session commit completion state",
        ),
        (
            {"commit_completed": "true"},
            "Invalid session commit completion state",
        ),
        (
            {"authorization_uncertainty": {}},
            "Invalid session authorization recovery context",
        ),
        (
            {"authorization_uncertainty": RuntimeError("invalid")},
            "Invalid session authorization recovery context",
        ),
        (
            {"commit_completed": True},
            "Invalid completed commit recovery context",
        ),
    ],
)
def test_session_cleanup_exception_invalid_context(
    kwargs,
    message,
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
        AuthorizationSessionCleanupError,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match=message,
    ):
        AuthorizationSessionCleanupError(
            OSError("Cleanup failed"),
            **kwargs,
        )


@pytest.mark.parametrize(
    "commit_completed",
    [False, True],
)
def test_session_cleanup_exception_authorization_context(
    committed_environment,
    commit_completed,
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    database_before = binding_database_digest()

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    cleanup = OSError("Cleanup failed")

    operation = (
        None if commit_completed
        else RuntimeError("Commit outcome uncertain")
    )

    error = AuthorizationSessionCleanupError(
        cleanup,
        operation_error=operation,
        authorization_uncertainty=uncertainty,
        commit_completed=commit_completed,
    )

    assert error.cleanup_error is cleanup
    assert error.operation_error is operation
    assert error.commit_completed is commit_completed

    assert error.authorization_uncertainty is uncertainty

    assert (
        error.authorization_uncertainty.authorization_id
        == str(authorization.authorization_id)
    )

    assert repository._reconcile_uncertain_claim(
        error.authorization_uncertainty
    ) == "matching"

    assert binding_database_digest() == database_before


def test_session_cleanup_exception_inconsistent_commit(
    committed_environment,
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment
    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid completed commit recovery context",
    ):
        AuthorizationSessionCleanupError(
            OSError("Cleanup failed"),
            operation_error=RuntimeError("Operation failed"),
            authorization_uncertainty=uncertainty,
            commit_completed=True,
        )

    assert binding_database_digest() == database_before



@pytest.mark.parametrize(
    "failure_stage",
    [
        "success",
        "precommit",
        "commit_before",
        "commit_after",
    ],
)
@pytest.mark.parametrize(
    "invalidation_fails",
    [False, True],
)
def test_atomic_authorization_session_cleanup_failure(
    committed_environment,
    monkeypatch,
    failure_stage,
    invalidation_fails,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment
    response = commit_pair(env)

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    operation_error = RuntimeError(
        "Controlled operation failure"
    )

    cleanup_error = OSError(
        "Controlled session close failure"
    )

    invalidation_error = RuntimeError(
        "Controlled invalidation failure"
    )

    original_schema = repository._validate_storage_schema
    original_commit = Session.commit
    original_close = Session.close
    original_invalidate = Session.invalidate

    state = {
        "session": None,
        "schema_calls": 0,
        "commit_calls": 0,
        "close_calls": 0,
        "invalidation_calls": 0,
    }

    def checked_schema(session):
        state["schema_calls"] += 1

        original_schema(session)

        if state["schema_calls"] != 2:
            return

        state["session"] = session

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert (
            session.connection()
            .connection.driver_connection.in_transaction
            is True
        )

        if failure_stage == "precommit":
            raise operation_error

    def controlled_commit(session):
        if session is not state["session"]:
            return original_commit(session)

        state["commit_calls"] += 1

        if failure_stage == "commit_before":
            raise operation_error

        original_commit(session)

        if failure_stage == "commit_after":
            raise operation_error

    def failing_close(session):
        if session is not state["session"]:
            return original_close(session)

        state["close_calls"] += 1

        raise cleanup_error

    def controlled_invalidation(session):
        if session is not state["session"]:
            return original_invalidate(session)

        state["invalidation_calls"] += 1

        if invalidation_fails:
            raise invalidation_error

        return original_invalidate(session)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                repository,
                "_validate_storage_schema",
                checked_schema,
            )

            patch.setattr(
                Session,
                "commit",
                controlled_commit,
            )

            patch.setattr(
                Session,
                "close",
                failing_close,
            )

            patch.setattr(
                Session,
                "invalidate",
                controlled_invalidation,
            )

            with pytest.raises(
                AuthorizationSessionCleanupError,
                match="Authorization session cleanup failed",
            ) as rejected:
                repository._claim_authorization(
                    env.binding,
                    env.critical,
                    response,
                )

    finally:
        # Test-only cleanup after fault injection is removed.
        # Never retry the authorization transaction.
        if state["session"] is not None:
            original_close(state["session"])

    recovery = rejected.value

    assert type(recovery) is AuthorizationSessionCleanupError

    assert recovery.cleanup_error is cleanup_error
    assert recovery.__cause__ is cleanup_error

    assert state["schema_calls"] == 2
    assert state["close_calls"] == 1
    assert state["invalidation_calls"] == 1

    assert recovery.invalidation_error is (
        invalidation_error if invalidation_fails else None
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    commit_attempted = failure_stage != "precommit"

    commit_returned = failure_stage == "success"

    persisted = failure_stage in (
        "success",
        "commit_after",
    )

    assert state["commit_calls"] == int(commit_attempted)

    assert recovery.commit_completed is commit_returned

    if failure_stage == "success":
        assert recovery.operation_error is None

    elif failure_stage == "precommit":
        assert recovery.operation_error is operation_error

    else:
        assert type(recovery.operation_error) is (
            AuthorizationCommitUncertainError
        )

        assert (
            recovery.operation_error.__cause__
            is operation_error
        )

        assert (
            recovery.operation_error
            is recovery.authorization_uncertainty
        )

    if commit_attempted:
        uncertainty = recovery.authorization_uncertainty

        assert type(uncertainty) is (
            AuthorizationCommitUncertainError
        )

        reconciliation_before = binding_database_digest()

        independent_repository = AuthorizationRepository(
            env.config,
            env.coordinator,
        )

        expected_outcome = (
            "matching" if persisted else "absent"
        )

        assert independent_repository._reconcile_uncertain_claim(
            uncertainty
        ) == expected_outcome

        assert (
            binding_database_digest()
            == reconciliation_before
        )

    else:
        assert recovery.authorization_uncertainty is None

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == int(persisted)

        if persisted:
            stored = dict(rows[0])

            assert stored["simulation_mode"] == 1

            stored["simulation_mode"] = True

            assert stored == uncertainty.attempted_values

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    if not persisted:
        assert binding_database_digest() == database_before

    assert incident_rows(env) == incidents_before
    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()



@pytest.mark.parametrize(
    "stage,operation_type,cleanup_type,invalidation_type,rollback_fails",
    [
        ("success", None, KeyboardInterrupt, None, False),
        ("success", None, SystemExit, None, False),
        ("success", None, OSError, KeyboardInterrupt, False),
        ("success", None, OSError, SystemExit, False),
        ("precommit", KeyboardInterrupt, OSError, None, False),
        ("precommit", SystemExit, OSError, None, False),
        ("commit_before", KeyboardInterrupt, OSError, None, False),
        ("commit_after", SystemExit, OSError, None, False),
        ("precommit", RuntimeError, KeyboardInterrupt, SystemExit, False),
        ("commit_after", KeyboardInterrupt, SystemExit, KeyboardInterrupt, True),
        ("precommit", RuntimeError, OSError, None, True),
        ("commit_before", RuntimeError, OSError, OSError, True),
    ],
)
def test_atomic_authorization_cleanup_interruption(
    committed_environment,
    monkeypatch,
    stage,
    operation_type,
    cleanup_type,
    invalidation_type,
    rollback_fails,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRollbackError,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment
    response = commit_pair(env)

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    operation_error = (
        operation_type("Controlled operation interruption")
        if operation_type is not None else None
    )

    cleanup_error = cleanup_type(
        "Controlled cleanup interruption"
    )

    invalidation_error = (
        invalidation_type("Controlled invalidation interruption")
        if invalidation_type is not None else None
    )

    rollback_error = OSError(
        "Controlled combined rollback failure"
    )

    original_schema = repository._validate_storage_schema
    original_commit = Session.commit
    original_rollback = Session.rollback
    original_close = Session.close
    original_invalidate = Session.invalidate

    state = {
        "session": None,
        "schema": 0,
        "commit": 0,
        "rollback": 0,
        "close": 0,
        "invalidate": 0,
    }

    def checked_schema(session):
        state["schema"] += 1

        original_schema(session)

        if state["schema"] != 2:
            return

        state["session"] = session

        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert (
            session.connection()
            .connection.driver_connection.in_transaction
            is True
        )

        if stage == "precommit":
            raise operation_error

    def controlled_commit(session):
        if session is not state["session"]:
            return original_commit(session)

        state["commit"] += 1

        if stage == "commit_before":
            raise operation_error

        original_commit(session)

        if stage == "commit_after":
            raise operation_error

    def controlled_rollback(session):
        if session is not state["session"]:
            return original_rollback(session)

        state["rollback"] += 1

        if rollback_fails:
            raise rollback_error

        return original_rollback(session)

    def failing_close(session):
        if session is not state["session"]:
            return original_close(session)

        state["close"] += 1

        raise cleanup_error

    def controlled_invalidation(session):
        if session is not state["session"]:
            return original_invalidate(session)

        state["invalidate"] += 1

        if invalidation_error is not None:
            raise invalidation_error

        return original_invalidate(session)

    interruption = next(
        (
            error
            for error in (
                operation_error,
                cleanup_error,
                invalidation_error,
            )
            if error is not None
            and not isinstance(error, Exception)
        ),
        None,
    )

    expected_type = (
        type(interruption)
        if interruption is not None
        else AuthorizationSessionCleanupError
    )

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                repository,
                "_validate_storage_schema",
                checked_schema,
            )

            patch.setattr(Session, "commit", controlled_commit)
            patch.setattr(Session, "rollback", controlled_rollback)
            patch.setattr(Session, "close", failing_close)
            patch.setattr(
                Session,
                "invalidate",
                controlled_invalidation,
            )

            with pytest.raises(expected_type) as rejected:
                repository._claim_authorization(
                    env.binding,
                    env.critical,
                    response,
                )

    finally:
        # Test-only cleanup, never a transaction retry.
        if state["session"] is not None:
            original_close(state["session"])

    if interruption is not None:
        assert rejected.value is interruption

        recovery = (
            rejected.value.authorization_session_cleanup_failure
        )

        assert any(
            "automatic retry is prohibited" in note
            for note in interruption.__notes__
        )

    else:
        recovery = rejected.value

        assert recovery.__cause__ is cleanup_error

    assert type(recovery) is AuthorizationSessionCleanupError

    assert recovery.cleanup_error is cleanup_error

    assert recovery.invalidation_error is invalidation_error

    assert state["schema"] == 2
    assert state["close"] == 1
    assert state["invalidate"] == 1

    commit_attempted = stage != "precommit"

    persisted = stage in ("success", "commit_after")

    assert state["commit"] == int(commit_attempted)
    assert state["rollback"] == int(stage != "success")

    assert recovery.commit_completed is (stage == "success")

    if stage == "success":
        assert recovery.operation_error is None

    elif rollback_fails:
        if not isinstance(operation_error, Exception):
            assert recovery.operation_error is operation_error

            rollback_recovery = (
                operation_error.authorization_rollback_failure
            )

        else:
            rollback_recovery = recovery.operation_error

        assert type(rollback_recovery) is AuthorizationRollbackError

        assert rollback_recovery.operation_error is operation_error
        assert rollback_recovery.rollback_error is rollback_error

        if commit_attempted:
            assert (
                rollback_recovery.authorization_uncertainty
                is recovery.authorization_uncertainty
            )

    elif not isinstance(operation_error, Exception):
        assert recovery.operation_error is operation_error

    elif commit_attempted:
        assert (
            recovery.operation_error
            is recovery.authorization_uncertainty
        )

        assert recovery.operation_error.__cause__ is operation_error

    else:
        assert recovery.operation_error is operation_error

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    if commit_attempted:
        uncertainty = recovery.authorization_uncertainty

        assert type(uncertainty) is (
            AuthorizationCommitUncertainError
        )

        if interruption is not None:
            assert (
                interruption.authorization_uncertainty
                is uncertainty
            )

        reconciliation_before = binding_database_digest()

        independent_repository = AuthorizationRepository(
            env.config,
            env.coordinator,
        )

        assert independent_repository._reconcile_uncertain_claim(
            uncertainty
        ) == ("matching" if persisted else "absent")

        assert (
            binding_database_digest()
            == reconciliation_before
        )

    else:
        assert recovery.authorization_uncertainty is None

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == int(persisted)

        if persisted:
            stored = dict(rows[0])

            assert stored["simulation_mode"] == 1

            stored["simulation_mode"] = True

            assert stored == uncertainty.attempted_values

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    if not persisted:
        assert binding_database_digest() == database_before

    assert incident_rows(env) == incidents_before
    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
)
def test_session_cleanup_exception_post_commit_interruption(
    committed_environment,
    interrupt_type,
):
    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path(
        "/home/kali/rdrs"
    )

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    database_before = binding_database_digest()

    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    interruption = interrupt_type(
        "Controlled post-commit interruption"
    )

    cleanup = OSError(
        "Controlled session cleanup failure"
    )

    recovery = AuthorizationSessionCleanupError(
        cleanup,
        operation_error=interruption,
        authorization_uncertainty=uncertainty,
        commit_completed=True,
    )

    assert type(recovery) is (
        AuthorizationSessionCleanupError
    )

    assert recovery.cleanup_error is cleanup

    assert recovery.operation_error is interruption

    assert recovery.invalidation_error is None

    assert recovery.commit_completed is True

    assert recovery.authorization_uncertainty is uncertainty

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    assert binding_database_digest() == database_before

    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(
        Path("data/quarantine").iterdir()
    )

    assert not Path(
        "data/evidence_metadata"
    ).exists()


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
)
@pytest.mark.parametrize(
    "cleanup_fails",
    [False, True],
)
def test_atomic_authorization_post_commit_boundary(
    committed_environment,
    monkeypatch,
    interrupt_type,
    cleanup_fails,
):
    import ast
    import inspect
    import sys

    from sqlalchemy import text
    from sqlalchemy.orm import Session

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    correlation_before = deepcopy(env.critical)
    response_before = deepcopy(response)

    interruption = interrupt_type(
        "Controlled post-commit boundary interruption"
    )

    cleanup_error = OSError(
        "Controlled post-commit close failure"
    )

    method = AuthorizationRepository._claim_authorization
    code = method.__code__

    source_path = Path(inspect.getfile(method))
    tree = ast.parse(source_path.read_text(encoding="utf-8"))

    methods = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef)
        and node.name == "_claim_authorization"
    ]

    assert len(methods) == 1

    returns = [
        node for node in ast.walk(methods[0])
        if isinstance(node, ast.Return)
        and isinstance(node.value, ast.Name)
        and node.value.id == "authorization"
    ]

    assert len(returns) == 1

    target_line = returns[0].lineno

    original_commit = Session.commit
    original_rollback = Session.rollback
    original_close = Session.close
    original_invalidate = Session.invalidate

    state = {
        "session": None,
        "injections": 0,
        "commits": 0,
        "rollbacks": 0,
        "closes": 0,
        "invalidations": 0,
    }

    def trace_boundary(frame, event, arg):
        if frame.f_code is not code:
            return None

        if (
            event == "line"
            and frame.f_lineno == target_line
        ):
            assert frame.f_locals["commit_attempted"] is True
            assert frame.f_locals["commit_completed"] is True

            assert state["commits"] == 1

            state["session"] = frame.f_locals["session"]
            state["injections"] += 1

            raise interruption

        return trace_boundary

    def counted_commit(session):
        state["commits"] += 1
        return original_commit(session)

    def counted_rollback(session):
        if session is state["session"]:
            state["rollbacks"] += 1

        return original_rollback(session)

    def controlled_close(session):
        if session is state["session"]:
            state["closes"] += 1

            if cleanup_fails:
                raise cleanup_error

        return original_close(session)

    def counted_invalidation(session):
        if session is state["session"]:
            state["invalidations"] += 1

        return original_invalidate(session)

    previous_trace = sys.gettrace()

    try:
        with monkeypatch.context() as patch:
            patch.setattr(Session, "commit", counted_commit)
            patch.setattr(Session, "rollback", counted_rollback)
            patch.setattr(Session, "close", controlled_close)
            patch.setattr(
                Session,
                "invalidate",
                counted_invalidation,
            )

            try:
                sys.settrace(trace_boundary)

                with pytest.raises(interrupt_type) as rejected:
                    repository._claim_authorization(
                        env.binding,
                        env.critical,
                        response,
                    )
            finally:
                sys.settrace(previous_trace)

    finally:
        # Test-only resource cleanup after fault injection.
        # Never retry the authorization transaction.
        if state["session"] is not None:
            original_close(state["session"])

    assert rejected.value is interruption

    assert state["injections"] == 1
    assert state["commits"] == 1
    assert state["rollbacks"] == 1
    assert state["closes"] == 1
    assert state["invalidations"] == int(cleanup_fails)

    uncertainty = interruption.authorization_uncertainty

    assert type(uncertainty) is (
        AuthorizationCommitUncertainError
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in interruption.__notes__
    )

    if cleanup_fails:
        recovery = (
            interruption.authorization_session_cleanup_failure
        )

        assert type(recovery) is (
            AuthorizationSessionCleanupError
        )

        assert recovery.commit_completed is True
        assert recovery.operation_error is interruption
        assert recovery.cleanup_error is cleanup_error
        assert recovery.invalidation_error is None

        assert recovery.authorization_uncertainty is uncertainty

    else:
        assert not hasattr(
            interruption,
            "authorization_session_cleanup_failure",
        )

    database_before = binding_database_digest()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    with env.manager.session_factory() as session:
        rows = session.execute(text(
            "SELECT * FROM response_authorizations"
        )).mappings().all()

        assert len(rows) == 1

        stored = dict(rows[0])

        assert stored["simulation_mode"] == 1

        stored["simulation_mode"] = True

        assert stored == uncertainty.attempted_values
        assert stored["status"] == "claimed"

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before

    assert incident_rows(env) == incidents_before

    assert env.critical == correlation_before
    assert response == response_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())

    assert not Path("data/evidence_metadata").exists()


@pytest.mark.parametrize("query_fails", [False, True])
@pytest.mark.parametrize("invalidation_fails", [False, True])
def test_claim_reconciliation_cleanup_recovery(
    committed_environment,
    monkeypatch,
    query_fails,
    invalidation_fails,
):
    from sqlalchemy.orm import Session
    from sqlalchemy.exc import OperationalError

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    query_error = OperationalError(
        "Controlled reconciliation query failure",
        {},
        RuntimeError("Controlled database failure"),
    )

    cleanup_error = OSError(
        "Controlled reconciliation close failure"
    )

    invalidation_error = RuntimeError(
        "Controlled reconciliation invalidation failure"
    )

    original_execute = Session.execute
    original_close = Session.close
    original_invalidate = Session.invalidate
    original_commit = Session.commit

    state = {
        "session": None,
        "queries": 0,
        "closes": 0,
        "invalidations": 0,
        "commits": 0,
    }

    def controlled_execute(
        session,
        statement,
        *args,
        **kwargs,
    ):
        if (
            "FROM main.response_authorizations"
            in str(statement)
        ):
            state["session"] = session
            state["queries"] += 1

            if query_fails:
                raise query_error

        return original_execute(
            session,
            statement,
            *args,
            **kwargs,
        )

    def controlled_close(session):
        if session is state["session"]:
            state["closes"] += 1
            raise cleanup_error

        return original_close(session)

    def controlled_invalidate(session):
        if session is state["session"]:
            state["invalidations"] += 1

            if invalidation_fails:
                raise invalidation_error

        return original_invalidate(session)

    def counted_commit(session):
        state["commits"] += 1
        return original_commit(session)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                Session,
                "execute",
                controlled_execute,
            )

            patch.setattr(
                Session,
                "close",
                controlled_close,
            )

            patch.setattr(
                Session,
                "invalidate",
                controlled_invalidate,
            )

            patch.setattr(
                Session,
                "commit",
                counted_commit,
            )

            with pytest.raises(
                AuthorizationSessionCleanupError
            ) as rejected:
                repository._reconcile_uncertain_claim(
                    uncertainty
                )

    finally:
        # Test-only cleanup after removing fault injection.
        # This does not retry reconciliation or the claim.
        if state["session"] is not None:
            original_close(state["session"])

    recovery = rejected.value

    assert recovery.cleanup_error is cleanup_error
    assert recovery.commit_completed is False

    assert recovery.authorization_uncertainty is uncertainty

    if query_fails:
        operation = recovery.operation_error

        assert operation is not None

        assert (
            operation is query_error
            or operation.__cause__ is query_error
        )

    else:
        assert recovery.operation_error is None

    if invalidation_fails:
        assert (
            recovery.invalidation_error
            is invalidation_error
        )

    else:
        assert recovery.invalidation_error is None

    assert state["queries"] == 1
    assert state["closes"] == 1
    assert state["invalidations"] == 1
    assert state["commits"] == 0

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    assert binding_database_digest() == database_before
    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    assert binding_database_digest() == database_before


@pytest.mark.parametrize("query_fails", [False, True])
@pytest.mark.parametrize("close_fails", [False, True])
def test_claim_reconciliation_rollback_recovery(
    committed_environment,
    monkeypatch,
    query_fails,
    close_fails,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from sqlalchemy.exc import OperationalError

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationRollbackError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    query_error = OperationalError(
        "Controlled reconciliation query failure",
        {},
        RuntimeError("Controlled query failure"),
    )

    rollback_error = OperationalError(
        "Controlled reconciliation rollback failure",
        {},
        RuntimeError("Controlled rollback failure"),
    )

    cleanup_error = OSError(
        "Controlled reconciliation close failure"
    )

    original_execute = Session.execute
    original_rollback = Session.rollback
    original_close = Session.close
    original_invalidate = Session.invalidate
    original_commit = Session.commit

    state = {
        "session": None,
        "queries": 0,
        "rollbacks": 0,
        "closes": 0,
        "invalidations": 0,
        "commits": 0,
    }

    def controlled_execute(
        session,
        statement,
        *args,
        **kwargs,
    ):
        if (
            "FROM main.response_authorizations"
            in str(statement)
        ):
            state["session"] = session
            state["queries"] += 1

            if query_fails:
                raise query_error

        return original_execute(
            session,
            statement,
            *args,
            **kwargs,
        )

    def controlled_rollback(session):
        if session is state["session"]:
            state["rollbacks"] += 1
            raise rollback_error

        return original_rollback(session)

    def controlled_close(session):
        if session is state["session"]:
            state["closes"] += 1

            if close_fails:
                raise cleanup_error

        return original_close(session)

    def controlled_invalidate(session):
        if session is state["session"]:
            state["invalidations"] += 1

        return original_invalidate(session)

    def counted_commit(session):
        state["commits"] += 1
        return original_commit(session)

    expected_error = (
        AuthorizationSessionCleanupError
        if close_fails
        else AuthorizationRollbackError
    )

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                Session,
                "execute",
                controlled_execute,
            )

            patch.setattr(
                Session,
                "rollback",
                controlled_rollback,
            )

            patch.setattr(
                Session,
                "close",
                controlled_close,
            )

            patch.setattr(
                Session,
                "invalidate",
                controlled_invalidate,
            )

            patch.setattr(
                Session,
                "commit",
                counted_commit,
            )

            with pytest.raises(
                expected_error
            ) as rejected:
                repository._reconcile_uncertain_claim(
                    uncertainty
                )

    finally:
        # Test-only resource cleanup after fault injection.
        # No reconciliation or claim retry is performed here.
        if state["session"] is not None:
            original_close(state["session"])

    if close_fails:
        cleanup = rejected.value

        assert type(cleanup) is (
            AuthorizationSessionCleanupError
        )

        assert cleanup.cleanup_error is cleanup_error
        assert cleanup.invalidation_error is None
        assert cleanup.commit_completed is False

        assert (
            cleanup.authorization_uncertainty
            is uncertainty
        )

        recovery = cleanup.operation_error

    else:
        recovery = rejected.value

    assert type(recovery) is AuthorizationRollbackError
    assert recovery.rollback_error is rollback_error

    assert (
        recovery.authorization_uncertainty
        is uncertainty
    )

    if query_fails:
        assert recovery.operation_error is query_error
    else:
        assert recovery.operation_error is rollback_error

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    assert state["queries"] == 1
    assert state["rollbacks"] == 1
    assert state["closes"] == 1
    assert state["invalidations"] == int(close_fails)
    assert state["commits"] == 0

    assert binding_database_digest() == database_before
    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
)
@pytest.mark.parametrize(
    "stage",
    [
        "query_interrupt",
        "rollback_interrupt",
        "rollback_only_interrupt",
    ],
)
def test_claim_reconciliation_rollback_interruption(
    committed_environment,
    monkeypatch,
    interrupt_type,
    stage,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session
    from sqlalchemy.exc import OperationalError

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationRollbackError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    interruption = interrupt_type(
        "Controlled reconciliation interruption"
    )

    query_error = OperationalError(
        "Controlled query failure",
        {},
        RuntimeError("Controlled query failure"),
    )

    rollback_error = OperationalError(
        "Controlled rollback failure",
        {},
        RuntimeError("Controlled rollback failure"),
    )

    if stage == "query_interrupt":
        operation_failure = interruption
        rollback_failure = rollback_error

    elif stage == "rollback_interrupt":
        operation_failure = query_error
        rollback_failure = interruption

    else:
        operation_failure = None
        rollback_failure = interruption

    original_execute = Session.execute
    original_rollback = Session.rollback
    original_close = Session.close
    original_invalidate = Session.invalidate
    original_commit = Session.commit

    state = {
        "session": None,
        "queries": 0,
        "rollbacks": 0,
        "closes": 0,
        "invalidations": 0,
        "commits": 0,
    }

    def controlled_execute(
        session,
        statement,
        *args,
        **kwargs,
    ):
        if (
            "FROM main.response_authorizations"
            in str(statement)
        ):
            state["session"] = session
            state["queries"] += 1

            if operation_failure is not None:
                raise operation_failure

        return original_execute(
            session,
            statement,
            *args,
            **kwargs,
        )

    def controlled_rollback(session):
        if session is state["session"]:
            state["rollbacks"] += 1
            raise rollback_failure

        return original_rollback(session)

    def counted_close(session):
        if session is state["session"]:
            state["closes"] += 1

        return original_close(session)

    def counted_invalidate(session):
        if session is state["session"]:
            state["invalidations"] += 1

        return original_invalidate(session)

    def counted_commit(session):
        state["commits"] += 1
        return original_commit(session)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                Session,
                "execute",
                controlled_execute,
            )

            patch.setattr(
                Session,
                "rollback",
                controlled_rollback,
            )

            patch.setattr(
                Session,
                "close",
                counted_close,
            )

            patch.setattr(
                Session,
                "invalidate",
                counted_invalidate,
            )

            patch.setattr(
                Session,
                "commit",
                counted_commit,
            )

            with pytest.raises(
                interrupt_type
            ) as rejected:
                repository._reconcile_uncertain_claim(
                    uncertainty
                )

    finally:
        # Test-only cleanup after fault injection.
        if state["session"] is not None:
            original_close(state["session"])

    assert rejected.value is interruption

    assert (
        interruption.authorization_uncertainty
        is uncertainty
    )

    recovery = interruption.authorization_rollback_failure

    assert type(recovery) is AuthorizationRollbackError

    assert recovery.rollback_error is rollback_failure

    expected_operation_error = (
        operation_failure
        if operation_failure is not None
        else rollback_failure
    )

    assert (
        recovery.operation_error
        is expected_operation_error
    )

    assert (
        recovery.authorization_uncertainty
        is uncertainty
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in interruption.__notes__
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    assert state["queries"] == 1
    assert state["rollbacks"] == 1
    assert state["closes"] == 1
    assert state["invalidations"] == 0
    assert state["commits"] == 0

    assert binding_database_digest() == database_before
    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
)
@pytest.mark.parametrize(
    "stage",
    ["query", "close", "invalidate"],
)
def test_claim_reconciliation_cleanup_interruption(
    committed_environment,
    monkeypatch,
    interrupt_type,
    stage,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationCommitUncertainError,
        AuthorizationSessionCleanupError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    interruption = interrupt_type(
        "Controlled reconciliation cleanup interruption"
    )

    ordinary_close_error = OSError(
        "Controlled reconciliation close failure"
    )

    operation_failure = (
        interruption if stage == "query" else None
    )

    cleanup_failure = (
        interruption
        if stage == "close"
        else ordinary_close_error
    )

    invalidation_failure = (
        interruption if stage == "invalidate" else None
    )

    original_execute = Session.execute
    original_rollback = Session.rollback
    original_close = Session.close
    original_invalidate = Session.invalidate
    original_commit = Session.commit

    state = {
        "session": None,
        "queries": 0,
        "rollbacks": 0,
        "closes": 0,
        "invalidations": 0,
        "commits": 0,
    }

    def controlled_execute(
        session,
        statement,
        *args,
        **kwargs,
    ):
        if (
            "FROM main.response_authorizations"
            in str(statement)
        ):
            state["session"] = session
            state["queries"] += 1

            if operation_failure is not None:
                raise operation_failure

        return original_execute(
            session,
            statement,
            *args,
            **kwargs,
        )

    def counted_rollback(session):
        if session is state["session"]:
            state["rollbacks"] += 1

        return original_rollback(session)

    def controlled_close(session):
        if session is state["session"]:
            state["closes"] += 1
            raise cleanup_failure

        return original_close(session)

    def controlled_invalidate(session):
        if session is state["session"]:
            state["invalidations"] += 1

            if invalidation_failure is not None:
                raise invalidation_failure

        return original_invalidate(session)

    def counted_commit(session):
        state["commits"] += 1
        return original_commit(session)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                Session,
                "execute",
                controlled_execute,
            )

            patch.setattr(
                Session,
                "rollback",
                counted_rollback,
            )

            patch.setattr(
                Session,
                "close",
                controlled_close,
            )

            patch.setattr(
                Session,
                "invalidate",
                controlled_invalidate,
            )

            patch.setattr(
                Session,
                "commit",
                counted_commit,
            )

            with pytest.raises(
                interrupt_type
            ) as rejected:
                repository._reconcile_uncertain_claim(
                    uncertainty
                )

    finally:
        # Test-only cleanup after removing fault injection.
        # No automatic claim retry is performed.
        if state["session"] is not None:
            original_close(state["session"])

    assert rejected.value is interruption

    assert (
        interruption.authorization_uncertainty
        is uncertainty
    )

    recovery = (
        interruption.authorization_session_cleanup_failure
    )

    assert type(recovery) is (
        AuthorizationSessionCleanupError
    )

    assert recovery.operation_error is operation_failure
    assert recovery.cleanup_error is cleanup_failure

    assert (
        recovery.invalidation_error
        is invalidation_failure
    )

    assert recovery.commit_completed is False

    assert (
        recovery.authorization_uncertainty
        is uncertainty
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in interruption.__notes__
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )

    assert state["queries"] == 1
    assert state["rollbacks"] == 1
    assert state["closes"] == 1
    assert state["invalidations"] == 1
    assert state["commits"] == 0

    assert binding_database_digest() == database_before
    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before


@pytest.mark.parametrize(
    "failure_type",
    ["sqlalchemy", "database_identity"],
)
@pytest.mark.parametrize(
    "stage",
    ["session_factory", "final_dependencies"],
)
def test_claim_reconciliation_dependency_failure(
    committed_environment,
    monkeypatch,
    failure_type,
    stage,
):
    from sqlalchemy import text
    from sqlalchemy.orm import Session, sessionmaker
    from sqlalchemy.exc import OperationalError

    from app.core.database_identity import (
        DatabaseIdentityError,
    )

    from app.core.authorization_repository import (
        AuthorizationRepository,
        AuthorizationRepositoryError,
        AuthorizationCommitUncertainError,
    )

    env = committed_environment

    assert Path.cwd().resolve() != Path("/home/kali/rdrs")

    response = commit_pair(env)

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    authorization = repository._claim_authorization(
        env.binding,
        env.critical,
        response,
    )

    uncertainty = AuthorizationCommitUncertainError(
        authorization
    )

    database_before = binding_database_digest()
    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    if failure_type == "sqlalchemy":
        injected_error = OperationalError(
            "Controlled dependency failure",
            {},
            RuntimeError("Controlled failure"),
        )
    else:
        injected_error = DatabaseIdentityError(
            "Controlled database identity failure"
        )

    original_factory_call = sessionmaker.__call__
    original_dependencies = repository._validate_dependencies
    original_execute = Session.execute
    original_rollback = Session.rollback
    original_close = Session.close
    original_commit = Session.commit

    state = {
        "session": None,
        "factory_calls": 0,
        "queries": 0,
        "rollbacks": 0,
        "closes": 0,
        "commits": 0,
        "closed": False,
        "injections": 0,
    }

    def controlled_factory(factory, *args, **kwargs):
        if factory is repository._factory:
            state["factory_calls"] += 1

            if stage == "session_factory":
                state["injections"] += 1
                raise injected_error

        return original_factory_call(
            factory,
            *args,
            **kwargs,
        )

    def controlled_dependencies():
        if (
            stage == "final_dependencies"
            and state["closed"]
        ):
            state["injections"] += 1
            raise injected_error

        return original_dependencies()

    def counted_execute(
        session,
        statement,
        *args,
        **kwargs,
    ):
        if (
            "FROM main.response_authorizations"
            in str(statement)
        ):
            state["session"] = session
            state["queries"] += 1

        return original_execute(
            session,
            statement,
            *args,
            **kwargs,
        )

    def counted_rollback(session):
        if session is state["session"]:
            state["rollbacks"] += 1

        return original_rollback(session)

    def counted_close(session):
        result = original_close(session)

        if session is state["session"]:
            state["closes"] += 1
            state["closed"] = True

        return result

    def counted_commit(session):
        state["commits"] += 1
        return original_commit(session)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                sessionmaker,
                "__call__",
                controlled_factory,
            )

            patch.setattr(
                repository,
                "_validate_dependencies",
                controlled_dependencies,
            )

            patch.setattr(
                Session,
                "execute",
                counted_execute,
            )

            patch.setattr(
                Session,
                "rollback",
                counted_rollback,
            )

            patch.setattr(
                Session,
                "close",
                counted_close,
            )

            patch.setattr(
                Session,
                "commit",
                counted_commit,
            )

            with pytest.raises(
                AuthorizationRepositoryError,
                match="Authorization reconciliation unavailable",
            ) as rejected:
                repository._reconcile_uncertain_claim(
                    uncertainty
                )

    finally:
        # Test-only resource cleanup.
        if state["session"] is not None:
            original_close(state["session"])

    assert rejected.value.__cause__ is injected_error

    assert state["injections"] == 1
    assert state["factory_calls"] == 1
    assert state["commits"] == 0

    if stage == "session_factory":
        assert state["queries"] == 0
        assert state["rollbacks"] == 0
        assert state["closes"] == 0
    else:
        assert state["queries"] == 1
        assert state["rollbacks"] == 1
        assert state["closes"] == 1
        assert state["closed"] is True

    assert binding_database_digest() == database_before
    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(Path("data/quarantine").iterdir())
    assert not Path("data/evidence_metadata").exists()

    independent_repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    assert independent_repository._reconcile_uncertain_claim(
        uncertainty
    ) == "matching"

    with env.manager.session_factory() as session:
        assert session.execute(text(
            "SELECT count(*) FROM response_authorizations"
        )).scalar_one() == 1

        assert session.execute(text(
            "PRAGMA integrity_check"
        )).scalar_one() == "ok"

        assert session.execute(text(
            "PRAGMA foreign_key_check"
        )).all() == []

    assert binding_database_digest() == database_before


# Atomic lifecycle persistence regression tests.

def _transition_test_claim(env):
    from app.core.authorization_repository import (
        AuthorizationRepository,
    )

    repository = AuthorizationRepository(
        env.config,
        env.coordinator,
    )

    response = commit_pair(env)

    authorization = repository._claim_authorization(
        env.binding,
        deepcopy(env.critical),
        deepcopy(response),
    )

    assert authorization.status == "claimed"
    assert authorization.simulation_mode is True

    return repository, authorization


def _transition_test_rows(env):
    from sqlalchemy import text

    with env.manager.session_factory() as session:
        rows = session.execute(
            text(
                "SELECT * FROM main.response_authorizations "
                "ORDER BY authorization_id"
            )
        ).mappings().all()

        result = []

        for row in rows:
            values = dict(row)

            assert type(values["simulation_mode"]) is int
            assert values["simulation_mode"] == 1

            values["simulation_mode"] = True

            result.append(values)

        return result


@pytest.mark.parametrize(
    "current_status,next_status",
    [
        ("claimed", "executing"),
        ("executing", "completed"),
        ("executing", "failed"),
        ("executing", "recovery_required"),
    ],
)
def test_atomic_lifecycle_allowed_transition(
    committed_environment,
    current_status,
    next_status,
):
    from app.core.authorization_lifecycle import (
        transition_authorization,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    if current_status == "executing":
        authorization = repository._transition_authorization(
            authorization,
            "executing",
        )

    original = serialize_authorization(
        authorization
    )

    assert original["status"] == current_status

    assert _transition_test_rows(env) == [original]

    incidents_before = incident_rows(env)

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    expected = transition_authorization(
        authorization,
        next_status,
    )

    successor = repository._transition_authorization(
        authorization,
        next_status,
    )

    assert type(successor) is type(authorization)
    assert successor == expected

    successor_values = serialize_authorization(
        successor
    )

    assert {
        key
        for key in original
        if original[key] != successor_values[key]
    } == {"status"}

    assert serialize_authorization(
        authorization
    ) == original

    assert _transition_test_rows(env) == [
        successor_values
    ]

    assert incident_rows(env) == incidents_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(
        Path("data/quarantine").iterdir()
    )

    assert not Path(
        "data/evidence_metadata"
    ).exists()


def test_atomic_lifecycle_rejects_stale_state(
    committed_environment,
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )
    from app.core.authorization_serialization import (
        serialize_authorization,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    successor = repository._transition_authorization(
        authorization,
        "executing",
    )

    rows_before = _transition_test_rows(env)
    incidents_before = incident_rows(env)
    database_before = binding_database_digest()

    with pytest.raises(AuthorizationRepositoryError):
        repository._transition_authorization(
            authorization,
            "executing",
        )

    assert _transition_test_rows(env) == rows_before

    assert rows_before == [
        serialize_authorization(successor)
    ]

    assert incident_rows(env) == incidents_before

    assert binding_database_digest() == database_before


def test_atomic_lifecycle_rejects_missing_record(
    committed_environment,
):
    from dataclasses import replace
    from uuid import uuid4

    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    missing = replace(
        authorization,
        authorization_id=uuid4(),
    )

    rows_before = _transition_test_rows(env)
    incidents_before = incident_rows(env)
    database_before = binding_database_digest()

    with pytest.raises(AuthorizationRepositoryError):
        repository._transition_authorization(
            missing,
            "executing",
        )

    assert _transition_test_rows(env) == rows_before
    assert incident_rows(env) == incidents_before
    assert binding_database_digest() == database_before


@pytest.mark.parametrize(
    "field,replacement",
    [
        ("incident_event_count", 999),
        ("event_fingerprint", "c" * 64),
        ("correlation_sha256", "d" * 64),
        (
            "source_relative_path",
            "data/sandbox/different.txt",
        ),
    ],
)
def test_atomic_lifecycle_rejects_modified_record(
    committed_environment,
    field,
    replacement,
):
    from dataclasses import replace

    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    assert getattr(
        authorization,
        field,
    ) != replacement

    modified = replace(
        authorization,
        **{field: replacement},
    )

    rows_before = _transition_test_rows(env)
    incidents_before = incident_rows(env)
    database_before = binding_database_digest()

    with pytest.raises(AuthorizationRepositoryError):
        repository._transition_authorization(
            modified,
            "executing",
        )

    assert _transition_test_rows(env) == rows_before
    assert incident_rows(env) == incidents_before
    assert binding_database_digest() == database_before


# Comprehensive immutable-field transition protection.

@pytest.mark.parametrize(
    "field",
    [
        "event_id",
        "binding_id",
        "incident_id",
        "source_signature",
        "observed_at",
        "correlated_at",
        "claimed_at",
    ],
)
def test_atomic_lifecycle_remaining_immutable_fields(
    committed_environment,
    field,
):
    from dataclasses import replace
    from uuid import uuid4
    from datetime import timedelta

    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    signature = authorization.source_signature

    replacements = {
        "event_id": uuid4(),
        "binding_id": uuid4(),
        "incident_id": authorization.incident_id + 1,
        "source_signature": (
            signature[0],
            signature[1] + 1,
            *signature[2:],
        ),
        "observed_at": (
            authorization.observed_at
            - timedelta(microseconds=1)
        ),
        "correlated_at": (
            authorization.correlated_at
            + timedelta(microseconds=1)
        ),
        "claimed_at": (
            authorization.claimed_at
            + timedelta(microseconds=1)
        ),
    }

    replacement = replacements[field]

    if field == "correlated_at":
        assert (
            authorization.observed_at
            <= replacement
            <= authorization.claimed_at
        )

        assert (
            replacement - authorization.observed_at
            <= authorization.MAX_CORRELATION_DELAY
        )

    assert getattr(
        authorization,
        field,
    ) != replacement

    modified = replace(
        authorization,
        **{field: replacement},
    )

    rows_before = _transition_test_rows(env)
    incidents_before = incident_rows(env)
    database_before = binding_database_digest()

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="compare-and-swap rejected",
    ):
        repository._transition_authorization(
            modified,
            "executing",
        )

    assert _transition_test_rows(env) == rows_before

    assert incident_rows(env) == incidents_before

    assert binding_database_digest() == database_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(
        Path("data/quarantine").iterdir()
    )

    assert not Path(
        "data/evidence_metadata"
    ).exists()


def test_atomic_lifecycle_rejects_forged_simulation_mode(
    committed_environment,
):
    from dataclasses import replace

    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    # Deliberately bypass frozen dataclass protection
    # to exercise repository boundary validation.
    forged = replace(authorization)

    object.__setattr__(
        forged,
        "simulation_mode",
        False,
    )

    assert forged.simulation_mode is False
    assert authorization.simulation_mode is True

    rows_before = _transition_test_rows(env)
    incidents_before = incident_rows(env)
    database_before = binding_database_digest()

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid authorization lifecycle transition",
    ):
        repository._transition_authorization(
            forged,
            "executing",
        )

    assert _transition_test_rows(env) == rows_before
    assert incident_rows(env) == incidents_before
    assert binding_database_digest() == database_before

    assert not list(
        Path("data/quarantine").iterdir()
    )

    assert not Path(
        "data/evidence_metadata"
    ).exists()


# Repository-level prohibited lifecycle transition matrix.

@pytest.mark.parametrize(
    "current_status,next_status",
    [
        ("claimed", "claimed"),
        ("claimed", "completed"),
        ("claimed", "failed"),
        ("claimed", "recovery_required"),

        ("executing", "claimed"),
        ("executing", "executing"),

        ("completed", "claimed"),
        ("completed", "executing"),
        ("completed", "completed"),
        ("completed", "failed"),
        ("completed", "recovery_required"),

        ("failed", "claimed"),
        ("failed", "executing"),
        ("failed", "completed"),
        ("failed", "failed"),
        ("failed", "recovery_required"),

        ("recovery_required", "claimed"),
        ("recovery_required", "executing"),
        ("recovery_required", "completed"),
        ("recovery_required", "failed"),
        ("recovery_required", "recovery_required"),
    ],
)
def test_atomic_lifecycle_prohibited_transition(
    committed_environment,
    monkeypatch,
    current_status,
    next_status,
):
    from app.core.authorization_repository import (
        AuthorizationRepositoryError,
    )

    from app.core.authorization_lifecycle import (
        AuthorizationLifecycleError,
    )

    from app.core.authorization_serialization import (
        serialize_authorization,
    )

    env = committed_environment

    repository, authorization = (
        _transition_test_claim(env)
    )

    # Reach the requested state through real,
    # permitted persistence operations.
    if current_status != "claimed":
        authorization = (
            repository._transition_authorization(
                authorization,
                "executing",
            )
        )

    if current_status in {
        "completed",
        "failed",
        "recovery_required",
    }:
        authorization = (
            repository._transition_authorization(
                authorization,
                current_status,
            )
        )

    assert authorization.status == current_status

    original_values = serialize_authorization(
        authorization
    )

    rows_before = _transition_test_rows(env)

    assert rows_before == [original_values]

    incidents_before = incident_rows(env)

    database_before = binding_database_digest()

    evidence_before = sha256(
        env.destination.read_bytes()
    ).hexdigest()

    factory_calls = []

    def forbidden_factory(*args, **kwargs):
        factory_calls.append(True)

        pytest.fail(
            "Prohibited transition opened a session"
        )

    with monkeypatch.context() as patch:
        patch.setattr(
            repository,
            "_factory",
            forbidden_factory,
        )

        with pytest.raises(
            AuthorizationRepositoryError,
            match="Invalid authorization lifecycle transition",
        ) as captured:
            repository._transition_authorization(
                authorization,
                next_status,
            )

    assert type(captured.value.__cause__) is (
        AuthorizationLifecycleError
    )

    assert str(captured.value.__cause__) == (
        "Authorization lifecycle transition prohibited"
    )

    assert factory_calls == []

    assert serialize_authorization(
        authorization
    ) == original_values

    assert _transition_test_rows(env) == rows_before

    assert incident_rows(env) == incidents_before

    assert binding_database_digest() == database_before

    assert sha256(
        env.destination.read_bytes()
    ).hexdigest() == evidence_before

    assert not list(
        Path("data/quarantine").iterdir()
    )

    assert not Path(
        "data/evidence_metadata"
    ).exists()
