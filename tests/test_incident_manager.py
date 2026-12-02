import json

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from sqlalchemy import select, text

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.database.connection import initialize_database
from app.database.models import Incident, Alert, ThreatScore
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.cpu_detector import CPUDetector


START = datetime(2026, 1, 1, tzinfo=timezone.utc)

SANDBOX = Path("data/sandbox").resolve()
SAMPLE = str(SANDBOX / "incident_test.txt")
DESTINATION = str(SANDBOX / "incident_test.simulated")


@pytest.fixture
def config():
    settings = load_config()
    assert settings.app.simulation_mode is True
    return settings


@pytest.fixture
def db_engine(tmp_path):
    engine = initialize_database(
        tmp_path / "incident_test.db"
    )

    try:
        yield engine
    finally:
        engine.dispose()


@pytest.fixture
def manager(config, db_engine):
    return IncidentManager(config, db_engine)


@pytest.fixture
def correlator(config):
    return AlertCorrelator(config)


def fs_alert(kind="rapid_modifications", **changes):
    if kind == "high_entropy":
        alert = {
            "type": kind,
            "file_path": SAMPLE,
            "entropy": 7.99,
            "threshold": 7.5,
            "detected": True,
            "simulation_mode": True,
        }

    elif kind == "rapid_modifications":
        alert = {
            "type": kind,
            "file_path": SAMPLE,
            "destination_path": None,
            "total_events": 20,
            "modifications": 20,
            "renames": 0,
            "extension_changes": 0,
            "simulation_mode": True,
        }

    elif kind in (
        "mass_renames",
        "mass_extension_changes",
    ):
        alert = {
            "type": kind,
            "file_path": SAMPLE,
            "destination_path": DESTINATION,
            "total_events": 10,
            "modifications": 0,
            "renames": 10,
            "extension_changes": (
                10 if kind == "mass_extension_changes"
                else 0
            ),
            "simulation_mode": True,
        }

    else:
        raise ValueError(
            f"Unsupported test evidence: {kind}"
        )

    alert.update(changes)
    return alert


def cpu_alert(config, **changes):
    detector = CPUDetector(
        threshold=config.thresholds.cpu_spike_percent
    )

    alert = detector.analyze({
        "pid": 12345,
        "create_time": 1700000000.0,
        "name": "synthetic_test",
        "executable": None,
        "cpu_percent": 95.0,
        "memory_percent": 1.0,
    })

    assert alert is not None

    alert.update(changes)
    return alert


def get_incidents(manager):
    with manager.session_factory() as session:
        return session.scalars(
            select(Incident).order_by(Incident.id)
        ).all()


def get_alerts(manager):
    with manager.session_factory() as session:
        return session.scalars(
            select(Alert).order_by(Alert.id)
        ).all()


def utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def test_manager_initialization(manager, config):
    assert manager.window_seconds == (
        config.monitoring.window_seconds
    )

    assert manager.scorer is not None
    assert manager.validator is not None
    assert callable(manager.session_factory)

    assert get_incidents(manager) == []
    assert get_alerts(manager) == []


def test_manager_rejects_disabled_simulation(
    config, db_engine
):
    config.app.simulation_mode = False

    with pytest.raises(
        ValueError, match="Simulation mode"
    ):
        IncidentManager(config, db_engine)


@pytest.mark.parametrize("kind", [
    "mass_renames",
    "mass_extension_changes",
    "high_entropy",
    "cpu_spike",
])
def test_standalone_low_severity(
    manager, config, correlator, kind
):
    if kind == "cpu_spike":
        alert = cpu_alert(config)
    else:
        alert = fs_alert(kind)

    result = correlator.ingest(alert, START)

    assert result["severity"] == "low"

    response = manager.process(result)

    assert response["action"] == "skipped_low"
    assert response["incident_id"] is None
    assert response["event_count"] == 0
    assert response["simulation_mode"] is True

    assert get_incidents(manager) == []
    assert_detection_telemetry(manager, [(result["threat_score"], "low", None)])


def test_warning_incident_creation(
    manager, correlator
):
    result = correlator.ingest(
        fs_alert(), START
    )

    response = manager.process(result)

    assert response["action"] == "created"
    assert response["incident_id"] is not None
    assert response["severity"] == "warning"
    assert response["threat_score"] == 40
    assert response["event_count"] == 1
    assert response["simulation_mode"] is True

    incidents = get_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.id == response["incident_id"]
    assert incident.severity == "warning"
    assert incident.threat_score == 40
    assert incident.status == "open"
    assert incident.scope == "filesystem"
    assert incident.simulation_mode is True
    assert incident.event_count == 1

    assert utc(incident.timestamp) == START
    assert utc(incident.last_seen) == START

    assert json.loads(incident.evidence_json) == (
        result["evidence"]
    )

    assert_detection_telemetry(manager, [(40, "warning", incident.id)])


def test_warning_to_critical_escalation(
    manager, correlator
):
    first = manager.process(
        correlator.ingest(fs_alert(), START)
    )

    later = START + timedelta(seconds=2)

    result = correlator.ingest(
        fs_alert("mass_renames"), later
    )

    response = manager.process(result)

    assert response["action"] == "updated"
    assert response["incident_id"] == (
        first["incident_id"]
    )
    assert response["severity"] == "critical"
    assert response["threat_score"] == 70
    assert response["event_count"] == 2

    incidents = get_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.threat_score == 70
    assert incident.severity == "critical"
    assert incident.event_count == 2
    assert utc(incident.timestamp) == START
    assert utc(incident.last_seen) == later

    assert json.loads(incident.evidence_json) == (
        result["evidence"]
    )


def test_combined_filesystem_evidence(
    manager, correlator
):
    expected_scores = [40, 70, 70, 95]

    kinds = [
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
        "high_entropy",
    ]

    incident_id = None

    for index, kind in enumerate(kinds):
        timestamp = START + timedelta(
            seconds=index * 2
        )

        result = correlator.ingest(
            fs_alert(kind), timestamp
        )

        response = manager.process(result)

        assert response["action"] == (
            "created" if index == 0 else "updated"
        )

        assert response["threat_score"] == (
            expected_scores[index]
        )

        assert response["event_count"] == index + 1

        if incident_id is None:
            incident_id = response["incident_id"]

        assert response["incident_id"] == incident_id

    incidents = get_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.threat_score == 95
    assert incident.severity == "critical"
    assert incident.event_count == 4

    evidence = json.loads(incident.evidence_json)

    assert len(evidence) == 4

    assert {
        record["alert"]["type"]
        for record in evidence
    } == set(kinds)

    assert utc(incident.timestamp) == START
    assert utc(incident.last_seen) == (
        START + timedelta(seconds=6)
    )


def test_peak_score_preserved(
    manager, correlator
):
    manager.process(
        correlator.ingest(fs_alert(), START)
    )

    manager.process(
        correlator.ingest(
            fs_alert("mass_renames"),
            START + timedelta(seconds=2),
        )
    )

    critical = manager.process(
        correlator.ingest(
            fs_alert("high_entropy"),
            START + timedelta(seconds=4),
        )
    )

    assert critical["threat_score"] == 95

    # Earlier evidence expires, but the incident
    # remains inside its last-seen correlation window.
    later = START + timedelta(seconds=63)

    result = correlator.ingest(
        fs_alert(), later
    )

    assert result["threat_score"] == 65

    response = manager.process(result)

    assert response["action"] == "updated"
    assert response["incident_id"] == (
        critical["incident_id"]
    )
    assert response["threat_score"] == 95
    assert response["severity"] == "critical"

    incident = get_incidents(manager)[0]

    assert incident.event_count == 4
    assert incident.threat_score == 95
    assert utc(incident.last_seen) == later

    assert json.loads(incident.evidence_json) == (
        result["evidence"]
    )


def test_database_integrity(
    manager, correlator
):
    manager.process(
        correlator.ingest(fs_alert(), START)
    )

    with manager.session_factory() as session:
        assert session.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one() == 1

        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []



# Batch 2: replay, timestamps and lifecycle boundaries.


def independent_result(config, kind, timestamp=START, **changes):
    return AlertCorrelator(config).ingest(
        fs_alert(kind, **changes),
        timestamp,
    )


def incident_snapshot(manager):
    return [
        {
            column.name: getattr(incident, column.name)
            for column in Incident.__table__.columns
        }
        for incident in get_incidents(manager)
    ]


def close_incident(manager, incident_id):
    with manager.session_factory() as session:
        incident = session.get(Incident, incident_id)
        assert incident is not None
        incident.status = "closed"
        session.commit()


def test_exact_duplicate_replay(manager, correlator):
    result = correlator.ingest(fs_alert(), START)

    first = manager.process(result)
    before = incident_snapshot(manager)

    for _ in range(3):
        response = manager.process(result)

        assert response["action"] == "ignored_duplicate"
        assert response["incident_id"] == first["incident_id"]
        assert response["event_count"] == 1

    assert incident_snapshot(manager) == before


def test_stale_evidence_rejected(manager, config):
    newer = independent_result(
        config,
        "rapid_modifications",
        START + timedelta(seconds=5),
    )

    first = manager.process(newer)
    before = incident_snapshot(manager)

    stale = independent_result(
        config,
        "rapid_modifications",
        START,
    )

    response = manager.process(stale)

    assert response["action"] == "ignored_stale"
    assert response["incident_id"] == first["incident_id"]
    assert incident_snapshot(manager) == before


def test_same_timestamp_correlated_merge(manager, config):
    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    rename_correlator = AlertCorrelator(config)
    rename_correlator.ingest(fs_alert(), START)

    rename = rename_correlator.ingest(
        fs_alert("mass_renames"), START
    )

    response = manager.process(rename)

    assert response["action"] == "updated"
    assert response["threat_score"] == 70

    entropy_correlator = AlertCorrelator(config)
    entropy_correlator.ingest(fs_alert(), START)

    entropy = entropy_correlator.ingest(
        fs_alert("high_entropy"), START
    )

    response = manager.process(entropy)

    assert response["action"] == "updated"
    assert response["incident_id"] == first["incident_id"]
    assert response["threat_score"] == 95
    assert response["event_count"] == 3

    incident = get_incidents(manager)[0]

    assert len(json.loads(incident.evidence_json)) == 3
    assert utc(incident.timestamp) == START
    assert utc(incident.last_seen) == START


def test_same_timestamp_low_evidence_merge(manager, config):
    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    for kind, expected in (
        ("mass_renames", 70),
        ("high_entropy", 95),
        ("mass_extension_changes", 95),
    ):
        result = independent_result(config, kind)

        assert result["severity"] == "low"

        response = manager.process(result)

        assert response["action"] == "updated"
        assert response["incident_id"] == first["incident_id"]
        assert response["threat_score"] == expected

    incident = get_incidents(manager)[0]

    assert incident.event_count == 4
    assert len(json.loads(incident.evidence_json)) == 4
    assert utc(incident.last_seen) == START


def test_same_timestamp_subset_replay(manager, config):
    rapid = independent_result(
        config, "rapid_modifications"
    )

    rename = independent_result(
        config, "mass_renames"
    )

    manager.process(rapid)
    manager.process(rename)

    before = incident_snapshot(manager)

    for result in (rapid, rename):
        response = manager.process(result)

        assert response["action"] == "ignored_duplicate"
        assert response["threat_score"] == 70
        assert response["event_count"] == 2

    assert incident_snapshot(manager) == before


def test_same_timestamp_conflicting_evidence(manager, config):
    manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    manager.process(
        independent_result(
            config, "high_entropy"
        )
    )

    before = incident_snapshot(manager)

    conflict = independent_result(
        config,
        "high_entropy",
        entropy=7.85,
    )

    response = manager.process(conflict)

    assert response["action"] == "ignored_same_timestamp"
    assert incident_snapshot(manager) == before


@pytest.mark.parametrize("offset", [-1, 1, 59, 60, 61])
def test_low_evidence_outside_same_timestamp(
    manager, config, offset
):
    manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    before = incident_snapshot(manager)

    result = independent_result(
        config,
        "mass_renames",
        START + timedelta(seconds=offset),
    )

    response = manager.process(result)

    assert response["action"] == "skipped_low"
    assert incident_snapshot(manager) == before


@pytest.mark.parametrize(
    "offset, expected_action, expected_count",
    [
        (59, "updated", 1),
        (60, "created", 2),
        (61, "created", 2),
    ],
)
def test_incident_window_boundary(
    manager, config, offset,
    expected_action, expected_count
):
    assert config.monitoring.window_seconds == 60

    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    later = START + timedelta(seconds=offset)

    response = manager.process(
        independent_result(
            config, "rapid_modifications", later
        )
    )

    assert response["action"] == expected_action

    incidents = get_incidents(manager)

    assert len(incidents) == expected_count

    if expected_action == "updated":
        assert response["incident_id"] == first["incident_id"]
        assert response["event_count"] == 2
        assert utc(incidents[0].timestamp) == START
        assert utc(incidents[0].last_seen) == later

    else:
        assert response["incident_id"] != first["incident_id"]
        assert response["event_count"] == 1
        assert utc(incidents[0].last_seen) == START
        assert utc(incidents[1].timestamp) == later


def test_closed_incident_low_evidence_rejected(manager, config):
    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    close_incident(manager, first["incident_id"])

    before = incident_snapshot(manager)

    response = manager.process(
        independent_result(
            config, "mass_renames"
        )
    )

    assert response["action"] == "skipped_low"
    assert incident_snapshot(manager) == before


def test_closed_incident_duplicate_replay(manager, config):
    result = independent_result(
        config, "rapid_modifications"
    )

    first = manager.process(result)

    close_incident(manager, first["incident_id"])

    before = incident_snapshot(manager)

    response = manager.process(result)

    assert response["action"] == "ignored_duplicate"
    assert incident_snapshot(manager) == before


def test_closed_incident_same_timestamp_conflict(manager, config):
    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    close_incident(manager, first["incident_id"])

    before = incident_snapshot(manager)

    result = independent_result(
        config,
        "rapid_modifications",
        total_events=21,
        modifications=21,
    )

    response = manager.process(result)

    assert response["action"] == "ignored_same_timestamp"
    assert incident_snapshot(manager) == before


def test_closed_incident_new_warning_creates_new_record(
    manager, config
):
    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    close_incident(manager, first["incident_id"])

    response = manager.process(
        independent_result(
            config,
            "rapid_modifications",
            START + timedelta(seconds=1),
        )
    )

    assert response["action"] == "created"
    assert response["incident_id"] != first["incident_id"]

    incidents = get_incidents(manager)

    assert len(incidents) == 2
    assert incidents[0].status == "closed"
    assert incidents[1].status == "open"
    assert incidents[1].event_count == 1



# Batch 3: strict evidence validation.

from copy import deepcopy
from sqlalchemy import event


@pytest.fixture
def sql_trace(db_engine):
    statements = []

    def track(
        conn, cursor, statement,
        parameters, context, executemany
    ):
        statements.append(statement)

    event.listen(
        db_engine,
        "before_cursor_execute",
        track,
    )

    try:
        yield statements
    finally:
        event.remove(
            db_engine,
            "before_cursor_execute",
            track,
        )


def assert_rejected(
    manager, sql_trace, candidate,
    exception=ValueError,
):
    before = incident_snapshot(manager)
    alerts_before = [
        {
            column.name: getattr(alert, column.name)
            for column in Alert.__table__.columns
        }
        for alert in get_alerts(manager)
    ]

    sql_trace.clear()

    with pytest.raises(exception) as captured:
        manager.process(candidate)

    assert sql_trace == []

    assert incident_snapshot(manager) == before

    alerts_after = [
        {
            column.name: getattr(alert, column.name)
            for column in Alert.__table__.columns
        }
        for alert in get_alerts(manager)
    ]

    assert alerts_after == alerts_before

    return captured.value


@pytest.mark.parametrize("candidate", [
    None,
    [],
    "invalid",
    123,
])
def test_invalid_result_container(
    manager, sql_trace, candidate
):
    assert_rejected(
        manager, sql_trace, candidate,
        exception=TypeError,
    )


@pytest.mark.parametrize("field,value", [
    ("simulation_mode", False),
    ("simulation_mode", 1),
    ("process_attributed", True),
    ("window_seconds", 60.0),
    ("window_seconds", True),
    ("window_seconds", 0),
    ("window_seconds", 61),
    ("evidence_count", True),
    ("evidence_count", 1.0),
    ("evidence_count", 0),
    ("evidence_count", 2),
    ("evidence", []),
    ("evidence", None),
    ("evidence", {}),
    ("scope", "process"),
    ("scope_id", []),
    ("scope_id", [True]),
    ("scope_id", ["/tmp/outside"]),
    ("threat_score", 100),
    ("raw_score", 100),
    ("severity", "critical"),
    ("indicators", []),
    ("score_breakdown", {}),
])
def test_invalid_correlation_metadata(
    manager, config, sql_trace, field, value
):
    result = independent_result(
        config, "rapid_modifications"
    )

    candidate = deepcopy(result)
    candidate[field] = value

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("field,value", [
    ("modifications", -1),
    ("modifications", True),
    ("modifications", 20.0),
    ("modifications", "20"),
    ("modifications", 19),
    ("total_events", True),
    ("total_events", 1),
    ("renames", -1),
    ("extension_changes", -1),
    ("extension_changes", 10),
])
def test_invalid_behavior_counters(
    manager, config, sql_trace, field, value
):
    result = independent_result(
        config, "rapid_modifications"
    )

    candidate = deepcopy(result)
    candidate["evidence"][0]["alert"][field] = value

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("field", [
    "modifications",
    "renames",
    "extension_changes",
    "total_events",
    "destination_path",
])
def test_missing_behavior_fields(
    manager, config, sql_trace, field
):
    result = independent_result(
        config, "rapid_modifications"
    )

    candidate = deepcopy(result)

    del candidate["evidence"][0]["alert"][field]

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("field,value", [
    ("entropy", -1),
    ("entropy", 9),
    ("entropy", 1),
    ("entropy", True),
    ("entropy", "7.99"),
    ("entropy", float("nan")),
    ("entropy", float("inf")),
    ("entropy", float("-inf")),
    ("entropy", 10 ** 1000),
    ("threshold", 1),
    ("threshold", True),
    ("threshold", 10 ** 1000),
    ("detected", False),
])
def test_invalid_entropy_measurement(
    manager, config, sql_trace, field, value
):
    result = independent_result(
        config, "high_entropy"
    )

    candidate = deepcopy(result)
    candidate["evidence"][0]["alert"][field] = value

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("field,value", [
    ("cpu_percent", -10),
    ("cpu_percent", 10),
    ("cpu_percent", True),
    ("cpu_percent", "95.0"),
    ("cpu_percent", float("nan")),
    ("cpu_percent", float("inf")),
    ("cpu_percent", float("-inf")),
    ("cpu_percent", 10 ** 1000),
    ("threshold", 1),
    ("threshold", True),
    ("threshold", 10 ** 1000),
    ("memory_percent", -1),
    ("memory_percent", 101),
    ("memory_percent", True),
    ("memory_percent", "1.0"),
    ("memory_percent", float("nan")),
    ("memory_percent", float("inf")),
    ("process_name", 123),
    ("executable", []),
    ("detected", False),
])
def test_invalid_cpu_measurement(
    manager, config, sql_trace, field, value
):
    result = AlertCorrelator(config).ingest(
        cpu_alert(config), START
    )

    candidate = deepcopy(result)
    candidate["evidence"][0]["alert"][field] = value

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("field", [
    "cpu_percent",
    "threshold",
    "process_name",
    "executable",
    "memory_percent",
])
def test_missing_cpu_fields(
    manager, config, sql_trace, field
):
    result = AlertCorrelator(config).ingest(
        cpu_alert(config), START
    )

    candidate = deepcopy(result)

    del candidate["evidence"][0]["alert"][field]

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("value", [
    -1,
    0,
    True,
    "1700000000.0",
    float("nan"),
    float("inf"),
    float("-inf"),
    10 ** 1000,
    -(10 ** 1000),
])
def test_invalid_creation_time_normalization(
    manager, config, sql_trace, value
):
    result = AlertCorrelator(config).ingest(
        cpu_alert(config), START
    )

    candidate = deepcopy(result)

    candidate["evidence"][0]["alert"][
        "create_time"
    ] = value

    error = assert_rejected(
        manager, sql_trace, candidate
    )

    if type(value) is int and abs(value) > 10 ** 308:
        assert isinstance(
            error.__cause__, OverflowError
        )

        assert str(error) == (
            "Invalid numeric scope identity"
        )


@pytest.mark.parametrize("timestamp", [
    None,
    123,
    "invalid",
    "2026-01-01T00:00:00",
])
def test_invalid_evidence_timestamp(
    manager, config, sql_trace, timestamp
):
    result = independent_result(
        config, "rapid_modifications"
    )

    candidate = deepcopy(result)

    candidate["evidence"][0]["timestamp"] = timestamp

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_duplicate_evidence_indicator(
    manager, config, sql_trace
):
    candidate = independent_result(
        config, "rapid_modifications"
    )

    candidate["evidence"].append(
        deepcopy(candidate["evidence"][0])
    )

    candidate["evidence_count"] = 2

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_expired_evidence_rejected(
    manager, config, sql_trace
):
    correlator = AlertCorrelator(config)

    correlator.ingest(fs_alert(), START)

    candidate = correlator.ingest(
        fs_alert("mass_renames"),
        START + timedelta(seconds=2),
    )

    for record in candidate["evidence"]:
        if record["alert"]["type"] == "rapid_modifications":
            record["timestamp"] = (
                START - timedelta(seconds=58)
            ).isoformat()

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_invalid_evidence_record(
    manager, config, sql_trace
):
    candidate = independent_result(
        config, "rapid_modifications"
    )

    candidate["evidence"][0] = None

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_invalid_input_preserves_existing_incident(
    manager, config, sql_trace
):
    result = independent_result(
        config, "rapid_modifications"
    )

    first = manager.process(result)

    assert first["action"] == "created"

    candidate = deepcopy(result)

    candidate["evidence"][0]["alert"][
        "modifications"
    ] = -1

    assert_rejected(
        manager, sql_trace, candidate
    )

    replay = manager.process(result)

    assert replay["action"] == "ignored_duplicate"
    assert replay["incident_id"] == first["incident_id"]
    assert replay["event_count"] == 1



# Batch 4: scope isolation and process identity.


@pytest.fixture
def process_config(config):
    settings = config.model_copy(deep=True)
    settings.weights.cpu_spike = 50
    return settings


@pytest.fixture
def process_manager(process_config, db_engine):
    return IncidentManager(
        process_config, db_engine
    )


def process_result(
    config,
    timestamp=START,
    **changes,
):
    return AlertCorrelator(config).ingest(
        cpu_alert(config, **changes),
        timestamp,
    )


def test_filesystem_process_scope_isolation(
    process_manager, process_config
):
    manager = process_manager
    config = process_config

    filesystem = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    process = manager.process(
        process_result(config)
    )

    assert filesystem["action"] == "created"
    assert process["action"] == "created"

    assert filesystem["incident_id"] != (
        process["incident_id"]
    )

    assert filesystem["threat_score"] == 40
    assert process["threat_score"] == 50

    incidents = get_incidents(manager)

    assert len(incidents) == 2
    assert incidents[0].scope == "filesystem"
    assert incidents[1].scope == "process"

    assert json.loads(
        incidents[1].scope_key
    ) == [12345, 1700000000.0]

    assert {
        record["alert"]["type"]
        for record in json.loads(
            incidents[0].evidence_json
        )
    } == {"rapid_modifications"}

    assert {
        record["alert"]["type"]
        for record in json.loads(
            incidents[1].evidence_json
        )
    } == {"cpu_spike"}


def test_process_identity_update(
    process_manager, process_config
):
    manager = process_manager
    config = process_config

    first = manager.process(
        process_result(config)
    )

    later = START + timedelta(seconds=2)

    response = manager.process(
        process_result(
            config,
            later,
            cpu_percent=99.0,
        )
    )

    assert response["action"] == "updated"
    assert response["incident_id"] == (
        first["incident_id"]
    )
    assert response["event_count"] == 2

    incidents = get_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].scope == "process"
    assert utc(incidents[0].timestamp) == START
    assert utc(incidents[0].last_seen) == later


@pytest.mark.parametrize("pid,created", [
    (12346, 1700000000.0),
    (12345, 1700000100.0),
])
def test_distinct_process_identity(
    process_manager, process_config,
    pid, created
):
    manager = process_manager
    config = process_config

    first = manager.process(
        process_result(config)
    )

    response = manager.process(
        process_result(
            config,
            START + timedelta(seconds=1),
            pid=pid,
            create_time=created,
        )
    )

    assert response["action"] == "created"
    assert response["incident_id"] != (
        first["incident_id"]
    )

    incidents = get_incidents(manager)

    assert len(incidents) == 2

    assert json.loads(
        incidents[0].scope_key
    ) == [12345, 1700000000.0]

    assert json.loads(
        incidents[1].scope_key
    ) == [pid, created]

    assert all(
        incident.event_count == 1
        for incident in incidents
    )


@pytest.mark.parametrize("identity", [
    pytest.param(None, id="none"),
    pytest.param([], id="empty"),
    pytest.param([12345], id="short"),
    pytest.param(
        [12345, 1700000000.0, 1],
        id="extra",
    ),
    pytest.param(
        (12345, 1700000000.0),
        id="tuple",
    ),
    pytest.param(
        [True, 1700000000.0],
        id="boolean-pid",
    ),
    pytest.param(
        [12345.0, 1700000000.0],
        id="float-pid",
    ),
    pytest.param(
        [12345, True],
        id="boolean-time",
    ),
    pytest.param(
        [12345, 0],
        id="zero-time",
    ),
    pytest.param(
        [12345, float("nan")],
        id="nan-time",
    ),
    pytest.param(
        [12345, float("inf")],
        id="infinite-time",
    ),
    pytest.param(
        [12345, 10 ** 1000],
        id="extreme-time",
    ),
    pytest.param(
        [12346, 1700000000.0],
        id="different-pid",
    ),
    pytest.param(
        [12345, 1700000001.0],
        id="different-time",
    ),
])
def test_invalid_process_scope_identity(
    manager, config, sql_trace, identity
):
    candidate = process_result(config)

    candidate["scope_id"] = identity

    assert_rejected(
        manager, sql_trace, candidate
    )


@pytest.mark.parametrize("pid", [
    True, 0, -1, 12345.0, "12345",
])
def test_invalid_raw_process_pid(
    manager, config, sql_trace, pid
):
    candidate = process_result(config)

    candidate["evidence"][0]["alert"]["pid"] = pid

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_mixed_evidence_scope_rejected(
    manager, config, sql_trace
):
    candidate = independent_result(
        config, "rapid_modifications"
    )

    process = process_result(config)

    candidate["evidence"].extend(
        deepcopy(process["evidence"])
    )

    candidate["evidence_count"] = 2

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_outside_sandbox_evidence_rejected(
    manager, config, sql_trace
):
    candidate = independent_result(
        config, "rapid_modifications"
    )

    candidate["evidence"][0]["alert"][
        "file_path"
    ] = "/tmp/outside_rdrs_test.txt"

    assert_rejected(
        manager, sql_trace, candidate
    )


def test_nullable_process_metadata(
    manager, config
):
    result = process_result(
        config,
        process_name=None,
        executable=None,
        memory_percent=None,
    )

    response = manager.process(result)

    assert response["action"] == "skipped_low"
    assert get_incidents(manager) == []


def test_multicore_cpu_measurement(
    manager, config
):
    result = process_result(
        config,
        cpu_percent=250.0,
    )

    response = manager.process(result)

    assert response["action"] == "skipped_low"
    assert get_incidents(manager) == []



# Batch 5: concurrency and transaction rollback.

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


def concurrent_submit(manager, results):
    barrier = Barrier(len(results))

    def submit(result):
        barrier.wait(timeout=10)
        return manager.process(deepcopy(result))

    with ThreadPoolExecutor(
        max_workers=len(results)
    ) as executor:
        futures = [
            executor.submit(submit, result)
            for result in results
        ]

        return [
            future.result(timeout=20)
            for future in futures
        ]


def test_concurrent_duplicate_creation(manager, config):
    result = independent_result(
        config, "rapid_modifications"
    )

    responses = concurrent_submit(
        manager, [result] * 8
    )

    assert Counter(
        response["action"]
        for response in responses
    ) == {
        "created": 1,
        "ignored_duplicate": 7,
    }

    assert len({
        response["incident_id"]
        for response in responses
    }) == 1

    incidents = get_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].event_count == 1
    assert incidents[0].threat_score == 40


def test_concurrent_duplicate_update(manager, config):
    correlator = AlertCorrelator(config)

    first = manager.process(
        correlator.ingest(fs_alert(), START)
    )

    later = START + timedelta(seconds=2)

    result = correlator.ingest(
        fs_alert("mass_renames"), later
    )

    responses = concurrent_submit(
        manager, [result] * 8
    )

    assert Counter(
        response["action"]
        for response in responses
    ) == {
        "updated": 1,
        "ignored_duplicate": 7,
    }

    assert all(
        response["incident_id"] == first["incident_id"]
        for response in responses
    )

    incident = get_incidents(manager)[0]

    assert incident.threat_score == 70
    assert incident.event_count == 2
    assert utc(incident.last_seen) == later


def test_concurrent_low_evidence_merge(manager, config):
    first = manager.process(
        independent_result(
            config, "rapid_modifications"
        )
    )

    rename = independent_result(
        config, "mass_renames"
    )

    entropy = independent_result(
        config, "high_entropy"
    )

    responses = concurrent_submit(
        manager, [rename, entropy] * 4
    )

    assert Counter(
        response["action"]
        for response in responses
    ) == {
        "updated": 2,
        "ignored_duplicate": 6,
    }

    assert all(
        response["incident_id"] == first["incident_id"]
        for response in responses
    )

    incidents = get_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.threat_score == 95
    assert incident.severity == "critical"
    assert incident.event_count == 3
    assert utc(incident.last_seen) == START

    assert len(
        json.loads(incident.evidence_json)
    ) == 3

    before = incident_snapshot(manager)

    replays = concurrent_submit(
        manager, [rename, entropy] * 4
    )

    assert all(
        response["action"] == "ignored_duplicate"
        for response in replays
    )

    assert incident_snapshot(manager) == before


def test_concurrent_distinct_process_scopes(
    process_manager, process_config
):
    manager = process_manager
    config = process_config

    results = [
        process_result(config, pid=12345 + index)
        for index in range(8)
    ]

    responses = concurrent_submit(
        manager, results
    )

    assert all(
        response["action"] == "created"
        for response in responses
    )

    assert len({
        response["incident_id"]
        for response in responses
    }) == 8

    incidents = get_incidents(manager)

    assert len(incidents) == 8

    assert {
        json.loads(incident.scope_key)[0]
        for incident in incidents
    } == set(range(12345, 12353))

    assert all(
        incident.scope == "process"
        and incident.threat_score == 50
        and incident.event_count == 1
        for incident in incidents
    )

    with manager.session_factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []


@pytest.mark.parametrize(
    "existing_incident", [False, True]
)
def test_transaction_failure_rollback(
    manager, config, db_engine,
    existing_incident
):
    correlator = AlertCorrelator(config)

    result = correlator.ingest(
        fs_alert(), START
    )

    if existing_incident:
        manager.process(result)

        result = correlator.ingest(
            fs_alert("mass_renames"),
            START + timedelta(seconds=2),
        )

    before = incident_snapshot(manager)
    telemetry_before = telemetry_snapshot(manager)
    injected = []

    def fail_after_write(
        conn, cursor, statement,
        parameters, context, executemany
    ):
        normalized = statement.strip().upper()

        if normalized.startswith(
            ("INSERT INTO INCIDENTS", "UPDATE INCIDENTS")
        ):
            injected.append(normalized)

            raise RuntimeError(
                "Injected transaction failure"
            )

    event.listen(
        db_engine,
        "after_cursor_execute",
        fail_after_write,
    )

    try:
        with pytest.raises(
            RuntimeError,
            match="Injected transaction failure",
        ):
            manager.process(result)

    finally:
        event.remove(
            db_engine,
            "after_cursor_execute",
            fail_after_write,
        )

    assert len(injected) == 1
    assert incident_snapshot(manager) == before
    assert telemetry_snapshot(manager) == telemetry_before

    # Verify that processing recovers after rollback.
    response = manager.process(result)

    assert response["action"] == (
        "updated" if existing_incident
        else "created"
    )

    assert response["event_count"] == (
        2 if existing_incident else 1
    )

    assert response["threat_score"] == (
        70 if existing_incident else 40
    )

    assert len(get_incidents(manager)) == 1

    incident_id = response["incident_id"]
    expected = [(40, "warning", incident_id)]

    if existing_incident:
        expected.append((70, "critical", incident_id))

    assert_detection_telemetry(manager, expected)

    with manager.session_factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []



# Batch 6: persistence and database recovery.

from app.database.connection import create_database_engine


def test_incident_persistence_after_reopen(
    config, tmp_path
):
    database = tmp_path / "persistence.db"

    engine = initialize_database(database)

    try:
        manager = IncidentManager(config, engine)
        correlator = AlertCorrelator(config)

        first = manager.process(
            correlator.ingest(fs_alert(), START)
        )

        critical = manager.process(
            correlator.ingest(
                fs_alert("mass_renames"),
                START + timedelta(seconds=2),
            )
        )

        assert first["action"] == "created"
        assert critical["action"] == "updated"
        assert critical["threat_score"] == 70

        before = incident_snapshot(manager)

    finally:
        engine.dispose()

    assert database.is_file()
    assert database.stat().st_size > 0

    reopened = create_database_engine(database)

    try:
        manager = IncidentManager(config, reopened)

        assert incident_snapshot(manager) == before
        assert_detection_telemetry(manager, [(40, "warning", first["incident_id"]), (70, "critical", first["incident_id"])])

        incident = get_incidents(manager)[0]

        assert incident.id == first["incident_id"]
        assert incident.threat_score == 70
        assert incident.severity == "critical"
        assert incident.event_count == 2
        assert incident.status == "open"
        assert incident.simulation_mode is True

        assert utc(incident.timestamp) == START

        assert utc(incident.last_seen) == (
            START + timedelta(seconds=2)
        )

        assert len(
            json.loads(incident.evidence_json)
        ) == 2

    finally:
        reopened.dispose()


def test_replay_protection_after_reopen(
    config, tmp_path
):
    database = tmp_path / "replay.db"

    engine = initialize_database(database)

    try:
        manager = IncidentManager(config, engine)

        correlator = AlertCorrelator(config)

        stale = correlator.ingest(
            fs_alert(), START
        )

        manager.process(stale)

        latest = correlator.ingest(
            fs_alert("mass_renames"),
            START + timedelta(seconds=2),
        )

        critical = manager.process(latest)

        before = incident_snapshot(manager)

    finally:
        engine.dispose()

    reopened = create_database_engine(database)

    try:
        manager = IncidentManager(config, reopened)

        duplicate = manager.process(latest)

        assert duplicate["action"] == (
            "ignored_duplicate"
        )

        assert duplicate["incident_id"] == (
            critical["incident_id"]
        )

        stale_response = manager.process(stale)

        assert stale_response["action"] == (
            "ignored_stale"
        )

        assert incident_snapshot(manager) == before

    finally:
        reopened.dispose()


def test_incident_escalation_after_reopen(
    config, tmp_path
):
    database = tmp_path / "escalation.db"

    engine = initialize_database(database)

    try:
        manager = IncidentManager(config, engine)

        correlator = AlertCorrelator(config)

        first = manager.process(
            correlator.ingest(fs_alert(), START)
        )

        manager.process(
            correlator.ingest(
                fs_alert("mass_renames"),
                START + timedelta(seconds=2),
            )
        )

    finally:
        engine.dispose()

    reopened = create_database_engine(database)

    try:
        manager = IncidentManager(config, reopened)

        # Explicitly rebuild the in-memory correlator
        # using synthetic historical evidence.
        correlator = AlertCorrelator(config)

        correlator.ingest(fs_alert(), START)

        correlator.ingest(
            fs_alert("mass_renames"),
            START + timedelta(seconds=2),
        )

        later = START + timedelta(seconds=4)

        result = correlator.ingest(
            fs_alert("high_entropy"), later
        )

        response = manager.process(result)

        assert response["action"] == "updated"
        assert response["incident_id"] == (
            first["incident_id"]
        )

        assert response["threat_score"] == 95
        assert response["severity"] == "critical"
        assert response["event_count"] == 3

        incident = get_incidents(manager)[0]

        assert utc(incident.timestamp) == START
        assert utc(incident.last_seen) == later

        assert json.loads(
            incident.evidence_json
        ) == result["evidence"]

        before = incident_snapshot(manager)

    finally:
        reopened.dispose()

    third_engine = create_database_engine(database)

    try:
        manager = IncidentManager(config, third_engine)

        assert incident_snapshot(manager) == before
        assert len(get_incidents(manager)) == 1
        assert_detection_telemetry(manager, [(40, "warning", first["incident_id"]), (70, "critical", first["incident_id"]), (95, "critical", first["incident_id"])])

        with manager.session_factory() as session:
            assert session.execute(
                text("PRAGMA foreign_keys")
            ).scalar_one() == 1

            assert session.execute(
                text("PRAGMA integrity_check")
            ).scalar_one() == "ok"

            assert session.execute(
                text("PRAGMA foreign_key_check")
            ).fetchall() == []

    finally:
        third_engine.dispose()


def test_closed_incident_persistence(
    config, tmp_path
):
    database = tmp_path / "closed.db"

    engine = initialize_database(database)

    try:
        manager = IncidentManager(config, engine)

        result = independent_result(
            config, "rapid_modifications"
        )

        first = manager.process(result)

        close_incident(
            manager, first["incident_id"]
        )

        before = incident_snapshot(manager)

    finally:
        engine.dispose()

    reopened = create_database_engine(database)

    try:
        manager = IncidentManager(config, reopened)

        assert incident_snapshot(manager) == before

        assert get_incidents(manager)[0].status == (
            "closed"
        )

        replay = manager.process(result)

        assert replay["action"] == (
            "ignored_duplicate"
        )

        low = manager.process(
            independent_result(
                config, "mass_renames"
            )
        )

        assert low["action"] == "skipped_low"

        assert incident_snapshot(manager) == before

        newer = manager.process(
            independent_result(
                config,
                "rapid_modifications",
                START + timedelta(seconds=1),
            )
        )

        assert newer["action"] == "created"

        assert newer["incident_id"] != (
            first["incident_id"]
        )

        incidents = get_incidents(manager)

        assert len(incidents) == 2
        assert incidents[0].status == "closed"
        assert incidents[1].status == "open"

    finally:
        reopened.dispose()



# Batch 8: final coverage gap remediation.

from types import SimpleNamespace


def test_manager_rejects_non_sqlite_engine(config):
    engine = SimpleNamespace(
        dialect=SimpleNamespace(
            name="postgresql"
        )
    )

    with pytest.raises(
        ValueError,
        match="SQLite engine required",
    ):
        IncidentManager(config, engine)


@pytest.mark.parametrize("offset", [
    0, 330, -300,
])
def test_timezone_aware_utc_conversion(offset):
    local_timezone = timezone(
        timedelta(minutes=offset)
    )

    local_timestamp = START.astimezone(
        local_timezone
    )

    converted = IncidentManager._utc(
        local_timestamp
    )

    assert converted == START
    assert converted.tzinfo is timezone.utc


@pytest.mark.parametrize("kind,field", [
    ("high_entropy", "entropy"),
    ("cpu_spike", "cpu_percent"),
])
def test_defensive_unconfirmed_detection(
    manager, config, sql_trace,
    kind, field
):
    if kind == "high_entropy":
        alert = fs_alert(kind)
    else:
        alert = cpu_alert(config)

    alert["detected"] = False

    sql_trace.clear()

    # Direct internal validator test because
    # the correlator rejects this input earlier.
    with pytest.raises(
        ValueError,
        match=f"Detection not confirmed: {field}",
    ):
        manager._validate_alert(alert)

    assert sql_trace == []
    assert get_incidents(manager) == []
    assert get_alerts(manager) == []


def test_defensive_zero_creation_time(
    manager, config, sql_trace
):
    alert = cpu_alert(config)

    alert["create_time"] = 0

    sql_trace.clear()

    # Exercise the redundant defensive guard.
    with pytest.raises(
        ValueError,
        match="Invalid process creation time",
    ):
        manager._validate_alert(alert)

    assert sql_trace == []
    assert get_incidents(manager) == []
    assert get_alerts(manager) == []


@pytest.mark.parametrize("age", [
    60, 61, -1,
])
def test_invalid_persisted_merge_evidence_age(
    manager, config, age
):
    result = independent_result(
        config, "rapid_modifications"
    )

    first = manager.process(result)

    assert first["action"] == "created"

    # Deliberately introduce inconsistent evidence
    # into the temporary test database only.
    with manager.session_factory() as session:
        incident = session.get(
            Incident, first["incident_id"]
        )

        records = json.loads(
            incident.evidence_json
        )

        records[0]["timestamp"] = (
            START - timedelta(seconds=age)
        ).isoformat()

        incident.evidence_json = json.dumps(
            records,
            sort_keys=True,
            separators=(",", ":"),
        )

        session.commit()

    before = incident_snapshot(manager)
    telemetry_before = telemetry_snapshot(manager)

    incoming = independent_result(
        config, "mass_renames"
    )

    response = manager.process(incoming)

    assert response["action"] == (
        "ignored_same_timestamp"
    )

    assert incident_snapshot(manager) == before
    assert telemetry_snapshot(manager) == telemetry_before
    assert len(get_incidents(manager)) == 1
    assert_detection_telemetry(manager, [(40, "warning", first["incident_id"])])

    with manager.session_factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []


def test_integer_process_creation_time(
    process_manager, process_config
):
    manager = process_manager
    config = process_config

    first = manager.process(
        process_result(
            config,
            create_time=1700000000,
        )
    )

    second = manager.process(
        process_result(
            config,
            START + timedelta(seconds=1),
            create_time=1700000000.0,
        )
    )

    assert first["action"] == "created"
    assert second["action"] == "updated"

    assert first["incident_id"] == (
        second["incident_id"]
    )

    incidents = get_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].event_count == 2

    identity = json.loads(
        incidents[0].scope_key
    )

    assert identity == [
        12345, 1700000000.0
    ]

    assert type(identity[1]) is float


def telemetry_snapshot(manager):
    with manager.session_factory() as session:
        return tuple(
            [
                tuple(
                    getattr(row, column.name)
                    for column in model.__table__.columns
                )
                for row in session.scalars(
                    select(model).order_by(model.id)
                )
            ]
            for model in (Alert, ThreatScore)
        )


def assert_detection_telemetry(manager, expected):
    with manager.session_factory() as session:
        alerts = session.scalars(
            select(Alert).order_by(Alert.id)
        ).all()

        scores = session.scalars(
            select(ThreatScore).order_by(ThreatScore.id)
        ).all()

        assert len(alerts) == len(scores) == len(expected)

        assert sorted(
            (s.score, s.severity, s.incident_id or 0)
            for s in scores
        ) == sorted(
            (score, severity, incident_id or 0)
            for score, severity, incident_id in expected
        )

        fingerprints = set()

        for alert, score in zip(alerts, scores):
            assert alert.timestamp == score.timestamp
            assert alert.severity == score.severity
            assert alert.incident_id == score.incident_id
            assert alert.acknowledged is False
            assert score.simulation_mode is True
            assert isinstance(score.fingerprint, str)
            assert len(score.fingerprint) == 64
            assert all(
                c in "0123456789abcdef"
                for c in score.fingerprint
            )
            assert score.fingerprint not in fingerprints
            fingerprints.add(score.fingerprint)
