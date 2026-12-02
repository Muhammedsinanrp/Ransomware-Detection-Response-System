"""Tests for transactional detection telemetry storage."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.detection_storage import persist_detection
from app.database.models import Alert, Incident, ThreatScore


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(
        tmp_path / "detections.db"
    )

    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def detection_data():
    return {
        "score": 25,
        "severity": "low",
        "scope": "filesystem",
        "scope_key": json.dumps(["/sandbox"]),
        "timestamp": datetime.now(timezone.utc),
        "evidence_json": json.dumps([
            {
                "alert": {
                    "type": "high_entropy",
                    "simulation_mode": True,
                },
            },
        ]),
    }


def records(factory, model):
    with factory() as session:
        return list(
            session.scalars(
                select(model).order_by(model.id)
            )
        )


def save(factory, data=None, **kwargs):
    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        result = persist_detection(
            session,
            detection_data() if data is None else data,
            **kwargs,
        )

        session.commit()
        return result


def test_low_severity_persistence(factory):
    alert_id, score_id = save(factory)

    alerts = records(factory, Alert)
    scores = records(factory, ThreatScore)

    assert len(alerts) == 1
    assert len(scores) == 1
    assert records(factory, Incident) == []

    alert = alerts[0]
    score = scores[0]

    assert alert.id == alert_id
    assert score.id == score_id
    assert alert.severity == "low"
    assert alert.acknowledged is False
    assert alert.incident_id is None
    assert score.incident_id is None
    assert score.score == 25
    assert score.scope == "filesystem"
    assert score.simulation_mode is True
    assert json.loads(score.indicators_json) == [
        "high_entropy"
    ]
    assert "score=25" in alert.message
    assert alert.timestamp == score.timestamp


def test_incident_association(factory):
    data = detection_data()
    data["score"] = 70
    data["severity"] = "critical"

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        incident = Incident(
            timestamp=data["timestamp"],
            last_seen=data["timestamp"],
            severity="critical",
            threat_score=70,
            description="Simulated test incident",
            status="open",
            simulation_mode=True,
            scope=data["scope"],
            scope_key=data["scope_key"],
            evidence_json=data["evidence_json"],
            event_count=1,
        )

        session.add(incident)
        session.flush()

        incident_id = incident.id

        persist_detection(
            session,
            data,
            incident_id=incident_id,
        )

        session.commit()

    assert records(factory, Alert)[0].incident_id == incident_id
    assert records(factory, ThreatScore)[0].incident_id == incident_id
    assert len(records(factory, Incident)) == 1


def test_independent_retention(factory):
    for score in range(10, 16):
        data = detection_data()
        data["score"] = score

        save(
            factory,
            data,
            alert_max_records=2,
            threat_score_max_records=3,
        )

    alerts = records(factory, Alert)
    scores = records(factory, ThreatScore)

    assert len(alerts) == 2
    assert len(scores) == 3
    assert [item.score for item in scores] == [
        13, 14, 15
    ]
    assert "score=14" in alerts[0].message
    assert "score=15" in alerts[1].message


def test_minimum_retention(factory):
    for _ in range(4):
        save(
            factory,
            alert_max_records=1,
            threat_score_max_records=1,
        )

    assert len(records(factory, Alert)) == 1
    assert len(records(factory, ThreatScore)) == 1


def test_caller_rollback(factory):
    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))
        persist_detection(session, detection_data())
        session.rollback()

    assert records(factory, Alert) == []
    assert records(factory, ThreatScore) == []


def test_transaction_required(factory):
    with factory() as session:
        with pytest.raises(RuntimeError):
            persist_detection(
                session,
                detection_data(),
            )

    assert records(factory, Alert) == []
    assert records(factory, ThreatScore) == []


def test_foreign_key_failure(factory):
    with pytest.raises(IntegrityError):
        save(factory, incident_id=999999)

    assert records(factory, Alert) == []
    assert records(factory, ThreatScore) == []


def test_score_insert_failure_is_atomic(factory):
    with factory() as session:
        session.execute(text("""
            CREATE TRIGGER reject_score_insert
            BEFORE INSERT ON threat_scores
            BEGIN
                SELECT RAISE(ABORT, 'test failure');
            END
        """))
        session.commit()

    with pytest.raises(IntegrityError):
        save(factory)

    assert records(factory, Alert) == []
    assert records(factory, ThreatScore) == []

    with factory() as session:
        session.execute(
            text("DROP TRIGGER reject_score_insert")
        )
        session.commit()

    save(factory)

    assert len(records(factory, Alert)) == 1
    assert len(records(factory, ThreatScore)) == 1


def test_pruning_failure_is_atomic(factory):
    save(factory)

    with factory() as session:
        session.execute(text("""
            CREATE TRIGGER reject_score_pruning
            BEFORE DELETE ON threat_scores
            BEGIN
                SELECT RAISE(ABORT, 'test failure');
            END
        """))
        session.commit()

    data = detection_data()
    data["score"] = 30

    with pytest.raises(IntegrityError):
        save(
            factory,
            data,
            alert_max_records=1,
            threat_score_max_records=1,
        )

    assert len(records(factory, Alert)) == 1
    assert len(records(factory, ThreatScore)) == 1
    assert records(factory, ThreatScore)[0].score == 25
    assert "score=25" in records(factory, Alert)[0].message


def test_utc_normalization(factory):
    data = detection_data()

    data["timestamp"] = datetime(
        2026, 12, 2, 15, 30,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )

    save(factory, data)

    expected = datetime(2026, 12, 2, 10, 0)

    assert records(factory, Alert)[0].timestamp.replace(
        tzinfo=None
    ) == expected

    assert records(factory, ThreatScore)[0].timestamp.replace(
        tzinfo=None
    ) == expected


@pytest.mark.parametrize("score", [0, 25, 40, 70, 100])
def test_valid_score(factory, score):
    data = detection_data()
    data["score"] = score

    save(factory, data)

    assert records(factory, ThreatScore)[0].score == score


@pytest.mark.parametrize("field,value", [
    ("score", -1),
    ("score", 101),
    ("score", True),
    ("score", 25.0),
    ("score", "25"),
    ("severity", "invalid"),
    ("scope", "unknown"),
    ("scope_key", ""),
    ("scope_key", None),
    ("scope_key", "{}"),
    ("scope_key", "[]"),
    ("scope_key", "invalid-json"),
    ("timestamp", None),
    ("timestamp", datetime(2026, 12, 2)),
    ("evidence_json", "[]"),
    ("evidence_json", "{}"),
    ("evidence_json", "invalid-json"),
])
def test_invalid_detection_data(factory, field, value):
    data = detection_data()
    data[field] = value

    with pytest.raises(ValueError):
        save(factory, data)

    assert records(factory, Alert) == []
    assert records(factory, ThreatScore) == []


@pytest.mark.parametrize("indicator", [
    "invalid",
    123,
    None,
])
def test_invalid_indicator(factory, indicator):
    data = detection_data()
    evidence = json.loads(data["evidence_json"])
    evidence[0]["alert"]["type"] = indicator
    data["evidence_json"] = json.dumps(evidence)

    with pytest.raises(ValueError):
        save(factory, data)


def test_duplicate_indicator(factory):
    data = detection_data()
    evidence = json.loads(data["evidence_json"])
    data["evidence_json"] = json.dumps(
        evidence + evidence
    )

    with pytest.raises(ValueError):
        save(factory, data)


@pytest.mark.parametrize("value", [False, None, 1, "true"])
def test_simulation_evidence_required(factory, value):
    data = detection_data()
    evidence = json.loads(data["evidence_json"])
    evidence[0]["alert"]["simulation_mode"] = value
    data["evidence_json"] = json.dumps(evidence)

    with pytest.raises(ValueError):
        save(factory, data)


@pytest.mark.parametrize("field", [
    "alert_max_records",
    "threat_score_max_records",
])
@pytest.mark.parametrize("value", [
    0, -1, 1000001, True, 1.0, "100", None,
])
def test_invalid_retention(factory, field, value):
    with pytest.raises(ValueError):
        save(factory, **{field: value})


@pytest.mark.parametrize("value", [
    0, -1, True, 1.0, "1", 2**63,
])
def test_invalid_incident_identifier(factory, value):
    with pytest.raises(ValueError):
        save(factory, incident_id=value)


def test_invalid_data_container(factory):
    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(TypeError):
            persist_detection(session, [])


def test_database_integrity(factory):
    save(factory)

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
