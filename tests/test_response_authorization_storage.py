"""Database constraints for persistent response authorization."""

from uuid import uuid4

import pytest
from sqlalchemy import create_engine, event, insert, delete
from sqlalchemy.exc import IntegrityError

from app.database.models import (
    Base,
    Incident,
    ResponseAuthorizationRecord,
)


@pytest.fixture
def connection():
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(dbapi_connection, _):
        dbapi_connection.execute("PRAGMA foreign_keys = ON")

    try:
        Base.metadata.create_all(engine)

        with engine.begin() as conn:
            conn.execute(insert(Incident.__table__).values(
                id=1,
                severity="critical",
                threat_score=90,
                description="Authorization storage test",
                status="open",
                simulation_mode=True,
            ))
            yield conn
    finally:
        engine.dispose()


def valid_record():
    return {
        "authorization_id": str(uuid4()),
        "event_id": str(uuid4()),
        "binding_id": str(uuid4()),
        "incident_id": 1,
        "incident_event_count": 1,
        "event_fingerprint": uuid4().hex + uuid4().hex,
        "correlation_sha256": "b" * 64,
        "source_relative_path": "data/sandbox/test.txt",
        "source_signature": "[1,2,33188,1,10,100,100]",
        "observed_at": "2026-11-30T10:00:00.000000Z",
        "correlated_at": "2026-11-30T10:00:01.000000Z",
        "claimed_at": "2026-11-30T10:00:02.000000Z",
        "status": "claimed",
        "simulation_mode": True,
    }


def store(connection, record):
    connection.execute(
        insert(ResponseAuthorizationRecord.__table__).values(**record)
    )


def test_valid_authorization(connection):
    store(connection, valid_record())


@pytest.mark.parametrize("field", [
    "authorization_id",
    "event_id",
    "binding_id",
    "event_fingerprint",
])
def test_duplicate_claim_rejected(connection, field):
    first = valid_record()
    second = valid_record()
    second[field] = first[field]

    store(connection, first)

    with pytest.raises(IntegrityError):
        store(connection, second)


@pytest.mark.parametrize("field,value", [
    ("incident_id", 999),
    ("incident_event_count", 0),
    ("incident_event_count", -1),
    ("incident_event_count", 1.5),
    ("simulation_mode", False),
    ("status", "unauthorized"),
    ("status", ""),
    ("event_fingerprint", "a" * 63),
    ("event_fingerprint", "a" * 65),
    ("event_fingerprint", "G" * 64),
    ("event_fingerprint", "A" * 64),
    ("correlation_sha256", "x" * 64),
    ("correlation_sha256", "b" * 63),
    ("correlation_sha256", "b" * 65),
])
def test_invalid_record_rejected(connection, field, value):
    record = valid_record()
    record[field] = value

    with pytest.raises(IntegrityError):
        store(connection, record)


@pytest.mark.parametrize("first,second", [
    ("authorization_id", "event_id"),
    ("authorization_id", "binding_id"),
    ("event_id", "binding_id"),
])
def test_identical_identifiers_rejected(connection, first, second):
    record = valid_record()
    record[second] = record[first]

    with pytest.raises(IntegrityError):
        store(connection, record)


@pytest.mark.parametrize("field", list(valid_record()))
def test_null_field_rejected(connection, field):
    record = valid_record()
    record[field] = None

    with pytest.raises(IntegrityError):
        store(connection, record)


@pytest.mark.parametrize("status", [
    "claimed",
    "executing",
    "completed",
    "failed",
    "recovery_required",
])
def test_allowed_status(connection, status):
    record = valid_record()
    record["status"] = status
    store(connection, record)


def test_referenced_incident_deletion_rejected(connection):
    store(connection, valid_record())

    with pytest.raises(IntegrityError):
        connection.execute(
            delete(Incident.__table__).where(Incident.id == 1)
        )
