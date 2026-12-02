"""Security tests for canonical authorization serialization."""

import stat
from dataclasses import replace
from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from app.core.authorization_serialization import (
    FIELD_NAMES,
    serialize_authorization,
    deserialize_authorization,
)
from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)
from app.database.models import (
    Base,
    Incident,
    ResponseAuthorizationRecord,
)


@pytest.fixture
def authorization():
    timestamp = datetime(
        2026, 1, 1, 12, 0, 0,
        tzinfo=timezone.utc,
    )

    return ResponseAuthorization(
        authorization_id=uuid4(),
        event_id=uuid4(),
        binding_id=uuid4(),
        incident_id=1,
        incident_event_count=2,
        event_fingerprint="a" * 64,
        correlation_sha256="b" * 64,
        source_relative_path="data/sandbox/sample.txt",
        source_signature=(
            1, 2, stat.S_IFREG | 0o600,
            1, 10, 100, 100,
        ),
        observed_at=timestamp,
        correlated_at=timestamp,
        claimed_at=timestamp,
        status="claimed",
        simulation_mode=True,
    )


@pytest.fixture
def record(authorization):
    return serialize_authorization(authorization)


def test_canonical_round_trip(authorization, record):
    restored = deserialize_authorization(record)

    assert restored == authorization
    assert restored is not authorization
    assert serialize_authorization(restored) == record
    assert len(record) == 14


def test_canonical_encoding(authorization, record):
    assert record["authorization_id"] == str(
        authorization.authorization_id
    )
    assert record["observed_at"] == (
        "2026-01-01T12:00:00.000000+00:00"
    )
    assert record["source_signature"] == (
        "[1,2,33152,1,10,100,100]"
    )
    assert record["simulation_mode"] is True


def test_deterministic_serialization(authorization):
    assert serialize_authorization(
        authorization
    ) == serialize_authorization(authorization)


def test_serialization_does_not_mutate_record(
    authorization, record
):
    snapshot = record.copy()

    deserialize_authorization(record)

    assert record == snapshot
    assert serialize_authorization(authorization) == snapshot


@pytest.mark.parametrize("field", FIELD_NAMES)
def test_missing_field_rejected(record, field):
    del record[field]

    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(record)


def test_additional_field_rejected(record):
    record["unexpected"] = True

    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(record)


@pytest.mark.parametrize("value", [
    None, [], (), "invalid", 123, True,
])
def test_invalid_record_type(value):
    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(value)


@pytest.mark.parametrize("value", [
    None, {}, [], "invalid", 123, True,
])
def test_invalid_authorization_type(value):
    with pytest.raises(ResponseAuthorizationError):
        serialize_authorization(value)


@pytest.mark.parametrize("field", [
    "authorization_id", "event_id", "binding_id",
])
@pytest.mark.parametrize("value", [
    None,
    123,
    UUID(int=0),
    "invalid",
    "00000000-0000-0000-0000-000000000000",
    "ABCDEFAB-1234-4ABC-8ABC-ABCDEFABCDEF",
    "abcdefab12344abc8abcabcdefabcdef",
    "abcdefab-1234-1abc-8abc-abcdefabcdef",
])
def test_invalid_uuid_encoding(record, field, value):
    record[field] = value

    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(record)


@pytest.mark.parametrize("field", [
    "observed_at", "correlated_at", "claimed_at",
])
@pytest.mark.parametrize("value", [
    None,
    123,
    "2026-01-01T12:00:00Z",
    "2026-01-01T12:00:00.000000Z",
    "2026-01-01T12:00:00+00:00",
    "2026-01-01T12:00:00.000000",
    "2026-01-01 12:00:00.000000+00:00",
    "2026-01-01T12:00:00.000000+05:30",
    "2026-01-01T12:00:00.000000-00:00",
    "2026-02-30T12:00:00.000000+00:00",
])
def test_invalid_timestamp_encoding(record, field, value):
    record[field] = value

    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(record)


@pytest.mark.parametrize("value", [
    None,
    123,
    [],
    "",
    "{}",
    "null",
    "[",
    "[]",
    "[1,2,33152,1,10,100]",
    "[1,2,33152,1,10,100,100,100]",
    "[true,2,33152,1,10,100,100]",
    "[1.0,2,33152,1,10,100,100]",
    "[1,2,33152,1,10,100,NaN]",
    "[1,2,33152,1,10,100,Infinity]",
    "[1, 2,33152,1,10,100,100]",
    "[1,2,33152,1,10,100,100] ",
    "[1,2,33152,1,10,-0,100]",
    "x" * 513,
])
def test_invalid_signature_encoding(record, value):
    record["source_signature"] = value

    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(record)


@pytest.mark.parametrize("field,value", [
    ("incident_id", True),
    ("incident_id", 0),
    ("incident_id", "1"),
    ("incident_event_count", 1.0),
    ("incident_event_count", -1),
    ("incident_event_count", 1 << 63),
    ("event_fingerprint", "A" * 64),
    ("event_fingerprint", "a" * 63),
    ("correlation_sha256", "g" * 64),
    ("source_relative_path", "data/sandbox/../outside"),
    ("source_relative_path", "/data/sandbox/file"),
    ("status", "authorized"),
    ("status", "CLAIMED"),
    ("simulation_mode", False),
    ("simulation_mode", 1),
    ("simulation_mode", "true"),
])
def test_invalid_domain_values(record, field, value):
    record[field] = value

    with pytest.raises(ResponseAuthorizationError):
        deserialize_authorization(record)


@pytest.mark.parametrize(
    "status",
    sorted(ResponseAuthorization.ALLOWED_STATUSES),
)
def test_supported_status_round_trip(authorization, status):
    updated = replace(authorization, status=status)

    assert deserialize_authorization(
        serialize_authorization(updated)
    ) == updated


def test_signature_storage_limit(authorization):
    updated = replace(
        authorization,
        source_signature=(
            1, 2, stat.S_IFREG | 0o600,
            1, 10, 10 ** 600, 100,
        ),
    )

    with pytest.raises(ResponseAuthorizationError):
        serialize_authorization(updated)


def test_sqlite_round_trip(authorization, record):
    engine = create_engine("sqlite:///:memory:")

    @event.listens_for(engine, "connect")
    def enable_foreign_keys(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")

    try:
        Base.metadata.create_all(engine)

        with Session(engine) as session:
            session.add(Incident(
                id=1,
                severity="critical",
                threat_score=90,
                description="Synthetic serialization test",
                simulation_mode=True,
                status="open",
            ))
            session.flush()

            session.add(ResponseAuthorizationRecord(**record))
            session.commit()

        with Session(engine) as session:
            stored = session.get(
                ResponseAuthorizationRecord,
                record["authorization_id"],
            )

            assert stored is not None

            values = {
                name: getattr(stored, name)
                for name in FIELD_NAMES
            }

            assert values == record
            assert values["simulation_mode"] is True
            assert deserialize_authorization(
                values
            ) == authorization

    finally:
        engine.dispose()


@pytest.mark.parametrize("error_type", [
    ValueError,
    TypeError,
    OverflowError,
])
def test_signature_serialization_exception(
    authorization, monkeypatch, error_type
):
    from app.core import authorization_serialization

    original_error = error_type(
        "Synthetic serialization failure"
    )

    def fail_serialization(*args, **kwargs):
        raise original_error

    with monkeypatch.context() as patch:
        patch.setattr(
            authorization_serialization.json,
            "dumps",
            fail_serialization,
        )

        with pytest.raises(
            ResponseAuthorizationError,
            match="Invalid authorization signature encoding",
        ) as captured:
            serialize_authorization(authorization)

        assert captured.value.__cause__ is original_error

    assert deserialize_authorization(
        serialize_authorization(authorization)
    ) == authorization
