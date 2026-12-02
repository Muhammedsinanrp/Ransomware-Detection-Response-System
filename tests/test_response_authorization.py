\
"""Permanent structural security tests for response authorization."""

from dataclasses import fields, replace, FrozenInstanceError
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
from uuid import UUID, uuid1, uuid4
import stat

import pytest

from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)

from app.core.response_manager import ResponseManager


TIMESTAMP = datetime(
    2026, 1, 1, 12, 0, 0,
    tzinfo=timezone.utc,
)

SIGNATURE = (
    1,
    2,
    stat.S_IFREG | 0o600,
    1,
    10,
    100,
    100,
)

MAX_INTEGER = (1 << 63) - 1


@pytest.fixture
def authorization(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]

    assert not tmp_path.resolve().is_relative_to(root)

    monkeypatch.chdir(tmp_path)

    record = ResponseAuthorization(
        authorization_id=uuid4(),
        event_id=uuid4(),
        binding_id=uuid4(),
        incident_id=1,
        incident_event_count=2,
        event_fingerprint=sha256(
            b"synthetic-event"
        ).hexdigest(),
        correlation_sha256=sha256(
            b"synthetic-correlation"
        ).hexdigest(),
        source_relative_path="data/sandbox/sample.txt",
        source_signature=SIGNATURE,
        observed_at=TIMESTAMP,
        correlated_at=TIMESTAMP,
        claimed_at=TIMESTAMP,
        status="claimed",
        simulation_mode=True,
    )

    yield record

    assert not list(tmp_path.iterdir())


def test_valid_authorization(authorization):
    assert authorization.status == "claimed"
    assert authorization.simulation_mode is True
    assert len(fields(authorization)) == 14
    assert type(hash(authorization)) is int
    assert not hasattr(authorization, "__dict__")


def test_frozen_authorization(authorization):
    with pytest.raises(FrozenInstanceError):
        authorization.status = "completed"


def test_independent_replacement(authorization):
    snapshot = replace(authorization)

    assert snapshot == authorization
    assert snapshot is not authorization


@pytest.mark.parametrize(
    "status",
    [
        "claimed",
        "executing",
        "completed",
        "failed",
        "recovery_required",
    ],
)
def test_recognized_status(authorization, status):
    assert replace(
        authorization,
        status=status,
    ).status == status


@pytest.mark.parametrize(
    "value",
    [False, None, 0, 1, "true"],
)
def test_invalid_simulation_mode(authorization, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, simulation_mode=value)


@pytest.mark.parametrize(
    "field",
    ["authorization_id", "event_id", "binding_id"],
)
@pytest.mark.parametrize(
    "value",
    [None, str(uuid4()), uuid1(), UUID(int=0), 123],
)
def test_invalid_uuid(authorization, field, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, **{field: value})


@pytest.mark.parametrize(
    "target,source",
    [
        ("event_id", "authorization_id"),
        ("binding_id", "event_id"),
        ("binding_id", "authorization_id"),
    ],
)
def test_identity_collision(authorization, target, source):
    with pytest.raises(ResponseAuthorizationError):
        replace(
            authorization,
            **{target: getattr(authorization, source)},
        )


@pytest.mark.parametrize(
    "field",
    ["incident_id", "incident_event_count"],
)
@pytest.mark.parametrize(
    "value",
    [None, True, False, 0, -1, 1.0, "1", MAX_INTEGER + 1],
)
def test_invalid_integer(authorization, field, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, **{field: value})


@pytest.mark.parametrize(
    "field",
    ["incident_id", "incident_event_count"],
)
@pytest.mark.parametrize("value", [1, MAX_INTEGER])
def test_integer_boundaries(authorization, field, value):
    updated = replace(authorization, **{field: value})

    assert getattr(updated, field) == value


@pytest.mark.parametrize(
    "field",
    ["event_fingerprint", "correlation_sha256"],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        "",
        "a" * 63,
        "a" * 65,
        "A" * 64,
        "g" * 64,
        "a" * 64 + chr(10),
    ],
)
def test_invalid_digest(authorization, field, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, **{field: value})


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        123,
        "/data/sandbox/sample.txt",
        "data/sandbox",
        "data/sandbox/../outside.txt",
        "data/sandbox/./sample.txt",
        "data//sandbox/sample.txt",
        "data/quarantine/sample.txt",
        "data/sandbox/sample.txt/",
        "data/sandbox/a" + chr(0) + "b",
        "data/sandbox/a" + chr(10) + "b",
        "data/sandbox/a" + chr(0xD800),
        "data/sandbox/" + "a" * 4096,
    ],
)
def test_invalid_source_path(authorization, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, source_relative_path=value)


@pytest.mark.parametrize(
    "value",
    [
        "data/sandbox/a",
        "data/sandbox/nested/sample.txt",
        "data/sandbox/file with spaces.txt",
        "data/sandbox/" + "a" * 4083,
    ],
)
def test_valid_lexical_path(authorization, value):
    assert replace(
        authorization,
        source_relative_path=value,
    ).source_relative_path == value


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        list(SIGNATURE),
        SIGNATURE[:-1],
        SIGNATURE + (1,),
        (True,) + SIGNATURE[1:],
        (-1,) + SIGNATURE[1:],
        (1, 0) + SIGNATURE[2:],
        SIGNATURE[:2] + (stat.S_IFDIR,) + SIGNATURE[3:],
        SIGNATURE[:2] + (stat.S_IFLNK,) + SIGNATURE[3:],
        SIGNATURE[:3] + (2,) + SIGNATURE[4:],
        SIGNATURE[:4] + (-1,) + SIGNATURE[5:],
        SIGNATURE[:4] + (
            ResponseManager.MAX_FILE_BYTES + 1,
        ) + SIGNATURE[5:],
    ],
)
def test_invalid_signature(authorization, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, source_signature=value)


@pytest.mark.parametrize(
    "size",
    [0, ResponseManager.MAX_FILE_BYTES],
)
def test_signature_size_boundaries(authorization, size):
    signature = SIGNATURE[:4] + (size,) + SIGNATURE[5:]

    assert replace(
        authorization,
        source_signature=signature,
    ).source_signature == signature


def test_pre_epoch_signature_timestamps(authorization):
    signature = SIGNATURE[:5] + (-1, -1)

    assert replace(
        authorization,
        source_signature=signature,
    ).source_signature == signature


@pytest.mark.parametrize(
    "field",
    ["observed_at", "correlated_at", "claimed_at"],
)
@pytest.mark.parametrize(
    "value",
    [
        None,
        123,
        TIMESTAMP.isoformat(),
        TIMESTAMP.replace(tzinfo=None),
        TIMESTAMP.astimezone(
            timezone(timedelta(hours=5, minutes=30))
        ),
    ],
)
def test_invalid_timestamp(authorization, field, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, **{field: value})


@pytest.mark.parametrize(
    "field,value",
    [
        (
            "observed_at",
            TIMESTAMP + timedelta(microseconds=1),
        ),
        (
            "observed_at",
            TIMESTAMP - timedelta(
                seconds=5,
                microseconds=1,
            ),
        ),
        (
            "correlated_at",
            TIMESTAMP - timedelta(microseconds=1),
        ),
        (
            "claimed_at",
            TIMESTAMP - timedelta(microseconds=1),
        ),
    ],
)
def test_invalid_timestamp_order(authorization, field, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, **{field: value})


@pytest.mark.parametrize("seconds", [0, 5])
def test_correlation_delay_boundaries(authorization, seconds):
    timestamp = TIMESTAMP + timedelta(seconds=seconds)

    updated = replace(
        authorization,
        correlated_at=timestamp,
        claimed_at=timestamp,
    )

    assert updated.correlated_at == timestamp


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        1,
        "",
        "CLAIMED",
        "pending",
        "authorized",
        "claimed ",
    ],
)
def test_invalid_status(authorization, value):
    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, status=value)


def test_failed_validation_preserves_original(authorization):
    snapshot = replace(authorization)

    with pytest.raises(ResponseAuthorizationError):
        replace(authorization, simulation_mode=False)

    assert authorization == snapshot


def test_distinct_authorization_records(authorization):
    updated = replace(
        authorization,
        authorization_id=uuid4(),
    )

    assert updated != authorization
    assert updated.event_id == authorization.event_id


def test_structural_status_is_not_execution_permission(
    authorization,
):
    """Document structural status validation, not a transition."""

    updated = replace(
        authorization,
        status="completed",
    )

    assert updated.status == "completed"
    assert authorization.status == "claimed"


def test_record_reconstruction_is_not_replay_protection(
    authorization,
):
    assert replace(authorization) == authorization
