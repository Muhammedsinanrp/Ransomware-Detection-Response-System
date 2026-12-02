"""Filesystem telemetry storage regression tests."""

from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.event_storage import persist_file_event
from app.database.models import FileEvent


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(tmp_path / "events.db")
    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def records(factory):
    with factory() as session:
        return list(session.scalars(
            select(FileEvent).order_by(FileEvent.id)
        ))


@pytest.mark.parametrize("event_type", [
    "created", "modified", "deleted", "moved",
])
def test_event_roundtrip(factory, event_type):
    destination = (
        "data/sandbox/sample.locked"
        if event_type == "moved" else None
    )

    entropy = (
        7.95 if event_type in ("created", "modified")
        else None
    )

    event_id = persist_file_event(
        factory,
        event_type,
        "data/sandbox/sample.txt",
        destination_path=destination,
        entropy=entropy,
    )

    saved = records(factory)[0]

    assert saved.id == event_id
    assert saved.event_type == event_type
    assert saved.file_path == "data/sandbox/sample.txt"
    assert saved.destination_path == destination
    assert saved.entropy == entropy
    assert saved.process_id is None
    assert saved.timestamp is not None
    assert saved.file_extension == (
        ".locked" if event_type == "moved" else ".txt"
    )


def test_path_object(factory):
    persist_file_event(
        factory, "created", Path("data/sandbox/test.txt")
    )
    assert records(factory)[0].file_path == (
        "data/sandbox/test.txt"
    )


def test_extensionless_file(factory):
    persist_file_event(factory, "created", "data/sandbox/README")
    assert records(factory)[0].file_extension is None


@pytest.mark.parametrize("value", [
    None, "", 123, True, [], "a" * 4097, "bad\\x00path",
])
def test_invalid_path(factory, value):
    with pytest.raises(ValueError):
        persist_file_event(factory, "created", value)

    assert records(factory) == []


@pytest.mark.parametrize("event_type", [
    None, True, 123, [], "", "opened", "unknown",
])
def test_invalid_event_type(factory, event_type):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, event_type, "data/sandbox/test.txt"
        )


@pytest.mark.parametrize("value", [
    -1, 8.1, True, False, "7.5",
    float("nan"), float("inf"), -float("inf"),
])
def test_invalid_entropy(factory, value):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, "modified",
            "data/sandbox/test.txt", entropy=value,
        )


@pytest.mark.parametrize("value", [0, 4.5, 8])
def test_valid_entropy(factory, value):
    persist_file_event(
        factory, "modified",
        "data/sandbox/test.txt", entropy=value,
    )
    assert records(factory)[0].entropy == value


@pytest.mark.parametrize("event_type", ["deleted", "moved"])
def test_unexpected_entropy(factory, event_type):
    destination = (
        "data/sandbox/new.txt"
        if event_type == "moved" else None
    )

    with pytest.raises(ValueError):
        persist_file_event(
            factory, event_type,
            "data/sandbox/test.txt",
            destination_path=destination,
            entropy=5,
        )


def test_missing_rename_destination(factory):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, "moved", "data/sandbox/test.txt"
        )


def test_unexpected_destination(factory):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, "created", "data/sandbox/test.txt",
            destination_path="data/sandbox/new.txt",
        )


@pytest.mark.parametrize("value", [
    datetime(2026, 12, 2), "2026-12-02", 123, True,
])
def test_invalid_timestamp(factory, value):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, "created",
            "data/sandbox/test.txt", timestamp=value,
        )


def test_timestamp_normalized_to_utc(factory):
    timestamp = datetime(
        2026, 12, 2, 12, 0,
        tzinfo=timezone(timedelta(hours=5, minutes=30)),
    )

    persist_file_event(
        factory, "created",
        "data/sandbox/test.txt", timestamp=timestamp,
    )

    expected = timestamp.astimezone(timezone.utc)
    actual = records(factory)[0].timestamp

    assert actual.replace(tzinfo=timezone.utc) == expected


@pytest.mark.parametrize("limit", [
    0, -1, True, False, None, "100", 1.5, 1000001,
])
def test_invalid_retention(factory, limit):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, "created",
            "data/sandbox/test.txt", max_records=limit,
        )


def test_extension_limit(factory):
    with pytest.raises(ValueError):
        persist_file_event(
            factory, "created",
            "data/sandbox/test." + "a" * 256,
        )


def test_retention_keeps_latest_events(factory):
    for index in range(6):
        persist_file_event(
            factory, "created",
            f"data/sandbox/{index}.txt",
            max_records=3,
        )

    saved = records(factory)

    assert len(saved) == 3
    assert [row.file_path for row in saved] == [
        "data/sandbox/3.txt",
        "data/sandbox/4.txt",
        "data/sandbox/5.txt",
    ]


def test_transaction_rollback(factory):
    for index in range(3):
        persist_file_event(
            factory, "created",
            f"data/sandbox/{index}.txt",
            max_records=3,
        )

    with factory() as session:
        session.execute(text("""
            CREATE TRIGGER reject_event_pruning
            BEFORE DELETE ON file_events
            BEGIN
                SELECT RAISE(ABORT, 'simulated pruning failure');
            END
        """))
        session.commit()

    with pytest.raises(IntegrityError):
        persist_file_event(
            factory, "created",
            "data/sandbox/3.txt", max_records=3,
        )

    assert [row.file_path for row in records(factory)] == [
        "data/sandbox/0.txt",
        "data/sandbox/1.txt",
        "data/sandbox/2.txt",
    ]

    with factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_event_pruning"
        ))
        session.commit()

    persist_file_event(
        factory, "created",
        "data/sandbox/3.txt", max_records=3,
    )

    assert [row.file_path for row in records(factory)] == [
        "data/sandbox/1.txt",
        "data/sandbox/2.txt",
        "data/sandbox/3.txt",
    ]
