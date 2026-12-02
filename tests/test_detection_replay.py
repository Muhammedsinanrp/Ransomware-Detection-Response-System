"""Persistent detection replay and concurrency regression tests."""

import json
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.detection_identity import detection_fingerprint
from app.database.detection_storage import (
    persist_detection,
    persist_unique_detection,
)
from app.database.models import Alert, ThreatScore


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "replay.db"
    engine = initialize_database(path)

    try:
        yield path, create_session_factory(engine)
    finally:
        engine.dispose()


def sample():
    timestamp = datetime(
        2026, 12, 2, 10, 0,
        tzinfo=timezone.utc,
    )

    return {
        "scope": "filesystem",
        "scope_key": json.dumps(["/sandbox"]),
        "timestamp": timestamp,
        "score": 25,
        "severity": "low",
        "evidence_json": json.dumps([
            {
                "timestamp": timestamp.isoformat(),
                "alert": {
                    "type": "high_entropy",
                    "entropy": 8.0,
                    "file_path": "/sandbox/test.txt",
                    "simulation_mode": True,
                },
            },
        ]),
    }


def save(factory, data, **kwargs):
    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        result = persist_unique_detection(
            session, data, **kwargs
        )

        session.commit()
        return result


def records(factory, model):
    with factory() as session:
        return list(
            session.scalars(
                select(model).order_by(model.id)
            )
        )


def assert_counts(factory, alerts, scores):
    assert len(records(factory, Alert)) == alerts
    assert len(records(factory, ThreatScore)) == scores


def test_fingerprint_persisted(database):
    _, factory = database
    data = sample()

    result = save(factory, data)

    assert result is not None
    assert_counts(factory, 1, 1)

    score = records(factory, ThreatScore)[0]

    assert score.fingerprint == detection_fingerprint(data)
    assert score.id == result[1]


def test_identical_replay(database):
    _, factory = database
    data = sample()

    assert save(factory, data) is not None

    for _ in range(10):
        assert save(factory, deepcopy(data)) is None

    assert_counts(factory, 1, 1)


def test_replay_after_database_reopen(database):
    path, factory = database
    data = sample()

    save(factory, data)

    engine = initialize_database(path)

    try:
        reopened = create_session_factory(engine)

        assert save(reopened, data) is None
        assert_counts(reopened, 1, 1)
    finally:
        engine.dispose()


def test_equivalent_json_replay(database):
    _, factory = database
    data = sample()

    save(factory, data)

    modified = deepcopy(data)

    for field in ("scope_key", "evidence_json"):
        modified[field] = json.dumps(
            json.loads(data[field]),
            indent=4,
            sort_keys=True,
        )

    assert save(factory, modified) is None
    assert_counts(factory, 1, 1)


def test_equivalent_timezone_replay(database):
    _, factory = database
    data = sample()

    save(factory, data)

    modified = deepcopy(data)

    offset = timezone(timedelta(hours=5, minutes=30))

    modified["timestamp"] = data["timestamp"].astimezone(
        offset
    )

    evidence = json.loads(modified["evidence_json"])
    evidence[0]["timestamp"] = modified["timestamp"].isoformat()

    modified["evidence_json"] = json.dumps(evidence)

    assert save(factory, modified) is None
    assert_counts(factory, 1, 1)


def test_distinct_observation(database):
    _, factory = database
    data = sample()

    save(factory, data)

    modified = deepcopy(data)

    evidence = json.loads(modified["evidence_json"])
    evidence[0]["alert"]["file_path"] = "/sandbox/other.txt"

    modified["evidence_json"] = json.dumps(evidence)

    assert save(factory, modified) is not None
    assert_counts(factory, 2, 2)


@pytest.mark.parametrize("workers", [2, 4, 8])
def test_concurrent_duplicate_rejection(database, workers):
    _, factory = database
    data = sample()
    barrier = Barrier(workers)

    def submit():
        barrier.wait(timeout=10)
        return save(factory, deepcopy(data))

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(submit)
            for _ in range(workers)
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert sum(
        result is not None for result in results
    ) == 1

    assert_counts(factory, 1, 1)


def test_rollback_allows_retry(database):
    _, factory = database
    data = sample()

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        assert persist_unique_detection(
            session, data
        ) is not None

        session.rollback()

    assert_counts(factory, 0, 0)

    assert save(factory, data) is not None
    assert_counts(factory, 1, 1)


def test_pruned_fingerprint_allows_reinsertion(database):
    _, factory = database
    original = sample()

    modified = deepcopy(original)
    modified["timestamp"] += timedelta(seconds=1)

    evidence = json.loads(modified["evidence_json"])
    evidence[0]["timestamp"] = modified["timestamp"].isoformat()
    modified["evidence_json"] = json.dumps(evidence)

    save(
        factory,
        original,
        alert_max_records=1,
        threat_score_max_records=1,
    )

    save(
        factory,
        modified,
        alert_max_records=1,
        threat_score_max_records=1,
    )

    assert_counts(factory, 1, 1)

    assert save(
        factory,
        original,
        alert_max_records=1,
        threat_score_max_records=1,
    ) is not None

    assert_counts(factory, 1, 1)

    assert records(factory, ThreatScore)[0].fingerprint == (
        detection_fingerprint(original)
    )


def test_duplicate_does_not_prune(database):
    _, factory = database
    original = sample()

    save(factory, original)

    modified = deepcopy(original)
    modified["timestamp"] += timedelta(seconds=1)

    save(factory, modified)

    assert save(
        factory,
        original,
        alert_max_records=1,
        threat_score_max_records=1,
    ) is None

    assert_counts(factory, 2, 2)


@pytest.mark.parametrize("fingerprint", [
    "",
    "a" * 63,
    "a" * 65,
    "A" * 64,
    "g" * 64,
    123,
    True,
])
def test_invalid_fingerprint(database, fingerprint):
    _, factory = database

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            ValueError,
            match="Invalid detection fingerprint",
        ):
            persist_detection(
                session,
                sample(),
                fingerprint=fingerprint,
            )

        session.rollback()

    assert_counts(factory, 0, 0)


def test_fingerprint_mismatch(database):
    _, factory = database

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            ValueError,
            match="Detection fingerprint mismatch",
        ):
            persist_detection(
                session,
                sample(),
                fingerprint="0" * 64,
            )

        session.rollback()

    assert_counts(factory, 0, 0)


def test_existing_transaction_required(database):
    _, factory = database

    with factory() as session:
        with pytest.raises(
            RuntimeError,
            match="Existing transaction required",
        ):
            persist_unique_detection(session, sample())


@pytest.mark.parametrize("field", [
    "alert_max_records",
    "threat_score_max_records",
])
def test_invalid_replay_retention(database, field):
    _, factory = database

    with pytest.raises(ValueError):
        save(factory, sample(), **{field: 0})

    assert_counts(factory, 0, 0)


def test_database_uniqueness_backstop(database):
    _, factory = database
    data = sample()

    save(factory, data)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(IntegrityError):
            persist_detection(
                session,
                data,
                fingerprint=detection_fingerprint(data),
            )

        session.rollback()

    assert_counts(factory, 1, 1)


def test_failed_insert_does_not_consume_identity(database):
    _, factory = database
    data = sample()

    with factory() as session:
        session.execute(text("""
            CREATE TRIGGER reject_detection_score
            BEFORE INSERT ON threat_scores
            BEGIN
                SELECT RAISE(ABORT, 'test failure');
            END
        """))
        session.commit()

    with pytest.raises(IntegrityError):
        save(factory, data)

    assert_counts(factory, 0, 0)

    with factory() as session:
        session.execute(
            text("DROP TRIGGER reject_detection_score")
        )
        session.commit()

    assert save(factory, data) is not None
    assert_counts(factory, 1, 1)


def test_database_integrity_after_replay(database):
    _, factory = database

    for _ in range(10):
        save(factory, sample())

    assert_counts(factory, 1, 1)

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
