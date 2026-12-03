"""Persistent detection recovery repository regression tests."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import text

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.detection_identity import detection_fingerprint
from app.database.detection_pending_repository import (
    DetectionPendingRepository,
    PendingDetectionError,
)
from tests.test_incident_manager import independent_result


A = "a" * 64
B = "b" * 64


@pytest.fixture
def environment(tmp_path):
    database = tmp_path / "recovery.db"
    engine = initialize_database(database)

    try:
        factory = create_session_factory(engine)
        repository = DetectionPendingRepository(factory)
        yield repository, factory, engine, database
    finally:
        engine.dispose()


def test_invalid_factory():
    with pytest.raises(TypeError):
        DetectionPendingRepository(None)


def test_empty_journal(environment):
    repository, _, _, _ = environment
    assert repository.pending_fingerprint() is None


def test_remember(environment):
    repository, _, _, _ = environment

    assert repository.remember(A) is True
    assert repository.pending_fingerprint() == A


def test_idempotent_remember(environment):
    repository, _, _, _ = environment

    assert repository.remember(A) is True
    assert repository.remember(A) is False
    assert repository.pending_fingerprint() == A


def test_conflicting_remember(environment):
    repository, _, _, _ = environment

    repository.remember(A)

    with pytest.raises(PendingDetectionError):
        repository.remember(B)

    assert repository.pending_fingerprint() == A


@pytest.mark.parametrize(
    "invalid",
    [
        None, True, 123, "", b"a" * 64,
        "a" * 63, "a" * 65,
        "A" * 64, "g" * 64, " " * 64,
    ],
)
@pytest.mark.parametrize("operation", ["remember", "reconcile"])
def test_invalid_fingerprint(environment, invalid, operation):
    repository, _, _, _ = environment

    with pytest.raises(ValueError):
        getattr(repository, operation)(invalid)

    assert repository.pending_fingerprint() is None


def test_empty_reconciliation(environment):
    repository, _, _, _ = environment

    assert repository.reconcile(A) is False


def test_missing_receipt(environment):
    repository, _, _, _ = environment

    repository.remember(A)

    assert repository.reconcile(A) is False
    assert repository.pending_fingerprint() == A


def test_mismatched_reconciliation(environment):
    repository, _, _, _ = environment

    repository.remember(A)

    with pytest.raises(PendingDetectionError):
        repository.reconcile(B)

    assert repository.pending_fingerprint() == A


def create_detection(environment):
    repository, factory, engine, _ = environment

    config = load_config()
    manager = IncidentManager(config, engine)

    result = independent_result(config, "high_entropy")

    fingerprint = detection_fingerprint(
        manager._validate(result)
    )

    repository.remember(fingerprint)
    manager.process(result)

    return fingerprint


def test_committed_receipt_reconciliation(environment):
    repository, _, _, _ = environment

    fingerprint = create_detection(environment)

    assert repository.reconcile(fingerprint) is True
    assert repository.pending_fingerprint() is None
    assert repository.reconcile(fingerprint) is False


def test_restart_pending_identity(environment):
    repository, _, _, database = environment

    repository.remember(A)

    reopened = initialize_database(database)

    try:
        recovered = DetectionPendingRepository(
            create_session_factory(reopened)
        )

        assert recovered.pending_fingerprint() == A
        assert recovered.reconcile(A) is False
        assert recovered.pending_fingerprint() == A
    finally:
        reopened.dispose()


def test_restart_committed_receipt(environment):
    _, _, _, database = environment

    fingerprint = create_detection(environment)

    reopened = initialize_database(database)

    try:
        recovered = DetectionPendingRepository(
            create_session_factory(reopened)
        )

        assert recovered.pending_fingerprint() == fingerprint
        assert recovered.reconcile(fingerprint) is True
        assert recovered.pending_fingerprint() is None
    finally:
        reopened.dispose()


def test_concurrent_identical_registration(environment):
    repository, _, _, _ = environment
    barrier = Barrier(8)

    def register(_):
        barrier.wait(timeout=10)
        return repository.remember(A)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(register, range(8)))

    assert results.count(True) == 1
    assert results.count(False) == 7
    assert repository.pending_fingerprint() == A


def test_concurrent_conflicting_registration(environment):
    repository, _, _, _ = environment
    barrier = Barrier(2)

    def register(fingerprint):
        barrier.wait(timeout=10)

        try:
            return fingerprint, repository.remember(fingerprint)
        except PendingDetectionError:
            return fingerprint, "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(register, [A, B]))

    winners = [
        fingerprint
        for fingerprint, result in results
        if result is True
    ]

    assert len(winners) == 1
    assert sum(result == "conflict" for _, result in results) == 1
    assert repository.pending_fingerprint() == winners[0]


def test_concurrent_reconciliation(environment):
    repository, _, _, _ = environment
    fingerprint = create_detection(environment)
    barrier = Barrier(8)

    def reconcile(_):
        barrier.wait(timeout=10)
        return repository.reconcile(fingerprint)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(reconcile, range(8)))

    assert results.count(True) == 1
    assert results.count(False) == 7
    assert repository.pending_fingerprint() is None


def test_insert_failure_rolls_back(environment):
    repository, factory, _, _ = environment

    with factory() as session:
        session.execute(text(
            "CREATE TRIGGER reject_pending_insert "
            "BEFORE INSERT ON detection_pending "
            "BEGIN SELECT RAISE(ABORT, 'injected failure'); END"
        ))
        session.commit()

    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        repository.remember(A)

    assert repository.pending_fingerprint() is None

    with factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_pending_insert"
        ))
        session.commit()

    assert repository.remember(A) is True


def test_delete_failure_preserves_pending(environment):
    repository, factory, _, _ = environment
    fingerprint = create_detection(environment)

    with factory() as session:
        session.execute(text(
            "CREATE TRIGGER reject_pending_delete "
            "BEFORE DELETE ON detection_pending "
            "BEGIN SELECT RAISE(ABORT, 'injected failure'); END"
        ))
        session.commit()

    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        repository.reconcile(fingerprint)

    assert repository.pending_fingerprint() == fingerprint

    with factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_pending_delete"
        ))
        session.commit()

    assert repository.reconcile(fingerprint) is True


def test_reconciliation_after_telemetry_pruning(environment):
    repository, factory, _, _ = environment
    fingerprint = create_detection(environment)

    with factory() as session:
        session.execute(text("DELETE FROM alerts"))
        session.execute(text("DELETE FROM threat_scores"))
        session.commit()

    assert repository.reconcile(fingerprint) is True
    assert repository.pending_fingerprint() is None


def test_database_integrity(environment):
    repository, factory, _, _ = environment
    repository.remember(A)

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
