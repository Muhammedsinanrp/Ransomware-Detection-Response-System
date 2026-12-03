"""Regression tests for bounded detection receipt retention."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import DetectionReceipt
from app.database.detection_pending_repository import (
    DetectionPendingRepository,
)
from app.database.detection_receipt_retention import (
    prune_detection_receipts,
)


START = datetime(2026, 1, 1, tzinfo=timezone.utc)

FINGERPRINTS = [
    format(index, "064x")
    for index in range(1, 11)
]


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(
        tmp_path / "retention.db"
    )

    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def seed(factory, count=10, same_timestamp=False):
    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        for index, fingerprint in enumerate(
            FINGERPRINTS[:count]
        ):
            session.add(
                DetectionReceipt(
                    incoming_fingerprint=fingerprint,
                    effective_fingerprint=fingerprint,
                    outcome="persisted",
                    incident_id=None,
                    committed_at=START + timedelta(
                        seconds=0 if same_timestamp else index
                    ),
                    simulation_mode=True,
                )
            )

        session.commit()


def retained(factory):
    with factory() as session:
        return set(session.scalars(
            select(
                DetectionReceipt.incoming_fingerprint
            )
        ).all())


def prune(factory, limit, commit=True):
    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        deleted = prune_detection_receipts(
            session, limit
        )

        if commit:
            session.commit()
        else:
            session.rollback()

        return deleted


def test_empty_database(factory):
    assert prune(factory, 3) == 0
    assert retained(factory) == set()


@pytest.mark.parametrize("limit", [1, 3, 5, 10, 20])
def test_retention_limit(factory, limit):
    seed(factory)

    expected_count = min(limit, 10)

    assert prune(factory, limit) == 10 - expected_count

    assert retained(factory) == set(
        FINGERPRINTS[-expected_count:]
    )


def test_rollback(factory):
    seed(factory)

    assert prune(factory, 3, commit=False) == 7

    assert retained(factory) == set(FINGERPRINTS)


def test_repeated_retention(factory):
    seed(factory)

    assert prune(factory, 3) == 7
    assert prune(factory, 3) == 0

    assert retained(factory) == set(
        FINGERPRINTS[-3:]
    )


def test_deterministic_timestamp_ties(factory):
    seed(factory, same_timestamp=True)

    assert prune(factory, 3) == 7

    assert retained(factory) == set(
        FINGERPRINTS[-3:]
    )


def test_old_pending_receipt_protected(factory):
    seed(factory)

    repository = DetectionPendingRepository(factory)
    protected = FINGERPRINTS[0]

    assert repository.remember(protected) is True
    assert prune(factory, 3) == 6

    assert retained(factory) == (
        set(FINGERPRINTS[-3:]) | {protected}
    )

    assert repository.pending_fingerprint() == protected


def test_recent_pending_receipt_protected(factory):
    seed(factory)

    repository = DetectionPendingRepository(factory)
    protected = FINGERPRINTS[-1]

    assert repository.remember(protected) is True
    assert prune(factory, 3) == 7

    assert retained(factory) == set(
        FINGERPRINTS[-3:]
    )

    assert repository.pending_fingerprint() == protected


def test_missing_pending_receipt(factory):
    seed(factory)

    repository = DetectionPendingRepository(factory)
    unresolved = "b" * 64

    assert repository.remember(unresolved) is True
    assert prune(factory, 3) == 7

    assert repository.pending_fingerprint() == unresolved
    assert repository.reconcile(unresolved) is False


def test_reconciled_receipt_can_be_pruned(factory):
    seed(factory)

    repository = DetectionPendingRepository(factory)
    protected = FINGERPRINTS[0]

    repository.remember(protected)

    assert prune(factory, 3) == 6
    assert protected in retained(factory)

    assert repository.reconcile(protected) is True

    assert prune(factory, 3) == 1
    assert protected not in retained(factory)


def test_protected_receipt_with_minimum_limit(factory):
    seed(factory)

    repository = DetectionPendingRepository(factory)
    repository.remember(FINGERPRINTS[0])

    assert prune(factory, 1) == 8

    assert retained(factory) == {
        FINGERPRINTS[0],
        FINGERPRINTS[-1],
    }


@pytest.mark.parametrize(
    "invalid",
    [
        None, True, False, 0, -1,
        1.5, "3", [], {}, 1000001,
    ],
)
def test_invalid_retention_limit(factory, invalid):
    seed(factory)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            ValueError,
            match="Invalid receipt retention limit",
        ):
            prune_detection_receipts(session, invalid)

        session.rollback()

    assert retained(factory) == set(FINGERPRINTS)


def test_transaction_required(factory):
    with factory() as session:
        with pytest.raises(
            RuntimeError,
            match="Existing transaction required",
        ):
            prune_detection_receipts(session, 3)


def test_maximum_valid_limit(factory):
    seed(factory)

    assert prune(factory, 1000000) == 0

    assert retained(factory) == set(FINGERPRINTS)


def test_database_integrity(factory):
    seed(factory)

    repository = DetectionPendingRepository(factory)
    repository.remember(FINGERPRINTS[0])

    prune(factory, 3)

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
