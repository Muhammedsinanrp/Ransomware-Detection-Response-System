"""Protect newly staged receipts against clock changes."""

from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import select, text

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import DetectionReceipt
from app.database.detection_receipt_retention import (
    prune_detection_receipts,
)
from app.database.detection_pending_repository import (
    DetectionPendingRepository,
)


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(
        tmp_path / "receipt_protection.db"
    )

    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def seed(factory):
    now = datetime.now(timezone.utc)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        for index in range(1, 6):
            fingerprint = format(index, "064x")

            session.add(DetectionReceipt(
                incoming_fingerprint=fingerprint,
                effective_fingerprint=fingerprint,
                outcome="persisted",
                incident_id=None,
                committed_at=now + timedelta(seconds=index),
                simulation_mode=True,
            ))

        session.commit()


def retained(factory):
    with factory() as session:
        return set(session.scalars(
            select(DetectionReceipt.incoming_fingerprint)
        ).all())


def test_current_receipt_protected(factory):
    seed(factory)

    protected = format(1, "064x")

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        assert prune_detection_receipts(
            session, 2,
            protected_fingerprint=protected,
        ) == 2

        session.commit()

    assert retained(factory) == {
        protected,
        format(4, "064x"),
        format(5, "064x"),
    }


def test_current_and_pending_protected(factory):
    seed(factory)

    current = format(1, "064x")
    pending = format(2, "064x")

    repository = DetectionPendingRepository(factory)
    assert repository.remember(pending) is True

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        assert prune_detection_receipts(
            session, 2,
            protected_fingerprint=current,
        ) == 1

        session.commit()

    assert retained(factory) == {
        current,
        pending,
        format(4, "064x"),
        format(5, "064x"),
    }


def test_current_already_retained(factory):
    seed(factory)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        assert prune_detection_receipts(
            session, 2,
            protected_fingerprint=format(5, "064x"),
        ) == 3

        session.commit()

    assert retained(factory) == {
        format(4, "064x"),
        format(5, "064x"),
    }


def test_protected_pruning_rollback(factory):
    seed(factory)
    before = retained(factory)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        prune_detection_receipts(
            session, 1,
            protected_fingerprint=format(1, "064x"),
        )

        session.rollback()

    assert retained(factory) == before


@pytest.mark.parametrize(
    "invalid",
    [True, 1, "", "a" * 63, "A" * 64, "g" * 64, [], {}],
)
def test_invalid_protected_fingerprint(factory, invalid):
    seed(factory)
    before = retained(factory)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        with pytest.raises(
            ValueError,
            match="Invalid protected fingerprint",
        ):
            prune_detection_receipts(
                session, 1,
                protected_fingerprint=invalid,
            )

        session.rollback()

    assert retained(factory) == before
