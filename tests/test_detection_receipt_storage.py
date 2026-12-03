"""Transactional detection receipt storage tests."""

from datetime import datetime, timezone

import pytest
from sqlalchemy import select, text

from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import (
    DetectionReceipt,
    Incident,
    ThreatScore,
)
from app.database.detection_receipt_storage import (
    stage_detection_receipt,
)


A = "a" * 64
B = "b" * 64
C = "c" * 64
NOW = datetime(2026, 12, 3, tzinfo=timezone.utc)


@pytest.fixture
def factory(tmp_path):
    engine = initialize_database(tmp_path / "receipt.db")

    try:
        yield create_session_factory(engine)
    finally:
        engine.dispose()


def add_incident(session):
    incident = Incident(
        timestamp=NOW,
        last_seen=NOW,
        severity="warning",
        threat_score=65,
        description="Synthetic receipt test",
        status="open",
        simulation_mode=True,
        scope="filesystem",
        scope_key='["sandbox"]',
        evidence_json="[]",
        event_count=1,
    )
    session.add(incident)
    session.flush()
    return incident.id


def add_score(session, fingerprint=B, incident_id=None):
    score = ThreatScore(
        fingerprint=fingerprint,
        timestamp=NOW,
        score=25 if incident_id is None else 65,
        severity="low" if incident_id is None else "warning",
        scope="filesystem",
        scope_key='["sandbox"]',
        incident_id=incident_id,
        indicators_json='["high_entropy"]',
        simulation_mode=True,
    )
    session.add(score)
    session.flush()
    return score


def begin(session):
    session.execute(text("BEGIN IMMEDIATE"))


def test_existing_transaction_required(factory):
    with factory() as session:
        with pytest.raises(
            RuntimeError, match="Existing transaction"
        ):
            stage_detection_receipt(session, A, A)


@pytest.mark.parametrize("value", [
    None, True, 123, "", "a" * 63, "a" * 65,
    "A" * 64, "g" * 64, " " * 64,
])
@pytest.mark.parametrize("field", ["incoming", "effective"])
def test_invalid_fingerprint(factory, value, field):
    with factory() as session:
        begin(session)

        incoming = value if field == "incoming" else A
        effective = value if field == "effective" else A

        with pytest.raises(
            ValueError, match="Invalid receipt fingerprint"
        ):
            stage_detection_receipt(
                session, incoming, effective
            )


@pytest.mark.parametrize("value", [
    True, False, 0, -1, 1.0, "1", 2**63,
])
def test_invalid_incident_identifier(factory, value):
    with factory() as session:
        begin(session)

        with pytest.raises(
            ValueError, match="Invalid receipt incident"
        ):
            stage_detection_receipt(
                session, A, A, incident_id=value
            )


def test_merged_receipt_requires_incident(factory):
    with factory() as session:
        begin(session)

        with pytest.raises(
            ValueError, match="Merged receipt requires"
        ):
            stage_detection_receipt(session, A, B)


def test_missing_effective_detection(factory):
    with factory() as session:
        begin(session)

        with pytest.raises(
            RuntimeError, match="Effective detection not persisted"
        ):
            stage_detection_receipt(session, A, A)


def test_unlinked_receipt_commit(factory):
    with factory() as session:
        begin(session)
        add_score(session, A)

        receipt = stage_detection_receipt(session, A, A)

        assert receipt.outcome == "persisted"
        assert receipt.incident_id is None
        assert receipt.simulation_mode is True
        assert session.in_transaction()

        session.commit()

    with factory() as session:
        receipt = session.get(DetectionReceipt, A)
        assert receipt is not None
        assert receipt.effective_fingerprint == A


def test_linked_receipt_commit(factory):
    with factory() as session:
        begin(session)
        incident_id = add_incident(session)
        add_score(session, A, incident_id)

        receipt = stage_detection_receipt(
            session, A, A, incident_id=incident_id
        )

        assert receipt.outcome == "persisted"
        assert receipt.incident_id == incident_id
        session.commit()

    with factory() as session:
        assert session.get(
            DetectionReceipt, A
        ).incident_id == incident_id


def test_merged_receipt_commit(factory):
    with factory() as session:
        begin(session)
        incident_id = add_incident(session)
        add_score(session, B, incident_id)

        receipt = stage_detection_receipt(
            session, A, B, incident_id=incident_id
        )

        assert receipt.outcome == "merged"
        assert receipt.effective_fingerprint == B
        session.commit()

    with factory() as session:
        receipt = session.get(DetectionReceipt, A)
        assert receipt.outcome == "merged"
        assert receipt.effective_fingerprint == B
        assert receipt.incident_id == incident_id


def test_incident_mismatch(factory):
    with factory() as session:
        begin(session)
        incident_id = add_incident(session)
        add_score(session, B)

        with pytest.raises(
            RuntimeError, match="Receipt incident mismatch"
        ):
            stage_detection_receipt(
                session, A, B, incident_id=incident_id
            )


def test_atomic_rollback(factory):
    with factory() as session:
        begin(session)
        incident_id = add_incident(session)
        add_score(session, B, incident_id)

        stage_detection_receipt(
            session, A, B, incident_id=incident_id
        )

        session.rollback()

    with factory() as session:
        for model in (
            DetectionReceipt, ThreatScore, Incident
        ):
            assert session.scalars(
                select(model)
            ).all() == []


def test_duplicate_receipt_is_idempotent(factory):
    with factory() as session:
        begin(session)
        add_score(session, A)

        first = stage_detection_receipt(session, A, A)
        second = stage_detection_receipt(session, A, A)

        assert first is second
        session.commit()

    with factory() as session:
        assert len(session.scalars(
            select(DetectionReceipt)
        ).all()) == 1


def test_conflicting_receipt_rejected(factory):
    with factory() as session:
        begin(session)
        incident_id = add_incident(session)

        add_score(session, B, incident_id)
        add_score(session, C, incident_id)

        stage_detection_receipt(
            session, A, B, incident_id=incident_id
        )

        with pytest.raises(
            RuntimeError, match="Conflicting detection receipt"
        ):
            stage_detection_receipt(
                session, A, C, incident_id=incident_id
            )

        session.rollback()


def test_receipt_survives_score_retention(factory):
    with factory() as session:
        begin(session)
        score = add_score(session, A)

        stage_detection_receipt(session, A, A)
        session.commit()

        begin(session)
        session.delete(score)
        session.commit()

    with factory() as session:
        begin(session)

        receipt = stage_detection_receipt(session, A, A)

        assert receipt.incoming_fingerprint == A
        assert receipt.effective_fingerprint == A
        assert session.scalars(select(ThreatScore)).all() == []

        session.commit()


def test_receipt_not_visible_before_commit(factory):
    with factory() as writer:
        begin(writer)
        add_score(writer, A)
        stage_detection_receipt(writer, A, A)

        with factory() as reader:
            assert reader.get(DetectionReceipt, A) is None

        writer.commit()

    with factory() as reader:
        assert reader.get(DetectionReceipt, A) is not None


def test_database_integrity(factory):
    with factory() as session:
        begin(session)
        add_score(session, A)
        stage_detection_receipt(session, A, A)
        session.commit()

        assert session.execute(
            text("PRAGMA integrity_check")
        ).fetchall() == [("ok",)]

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).fetchall() == []
