"""Atomic detection receipt integration regression tests."""

from copy import deepcopy
from datetime import timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.core import incident_manager as manager_module
from app.database.models import (
    Alert,
    DetectionReceipt,
    Incident,
    ThreatScore,
)
from app.database.detection_identity import detection_fingerprint

from tests.test_incident_manager import (
    config,
    db_engine,
    manager,
    START,
    independent_result,
    concurrent_submit,
)


def fingerprint(manager, result):
    return detection_fingerprint(manager._validate(result))


def counts(manager):
    with manager.session_factory() as session:
        return tuple(
            len(session.scalars(select(model)).all())
            for model in (
                Incident,
                Alert,
                ThreatScore,
                DetectionReceipt,
            )
        )


def snapshot(manager):
    with manager.session_factory() as session:
        return tuple(
            tuple(
                tuple(
                    getattr(row, column.name)
                    for column in model.__table__.columns
                )
                for row in session.scalars(
                    select(model).order_by(
                        *model.__table__.primary_key.columns
                    )
                ).all()
            )
            for model in (
                Incident,
                Alert,
                ThreatScore,
                DetectionReceipt,
            )
        )


@pytest.mark.parametrize("kind,action,expected", [
    (
        "rapid_modifications",
        "created",
        (1, 1, 1, 1),
    ),
    (
        "high_entropy",
        "skipped_low",
        (0, 1, 1, 1),
    ),
])
def test_direct_receipt(
    manager, config, kind, action, expected
):
    result = independent_result(config, kind)
    identity = fingerprint(manager, result)

    assert manager.process(result)["action"] == action
    assert counts(manager) == expected

    with manager.session_factory() as session:
        receipt = session.get(DetectionReceipt, identity)

        assert receipt is not None
        assert receipt.incoming_fingerprint == identity
        assert receipt.effective_fingerprint == identity
        assert receipt.outcome == "persisted"
        assert receipt.simulation_mode is True
        assert (receipt.incident_id is not None) == (
            kind == "rapid_modifications"
        )


def test_low_after_existing_incident(manager, config):
    manager.process(
        independent_result(config, "rapid_modifications")
    )

    result = independent_result(
        config,
        "high_entropy",
        START + timedelta(seconds=1),
    )

    identity = fingerprint(manager, result)

    assert manager.process(result)["action"] == "skipped_low"
    assert counts(manager) == (1, 2, 2, 2)

    with manager.session_factory() as session:
        receipt = session.get(DetectionReceipt, identity)
        assert receipt.incident_id is None
        assert receipt.outcome == "persisted"


def test_merged_identity_receipt(manager, config):
    warning = independent_result(
        config, "rapid_modifications"
    )
    entropy = independent_result(config, "high_entropy")

    incoming = fingerprint(manager, entropy)

    manager.process(warning)

    assert manager.process(entropy)["action"] == "updated"
    assert counts(manager) == (1, 2, 2, 2)

    with manager.session_factory() as session:
        receipt = session.get(DetectionReceipt, incoming)

        assert receipt is not None
        assert receipt.outcome == "merged"
        assert receipt.incident_id is not None
        assert receipt.effective_fingerprint != incoming

        score = session.scalars(
            select(ThreatScore).where(
                ThreatScore.fingerprint
                == receipt.effective_fingerprint
            )
        ).one()

        assert score.score == 65
        assert score.incident_id == receipt.incident_id

    before = snapshot(manager)

    for _ in range(5):
        assert manager.process(
            deepcopy(entropy)
        )["action"] == "ignored_duplicate"

    assert snapshot(manager) == before


@pytest.mark.parametrize("kind", [
    "rapid_modifications",
    "high_entropy",
])
def test_creation_rollback(
    manager, config, monkeypatch, kind
):
    original = manager_module.stage_detection_receipt

    def fail_after_staging(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("Injected receipt failure")

    result = independent_result(config, kind)

    with monkeypatch.context() as patch:
        patch.setattr(
            manager_module,
            "stage_detection_receipt",
            fail_after_staging,
        )

        with pytest.raises(
            RuntimeError, match="Injected receipt failure"
        ):
            manager.process(result)

    assert counts(manager) == (0, 0, 0, 0)

    manager.process(result)

    assert counts(manager) == (
        (1, 1, 1, 1)
        if kind == "rapid_modifications"
        else (0, 1, 1, 1)
    )


@pytest.mark.parametrize("offset", [0, 1])
def test_existing_incident_rollback(
    manager, config, monkeypatch, offset
):
    manager.process(
        independent_result(config, "rapid_modifications")
    )

    before = snapshot(manager)

    result = independent_result(
        config,
        "high_entropy",
        START + timedelta(seconds=offset),
    )

    original = manager_module.stage_detection_receipt

    def fail_after_staging(*args, **kwargs):
        original(*args, **kwargs)
        raise RuntimeError("Injected receipt failure")

    with monkeypatch.context() as patch:
        patch.setattr(
            manager_module,
            "stage_detection_receipt",
            fail_after_staging,
        )

        with pytest.raises(
            RuntimeError, match="Injected receipt failure"
        ):
            manager.process(result)

    assert snapshot(manager) == before

    assert manager.process(result)["action"] == (
        "updated" if offset == 0 else "skipped_low"
    )

    assert counts(manager) == (1, 2, 2, 2)


def test_sqlite_receipt_failure(manager, config):
    with manager.session_factory() as session:
        session.execute(text("""
            CREATE TRIGGER reject_receipt_insert
            BEFORE INSERT ON detection_receipts
            BEGIN
                SELECT RAISE(
                    ABORT, 'Injected SQLite receipt failure'
                );
            END
        """))
        session.commit()

    result = independent_result(
        config, "rapid_modifications"
    )

    with pytest.raises(
        IntegrityError,
        match="Injected SQLite receipt failure",
    ):
        manager.process(result)

    assert counts(manager) == (0, 0, 0, 0)

    with manager.session_factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_receipt_insert"
        ))
        session.commit()

    assert manager.process(result)["action"] == "created"
    assert counts(manager) == (1, 1, 1, 1)


def test_concurrent_direct_receipts(manager, config):
    result = independent_result(
        config, "rapid_modifications"
    )

    responses = concurrent_submit(manager, [result] * 8)
    actions = [response["action"] for response in responses]

    assert actions.count("created") == 1
    assert actions.count("ignored_duplicate") == 7
    assert counts(manager) == (1, 1, 1, 1)


def test_concurrent_merged_receipts(manager, config):
    manager.process(
        independent_result(config, "rapid_modifications")
    )

    result = independent_result(config, "high_entropy")

    responses = concurrent_submit(manager, [result] * 8)
    actions = [response["action"] for response in responses]

    assert actions.count("updated") == 1
    assert actions.count("ignored_duplicate") == 7
    assert counts(manager) == (1, 2, 2, 2)


@pytest.mark.parametrize("kind,action", [
    ("rapid_modifications", "ignored_stale"),
    ("high_entropy", "skipped_low"),
])
def test_stale_receipt_precedence(
    manager, config, kind, action
):
    original = independent_result(config, kind)
    manager.process(original)

    manager.process(
        independent_result(
            config,
            "rapid_modifications",
            START + timedelta(seconds=5),
        )
    )

    before = snapshot(manager)

    assert manager.process(original)["action"] == action
    assert snapshot(manager) == before


def test_receipt_survives_telemetry_removal(manager, config):
    result = independent_result(config, "high_entropy")
    manager.process(result)

    with manager.session_factory() as session:
        session.query(Alert).delete()
        session.query(ThreatScore).delete()
        session.commit()

    assert counts(manager) == (0, 0, 0, 1)
    assert manager.process(result)["action"] == "skipped_low"
    assert counts(manager) == (0, 0, 0, 1)


def test_integrity_after_merge(manager, config):
    manager.process(
        independent_result(config, "rapid_modifications")
    )
    manager.process(
        independent_result(config, "high_entropy")
    )

    with manager.session_factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
