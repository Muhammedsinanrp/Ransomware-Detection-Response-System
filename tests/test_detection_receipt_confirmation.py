"""Durable detection receipt confirmation regression tests."""

from copy import deepcopy
from datetime import timedelta
from unittest.mock import Mock

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import OperationalError

from app.database.connection import initialize_database
from app.database.detection_confirmation import (
    confirm_detection,
    confirm_detection_receipt,
)
from app.database.detection_identity import detection_fingerprint
from app.database.detection_storage import persist_unique_detection
from app.database.detection_receipt_storage import (
    stage_detection_receipt,
)
from app.database.models import (
    Alert,
    DetectionReceipt,
    Incident,
    ThreatScore,
)

from tests.test_detection_confirmation import environment
from tests.test_incident_manager import independent_result


def counts(factory):
    with factory() as session:
        return tuple(
            len(session.scalars(select(model)).all())
            for model in (
                Alert,
                ThreatScore,
                Incident,
                DetectionReceipt,
            )
        )


def test_missing_receipt(environment):
    factory, _, _, data = environment

    assert confirm_detection_receipt(factory, data) is False
    assert counts(factory) == (0, 0, 0, 0)


def test_direct_receipt(environment):
    factory, manager, result, data = environment

    manager.process(result)

    assert confirm_detection_receipt(factory, data) is True
    assert counts(factory) == (1, 1, 0, 1)


def test_legacy_score_without_receipt(environment):
    factory, _, _, data = environment

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))
        persist_unique_detection(session, data)
        session.commit()

    assert confirm_detection(factory, data) is True
    assert confirm_detection_receipt(factory, data) is False
    assert counts(factory) == (1, 1, 0, 0)


@pytest.mark.parametrize("commit", [True, False])
def test_transaction_visibility(environment, commit):
    factory, _, _, data = environment
    identity = detection_fingerprint(data)

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        persist_unique_detection(session, data)

        stage_detection_receipt(
            session,
            identity,
            identity,
        )

        assert confirm_detection_receipt(
            factory, data
        ) is False

        if commit:
            session.commit()
        else:
            session.rollback()

    assert confirm_detection_receipt(
        factory, data
    ) is commit

    assert counts(factory) == (
        (1, 1, 0, 1)
        if commit
        else (0, 0, 0, 0)
    )


def test_receipt_survives_pruning(environment):
    factory, manager, result, data = environment

    manager.process(result)

    with factory() as session:
        session.query(Alert).delete()
        session.query(ThreatScore).delete()
        session.commit()

    assert confirm_detection(factory, data) is False
    assert confirm_detection_receipt(factory, data) is True
    assert counts(factory) == (0, 0, 0, 1)


def test_merged_receipt(environment):
    factory, manager, _, _ = environment

    from app.core.config import load_config

    config = load_config()

    warning = independent_result(
        config, "rapid_modifications"
    )

    entropy = independent_result(
        config, "high_entropy"
    )

    data = manager._validate(entropy)
    incoming = detection_fingerprint(data)

    assert manager.process(warning)["action"] == "created"
    assert manager.process(entropy)["action"] == "updated"

    assert confirm_detection(factory, data) is False
    assert confirm_detection_receipt(factory, data) is True

    with factory() as session:
        receipt = session.get(DetectionReceipt, incoming)

        assert receipt.outcome == "merged"
        assert receipt.effective_fingerprint != incoming
        assert receipt.incident_id is not None

        score = session.scalars(
            select(ThreatScore).where(
                ThreatScore.fingerprint
                == receipt.effective_fingerprint
            )
        ).one()

        assert score.score == 65
        assert score.incident_id == receipt.incident_id

    assert counts(factory) == (2, 2, 1, 2)


@pytest.mark.parametrize("field", ["timestamp", "score"])
def test_changed_identity_not_confirmed(environment, field):
    factory, manager, result, data = environment

    manager.process(result)

    changed = deepcopy(data)

    if field == "timestamp":
        changed[field] += timedelta(seconds=1)
    else:
        changed[field] += 1

    assert confirm_detection_receipt(
        factory, changed
    ) is False


def test_repeated_confirmation_read_only(environment):
    factory, manager, result, data = environment

    manager.process(result)
    before = counts(factory)
    original = deepcopy(data)

    for _ in range(100):
        assert confirm_detection_receipt(factory, data) is True

    assert counts(factory) == before
    assert data == original


def test_database_failure_propagates(environment):
    _, _, _, data = environment

    factory = Mock(
        side_effect=OperationalError(
            "SELECT", {}, RuntimeError("Injected failure")
        )
    )

    with pytest.raises(OperationalError):
        confirm_detection_receipt(factory, data)


def test_invalid_input_before_database_access():
    factory = Mock()

    with pytest.raises(TypeError):
        confirm_detection_receipt(factory, None)

    factory.assert_not_called()


def test_post_commit_exception(environment):
    factory, manager, result, data = environment

    def uncertain_write():
        manager.process(result)
        raise RuntimeError("Injected post-commit failure")

    with pytest.raises(
        RuntimeError, match="Injected post-commit failure"
    ):
        uncertain_write()

    assert confirm_detection_receipt(factory, data) is True
    assert counts(factory) == (1, 1, 0, 1)


def test_reopened_database_confirmation(environment):
    factory, manager, result, data = environment

    manager.process(result)

    with factory() as session:
        database = session.get_bind().url.database

    from sqlalchemy.orm import sessionmaker

    engine = initialize_database(database)

    try:
        reopened = sessionmaker(bind=engine)

        assert confirm_detection_receipt(
            reopened, data
        ) is True

        assert counts(reopened) == (1, 1, 0, 1)

        with reopened() as session:
            assert session.execute(
                text("PRAGMA integrity_check")
            ).scalar_one() == "ok"

            assert session.execute(
                text("PRAGMA foreign_key_check")
            ).all() == []

    finally:
        engine.dispose()
