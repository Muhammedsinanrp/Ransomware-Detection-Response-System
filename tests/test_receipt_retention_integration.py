"""Integration tests for transactional receipt retention."""

from datetime import timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select, text, func
from sqlalchemy.exc import IntegrityError

from app.core.config import TelemetrySettings, load_config
from app.core.incident_manager import IncidentManager
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.models import (
    Alert,
    ThreatScore,
    Incident,
    DetectionReceipt,
)
from app.database.detection_identity import detection_fingerprint
from app.database.detection_pending_repository import (
    DetectionPendingRepository,
)
from tests.test_incident_manager import START, independent_result


@pytest.fixture
def environment(tmp_path):
    config = load_config()
    config.telemetry.receipt_max_records = 3

    engine = initialize_database(
        tmp_path / "receipt_retention.db"
    )

    try:
        yield (
            config,
            IncidentManager(config, engine),
            create_session_factory(engine),
        )
    finally:
        engine.dispose()


def submit(environment, index, kind="high_entropy"):
    config, manager, _ = environment

    result = independent_result(
        config,
        kind,
        timestamp=START + timedelta(seconds=index),
    )

    fingerprint = detection_fingerprint(
        manager._validate(result)
    )

    manager.process(result)

    return fingerprint


def retained(environment):
    _, _, factory = environment

    with factory() as session:
        return set(session.scalars(
            select(DetectionReceipt.incoming_fingerprint)
        ).all())


def counts(environment):
    _, _, factory = environment

    with factory() as session:
        return tuple(
            session.scalar(
                select(func.count()).select_from(model)
            )
            for model in (
                Alert,
                ThreatScore,
                Incident,
                DetectionReceipt,
            )
        )


def test_default_limit():
    assert TelemetrySettings().receipt_max_records == 100000


@pytest.mark.parametrize("limit", [1, 3, 100000, 1000000])
def test_valid_limits(limit):
    assert TelemetrySettings(
        receipt_max_records=limit
    ).receipt_max_records == limit


@pytest.mark.parametrize(
    "invalid",
    [None, True, False, 0, -1, 1.5, "3", [], {}, 1000001],
)
def test_invalid_limits(invalid):
    with pytest.raises(ValidationError):
        TelemetrySettings(receipt_max_records=invalid)


def test_actual_detection_retention(environment):
    fingerprints = [
        submit(environment, index)
        for index in range(8)
    ]

    assert retained(environment) == set(fingerprints[-3:])
    assert counts(environment) == (8, 8, 0, 3)


def test_pending_receipt_protected(environment):
    _, _, factory = environment
    repository = DetectionPendingRepository(factory)

    protected = submit(environment, 0)
    assert repository.remember(protected) is True

    fingerprints = [
        submit(environment, index)
        for index in range(1, 8)
    ]

    assert retained(environment) == (
        set(fingerprints[-3:]) | {protected}
    )

    assert repository.pending_fingerprint() == protected


def test_retention_after_reconciliation(environment):
    _, _, factory = environment
    repository = DetectionPendingRepository(factory)

    protected = submit(environment, 0)
    repository.remember(protected)

    fingerprints = [
        submit(environment, index)
        for index in range(1, 6)
    ]

    assert protected in retained(environment)
    assert repository.reconcile(protected) is True

    fingerprints.append(submit(environment, 6))

    assert retained(environment) == set(fingerprints[-3:])
    assert protected not in retained(environment)


@pytest.mark.parametrize(
    "kind", ["high_entropy", "rapid_modifications"]
)
def test_atomic_retention_rollback(environment, kind):
    _, _, factory = environment

    for index in range(3):
        submit(environment, index)

    before = retained(environment)
    before_counts = counts(environment)

    with factory() as session:
        session.execute(text(
            "CREATE TRIGGER reject_receipt_pruning "
            "BEFORE DELETE ON detection_receipts "
            "BEGIN SELECT RAISE(ABORT, "
            "'injected retention failure'); END"
        ))
        session.commit()

    with pytest.raises(IntegrityError):
        submit(environment, 3, kind)

    assert retained(environment) == before
    assert counts(environment) == before_counts

    with factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_receipt_pruning"
        ))
        session.commit()

    fingerprint = submit(environment, 3, kind)

    assert fingerprint in retained(environment)
    assert len(retained(environment)) == 3


def test_database_integrity(environment):
    _, _, factory = environment

    for index in range(8):
        submit(environment, index)

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
