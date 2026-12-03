"""Atomic detection transaction regression tests."""

from datetime import timedelta

import pytest
from sqlalchemy import select, func, text
from sqlalchemy.exc import IntegrityError

from app.core.config import load_config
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
    DetectionPending,
)
from app.database.detection_identity import (
    detection_fingerprint,
)
from app.database.detection_pending_repository import (
    DetectionPendingRepository,
)
from tests.test_incident_manager import (
    START,
    independent_result,
)


@pytest.fixture
def environment(tmp_path):
    config = load_config()
    engine = initialize_database(
        tmp_path / "atomic.db"
    )

    try:
        yield (
            config,
            IncidentManager(config, engine),
            create_session_factory(engine),
        )
    finally:
        engine.dispose()


def result(environment, seconds=0, kind="rapid_modifications"):
    config, _, _ = environment

    return independent_result(
        config,
        kind,
        timestamp=START + timedelta(seconds=seconds),
    )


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
                DetectionPending,
            )
        )


def test_atomic_warning_detection(environment):
    _, manager, _ = environment

    response = manager.process_atomic(
        result(environment)
    )

    assert response["action"] == "created"
    assert response["simulation_mode"] is True
    assert counts(environment) == (1, 1, 1, 1, 0)


def test_atomic_low_detection(environment):
    _, manager, _ = environment

    response = manager.process_atomic(
        result(environment, kind="high_entropy")
    )

    assert response["action"] == "skipped_low"
    assert counts(environment) == (1, 1, 0, 1, 0)


def test_atomic_stale_detection(environment):
    _, manager, _ = environment

    manager.process_atomic(result(environment, 10))
    before = counts(environment)

    response = manager.process_atomic(
        result(environment, 5)
    )

    assert response["action"] == "ignored_stale"
    assert counts(environment) == before

    manager.process_atomic(result(environment, 20))

    assert counts(environment) == (2, 2, 1, 2, 0)


def test_atomic_stale_low_detection(environment):
    _, manager, _ = environment

    manager.process_atomic(result(environment, 10))
    before = counts(environment)

    response = manager.process_atomic(
        result(environment, 5, "high_entropy")
    )

    assert response["action"] == "skipped_low"
    assert counts(environment) == before


def test_atomic_duplicate_detection(environment):
    _, manager, _ = environment

    detection = result(environment)

    manager.process_atomic(detection)
    before = counts(environment)

    response = manager.process_atomic(detection)

    assert response["action"] == "ignored_duplicate"
    assert counts(environment) == before


@pytest.mark.parametrize("matching", [True, False])
def test_historical_pending_protected(environment, matching):
    _, manager, factory = environment

    detection = result(environment)

    fingerprint = (
        detection_fingerprint(manager._validate(detection))
        if matching else "b" * 64
    )

    repository = DetectionPendingRepository(factory)
    repository.remember(fingerprint)

    with pytest.raises(RuntimeError, match="Unresolved historical"):
        manager.process_atomic(detection)

    assert counts(environment) == (0, 0, 0, 0, 1)
    assert repository.pending_fingerprint() == fingerprint


@pytest.mark.parametrize(
    "kind", ["high_entropy", "rapid_modifications"]
)
def test_atomic_failure_and_retry(environment, kind):
    _, manager, factory = environment

    detection = result(environment, kind=kind)

    with factory() as session:
        session.execute(text(
            "CREATE TRIGGER reject_atomic_receipt "
            "BEFORE INSERT ON detection_receipts "
            "BEGIN SELECT RAISE(ABORT, "
            "'injected failure'); END"
        ))
        session.commit()

    with pytest.raises(IntegrityError):
        manager.process_atomic(detection)

    assert counts(environment) == (0, 0, 0, 0, 0)

    with factory() as session:
        session.execute(text(
            "DROP TRIGGER reject_atomic_receipt"
        ))
        session.commit()

    manager.process_atomic(detection)

    assert counts(environment) == (
        1, 1, int(kind == "rapid_modifications"), 1, 0
    )


def test_existing_process_compatibility(environment):
    _, manager, _ = environment

    manager.process(result(environment))
    before = counts(environment)

    response = manager.process_atomic(
        result(environment)
    )

    assert response["action"] == "ignored_duplicate"
    assert counts(environment) == before


def test_database_integrity(environment):
    _, manager, factory = environment

    manager.process_atomic(result(environment))

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
