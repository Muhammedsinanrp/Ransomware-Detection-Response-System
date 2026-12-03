"""Concurrent receipt reconciliation regression tests."""

from datetime import timedelta
from threading import Lock
from unittest.mock import Mock

import pytest
from sqlalchemy import select, func

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.core.aggregate_entropy_dispatcher import (
    AggregateEntropyDispatcher,
)
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.database.detection_identity import (
    detection_fingerprint,
)
from app.database.models import (
    DetectionReceipt,
    DetectionPending,
    ThreatScore,
    Alert,
)
from tests.test_incident_manager import (
    START,
    independent_result,
)


@pytest.fixture
def environment(tmp_path):
    config = load_config()
    engine = initialize_database(
        tmp_path / "concurrent_receipt.db"
    )
    factory = create_session_factory(engine)
    manager = IncidentManager(config, engine)

    def make_dispatcher():
        return AggregateEntropyDispatcher(
            config,
            Mock(),
            manager,
            factory,
            Lock(),
            persistent_recovery=True,
        )

    result = independent_result(
        config,
        "rapid_modifications",
        timestamp=START + timedelta(seconds=1),
    )

    data = manager._validate(result)
    fingerprint = detection_fingerprint(data)

    try:
        yield (
            make_dispatcher(),
            make_dispatcher(),
            manager,
            factory,
            result,
            data,
            fingerprint,
        )
    finally:
        engine.dispose()


def test_concurrent_journal_removal(environment):
    first, second, manager, factory, result, data, fp = (
        environment
    )

    assert first.pending_repository.remember(fp) is True

    manager.process(result)

    assert first.pending_repository.reconcile(fp) is True

    assert second.pending_repository.reconcile(fp) is False

    assert second._reconcile_durable(fp, data) is True

    with factory() as session:
        for model in (DetectionReceipt, ThreatScore, Alert):
            assert session.scalar(
                select(func.count()).select_from(model)
            ) == 1

        assert session.scalar(
            select(func.count()).select_from(DetectionPending)
        ) == 0


def test_missing_journal_without_receipt(environment):
    first, _, _, _, _, data, fp = environment

    assert first._reconcile_durable(fp, data) is False


def test_unresolved_pending_without_receipt(environment):
    first, _, _, _, _, data, fp = environment

    first.pending_repository.remember(fp)

    assert first._reconcile_durable(fp, data) is False

    assert first.pending_repository.pending_fingerprint() == fp


def test_normal_reconciliation(environment):
    first, _, manager, _, result, data, fp = environment

    first.pending_repository.remember(fp)
    manager.process(result)

    assert first._reconcile_durable(fp, data) is True

    assert first.pending_repository.pending_fingerprint() is None


def test_fingerprint_mismatch(environment):
    first, _, _, _, _, data, _ = environment

    with pytest.raises(
        ValueError, match="Detection fingerprint mismatch"
    ):
        first._reconcile_durable("a" * 64, data)


def test_confirmation_error_propagates(environment):
    first, _, _, _, _, data, fp = environment

    first._confirm = Mock(
        side_effect=RuntimeError("Database unavailable")
    )

    with pytest.raises(
        RuntimeError, match="Database unavailable"
    ):
        first._reconcile_durable(fp, data)
