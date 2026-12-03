"""Atomic dispatcher integration with real SQLite."""

from datetime import timedelta
from threading import Lock
from unittest.mock import Mock

import pytest
from sqlalchemy import select, func, text
from sqlalchemy.exc import IntegrityError

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.core.aggregate_entropy_dispatcher import (
    AggregateEntropyDispatcher,
)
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
from tests.test_incident_manager import (
    START,
    independent_result,
)


@pytest.fixture
def environment(tmp_path):
    config = load_config()
    engine = initialize_database(tmp_path / "atomic.db")
    factory = create_session_factory(engine)
    manager = IncidentManager(config, engine)

    dispatcher = AggregateEntropyDispatcher(
        config,
        Mock(),
        manager,
        factory,
        Lock(),
        atomic_persistence=True,
    )

    try:
        yield config, manager, factory, dispatcher
    finally:
        engine.dispose()


def detection(environment, seconds=0, kind="rapid_modifications"):
    config, _, _, _ = environment

    return independent_result(
        config,
        kind,
        timestamp=START + timedelta(seconds=seconds),
    )


def counts(environment):
    _, _, factory, _ = environment

    with factory() as session:
        return tuple(
            session.scalar(select(func.count()).select_from(model))
            for model in (
                Alert,
                ThreatScore,
                Incident,
                DetectionReceipt,
                DetectionPending,
            )
        )


@pytest.mark.parametrize(
    "invalid", [None, 0, 1, "true", [], {}]
)
def test_invalid_setting(invalid):
    with pytest.raises(ValueError, match="Invalid atomic"):
        AggregateEntropyDispatcher(
            load_config(), Mock(), Mock(), Mock(), Lock(),
            atomic_persistence=invalid,
        )


def test_conflicting_modes():
    with pytest.raises(ValueError, match="Conflicting"):
        AggregateEntropyDispatcher(
            load_config(), Mock(), Mock(), Mock(), Lock(),
            atomic_persistence=True,
            persistent_recovery=True,
        )


def test_default_mode():
    instance = AggregateEntropyDispatcher(
        load_config(), Mock(), Mock(), Mock(), Lock()
    )

    assert instance.atomic_persistence is False
    assert instance.pending_repository is None


def test_durable_mode():
    instance = AggregateEntropyDispatcher(
        load_config(), Mock(), Mock(), Mock(), Lock(),
        persistent_recovery=True,
    )

    assert instance.atomic_persistence is False
    assert instance.pending_repository is not None


def test_warning_detection(environment):
    _, _, _, dispatcher = environment

    assert dispatcher._persist_protected(
        detection(environment)
    ) is True

    assert counts(environment) == (1, 1, 1, 1, 0)


def test_low_detection(environment):
    _, _, _, dispatcher = environment

    assert dispatcher._persist_protected(
        detection(environment, kind="high_entropy")
    ) is True

    assert counts(environment) == (1, 1, 0, 1, 0)


def test_duplicate_detection(environment):
    _, _, _, dispatcher = environment

    result = detection(environment)

    assert dispatcher._persist_protected(result) is True
    assert dispatcher._persist_protected(result) is True

    assert counts(environment) == (1, 1, 1, 1, 0)


def test_stale_detection(environment):
    _, _, _, dispatcher = environment

    dispatcher._persist_protected(detection(environment, 10))

    before = counts(environment)

    assert dispatcher._persist_protected(
        detection(environment, 5)
    ) is True

    assert counts(environment) == before

    assert dispatcher._persist_protected(
        detection(environment, 20)
    ) is True

    assert counts(environment) == (2, 2, 1, 2, 0)


def test_historical_pending(environment):
    _, _, _, dispatcher = environment

    dispatcher.pending_repository.remember("a" * 64)

    with pytest.raises(RuntimeError, match="Unresolved historical"):
        dispatcher._persist_protected(detection(environment))

    assert counts(environment) == (0, 0, 0, 0, 1)


def test_precommit_failure(environment):
    _, _, factory, dispatcher = environment

    with factory() as session:
        session.execute(text(
            "CREATE TRIGGER reject_atomic_receipt "
            "BEFORE INSERT ON detection_receipts "
            "BEGIN SELECT RAISE(ABORT, 'injected'); END"
        ))
        session.commit()

    with pytest.raises(IntegrityError):
        dispatcher._persist_protected(detection(environment))

    assert counts(environment) == (0, 0, 0, 0, 0)
    assert dispatcher.retry_guard.pending_fingerprint() is not None


def test_postcommit_exception(environment, monkeypatch):
    _, manager, _, dispatcher = environment

    original = manager.process_atomic

    def fail_after_commit(result):
        original(result)
        raise RuntimeError("Injected postcommit failure")

    monkeypatch.setattr(
        manager, "process_atomic", fail_after_commit
    )

    assert dispatcher._persist_protected(
        detection(environment)
    ) is True

    assert counts(environment) == (1, 1, 1, 1, 0)
    assert dispatcher.retry_guard.pending_fingerprint() is None


def test_confirmation_outage(environment, monkeypatch):
    _, manager, _, dispatcher = environment

    original = manager.process_atomic
    result = detection(environment)

    def fail_after_commit(value):
        original(value)
        raise RuntimeError("Injected postcommit failure")

    monkeypatch.setattr(
        manager, "process_atomic", fail_after_commit
    )

    confirm = dispatcher._confirm

    monkeypatch.setattr(
        dispatcher,
        "_confirm",
        Mock(side_effect=RuntimeError("Database unavailable")),
    )

    with pytest.raises(RuntimeError, match="Database unavailable"):
        dispatcher._persist_protected(result)

    assert dispatcher.retry_guard.pending_fingerprint() is not None

    monkeypatch.setattr(dispatcher, "_confirm", confirm)

    blocked = Mock(side_effect=AssertionError("Repeated write"))

    monkeypatch.setattr(manager, "process_atomic", blocked)

    assert dispatcher._persist_protected(result) is True

    blocked.assert_not_called()

    assert counts(environment) == (1, 1, 1, 1, 0)


def test_unresolved_retry_blocks_write(environment, monkeypatch):
    _, manager, _, dispatcher = environment

    result = detection(environment)

    dispatcher.retry_guard.remember(manager._validate(result))

    blocked = Mock(side_effect=AssertionError("Repeated write"))

    monkeypatch.setattr(manager, "process_atomic", blocked)

    with pytest.raises(RuntimeError, match="Unresolved detection"):
        dispatcher._persist_protected(result)

    blocked.assert_not_called()


def test_legacy_dispatch_blocked(environment):
    _, _, _, dispatcher = environment

    with pytest.raises(RuntimeError, match="Legacy dispatch disabled"):
        dispatcher._persist(detection(environment))


def test_database_integrity(environment):
    _, _, factory, dispatcher = environment

    dispatcher._persist_protected(detection(environment))

    with factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
