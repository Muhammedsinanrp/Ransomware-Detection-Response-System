"""Durable aggregate dispatcher recovery regression tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier, Lock
from unittest.mock import patch

import pytest
from sqlalchemy import select, func, text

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
)
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)
EMPTY = (0, 0, 0, 0)
COMMITTED = (1, 1, 0, 1)


def construct(config, engine, persistent=True):
    return AggregateEntropyDispatcher(
        config,
        AlertCorrelator(config),
        IncidentManager(config, engine),
        create_session_factory(engine),
        Lock(),
        persistent_recovery=persistent,
    )


@pytest.fixture
def environment(tmp_path):
    config = load_config()
    database = tmp_path / "durable.db"
    engine = initialize_database(database)

    try:
        dispatcher = construct(config, engine)
        analyzer = EventAnalyzer(config)

        for index in range(analyzer.entropy_min_files):
            analyzer.entropy_window.observe(
                f"sample-{index}.bin", 8.0, START
            )

        assessment, revision = (
            analyzer.entropy_assessment_with_revision(START)
        )

        yield (
            dispatcher, config, engine,
            database, assessment, revision,
        )
    finally:
        engine.dispose()


def dispatch(environment, dispatcher=None):
    original, _, _, _, assessment, revision = environment

    if dispatcher is None:
        dispatcher = original

    return dispatcher.dispatch_observation(
        assessment.copy(),
        revision,
        START,
        START + timedelta(seconds=5),
    )


def counts(dispatcher):
    with dispatcher.session_factory() as session:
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


def test_empty_recovery(environment):
    dispatcher = environment[0]

    assert dispatcher.recover_pending() is None
    assert counts(dispatcher) == EMPTY


@pytest.mark.parametrize(
    "invalid", [None, 0, 1, "true", [], {}]
)
def test_invalid_persistent_setting(environment, invalid):
    _, config, engine, _, _, _ = environment

    with pytest.raises(ValueError):
        construct(config, engine, persistent=invalid)


def test_legacy_mode_unchanged(environment):
    _, config, engine, _, _, _ = environment

    dispatcher = construct(
        config, engine, persistent=False
    )

    assert dispatcher.pending_repository is None
    assert dispatcher.recover_pending() is None


def test_successful_durable_dispatch(environment):
    dispatcher = environment[0]

    assert dispatch(environment)
    assert counts(dispatcher) == COMMITTED
    assert dispatcher.pending_repository.pending_fingerprint() is None


def test_pending_registered_before_write(environment):
    dispatcher = environment[0]
    repository = dispatcher.pending_repository
    original = dispatcher.incident_manager.process

    def checked_process(result):
        assert repository.pending_fingerprint() is not None
        assert counts(dispatcher) == EMPTY
        return original(result)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=checked_process,
    ):
        assert dispatch(environment)

    assert counts(dispatcher) == COMMITTED
    assert repository.pending_fingerprint() is None


def test_duplicate_revision(environment):
    dispatcher = environment[0]

    assert dispatch(environment)

    with patch.object(
        dispatcher.incident_manager, "process"
    ) as process:
        assert dispatch(environment) is None
        process.assert_not_called()

    assert counts(dispatcher) == COMMITTED


def test_journal_failure_prevents_detection_write(environment):
    dispatcher = environment[0]
    repository = dispatcher.pending_repository

    with patch.object(
        repository,
        "remember",
        side_effect=TimeoutError("Journal unavailable"),
    ):
        with patch.object(
            dispatcher.incident_manager, "process"
        ) as process:
            with pytest.raises(TimeoutError):
                dispatch(environment)

            process.assert_not_called()

    assert counts(dispatcher) == EMPTY
    assert repository.pending_fingerprint() is None


def test_precommit_failure_preserves_pending(environment):
    dispatcher = environment[0]
    repository = dispatcher.pending_repository

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=RuntimeError("Injected write failure"),
    ):
        with pytest.raises(RuntimeError):
            dispatch(environment)

    assert counts(dispatcher) == EMPTY
    assert repository.pending_fingerprint() is not None
    assert dispatcher.recover_pending() is False


def test_postcommit_failure_reconciled(environment):
    dispatcher = environment[0]
    original = dispatcher.incident_manager.process

    def commit_then_fail(result):
        original(result)
        raise TimeoutError("Injected postcommit failure")

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=commit_then_fail,
    ):
        assert dispatch(environment)

    assert counts(dispatcher) == COMMITTED
    assert dispatcher.pending_repository.pending_fingerprint() is None


def create_confirmation_outage(environment):
    dispatcher = environment[0]
    repository = dispatcher.pending_repository

    with patch.object(
        repository,
        "reconcile",
        side_effect=TimeoutError("Confirmation unavailable"),
    ):
        with pytest.raises(TimeoutError):
            dispatch(environment)

    fingerprint = repository.pending_fingerprint()

    assert fingerprint is not None
    assert counts(dispatcher) == COMMITTED

    return fingerprint


def test_confirmation_outage_recovery(environment):
    dispatcher = environment[0]

    create_confirmation_outage(environment)

    assert dispatcher.recover_pending() is True
    assert dispatcher.pending_repository.pending_fingerprint() is None
    assert counts(dispatcher) == COMMITTED


def test_restart_recovery(environment):
    _, config, _, database, _, _ = environment

    fingerprint = create_confirmation_outage(environment)

    reopened = initialize_database(database)

    try:
        recovered = construct(config, reopened)

        assert (
            recovered.pending_repository.pending_fingerprint()
            == fingerprint
        )

        with patch.object(
            recovered.incident_manager, "process"
        ) as process:
            assert recovered.recover_pending() is True
            assert dispatch(environment, recovered)
            process.assert_not_called()

        assert counts(recovered) == COMMITTED

    finally:
        reopened.dispose()


def test_restart_unresolved_identity(environment):
    dispatcher, config, _, database, _, _ = environment

    dispatcher.pending_repository.remember("b" * 64)

    reopened = initialize_database(database)

    try:
        recovered = construct(config, reopened)

        assert recovered.recover_pending() is False

        with patch.object(
            recovered.incident_manager, "process"
        ) as process:
            with pytest.raises(RuntimeError, match="Unresolved"):
                dispatch(environment, recovered)

            process.assert_not_called()

        assert counts(recovered) == EMPTY
        assert (
            recovered.pending_repository.pending_fingerprint()
            == "b" * 64
        )
    finally:
        reopened.dispose()


def test_recovery_after_telemetry_pruning(environment):
    dispatcher = environment[0]

    create_confirmation_outage(environment)

    with dispatcher.session_factory() as session:
        session.execute(text("DELETE FROM alerts"))
        session.execute(text("DELETE FROM threat_scores"))
        session.commit()

    assert dispatcher.recover_pending() is True
    assert counts(dispatcher) == (0, 0, 0, 1)


def test_legacy_persistence_blocked(environment):
    dispatcher = environment[0]

    with pytest.raises(
        RuntimeError, match="Legacy dispatch disabled"
    ):
        dispatcher._persist({})

    assert counts(dispatcher) == EMPTY


def test_concurrent_shared_dispatcher(environment):
    dispatcher = environment[0]
    barrier = Barrier(8)

    def submit(_):
        barrier.wait(timeout=10)
        return dispatch(environment)

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(submit, range(8)))

    assert sum(result is not None for result in results) == 1
    assert counts(dispatcher) == COMMITTED


def test_independent_dispatchers_same_database(environment):
    first, config, engine, _, _, _ = environment
    second = construct(config, engine)
    barrier = Barrier(2)

    def submit(dispatcher):
        barrier.wait(timeout=10)

        try:
            return dispatch(environment, dispatcher)
        except RuntimeError as error:
            if "Unresolved" not in str(error):
                raise
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(submit, [first, second]))

    assert any(result is not None for result in results)
    assert counts(first) == COMMITTED


def test_database_integrity(environment):
    dispatcher = environment[0]

    assert dispatch(environment)

    with dispatcher.session_factory() as session:
        assert session.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert session.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []
