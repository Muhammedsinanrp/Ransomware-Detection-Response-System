"""Isolated aggregate dispatch integration tests."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from threading import Lock
from unittest.mock import patch
import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.core.aggregate_entropy_dispatcher import AggregateEntropyDispatcher
from app.database.models import Base, Alert, ThreatScore, Incident
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.event_analyzer import EventAnalyzer
START = datetime(2026, 1, 1, tzinfo=timezone.utc)

@pytest.fixture
def environment(tmp_path):
    config = load_config()
    engine = create_engine(f"sqlite:///{tmp_path / 'dispatch.db'}")
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    analyzer = EventAnalyzer(config)
    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(f'sample-{index}.bin', 8.0, START)
    assessment, revision = analyzer.entropy_assessment_with_revision(START)
    correlator = AlertCorrelator(config)
    manager = IncidentManager(config, engine)
    dispatcher = AggregateEntropyDispatcher(config, correlator, manager, factory, Lock())
    try:
        yield (dispatcher, assessment, revision, factory)
    finally:
        engine.dispose()

def counts(factory):
    with factory() as session:
        return tuple((len(session.scalars(select(model)).all()) for model in (Alert, ThreatScore, Incident)))

def state(dispatcher):
    return (deepcopy(dispatcher.correlator.evidence), dispatcher.correlator.last_timestamp)

from unittest.mock import patch
from datetime import timedelta

CONFIRM = (
    "app.core.aggregate_entropy_dispatcher.confirm_detection_receipt"
)


def protected_dispatch(environment, delay=5):
    dispatcher, assessment, revision, _ = environment

    return dispatcher.dispatch_observation(
        assessment,
        revision,
        START,
        START + timedelta(seconds=delay),
    )


def test_protected_success(environment):
    dispatcher, _, _, factory = environment

    assert protected_dispatch(environment)
    assert counts(factory) == (1, 1, 0)
    assert dispatcher.retry_guard.pending_fingerprint() is None

    assert dispatcher.correlator.last_timestamp == (
        START + timedelta(seconds=5)
    )


def test_delayed_after_cpu_observation(environment):
    dispatcher, _, _, factory = environment

    dispatcher.correlator.ingest({
        "type": "cpu_spike",
        "pid": 123,
        "create_time": 1000.0,
        "detected": True,
        "simulation_mode": True,
    }, START + timedelta(seconds=3))

    assert protected_dispatch(environment)
    assert counts(factory) == (1, 1, 0)
    assert len(dispatcher.correlator.evidence) == 2


def test_duplicate_revision(environment):
    dispatcher, _, _, factory = environment

    assert protected_dispatch(environment)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError("Duplicate write"),
    ):
        assert protected_dispatch(environment, 10) is None

    assert counts(factory) == (1, 1, 0)


def test_prewrite_confirmation_failure(environment):
    dispatcher, _, _, factory = environment
    before = state(dispatcher)

    with patch(
        CONFIRM,
        side_effect=TimeoutError("Database unavailable"),
    ):
        with pytest.raises(TimeoutError):
            protected_dispatch(environment)

    assert state(dispatcher) == before
    assert counts(factory) == (0, 0, 0)
    assert dispatcher.retry_guard.pending_fingerprint() is None

    assert protected_dispatch(environment)
    assert counts(factory) == (1, 1, 0)


def test_postcommit_confirmation_failure(environment):
    dispatcher, _, _, factory = environment
    before = state(dispatcher)

    with patch(
        CONFIRM,
        side_effect=[
            False,
            TimeoutError("Confirmation unavailable"),
        ],
    ):
        with pytest.raises(TimeoutError):
            protected_dispatch(environment)

    assert dispatcher.retry_guard.pending_fingerprint() is not None
    assert state(dispatcher) == before
    assert counts(factory) == (1, 1, 0)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError("Unexpected retry write"),
    ):
        assert protected_dispatch(environment, 10)

    assert dispatcher.retry_guard.pending_fingerprint() is None
    assert counts(factory) == (1, 1, 0)


def test_unconfirmed_write_is_not_repeated(environment):
    dispatcher, _, _, factory = environment

    with patch.object(
        dispatcher.incident_manager,
        "process",
        return_value=None,
    ) as process:
        with pytest.raises(RuntimeError):
            protected_dispatch(environment)

        pending = dispatcher.retry_guard.pending_fingerprint()
        assert pending is not None

        with pytest.raises(RuntimeError, match="Unresolved"):
            protected_dispatch(environment, 10)

        process.assert_called_once()

    assert dispatcher.retry_guard.pending_fingerprint() == pending
    assert counts(factory) == (0, 0, 0)


def test_uncertain_exception_blocks_retry(environment):
    dispatcher, _, _, factory = environment

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=RuntimeError("Injected failure"),
    ) as process:
        with pytest.raises(RuntimeError, match="Injected"):
            protected_dispatch(environment)

        with pytest.raises(RuntimeError, match="Unresolved"):
            protected_dispatch(environment)

        process.assert_called_once()

    assert counts(factory) == (0, 0, 0)


def test_postcommit_exception_reconciled(environment):
    dispatcher, _, _, factory = environment
    original_process = dispatcher.incident_manager.process

    def uncertain(result):
        original_process(result)
        raise RuntimeError("Post-commit failure")

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=uncertain,
    ):
        assert protected_dispatch(environment)

    assert dispatcher.retry_guard.pending_fingerprint() is None
    assert counts(factory) == (1, 1, 0)


def test_conflicting_pending_identity(environment):
    dispatcher, assessment, revision, factory = environment

    with patch.object(
        dispatcher.incident_manager,
        "process",
        return_value=None,
    ):
        with pytest.raises(RuntimeError):
            protected_dispatch(environment)

    pending = dispatcher.retry_guard.pending_fingerprint()

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError("Unexpected write"),
    ):
        with pytest.raises(RuntimeError, match="Unresolved"):
            dispatcher.dispatch_observation(
                assessment,
                revision + 1,
                START + timedelta(seconds=1),
                START + timedelta(seconds=10),
            )

    assert dispatcher.retry_guard.pending_fingerprint() == pending
    assert counts(factory) == (0, 0, 0)


def test_legacy_path_cannot_bypass_pending(environment):
    dispatcher, assessment, revision, factory = environment

    with patch.object(
        dispatcher.incident_manager,
        "process",
        return_value=None,
    ):
        with pytest.raises(RuntimeError):
            protected_dispatch(environment)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError("Unexpected write"),
    ):
        with pytest.raises(RuntimeError, match="Unresolved"):
            dispatcher.dispatch(
                assessment,
                revision,
                START + timedelta(seconds=10),
            )

    assert counts(factory) == (0, 0, 0)


def test_expired_observation_does_not_write(environment):
    dispatcher, _, _, factory = environment

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError("Unexpected write"),
    ):
        with pytest.raises(ValueError):
            protected_dispatch(environment, 60)

    assert counts(factory) == (0, 0, 0)
    assert dispatcher.retry_guard.pending_fingerprint() is None
