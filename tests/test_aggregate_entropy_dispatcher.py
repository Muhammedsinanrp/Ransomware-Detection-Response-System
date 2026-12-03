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
from app.core.aggregate_entropy_dispatcher import (
    AggregateEntropyDispatcher,
)
from app.database.models import (
    Base, Alert, ThreatScore, Incident,
)
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def environment(tmp_path):
    config = load_config()

    engine = create_engine(
        f"sqlite:///{tmp_path / 'dispatch.db'}"
    )

    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)

    analyzer = EventAnalyzer(config)

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin", 8.0, START
        )

    assessment, revision = (
        analyzer.entropy_assessment_with_revision(START)
    )

    correlator = AlertCorrelator(config)
    manager = IncidentManager(config, engine)

    dispatcher = AggregateEntropyDispatcher(
        config,
        correlator,
        manager,
        factory,
        Lock(),
    )

    try:
        yield dispatcher, assessment, revision, factory
    finally:
        engine.dispose()


def counts(factory):
    with factory() as session:
        return tuple(
            len(session.scalars(select(model)).all())
            for model in (Alert, ThreatScore, Incident)
        )


def state(dispatcher):
    return (
        deepcopy(dispatcher.correlator.evidence),
        dispatcher.correlator.last_timestamp,
    )


def test_successful_dispatch(environment):
    dispatcher, assessment, revision, factory = environment

    alert = dispatcher.dispatch(
        assessment, revision, START
    )

    assert alert["type"] == "average_high_entropy"
    assert alert["simulation_mode"] is True
    assert counts(factory) == (1, 1, 0)


def test_duplicate_revision(environment):
    dispatcher, assessment, revision, factory = environment

    dispatcher.dispatch(assessment, revision, START)

    for _ in range(100):
        assert dispatcher.dispatch(
            assessment, revision, START
        ) is None

    assert counts(factory) == (1, 1, 0)


def test_normal_assessment(environment):
    dispatcher, assessment, revision, factory = environment

    normal = {
        **assessment,
        "detected": False,
        "average_entropy": 0.0,
        "minimum_entropy": 0.0,
        "maximum_entropy": 0.0,
    }

    assert dispatcher.dispatch(
        normal, revision, START
    ) is None

    assert counts(factory) == (0, 0, 0)


@pytest.mark.parametrize("timestamp", [
    None, 123, "invalid", START.replace(tzinfo=None),
])
def test_invalid_timestamp(environment, timestamp):
    dispatcher, assessment, revision, factory = environment

    with pytest.raises(ValueError):
        dispatcher.dispatch(
            assessment, revision, timestamp
        )

    assert counts(factory) == (0, 0, 0)


def test_failed_persistence_restores_state(environment):
    dispatcher, assessment, revision, factory = environment
    before = state(dispatcher)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=RuntimeError("Injected failure"),
    ):
        with pytest.raises(RuntimeError):
            dispatcher.dispatch(
                assessment, revision, START
            )

    assert state(dispatcher) == before
    assert counts(factory) == (0, 0, 0)

    assert dispatcher.dispatch(
        assessment, revision, START
    )

    assert counts(factory) == (1, 1, 0)


def test_unconfirmed_persistence(environment):
    dispatcher, assessment, revision, factory = environment
    before = state(dispatcher)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        return_value=None,
    ):
        with pytest.raises(RuntimeError):
            dispatcher.dispatch(
                assessment, revision, START
            )

    assert state(dispatcher) == before
    assert counts(factory) == (0, 0, 0)


def test_post_commit_exception(environment):
    dispatcher, assessment, revision, factory = environment

    original = dispatcher.incident_manager.process

    def uncertain(result):
        original(result)
        raise RuntimeError("Injected post-commit failure")

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=uncertain,
    ):
        assert dispatcher.dispatch(
            assessment, revision, START
        )

    assert counts(factory) == (1, 1, 0)

    assert dispatcher.dispatch(
        assessment, revision, START
    ) is None


def test_preexisting_detection(environment):
    dispatcher, assessment, revision, factory = environment

    alert = {
        **assessment,
        "type": "average_high_entropy",
    }

    result = dispatcher.correlator.ingest(alert, START)
    dispatcher.incident_manager.process(result)

    with patch.object(
        dispatcher.incident_manager,
        "process",
        side_effect=AssertionError("Unexpected duplicate write"),
    ):
        assert dispatcher.dispatch(
            assessment, revision, START
        )

    assert counts(factory) == (1, 1, 0)


def test_out_of_order_timestamp(environment):
    dispatcher, assessment, revision, factory = environment

    dispatcher.dispatch(assessment, revision, START)

    before = state(dispatcher)

    with pytest.raises(ValueError):
        dispatcher.dispatch(
            assessment,
            revision + 1,
            START - timedelta(seconds=1),
        )

    assert state(dispatcher) == before
    assert counts(factory) == (1, 1, 0)


def test_confirmation_failure(environment):
    dispatcher, assessment, revision, factory = environment
    before = state(dispatcher)

    with patch(
        "app.core.aggregate_entropy_dispatcher.confirm_detection",
        side_effect=RuntimeError("Confirmation unavailable"),
    ):
        with pytest.raises(RuntimeError):
            dispatcher.dispatch(
                assessment, revision, START
            )

    assert state(dispatcher) == before
    assert counts(factory) == (0, 0, 0)


def test_invalid_evidence(environment):
    dispatcher, assessment, revision, factory = environment

    invalid = {
        **assessment,
        "file_path": "forged.bin",
    }

    with pytest.raises(ValueError):
        dispatcher.dispatch(invalid, revision, START)

    assert counts(factory) == (0, 0, 0)
    assert dispatcher.correlator.evidence == {}
