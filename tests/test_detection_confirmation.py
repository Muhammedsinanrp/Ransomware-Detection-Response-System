"""Isolated SQLite detection confirmation tests."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import sessionmaker

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.database.models import Base, Alert, ThreatScore, Incident
from app.database.detection_confirmation import confirm_detection
from app.database.detection_storage import persist_unique_detection
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def environment(tmp_path):
    config = load_config()

    engine = create_engine(
        f"sqlite:///{tmp_path / 'confirmation.db'}"
    )

    Base.metadata.create_all(engine)

    factory = sessionmaker(bind=engine)

    analyzer = EventAnalyzer(config)

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin", 8.0, START
        )

    alert = {
        **analyzer.entropy_assessment(START),
        "type": "average_high_entropy",
    }

    correlator = AlertCorrelator(config)
    manager = IncidentManager(config, engine)

    result = correlator.ingest(alert, START)
    data = manager._validate(result)

    try:
        yield factory, manager, result, data
    finally:
        engine.dispose()


def counts(factory):
    with factory() as session:
        return tuple(
            len(session.scalars(select(model)).all())
            for model in (Alert, ThreatScore, Incident)
        )


def test_missing_detection(environment):
    factory, _, _, data = environment

    assert confirm_detection(factory, data) is False
    assert counts(factory) == (0, 0, 0)


def test_committed_detection(environment):
    factory, manager, result, data = environment

    response = manager.process(result)

    assert response["action"] == "skipped_low"
    assert confirm_detection(factory, data) is True
    assert counts(factory) == (1, 1, 0)


def test_uncommitted_detection(environment):
    factory, _, _, data = environment

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))

        persist_unique_detection(session, data)

        assert confirm_detection(factory, data) is False

        session.rollback()

    assert confirm_detection(factory, data) is False
    assert counts(factory) == (0, 0, 0)


def test_rolled_back_detection(environment):
    factory, _, _, data = environment

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))
        persist_unique_detection(session, data)
        session.rollback()

    assert confirm_detection(factory, data) is False
    assert counts(factory) == (0, 0, 0)


def test_commit_visible_after_session_closes(environment):
    factory, _, _, data = environment

    with factory() as session:
        session.execute(text("BEGIN IMMEDIATE"))
        persist_unique_detection(session, data)
        session.commit()

    assert confirm_detection(factory, data) is True


def test_repeated_confirmation_is_read_only(environment):
    factory, manager, result, data = environment

    manager.process(result)
    before = counts(factory)

    for _ in range(100):
        assert confirm_detection(factory, data) is True

    assert counts(factory) == before


def test_duplicate_persistence(environment):
    factory, manager, result, data = environment

    manager.process(result)
    manager.process(result)

    assert confirm_detection(factory, data) is True
    assert counts(factory) == (1, 1, 0)


def test_different_timestamp_not_confirmed(environment):
    factory, manager, result, data = environment

    manager.process(result)

    changed = deepcopy(data)
    changed["timestamp"] += timedelta(seconds=1)

    assert confirm_detection(factory, changed) is False


def test_different_score_not_confirmed(environment):
    factory, manager, result, data = environment

    manager.process(result)

    changed = {**data, "score": 26}

    assert confirm_detection(factory, changed) is False


def test_pruned_fingerprint_not_confirmed(environment):
    factory, manager, result, data = environment

    manager.process(result)

    with factory() as session:
        record = session.scalars(
            select(ThreatScore)
        ).one()

        session.delete(record)
        session.commit()

    assert confirm_detection(factory, data) is False


def test_database_failure_propagates(environment):
    _, _, _, data = environment

    factory = Mock(
        side_effect=OperationalError(
            "SELECT", {}, RuntimeError("Injected failure")
        )
    )

    with pytest.raises(OperationalError):
        confirm_detection(factory, data)


def test_invalid_data_rejected_before_database_access():
    factory = Mock()

    with pytest.raises(TypeError):
        confirm_detection(factory, None)

    factory.assert_not_called()


def test_input_not_modified(environment):
    factory, manager, result, data = environment

    manager.process(result)
    original = deepcopy(data)

    assert confirm_detection(factory, data) is True
    assert data == original


def test_commit_then_exception_confirmation(environment):
    factory, manager, result, data = environment

    def uncertain_dispatch():
        manager.process(result)
        raise RuntimeError("Injected post-commit failure")

    with pytest.raises(RuntimeError):
        uncertain_dispatch()

    assert confirm_detection(factory, data) is True
    assert counts(factory) == (1, 1, 0)


def test_failure_before_commit_not_confirmed(environment):
    factory, _, _, data = environment

    with pytest.raises(RuntimeError):
        with factory() as session:
            session.execute(text("BEGIN IMMEDIATE"))
            persist_unique_detection(session, data)

            raise RuntimeError("Injected pre-commit failure")

    assert confirm_detection(factory, data) is False
    assert counts(factory) == (0, 0, 0)
