"""Integrated incident and detection telemetry atomicity tests."""

from copy import deepcopy
from datetime import timedelta

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from app.database.models import Incident, Alert, ThreatScore
from app.detectors.alert_correlator import AlertCorrelator

from tests.test_incident_manager import (
    config,
    db_engine,
    manager,
    fs_alert,
    START,
)


def snapshot(manager):
    """Capture complete incident and telemetry database state."""
    with manager.session_factory() as session:
        return tuple(
            [
                tuple(
                    getattr(row, column.name)
                    for column in model.__table__.columns
                )
                for row in session.scalars(
                    select(model).order_by(model.id)
                )
            ]
            for model in (Incident, Alert, ThreatScore)
        )


def counts(manager):
    return tuple(len(rows) for rows in snapshot(manager))


def install_failure(engine, table):
    assert table in ("alerts", "threat_scores")

    with engine.begin() as connection:
        connection.execute(text(
            f"""
            CREATE TRIGGER reject_telemetry_insert
            BEFORE INSERT ON {table}
            BEGIN
                SELECT RAISE(ABORT, 'Injected telemetry failure');
            END
            """
        ))


def remove_failure(engine):
    with engine.begin() as connection:
        connection.execute(
            text("DROP TRIGGER reject_telemetry_insert")
        )


def verify_integrity(engine):
    with engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []


@pytest.mark.parametrize("table", [
    "alerts",
    "threat_scores",
])
@pytest.mark.parametrize("scenario", [
    "new_incident",
    "existing_incident",
    "standalone_low",
])
def test_atomic_telemetry_failure(
    manager, config, db_engine, table, scenario
):
    correlator = AlertCorrelator(config)

    if scenario == "existing_incident":
        initial = correlator.ingest(fs_alert(), START)
        manager.process(initial)

        result = correlator.ingest(
            fs_alert("mass_renames"),
            START + timedelta(seconds=2),
        )

        expected_action = "updated"
        expected_counts = (1, 2, 2)

    elif scenario == "standalone_low":
        result = correlator.ingest(
            fs_alert("high_entropy"), START
        )

        expected_action = "skipped_low"
        expected_counts = (0, 1, 1)

    else:
        result = correlator.ingest(fs_alert(), START)

        expected_action = "created"
        expected_counts = (1, 1, 1)

    before = snapshot(manager)

    install_failure(db_engine, table)

    try:
        with pytest.raises(
            IntegrityError,
            match="Injected telemetry failure",
        ):
            manager.process(deepcopy(result))
    finally:
        remove_failure(db_engine)

    assert snapshot(manager) == before

    verify_integrity(db_engine)

    response = manager.process(deepcopy(result))

    assert response["action"] == expected_action
    assert counts(manager) == expected_counts

    committed = snapshot(manager)

    manager.process(deepcopy(result))

    assert snapshot(manager) == committed

    verify_integrity(db_engine)


def test_low_severity_replay(manager, config):
    result = AlertCorrelator(config).ingest(
        fs_alert("high_entropy"), START
    )

    for _ in range(10):
        response = manager.process(deepcopy(result))

        assert response["action"] == "skipped_low"
        assert response["incident_id"] is None

    assert counts(manager) == (0, 1, 1)


def test_warning_replay(manager, config):
    result = AlertCorrelator(config).ingest(
        fs_alert(), START
    )

    response = manager.process(result)

    assert response["action"] == "created"

    before = snapshot(manager)

    for _ in range(10):
        response = manager.process(deepcopy(result))

        assert response["action"] == "ignored_duplicate"

    assert snapshot(manager) == before
    assert counts(manager) == (1, 1, 1)


def test_stale_warning_no_telemetry(manager, config):
    later = AlertCorrelator(config).ingest(
        fs_alert(),
        START + timedelta(seconds=10),
    )

    manager.process(later)

    before = snapshot(manager)

    stale = AlertCorrelator(config).ingest(
        fs_alert(), START
    )

    response = manager.process(stale)

    assert response["action"] == "ignored_stale"
    assert snapshot(manager) == before


def test_stale_low_no_telemetry(manager, config):
    later = AlertCorrelator(config).ingest(
        fs_alert(),
        START + timedelta(seconds=10),
    )

    manager.process(later)

    before = snapshot(manager)

    stale = AlertCorrelator(config).ingest(
        fs_alert("high_entropy"), START
    )

    response = manager.process(stale)

    assert response["action"] == "skipped_low"
    assert snapshot(manager) == before


def test_invalid_correlation_no_telemetry(manager, config):
    result = AlertCorrelator(config).ingest(
        fs_alert(), START
    )

    result["threat_score"] = 100

    before = snapshot(manager)

    with pytest.raises(ValueError):
        manager.process(result)

    assert snapshot(manager) == before


def test_same_timestamp_merge_telemetry(manager, config):
    warning = AlertCorrelator(config).ingest(
        fs_alert(), START
    )

    low = AlertCorrelator(config).ingest(
        fs_alert("mass_renames"), START
    )

    first = manager.process(warning)
    second = manager.process(low)

    assert first["action"] == "created"
    assert second["action"] == "updated"
    assert second["threat_score"] == 70
    assert first["incident_id"] == second["incident_id"]

    assert counts(manager) == (1, 2, 2)

    with manager.session_factory() as session:
        scores = session.scalars(
            select(ThreatScore).order_by(ThreatScore.id)
        ).all()

        assert [row.score for row in scores] == [40, 70]

        assert [row.severity for row in scores] == [
            "warning", "critical"
        ]

        assert all(
            row.incident_id == first["incident_id"]
            for row in scores
        )

        assert scores[0].fingerprint != scores[1].fingerprint

    before = snapshot(manager)

    manager.process(deepcopy(low))

    assert snapshot(manager) == before


def test_configured_detection_retention(manager, config):
    manager.alert_max_records = 3
    manager.threat_score_max_records = 3

    for index in range(8):
        result = AlertCorrelator(config).ingest(
            fs_alert("high_entropy"),
            START + timedelta(seconds=index),
        )

        manager.process(result)

    assert counts(manager) == (0, 3, 3)

    with manager.session_factory() as session:
        scores = session.scalars(
            select(ThreatScore).order_by(ThreatScore.id)
        ).all()

        assert all(row.score == 25 for row in scores)

        assert len({
            row.fingerprint for row in scores
        }) == 3
