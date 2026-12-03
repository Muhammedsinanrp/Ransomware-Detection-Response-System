"""Aggregate entropy incident persistence regression tests."""

import json
import sqlite3
from contextlib import closing
from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import load_config
from app.core.incident_manager import IncidentManager
from app.database.connection import initialize_database
from app.detectors.alert_correlator import AlertCorrelator


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def environment(tmp_path):
    config = load_config()
    database = tmp_path / "aggregate.db"
    engine = initialize_database(str(database))

    try:
        yield (
            config,
            database,
            AlertCorrelator(config),
            IncidentManager(config, engine),
        )
    finally:
        engine.dispose()


def aggregate_alert(config):
    return {
        "type": "average_high_entropy",
        "window_seconds": config.monitoring.window_seconds,
        "sample_count": config.monitoring.entropy_min_files,
        "average_entropy": 8.0,
        "maximum_entropy": 8.0,
        "minimum_entropy": 8.0,
        "simulation_mode": True,
        "threshold": config.thresholds.average_entropy,
        "minimum_files": config.monitoring.entropy_min_files,
        "maximum_files": config.monitoring.entropy_max_files,
        "sufficient_samples": True,
        "detected": True,
    }


def query(database, statement, parameters=()):
    with closing(sqlite3.connect(database)) as connection:
        return connection.execute(
            statement, parameters
        ).fetchall()


def counts(database):
    return {
        table: query(
            database,
            f"SELECT COUNT(*) FROM {table}",
        )[0][0]
        for table in (
            "alerts",
            "threat_scores",
            "incidents",
            "response_authorizations",
        )
    }


def aggregate_result(environment):
    config, _, correlator, _ = environment

    return correlator.ingest(
        aggregate_alert(config),
        timestamp=START,
    )


def behavior_alert(config, correlator, kind):
    modifications = config.thresholds.rapid_modifications
    renames = (
        config.thresholds.mass_renames
        if kind == "mass_renames" else 0
    )

    return {
        "type": kind,
        "file_path": str(
            correlator.sandbox / "aggregate-test.bin"
        ),
        "destination_path": (
            str(correlator.sandbox / "aggregate-test.locked")
            if renames else None
        ),
        "total_events": modifications + renames,
        "modifications": modifications,
        "renames": renames,
        "extension_changes": renames,
        "simulation_mode": True,
    }


def escalate(environment):
    config, _, correlator, manager = environment

    manager.process(aggregate_result(environment))

    warning = correlator.ingest(
        behavior_alert(
            config, correlator, "rapid_modifications"
        ),
        timestamp=START + timedelta(seconds=1),
    )

    first = manager.process(warning)

    critical = correlator.ingest(
        behavior_alert(config, correlator, "mass_renames"),
        timestamp=START + timedelta(seconds=2),
    )

    second = manager.process(critical)

    return first, second, critical


def test_low_aggregate_persistence(environment):
    _, database, _, manager = environment

    response = manager.process(
        aggregate_result(environment)
    )

    assert response["action"] == "skipped_low"

    assert counts(database) == {
        "alerts": 1,
        "threat_scores": 1,
        "incidents": 0,
        "response_authorizations": 0,
    }

    assert query(
        database,
        "SELECT score, severity, incident_id "
        "FROM threat_scores",
    ) == [(25, "low", None)]


def test_duplicate_low_aggregate(environment):
    _, database, _, manager = environment

    result = aggregate_result(environment)

    for _ in range(10):
        manager.process(result)

    assert counts(database)["alerts"] == 1
    assert counts(database)["threat_scores"] == 1
    assert counts(database)["incidents"] == 0


def test_warning_to_critical_escalation(environment):
    _, database, _, _ = environment

    first, second, _ = escalate(environment)

    assert first["action"] == "created"
    assert first["threat_score"] == 65
    assert first["severity"] == "warning"

    assert second["action"] == "updated"
    assert second["threat_score"] == 95
    assert second["severity"] == "critical"
    assert second["event_count"] == 2

    assert first["incident_id"] == second["incident_id"]

    assert counts(database) == {
        "alerts": 3,
        "threat_scores": 3,
        "incidents": 1,
        "response_authorizations": 0,
    }


def test_persisted_score_history(environment):
    _, database, _, _ = environment

    escalate(environment)

    rows = query(
        database,
        "SELECT score, severity, indicators_json, "
        "simulation_mode, fingerprint "
        "FROM threat_scores ORDER BY id",
    )

    assert [row[0] for row in rows] == [25, 65, 95]

    assert [row[1] for row in rows] == [
        "low", "warning", "critical"
    ]

    fingerprints = set()

    for _, _, indicators, mode, fingerprint in rows:
        assert mode == 1
        assert "average_high_entropy" in json.loads(indicators)
        assert len(fingerprint) == 64
        assert all(
            char in "0123456789abcdef"
            for char in fingerprint
        )
        fingerprints.add(fingerprint)

    assert len(fingerprints) == 3


def test_aggregate_evidence_preservation(environment):
    config, database, _, _ = environment

    escalate(environment)

    rows = query(
        database,
        "SELECT evidence_json FROM incidents",
    )

    evidence = json.loads(rows[0][0])

    aggregate = [
        record["alert"]
        for record in evidence
        if record["alert"]["type"] == "average_high_entropy"
    ]

    assert aggregate == [aggregate_alert(config)]

    for field in (
        "file_path",
        "destination_path",
        "pid",
        "create_time",
        "authorization_id",
        "source_signature",
    ):
        assert field not in aggregate[0]


@pytest.mark.parametrize("changes", [
    {"average_entropy": 0.0},
    {"average_entropy": float("nan")},
    {"maximum_entropy": 9.0},
    {"sample_count": 0},
    {"sample_count": True},
    {"simulation_mode": False},
    {"detected": False},
    {"sufficient_samples": False},
    {"file_path": "data/sandbox/test.bin"},
    {"destination_path": "data/sandbox/test.locked"},
    {"pid": 1234},
    {"authorization_id": "invalid"},
    {"threshold": 0},
    {"window_seconds": 0},
])
def test_invalid_aggregate_rejected(environment, changes):
    _, database, _, manager = environment

    _, _, result = escalate(environment)

    before = counts(database)

    incident_before = query(
        database,
        "SELECT * FROM incidents",
    )

    invalid = deepcopy(result)

    for record in invalid["evidence"]:
        if record["alert"]["type"] == "average_high_entropy":
            record["alert"].update(changes)

    with pytest.raises((ValueError, TypeError)):
        manager.process(invalid)

    assert counts(database) == before

    assert query(
        database,
        "SELECT * FROM incidents",
    ) == incident_before


@pytest.mark.parametrize("changes", [
    {"threat_score": 100},
    {"raw_score": 100},
    {"severity": "low"},
    {"simulation_mode": False},
    {"process_attributed": True},
    {"evidence_count": 999},
    {"scope": "process"},
    {"indicators": ["average_high_entropy"]},
    {"score_breakdown": {"high_entropy": 100}},
])
def test_forged_correlation_rejected(environment, changes):
    _, database, _, manager = environment

    _, _, result = escalate(environment)

    before = counts(database)

    with pytest.raises((ValueError, TypeError)):
        manager.process({**result, **changes})

    assert counts(database) == before


def test_critical_replay_is_idempotent(environment):
    _, database, _, manager = environment

    _, _, result = escalate(environment)

    before = counts(database)

    response = manager.process(result)

    assert response["action"] == "ignored_duplicate"
    assert counts(database) == before


def test_database_integrity(environment):
    _, database, _, _ = environment

    escalate(environment)

    assert query(
        database, "PRAGMA integrity_check"
    ) == [("ok",)]

    assert query(
        database, "PRAGMA foreign_key_check"
    ) == []


def test_no_response_authorizations(environment):
    _, database, _, _ = environment

    escalate(environment)

    assert counts(database)["response_authorizations"] == 0


def test_aggregate_transaction_rollback(environment):
    _, database, _, manager = environment

    result = aggregate_result(environment)

    with closing(sqlite3.connect(database)) as connection:
        connection.execute("""
            CREATE TRIGGER reject_aggregate_score
            BEFORE INSERT ON threat_scores
            BEGIN
                SELECT RAISE(ABORT, 'forced telemetry failure');
            END
        """)
        connection.commit()

    from sqlalchemy.exc import IntegrityError

    with pytest.raises(IntegrityError):
        manager.process(result)

    assert counts(database) == {
        "alerts": 0,
        "threat_scores": 0,
        "incidents": 0,
        "response_authorizations": 0,
    }
