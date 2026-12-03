"""Regression tests for aggregate entropy correlation."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import load_config
from app.detectors.alert_correlator import AlertCorrelator


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def correlator(config):
    return AlertCorrelator(config)


@pytest.fixture
def aggregate(config):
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


def file_alert(correlator, kind):
    return {
        "type": kind,
        "file_path": str(correlator.sandbox / "test.bin"),
        "simulation_mode": True,
        "detected": True,
    }


def test_aggregate_only(correlator, aggregate):
    result = correlator.ingest(aggregate, timestamp=START)

    assert result["threat_score"] == 25
    assert result["severity"] == "low"
    assert result["scope"] == "filesystem"
    assert result["scope_id"] == [str(correlator.sandbox)]
    assert result["process_attributed"] is False
    assert result["simulation_mode"] is True
    assert result["evidence_count"] == 1
    assert result["indicators"] == ["average_high_entropy"]
    assert result["score_breakdown"] == {"high_entropy": 25}


@pytest.mark.parametrize("aggregate_first", [True, False])
def test_shared_entropy_weight(
    correlator, aggregate, aggregate_first
):
    individual = {
        **file_alert(correlator, "high_entropy"),
        "entropy": 8.0,
        "threshold": 7.5,
    }

    alerts = [aggregate, individual]

    if not aggregate_first:
        alerts.reverse()

    for alert in alerts:
        result = correlator.ingest(alert, timestamp=START)

    assert result["threat_score"] == 25
    assert result["raw_score"] == 25
    assert result["evidence_count"] == 2
    assert result["score_breakdown"] == {"high_entropy": 25}


@pytest.mark.parametrize(
    "kinds,score,severity",
    [
        (["rapid_modifications"], 65, "warning"),
        (["mass_renames"], 55, "warning"),
        (["mass_extension_changes"], 55, "warning"),
        (
            ["mass_renames", "mass_extension_changes"],
            55,
            "warning",
        ),
        (
            ["rapid_modifications", "mass_renames"],
            95,
            "critical",
        ),
        (
            [
                "rapid_modifications",
                "mass_renames",
                "mass_extension_changes",
            ],
            95,
            "critical",
        ),
    ],
)
def test_combined_scores(
    correlator, aggregate, kinds, score, severity
):
    correlator.ingest(aggregate, timestamp=START)

    for kind in kinds:
        result = correlator.ingest(
            file_alert(correlator, kind),
            timestamp=START,
        )

    assert result["threat_score"] == score
    assert result["severity"] == severity


def test_duplicate_aggregate(correlator, aggregate):
    for _ in range(100):
        result = correlator.ingest(
            aggregate, timestamp=START
        )

    assert result["threat_score"] == 25
    assert result["evidence_count"] == 1


def test_process_scope_isolation(correlator, aggregate):
    correlator.ingest(aggregate, timestamp=START)

    result = correlator.ingest({
        "type": "cpu_spike",
        "pid": 1234,
        "create_time": 1000.0,
        "detected": True,
        "simulation_mode": True,
    }, timestamp=START)

    assert result["scope"] == "process"
    assert result["threat_score"] == 15
    assert result["process_attributed"] is False

    results = correlator.snapshot(timestamp=START)

    assert len(results) == 2

    scores = {
        item["scope"]: item["threat_score"]
        for item in results
    }

    assert scores == {
        "filesystem": 25,
        "process": 15,
    }


@pytest.mark.parametrize("changes", [
    {"file_path": "data/sandbox/test.bin"},
    {"destination_path": "data/sandbox/test.locked"},
    {"pid": 1234},
    {"create_time": 1000.0},
    {"process_attributed": True},
    {"authorization_id": "invalid"},
    {"simulation_mode": False},
    {"detected": False},
    {"sufficient_samples": False},
    {"sample_count": 0},
    {"sample_count": True},
    {"average_entropy": float("nan")},
    {"average_entropy": float("inf")},
    {"average_entropy": 9.0},
    {"threshold": 0},
    {"window_seconds": 0},
])
def test_invalid_evidence_is_atomic(
    correlator, aggregate, changes
):
    correlator.ingest(aggregate, timestamp=START)

    before = deepcopy(
        correlator.snapshot(timestamp=START)
    )

    with pytest.raises((ValueError, TypeError)):
        correlator.ingest(
            {**aggregate, **changes},
            timestamp=START + timedelta(seconds=1),
        )

    assert correlator.last_timestamp == START
    assert correlator.snapshot(timestamp=START) == before


@pytest.mark.parametrize("offset,expected", [
    (-1, 1),
    (0, 0),
    (1, 0),
])
def test_expiration_boundary(
    config, correlator, aggregate, offset, expected
):
    correlator.ingest(aggregate, timestamp=START)

    now = START + timedelta(
        seconds=config.monitoring.window_seconds,
        microseconds=offset,
    )

    results = correlator.snapshot(timestamp=now)

    assert len(results) == expected


def test_partial_expiration(
    config, correlator, aggregate
):
    correlator.ingest(aggregate, timestamp=START)

    correlator.ingest(
        file_alert(correlator, "rapid_modifications"),
        timestamp=START + timedelta(seconds=1),
    )

    results = correlator.snapshot(
        timestamp=START + timedelta(
            seconds=config.monitoring.window_seconds
        )
    )

    assert len(results) == 1
    assert results[0]["threat_score"] == 40
    assert results[0]["indicators"] == [
        "rapid_modifications"
    ]


def test_aggregate_refresh(
    config, correlator, aggregate
):
    correlator.ingest(aggregate, timestamp=START)

    correlator.ingest(
        aggregate,
        timestamp=START + timedelta(seconds=1),
    )

    results = correlator.snapshot(
        timestamp=START + timedelta(
            seconds=config.monitoring.window_seconds
        )
    )

    assert len(results) == 1
    assert results[0]["threat_score"] == 25
    assert results[0]["evidence_count"] == 1


def test_out_of_order_rejected(correlator, aggregate):
    correlator.ingest(aggregate, timestamp=START)

    with pytest.raises(ValueError):
        correlator.ingest(
            aggregate,
            timestamp=START - timedelta(seconds=1),
        )

    assert correlator.last_timestamp == START


def test_naive_timestamp_rejected(correlator, aggregate):
    with pytest.raises(ValueError):
        correlator.ingest(
            aggregate,
            timestamp=START.replace(tzinfo=None),
        )

    assert correlator.evidence == {}
    assert correlator.last_timestamp is None


def test_input_mutation_isolation(correlator, aggregate):
    correlator.ingest(aggregate, timestamp=START)

    aggregate["average_entropy"] = 0

    result = correlator.snapshot(timestamp=START)[0]

    assert result["evidence"][0]["alert"][
        "average_entropy"
    ] == 8.0


def test_output_mutation_isolation(correlator, aggregate):
    result = correlator.ingest(
        aggregate, timestamp=START
    )

    result["evidence"][0]["alert"]["average_entropy"] = 0

    current = correlator.snapshot(timestamp=START)[0]

    assert current["evidence"][0]["alert"][
        "average_entropy"
    ] == 8.0


def test_aggregate_evidence_has_no_file_identity(
    correlator, aggregate
):
    result = correlator.ingest(
        aggregate, timestamp=START
    )

    evidence = result["evidence"][0]["alert"]

    assert evidence == aggregate

    for field in (
        "file_path",
        "destination_path",
        "pid",
        "create_time",
        "authorization_id",
        "source_signature",
    ):
        assert field not in evidence
