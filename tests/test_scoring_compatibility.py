"""Protect the original RDRS scoring contract."""

from datetime import datetime, timezone

import pytest

from app.core.config import load_config
from app.detectors.threat_scorer import ThreatScorer
from app.detectors.alert_correlator import AlertCorrelator


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def scorer(config):
    return ThreatScorer(config)


@pytest.mark.parametrize(
    "indicator,expected",
    [
        ("rapid_modifications", 40),
        ("mass_renames", 30),
        ("mass_extension_changes", 30),
        ("high_entropy", 25),
        ("cpu_spike", 15),
        ("unknown_process", 10),
    ],
)
def test_original_indicator_weights(scorer, indicator, expected):
    result = scorer.calculate([indicator])
    assert result["threat_score"] == expected
    assert result["simulation_mode"] is True


@pytest.mark.parametrize(
    "score,severity",
    [
        (0, "low"),
        (1, "low"),
        (39, "low"),
        (40, "warning"),
        (41, "warning"),
        (69, "warning"),
        (70, "critical"),
        (71, "critical"),
        (99, "critical"),
        (100, "critical"),
    ],
)
def test_original_severity_boundaries(scorer, score, severity):
    assert scorer.classify(score) == severity


def test_duplicate_indicators_do_not_inflate_score(scorer):
    result = scorer.calculate(["high_entropy"] * 100)
    assert result["threat_score"] == 25
    assert result["indicators"] == ["high_entropy"]


def test_rename_indicators_share_weight(scorer):
    result = scorer.calculate([
        "mass_renames",
        "mass_extension_changes",
    ])
    assert result["threat_score"] == 30
    assert result["score_breakdown"] == {"mass_rename": 30}


def test_original_ransomware_combination(scorer):
    result = scorer.calculate([
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
        "high_entropy",
    ])
    assert result["threat_score"] == 95
    assert result["severity"] == "critical"


def test_score_cap(scorer):
    result = scorer.calculate([
        "rapid_modifications",
        "mass_renames",
        "high_entropy",
        "cpu_spike",
        "unknown_process",
    ])
    assert result["raw_score"] == 120
    assert result["threat_score"] == 100


def test_empty_indicators(scorer):
    result = scorer.calculate([])
    assert result["threat_score"] == 0
    assert result["severity"] == "low"


def test_filesystem_and_process_isolation(config):
    correlator = AlertCorrelator(config)
    now = datetime.now(timezone.utc)

    filesystem = correlator.ingest({
        "type": "rapid_modifications",
        "file_path": str(
            correlator.sandbox / "compatibility.txt"
        ),
        "simulation_mode": True,
    }, timestamp=now)

    process = correlator.ingest({
        "type": "cpu_spike",
        "pid": 1234,
        "create_time": 1000.0,
        "detected": True,
        "simulation_mode": True,
    }, timestamp=now)

    assert filesystem["threat_score"] == 40
    assert process["threat_score"] == 15
    assert filesystem["scope"] == "filesystem"
    assert process["scope"] == "process"
    assert filesystem["process_attributed"] is False
    assert process["process_attributed"] is False

    results = correlator.snapshot(timestamp=now)
    assert len(results) == 2
    assert sorted(
        result["threat_score"] for result in results
    ) == [15, 40]


def test_pid_reuse_does_not_merge_processes(config):
    correlator = AlertCorrelator(config)
    now = datetime.now(timezone.utc)

    for created in (1000.0, 2000.0):
        correlator.ingest({
            "type": "cpu_spike",
            "pid": 1234,
            "create_time": created,
            "detected": True,
            "simulation_mode": True,
        }, timestamp=now)

    results = correlator.snapshot(timestamp=now)

    assert len(results) == 2
    assert all(
        result["threat_score"] == 15
        for result in results
    )
