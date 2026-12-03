"""Validate shared entropy scoring without weight inflation."""

import pytest

from app.core.config import load_config
from app.detectors.threat_scorer import ThreatScorer


@pytest.fixture
def scorer():
    return ThreatScorer(load_config())


@pytest.mark.parametrize(
    "indicators,expected",
    [
        (["average_high_entropy"], 25),
        (["high_entropy"], 25),
        (["high_entropy", "average_high_entropy"], 25),
        (["average_high_entropy"] * 100, 25),
        (["rapid_modifications", "average_high_entropy"], 65),
        (["mass_renames", "average_high_entropy"], 55),
        (["mass_extension_changes", "average_high_entropy"], 55),
        (["cpu_spike", "average_high_entropy"], 40),
        (["unknown_process", "average_high_entropy"], 35),
        ([
            "rapid_modifications",
            "mass_renames",
            "average_high_entropy",
        ], 95),
        ([
            "rapid_modifications",
            "mass_renames",
            "high_entropy",
            "average_high_entropy",
        ], 95),
        ([
            "rapid_modifications",
            "mass_renames",
            "mass_extension_changes",
            "high_entropy",
            "average_high_entropy",
            "cpu_spike",
            "unknown_process",
        ], 100),
    ],
)
def test_extended_entropy_score(scorer, indicators, expected):
    result = scorer.calculate(indicators)
    assert result["threat_score"] == expected
    assert result["simulation_mode"] is True


def test_shared_entropy_breakdown(scorer):
    result = scorer.calculate([
        "high_entropy",
        "average_high_entropy",
    ])

    assert result["raw_score"] == 25
    assert result["score_breakdown"] == {"high_entropy": 25}

    assert result["indicators"] == [
        "average_high_entropy",
        "high_entropy",
    ]


def test_original_weights_unchanged(scorer):
    assert scorer.weights == {
        "rapid_encryption": 40,
        "mass_rename": 30,
        "high_entropy": 25,
        "cpu_spike": 15,
        "unknown_process": 10,
    }


def test_disk_write_remains_unscored(scorer):
    with pytest.raises(ValueError):
        scorer.calculate(["disk_write_spike"])


def test_unknown_indicator_rejected(scorer):
    with pytest.raises(ValueError):
        scorer.calculate(["unrecognized_indicator"])
