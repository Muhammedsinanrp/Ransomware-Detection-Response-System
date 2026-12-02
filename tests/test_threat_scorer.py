import pytest

from app.core.config import load_config
from app.detectors.threat_scorer import ThreatScorer


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def scorer(config):
    return ThreatScorer(config)


@pytest.mark.parametrize(
    "indicators, expected_score, expected_severity",
    [
        ([], 0, "low"),
        (["cpu_spike"], 15, "low"),
        (["high_entropy"], 25, "low"),
        (["mass_renames"], 30, "low"),
        (["mass_extension_changes"], 30, "low"),
        (["unknown_process"], 10, "low"),
        (["rapid_modifications"], 40, "warning"),
        (["high_entropy", "cpu_spike"], 40, "warning"),
        (["rapid_modifications", "mass_renames"], 70, "critical"),
    ],
)
def test_weighted_scoring(
    scorer, indicators, expected_score, expected_severity
):
    result = scorer.calculate(indicators)

    assert result["threat_score"] == expected_score
    assert result["severity"] == expected_severity
    assert result["simulation_mode"] is True


def test_duplicate_indicators(scorer):
    result = scorer.calculate(["cpu_spike"] * 10)

    assert result["threat_score"] == 15
    assert result["indicators"] == ["cpu_spike"]


def test_correlated_rename_indicators(scorer):
    result = scorer.calculate([
        "mass_renames",
        "mass_extension_changes",
        "mass_renames",
    ])

    assert result["threat_score"] == 30
    assert result["score_breakdown"] == {"mass_rename": 30}


def test_maximum_score_cap(scorer):
    result = scorer.calculate([
        "rapid_modifications",
        "mass_renames",
        "mass_extension_changes",
        "high_entropy",
        "cpu_spike",
        "unknown_process",
    ])

    assert result["raw_score"] == 120
    assert result["threat_score"] == 100
    assert result["severity"] == "critical"


@pytest.mark.parametrize(
    "score, severity",
    [
        (0, "low"),
        (39, "low"),
        (40, "warning"),
        (69, "warning"),
        (70, "critical"),
        (100, "critical"),
    ],
)
def test_severity_boundaries(scorer, score, severity):
    assert scorer.classify(score) == severity


@pytest.mark.parametrize(
    "score", [-1, 101, 40.5, "40", None, True]
)
def test_invalid_scores(scorer, score):
    with pytest.raises(ValueError):
        scorer.classify(score)


def test_unknown_indicator(scorer):
    with pytest.raises(ValueError, match="Unknown indicator"):
        scorer.calculate(["invalid_indicator"])


@pytest.mark.parametrize(
    "indicator", [None, 123, True, {}]
)
def test_invalid_indicator_types(scorer, indicator):
    with pytest.raises(TypeError):
        scorer.calculate([indicator])


@pytest.mark.parametrize(
    "indicators", ["cpu_spike", b"cpu_spike"]
)
def test_invalid_indicator_collection(scorer, indicators):
    with pytest.raises(TypeError):
        scorer.calculate(indicators)


def test_custom_weights(config):
    config.weights.cpu_spike = 50

    scorer = ThreatScorer(config)
    result = scorer.calculate(["cpu_spike"])

    assert result["threat_score"] == 50
    assert result["severity"] == "warning"


def test_custom_severity_thresholds(config):
    config.severity.warning_min = 20
    config.severity.critical_min = 60

    scorer = ThreatScorer(config)

    assert scorer.classify(19) == "low"
    assert scorer.classify(20) == "warning"
    assert scorer.classify(60) == "critical"


def test_simulation_mode_required(config):
    config.app.simulation_mode = False

    with pytest.raises(ValueError, match="Simulation mode"):
        ThreatScorer(config)


def test_score_breakdown(scorer):
    result = scorer.calculate([
        "rapid_modifications",
        "high_entropy",
        "cpu_spike",
    ])

    assert result["score_breakdown"] == {
        "rapid_encryption": 40,
        "high_entropy": 25,
        "cpu_spike": 15,
    }

    assert result["raw_score"] == 80
    assert result["threat_score"] == 80
    assert result["severity"] == "critical"
