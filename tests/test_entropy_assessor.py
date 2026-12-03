"""Regression tests for periodic entropy assessment."""

import json
from unittest.mock import Mock

import pytest

from app.core import entropy_assessor as module
from app.core.entropy_assessor import EntropyAssessor


@pytest.fixture
def analyzer():
    instance = Mock()
    instance.entropy_assessment.return_value = {
        "simulation_mode": True,
        "sample_count": 5,
        "average_entropy": 8.0,
        "detected": True,
    }
    return instance


@pytest.fixture
def runtime(monkeypatch):
    clock = Mock(return_value=100.0)
    logger = Mock()

    monkeypatch.setattr(module, "monotonic", clock)
    monkeypatch.setattr(module, "log_event", logger)

    return clock, logger


@pytest.mark.parametrize("interval", [
    True, False, None, 0, -1, 3601,
    1.5, "5", [], {}, float("inf"), float("nan"),
])
def test_invalid_interval(analyzer, interval):
    with pytest.raises(ValueError, match="Invalid entropy assessment interval"):
        EntropyAssessor(analyzer, interval=interval)


@pytest.mark.parametrize("interval", [1, 5, 30, 60, 3600])
def test_valid_interval(analyzer, interval):
    assessor = EntropyAssessor(analyzer, interval=interval)
    assert assessor.interval == interval


@pytest.mark.parametrize("invalid", [
    None, object(), 123, "analyzer",
])
def test_invalid_analyzer(invalid):
    with pytest.raises(ValueError, match="Invalid entropy analyzer"):
        EntropyAssessor(invalid)


def test_noncallable_assessment():
    analyzer = Mock()
    analyzer.entropy_assessment = None

    with pytest.raises(ValueError):
        EntropyAssessor(analyzer)


def test_default_interval(analyzer):
    assert EntropyAssessor(analyzer).interval == 5


def test_first_assessment(analyzer, runtime):
    clock, logger = runtime
    assessor = EntropyAssessor(analyzer)

    result = assessor.assess_if_due()

    assert result == analyzer.entropy_assessment.return_value
    analyzer.entropy_assessment.assert_called_once_with()
    logger.assert_called_once()


def test_exact_interval_boundary(analyzer, runtime):
    clock, logger = runtime
    assessor = EntropyAssessor(analyzer, interval=5)

    assert assessor.assess_if_due() is not None

    for timestamp in (100.0, 101.0, 104.999):
        clock.return_value = timestamp
        assert assessor.assess_if_due() is None

    assert analyzer.entropy_assessment.call_count == 1
    assert logger.call_count == 1

    clock.return_value = 105.0

    assert assessor.assess_if_due() is not None
    assert analyzer.entropy_assessment.call_count == 2
    assert logger.call_count == 2


def test_no_catchup_burst(analyzer, runtime):
    clock, logger = runtime
    assessor = EntropyAssessor(analyzer)

    assessor.assess_if_due()

    clock.return_value = 1000.0

    assert assessor.assess_if_due() is not None
    assert assessor.assess_if_due() is None
    assert analyzer.entropy_assessment.call_count == 2


def test_structured_json_logging(analyzer, runtime):
    clock, logger = runtime
    assessor = EntropyAssessor(analyzer)

    result = assessor.assess_if_due()

    category, message = logger.call_args.args
    prefix = "SIMULATED ENTROPY ASSESSMENT: "

    assert category == "system"
    assert message.startswith(prefix)
    assert json.loads(message[len(prefix):]) == result


def test_empty_entropy_window(analyzer, runtime):
    analyzer.entropy_assessment.return_value = {
        "simulation_mode": True,
        "sample_count": 0,
        "average_entropy": None,
        "detected": False,
    }

    result = EntropyAssessor(analyzer).assess_if_due()

    assert result["sample_count"] == 0
    assert result["average_entropy"] is None
    assert result["detected"] is False


@pytest.mark.parametrize("invalid", [
    False, None, 1, "true",
])
def test_simulation_only(analyzer, runtime, invalid):
    clock, logger = runtime

    analyzer.entropy_assessment.return_value[
        "simulation_mode"
    ] = invalid

    assert EntropyAssessor(analyzer).assess_if_due() is None
    assert logger.call_args.args[0] == "errors"


@pytest.mark.parametrize("invalid", [
    None, [], {}, "invalid",
    {"simulation_mode": True, "average_entropy": float("nan")},
    {"simulation_mode": True, "average_entropy": float("inf")},
    {"simulation_mode": True, "average_entropy": object()},
])
def test_invalid_assessment_output(analyzer, runtime, invalid):
    clock, logger = runtime

    analyzer.entropy_assessment.return_value = invalid

    assert EntropyAssessor(analyzer).assess_if_due() is None
    assert logger.call_args.args[0] == "errors"


@pytest.mark.parametrize("error", [
    RuntimeError, ValueError, OSError, TypeError,
])
def test_failure_isolation_and_recovery(analyzer, runtime, error):
    clock, logger = runtime
    assessor = EntropyAssessor(analyzer)

    analyzer.entropy_assessment.side_effect = error(
        "Temporary assessment failure"
    )

    assert assessor.assess_if_due() is None
    assert logger.call_args.args[0] == "errors"

    clock.return_value = 104.0

    assert assessor.assess_if_due() is None
    assert analyzer.entropy_assessment.call_count == 1

    analyzer.entropy_assessment.side_effect = None
    clock.return_value = 105.0

    assert assessor.assess_if_due() is not None
    assert analyzer.entropy_assessment.call_count == 2
    assert logger.call_args.args[0] == "system"


def test_independent_assessors(analyzer, runtime):
    first = EntropyAssessor(analyzer)
    second = EntropyAssessor(analyzer)

    assert first.assess_if_due() is not None
    assert second.assess_if_due() is not None
    assert first.assess_if_due() is None
    assert second.assess_if_due() is None
    assert analyzer.entropy_assessment.call_count == 2
