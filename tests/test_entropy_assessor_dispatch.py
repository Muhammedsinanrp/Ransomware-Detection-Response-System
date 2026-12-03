"""Periodic aggregate entropy dispatch regression tests."""

from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from app.core.entropy_assessor import EntropyAssessor


@pytest.fixture
def components(monkeypatch):
    logger = Mock()
    monkeypatch.setattr(
        "app.core.entropy_assessor.log_event", logger
    )
    clock = Mock(return_value=100.0)
    monkeypatch.setattr(
        "app.core.entropy_assessor.monotonic", clock
    )

    analyzer = Mock()
    dispatcher = Mock()
    assessment = {
        "simulation_mode": True,
        "detected": True,
    }
    observed_at = datetime.now(timezone.utc)

    analyzer.entropy_assessment.return_value = assessment
    analyzer.entropy_assessment_with_observation.return_value = (
        assessment, 5, observed_at
    )
    dispatcher.dispatch_observation.return_value = {
        "type": "average_high_entropy"
    }

    return analyzer, dispatcher, assessment, observed_at, logger, clock


def test_dispatch_observation(components):
    analyzer, dispatcher, result, observed, logger, _ = components
    assessor = EntropyAssessor(analyzer, dispatcher=dispatcher)

    assert assessor.assess_if_due() == result

    assessed_at = (
        analyzer.entropy_assessment_with_observation.call_args.args[0]
    )

    dispatcher.dispatch_observation.assert_called_once_with(
        result, 5, observed, assessed_at
    )

    assert assessed_at.tzinfo is not None
    analyzer.entropy_assessment.assert_not_called()

    logger.assert_any_call(
        "alerts", "SIMULATED AGGREGATE ENTROPY ALERT"
    )


def test_logging_only_compatibility(components):
    analyzer, dispatcher, result, _, _, _ = components
    assessor = EntropyAssessor(analyzer)

    assert assessor.assess_if_due() == result
    analyzer.entropy_assessment.assert_called_once_with()
    dispatcher.dispatch_observation.assert_not_called()
    analyzer.entropy_assessment_with_observation.assert_not_called()


def test_dispatch_rate_limit(components):
    analyzer, dispatcher, _, _, _, clock = components
    assessor = EntropyAssessor(
        analyzer, interval=5, dispatcher=dispatcher
    )

    assessor.assess_if_due()
    clock.return_value = 104.0

    assert assessor.assess_if_due() is None
    assert dispatcher.dispatch_observation.call_count == 1

    clock.return_value = 105.0
    assessor.assess_if_due()

    assert dispatcher.dispatch_observation.call_count == 2


def test_normal_assessment(components):
    analyzer, dispatcher, result, _, logger, _ = components
    result["detected"] = False
    dispatcher.dispatch_observation.return_value = None

    assessor = EntropyAssessor(analyzer, dispatcher=dispatcher)

    assert assessor.assess_if_due() == result
    dispatcher.dispatch_observation.assert_called_once()
    assert all(
        call.args[0] != "alerts"
        for call in logger.call_args_list
    )


def test_dispatch_failure_and_retry(components):
    analyzer, dispatcher, result, _, logger, clock = components

    dispatcher.dispatch_observation.side_effect = RuntimeError(
        "Database unavailable"
    )

    assessor = EntropyAssessor(analyzer, dispatcher=dispatcher)

    assert assessor.assess_if_due() is None

    logger.assert_any_call(
        "errors",
        "Entropy assessment failed: Database unavailable",
    )

    assert assessor.assess_if_due() is None

    dispatcher.dispatch_observation.side_effect = None
    clock.return_value = 105.0

    assert assessor.assess_if_due() == result
    assert dispatcher.dispatch_observation.call_count == 2


def test_non_simulation_rejected(components):
    analyzer, dispatcher, result, _, _, _ = components
    result["simulation_mode"] = False

    assessor = EntropyAssessor(analyzer, dispatcher=dispatcher)

    assert assessor.assess_if_due() is None
    dispatcher.dispatch_observation.assert_not_called()


def test_invalid_dispatcher(components):
    analyzer = components[0]

    with pytest.raises(ValueError, match="Invalid entropy dispatcher"):
        EntropyAssessor(analyzer, dispatcher=object())


def test_invalid_observation_analyzer(components):
    analyzer, dispatcher, *_ = components
    analyzer.entropy_assessment_with_observation = None

    with pytest.raises(ValueError, match="Invalid observation analyzer"):
        EntropyAssessor(analyzer, dispatcher=dispatcher)


def test_invalid_json_not_dispatched(components):
    analyzer, dispatcher, result, _, _, _ = components
    result["average_entropy"] = float("nan")

    assessor = EntropyAssessor(analyzer, dispatcher=dispatcher)

    assert assessor.assess_if_due() is None
    dispatcher.dispatch_observation.assert_not_called()
