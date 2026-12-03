"""Observation freshness and dispatch regression tests."""

from datetime import datetime, timedelta, timezone
from threading import Lock
from unittest.mock import Mock

import pytest

from app.core.config import load_config
from app.core.aggregate_entropy_dispatcher import (
    AggregateEntropyDispatcher,
)
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.observation_freshness import (
    normalize_timestamp,
    validate_observation_freshness,
)


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("age", [0, 1, 30, 59, 59.999999])
def test_fresh_observation(age):
    assert validate_observation_freshness(
        START,
        START + timedelta(seconds=age),
        60,
    ) == START


@pytest.mark.parametrize("age", [60, 61, 120, 3600])
def test_expired_observation(age):
    with pytest.raises(ValueError, match="expired"):
        validate_observation_freshness(
            START,
            START + timedelta(seconds=age),
            60,
        )


@pytest.mark.parametrize("age", [-1, -60, -0.000001])
def test_future_observation(age):
    with pytest.raises(ValueError, match="future"):
        validate_observation_freshness(
            START,
            START + timedelta(seconds=age),
            60,
        )


@pytest.mark.parametrize("value", [
    None, True, 123, "invalid",
    START.replace(tzinfo=None),
])
def test_invalid_timestamp(value):
    with pytest.raises(ValueError):
        normalize_timestamp(value)


@pytest.mark.parametrize("window", [
    0, -1, 86401, True, False, None, 60.0, "60",
])
def test_invalid_window(window):
    with pytest.raises(ValueError):
        validate_observation_freshness(
            START, START, window
        )


def test_timezone_normalization():
    local = START.astimezone(
        timezone(timedelta(hours=5, minutes=30))
    )

    assert normalize_timestamp(local) == START

    assert validate_observation_freshness(
        local, START, 60
    ) == START


@pytest.fixture
def environment():
    config = load_config()
    analyzer = EventAnalyzer(config)

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin",
            8.0,
            START,
        )

    assessment, revision, observed_at = (
        analyzer.entropy_assessment_with_observation(START)
    )

    dispatcher = AggregateEntropyDispatcher(
        config,
        Mock(),
        Mock(),
        Mock(),
        Lock(),
    )

    dispatcher.dispatch = Mock(return_value=True)
    dispatcher.controller.dispatch_alert = Mock(return_value=True)

    return dispatcher, assessment, revision, observed_at


def test_dispatch_uses_observation_timestamp(environment):
    dispatcher, assessment, revision, observed = environment

    assessed = START + timedelta(seconds=1)

    assert dispatcher.dispatch_observation(
        assessment, revision, observed, assessed
    ) is True

    dispatcher.dispatch.assert_not_called()
    dispatcher.controller.dispatch_alert.assert_called_once()

    call = dispatcher.controller.dispatch_alert.call_args
    assert call.args[:2] == (assessment, revision)
    assert callable(call.args[2])


def test_retry_keeps_observation_timestamp(environment):
    dispatcher, assessment, revision, observed = environment

    for delay in (1, 2, 3):
        dispatcher.dispatch_observation(
            assessment,
            revision,
            observed,
            START + timedelta(seconds=delay),
        )

    dispatcher.dispatch.assert_not_called()
    assert dispatcher.controller.dispatch_alert.call_count == 3

    for call in dispatcher.controller.dispatch_alert.call_args_list:
        assert call.args[:2] == (assessment, revision)
        assert callable(call.args[2])


def test_expired_detection_not_dispatched(environment):
    dispatcher, assessment, revision, observed = environment

    assessed = START + timedelta(
        seconds=dispatcher.window_seconds
    )

    with pytest.raises(ValueError, match="expired"):
        dispatcher.dispatch_observation(
            assessment, revision, observed, assessed
        )

    dispatcher.dispatch.assert_not_called()


def test_future_detection_not_dispatched(environment):
    dispatcher, assessment, revision, observed = environment

    with pytest.raises(ValueError, match="future"):
        dispatcher.dispatch_observation(
            assessment,
            revision,
            observed,
            START - timedelta(seconds=1),
        )

    dispatcher.dispatch.assert_not_called()


def test_normal_assessment(environment):
    dispatcher, assessment, revision, observed = environment

    normal = {
        **assessment,
        "detected": False,
        "average_entropy": 0.0,
        "minimum_entropy": 0.0,
        "maximum_entropy": 0.0,
    }

    assessed = START + timedelta(
        seconds=dispatcher.window_seconds
    )

    dispatcher.dispatch_observation(
        normal, revision, observed, assessed
    )

    dispatcher.dispatch.assert_called_once_with(
        normal, revision, assessed
    )


def test_initial_empty_assessment(environment):
    dispatcher, _, _, _ = environment

    analyzer = EventAnalyzer(load_config())

    assessment, revision, observed = (
        analyzer.entropy_assessment_with_observation(START)
    )

    assert dispatcher.dispatch_observation(
        assessment, revision, observed, START
    ) is None

    dispatcher.dispatch.assert_not_called()


def test_initial_detected_assessment_rejected(environment):
    dispatcher, assessment, _, _ = environment

    with pytest.raises(ValueError):
        dispatcher.dispatch_observation(
            assessment, 0, None, START
        )

    dispatcher.dispatch.assert_not_called()


def test_initial_timestamp_rejected(environment):
    dispatcher, assessment, _, _ = environment

    normal = {**assessment, "detected": False}

    with pytest.raises(ValueError):
        dispatcher.dispatch_observation(
            normal, 0, START, START
        )

    dispatcher.dispatch.assert_not_called()


@pytest.mark.parametrize("revision", [
    -1, True, None, 1.0, "1",
])
def test_invalid_revision(environment, revision):
    dispatcher, assessment, _, observed = environment

    with pytest.raises(ValueError):
        dispatcher.dispatch_observation(
            assessment, revision, observed, START
        )

    dispatcher.dispatch.assert_not_called()


@pytest.mark.parametrize("assessment", [
    None, [], "invalid", 123,
])
def test_invalid_assessment(environment, assessment):
    dispatcher, _, revision, observed = environment

    with pytest.raises(TypeError):
        dispatcher.dispatch_observation(
            assessment, revision, observed, START
        )

    dispatcher.dispatch.assert_not_called()


@pytest.mark.parametrize("changes", [
    {"simulation_mode": False},
    {"simulation_mode": 1},
    {"detected": None},
    {"detected": 1},
    {"detected": "true"},
])
def test_invalid_assessment_flags(environment, changes):
    dispatcher, assessment, revision, observed = environment

    invalid = {**assessment, **changes}

    with pytest.raises(ValueError):
        dispatcher.dispatch_observation(
            invalid, revision, observed, START
        )

    dispatcher.dispatch.assert_not_called()


def test_missing_observation_timestamp(environment):
    dispatcher, assessment, revision, _ = environment

    with pytest.raises(ValueError):
        dispatcher.dispatch_observation(
            assessment, revision, None, START
        )

    dispatcher.dispatch.assert_not_called()


def test_invalid_assessment_timestamp(environment):
    dispatcher, assessment, revision, observed = environment

    with pytest.raises(ValueError):
        dispatcher.dispatch_observation(
            assessment, revision, observed, None
        )

    dispatcher.dispatch.assert_not_called()
