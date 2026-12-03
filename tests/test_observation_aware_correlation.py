"""Regression tests for observation-aware correlation."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import Mock

import pytest

from app.core.config import load_config
from app.detectors.alert_correlator import AlertCorrelator
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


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

    assessment = analyzer.entropy_assessment(START)

    alert = {
        **assessment,
        "type": "average_high_entropy",
    }

    return AlertCorrelator(config), alert


def cpu_alert():
    return {
        "type": "cpu_spike",
        "pid": 123,
        "create_time": 1000.0,
        "detected": True,
        "simulation_mode": True,
    }


def state(correlator):
    return (
        deepcopy(correlator.evidence),
        correlator.last_timestamp,
    )


def test_delayed_observation_after_cpu_alert(environment):
    correlator, alert = environment

    correlator.ingest(
        cpu_alert(),
        START + timedelta(seconds=5),
    )

    processed = START + timedelta(seconds=10)
    persist = Mock(return_value=True)

    result = correlator.ingest_observation_transactionally(
        alert, persist, START, processed
    )

    assert result["threat_score"] == 25
    assert result["scope"] == "filesystem"
    assert result["process_attributed"] is False
    assert result["evidence"][0]["timestamp"] == START.isoformat()
    assert correlator.last_timestamp == processed
    assert len(correlator.evidence) == 2

    persist.assert_called_once_with(result)


def test_delayed_observation_after_filesystem_alert(environment):
    correlator, alert = environment

    newer = START + timedelta(seconds=5)

    correlator.ingest({
        "type": "rapid_modifications",
        "file_path": str(Path("data/sandbox/sample.bin").resolve()),
        "simulation_mode": True,
    }, newer)

    result = correlator.ingest_observation_transactionally(
        alert,
        Mock(return_value=True),
        START,
        START + timedelta(seconds=10),
    )

    assert result["threat_score"] == 65

    timestamps = {
        record["alert"]["type"]: record["timestamp"]
        for record in result["evidence"]
    }

    assert timestamps["average_high_entropy"] == START.isoformat()
    assert timestamps["rapid_modifications"] == newer.isoformat()


@pytest.mark.parametrize("age", [0, 1, 30, 59, 59.999999])
def test_valid_observation_age(environment, age):
    correlator, alert = environment

    processed = START + timedelta(seconds=age)

    result = correlator.ingest_observation_transactionally(
        alert, Mock(return_value=True), START, processed
    )

    assert result["evidence"][0]["timestamp"] == START.isoformat()
    assert correlator.last_timestamp == processed


@pytest.mark.parametrize("age", [-1, -0.000001, 60, 61, 120])
def test_invalid_observation_age(environment, age):
    correlator, alert = environment
    before = state(correlator)
    persist = Mock(return_value=True)

    with pytest.raises(ValueError):
        correlator.ingest_observation_transactionally(
            alert,
            persist,
            START,
            START + timedelta(seconds=age),
        )

    assert state(correlator) == before
    persist.assert_not_called()


def test_expiration_uses_original_observation(environment):
    correlator, alert = environment

    correlator.ingest_observation_transactionally(
        alert,
        Mock(return_value=True),
        START,
        START + timedelta(seconds=30),
    )

    assert correlator.snapshot(
        START + timedelta(seconds=59)
    )

    assert correlator.snapshot(
        START + timedelta(seconds=60)
    ) == []


@pytest.mark.parametrize("response", [False, None, 1, "yes"])
def test_unconfirmed_persistence_rolls_back(environment, response):
    correlator, alert = environment

    correlator.ingest(cpu_alert(), START)
    before = state(correlator)

    with pytest.raises(RuntimeError, match="not confirmed"):
        correlator.ingest_observation_transactionally(
            alert,
            Mock(return_value=response),
            START,
            START + timedelta(seconds=5),
        )

    assert state(correlator) == before


@pytest.mark.parametrize("error", [
    RuntimeError("database failure"),
    OSError("storage failure"),
    KeyboardInterrupt(),
])
def test_exception_rolls_back(environment, error):
    correlator, alert = environment

    correlator.ingest(cpu_alert(), START)
    before = state(correlator)

    with pytest.raises(type(error)):
        correlator.ingest_observation_transactionally(
            alert,
            Mock(side_effect=error),
            START,
            START + timedelta(seconds=5),
        )

    assert state(correlator) == before


def test_processing_watermark_cannot_move_backward(environment):
    correlator, alert = environment

    correlator.ingest(
        cpu_alert(),
        START + timedelta(seconds=10),
    )

    before = state(correlator)
    persist = Mock(return_value=True)

    with pytest.raises(ValueError, match="Out-of-order"):
        correlator.ingest_observation_transactionally(
            alert,
            persist,
            START,
            START + timedelta(seconds=5),
        )

    assert state(correlator) == before
    persist.assert_not_called()


def test_older_aggregate_cannot_replace_newer(environment):
    correlator, alert = environment

    correlator.ingest_observation_transactionally(
        alert,
        Mock(return_value=True),
        START + timedelta(seconds=5),
        START + timedelta(seconds=10),
    )

    before = state(correlator)
    persist = Mock(return_value=True)

    with pytest.raises(ValueError, match="Older aggregate"):
        correlator.ingest_observation_transactionally(
            alert,
            persist,
            START,
            START + timedelta(seconds=15),
        )

    assert state(correlator) == before
    persist.assert_not_called()


def test_same_observation_does_not_refresh_age(environment):
    correlator, alert = environment

    for delay in (5, 10, 20):
        result = correlator.ingest_observation_transactionally(
            alert,
            Mock(return_value=True),
            START,
            START + timedelta(seconds=delay),
        )

        assert result["evidence"][0]["timestamp"] == START.isoformat()

    assert correlator.snapshot(
        START + timedelta(seconds=60)
    ) == []


def test_callback_cannot_mutate_evidence(environment):
    correlator, alert = environment

    def persist(result):
        result["evidence"].clear()
        return True

    result = correlator.ingest_observation_transactionally(
        alert, persist, START, START
    )

    assert len(result["evidence"]) == 1
    assert correlator.snapshot(START)[0] == result


@pytest.mark.parametrize("callback", [None, False, 123, "invalid"])
def test_invalid_callback(environment, callback):
    correlator, alert = environment

    with pytest.raises(ValueError, match="callback"):
        correlator.ingest_observation_transactionally(
            alert, callback, START, START
        )


def test_nonaggregate_alert_rejected(environment):
    correlator, _ = environment
    persist = Mock(return_value=True)

    with pytest.raises(ValueError, match="Aggregate"):
        correlator.ingest_observation_transactionally(
            cpu_alert(), persist, START, START
        )

    persist.assert_not_called()


@pytest.mark.parametrize("observed, processed", [
    (None, START),
    (START, None),
    (None, None),
    (START.replace(tzinfo=None), START),
    (START, START.replace(tzinfo=None)),
])
def test_invalid_timestamp_metadata(
    environment, observed, processed
):
    correlator, alert = environment
    persist = Mock(return_value=True)

    with pytest.raises(ValueError):
        correlator.ingest_observation_transactionally(
            alert, persist, observed, processed
        )

    persist.assert_not_called()


def test_legacy_ingest_remains_strict(environment):
    correlator, alert = environment

    correlator.ingest(
        cpu_alert(),
        START + timedelta(seconds=5),
    )

    before = state(correlator)

    with pytest.raises(ValueError, match="Out-of-order"):
        correlator.ingest(alert, START)

    assert state(correlator) == before
