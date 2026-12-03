"""Transaction-aware correlation state tests."""

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timedelta, timezone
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
            f"sample-{index}.bin", 8.0, START
        )

    assessment = analyzer.entropy_assessment(START)

    alert = {
        **assessment,
        "type": "average_high_entropy",
    }

    return AlertCorrelator(config), alert


def state(correlator):
    return (
        deepcopy(correlator.evidence),
        correlator.last_timestamp,
    )


def test_successful_transaction(environment):
    correlator, alert = environment
    persist = Mock(return_value=True)

    result = correlator.ingest_transactionally(
        alert, persist, START
    )

    assert result["threat_score"] == 25
    assert result["simulation_mode"] is True
    assert correlator.last_timestamp == START
    assert correlator.evidence

    persist.assert_called_once_with(result)


@pytest.mark.parametrize("response", [
    None, False, 0, 1, "", "success", {}, [],
])
def test_unconfirmed_transaction(environment, response):
    correlator, alert = environment
    before = state(correlator)

    with pytest.raises(RuntimeError):
        correlator.ingest_transactionally(
            alert, Mock(return_value=response), START
        )

    assert state(correlator) == before


@pytest.mark.parametrize("error", [
    RuntimeError,
    ValueError,
    OSError,
    TimeoutError,
    KeyboardInterrupt,
    SystemExit,
])
def test_exception_restores_state(environment, error):
    correlator, alert = environment
    before = state(correlator)

    with pytest.raises(error):
        correlator.ingest_transactionally(
            alert,
            Mock(side_effect=error("Injected failure")),
            START,
        )

    assert state(correlator) == before


@pytest.mark.parametrize("callback", [
    None, False, 123, "invalid", [],
])
def test_invalid_callback(environment, callback):
    correlator, alert = environment
    before = state(correlator)

    with pytest.raises(ValueError):
        correlator.ingest_transactionally(
            alert, callback, START
        )

    assert state(correlator) == before


def test_retry_after_failure(environment):
    correlator, alert = environment
    persist = Mock(return_value=False)

    with pytest.raises(RuntimeError):
        correlator.ingest_transactionally(
            alert, persist, START
        )

    persist.return_value = True

    result = correlator.ingest_transactionally(
        alert, persist, START
    )

    assert result["threat_score"] == 25
    assert persist.call_count == 2


def test_existing_evidence_restored(environment):
    correlator, alert = environment

    correlator.ingest(alert, START)
    before = state(correlator)

    later = START + timedelta(seconds=1)

    with pytest.raises(RuntimeError):
        correlator.ingest_transactionally(
            alert, Mock(return_value=False), later
        )

    assert state(correlator) == before


def test_expired_evidence_restored(environment):
    correlator, alert = environment

    correlator.ingest(alert, START)
    before = state(correlator)

    later = START + timedelta(
        seconds=correlator.window_seconds + 1
    )

    with pytest.raises(RuntimeError):
        correlator.ingest_transactionally(
            alert, Mock(return_value=False), later
        )

    assert state(correlator) == before


def test_cross_scope_rollback(environment):
    correlator, alert = environment

    cpu = {
        "type": "cpu_spike",
        "pid": 1234,
        "create_time": 1000.0,
        "detected": True,
        "simulation_mode": True,
    }

    correlator.ingest(cpu, START)
    correlator.ingest(alert, START)

    before = state(correlator)

    later = START + timedelta(
        seconds=correlator.window_seconds + 1
    )

    with pytest.raises(RuntimeError):
        correlator.ingest_transactionally(
            alert, Mock(return_value=False), later
        )

    assert state(correlator) == before


def test_invalid_alert_never_persisted(environment):
    correlator, alert = environment
    persist = Mock(return_value=True)
    before = state(correlator)

    invalid = {**alert, "simulation_mode": False}

    with pytest.raises(ValueError):
        correlator.ingest_transactionally(
            invalid, persist, START
        )

    persist.assert_not_called()
    assert state(correlator) == before


def test_out_of_order_never_persisted(environment):
    correlator, alert = environment

    correlator.ingest(
        alert, START + timedelta(seconds=1)
    )

    before = state(correlator)
    persist = Mock(return_value=True)

    with pytest.raises(ValueError):
        correlator.ingest_transactionally(
            alert, persist, START
        )

    persist.assert_not_called()
    assert state(correlator) == before


def test_callback_mutation_isolation(environment):
    correlator, alert = environment

    def persist(result):
        result["threat_score"] = 100
        result["evidence"][0]["alert"]["simulation_mode"] = False
        return True

    result = correlator.ingest_transactionally(
        alert, persist, START
    )

    assert result["threat_score"] == 25
    assert result["evidence"][0]["alert"]["simulation_mode"] is True

    snapshot = correlator.snapshot(START)

    assert snapshot == [result]


def test_concurrent_success_and_failure(environment):
    correlator, alert = environment

    def attempt(index):
        try:
            correlator.ingest_transactionally(
                alert,
                lambda result: index % 2 == 0,
                START,
            )
            return True
        except RuntimeError:
            return False

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(attempt, range(100)))

    assert sum(results) == 50
    assert correlator.last_timestamp == START

    snapshot = correlator.snapshot(START)

    assert len(snapshot) == 1
    assert snapshot[0]["threat_score"] == 25
    assert snapshot[0]["evidence_count"] == 1
