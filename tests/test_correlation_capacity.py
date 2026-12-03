"""Bounded process correlation scope tests."""

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import load_config
from app.detectors.alert_correlator import AlertCorrelator


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def make_correlator(capacity=3):
    return AlertCorrelator(
        load_config(),
        max_process_scopes=capacity,
    )


def cpu(pid, created=1000.0):
    return {
        "type": "cpu_spike",
        "pid": pid,
        "create_time": created,
        "process_name": "test-process",
        "cpu_percent": 95.0,
        "threshold": 85.0,
        "detected": True,
        "simulation_mode": True,
    }


def filesystem(correlator):
    return {
        "type": "high_entropy",
        "file_path": str(
            correlator.sandbox / "sample.txt"
        ),
        "entropy": 7.9,
        "threshold": 7.5,
        "detected": True,
        "simulation_mode": True,
    }


def process_scopes(correlator):
    return [
        scope for scope in correlator.evidence
        if scope[0] == "process"
    ]


def assert_cpu_result(result):
    assert result["threat_score"] == 15
    assert result["raw_score"] == 15
    assert result["severity"] == "low"
    assert result["scope"] == "process"
    assert result["evidence_count"] == 1
    assert result["simulation_mode"] is True
    assert result["process_attributed"] is False


@pytest.mark.parametrize("capacity", [
    0, -1, True, False, None, "10", 1.5, 1000001
])
def test_invalid_capacity(capacity):
    with pytest.raises(ValueError):
        make_correlator(capacity)


def test_default_capacity():
    assert AlertCorrelator(
        load_config()
    ).max_process_scopes == 10000


def test_capacity_boundary():
    correlator = make_correlator()

    for pid in range(1, 4):
        result = correlator.ingest(cpu(pid), START)
        assert_cpu_result(result)

    assert len(process_scopes(correlator)) == 3


def test_oldest_process_evicted():
    correlator = make_correlator()

    for pid in range(1, 5):
        correlator.ingest(cpu(pid), START)

    assert process_scopes(correlator) == [
        ("process", 2, 1000.0),
        ("process", 3, 1000.0),
        ("process", 4, 1000.0),
    ]


def test_filesystem_evidence_protected():
    correlator = make_correlator(1)

    correlator.ingest(
        filesystem(correlator), START
    )

    scope = ("filesystem", str(correlator.sandbox))
    before = deepcopy(correlator.evidence[scope])

    for pid in range(1, 20):
        correlator.ingest(cpu(pid), START)

    assert correlator.evidence[scope] == before
    assert len(process_scopes(correlator)) == 1


def test_existing_scope_does_not_evict():
    correlator = make_correlator(2)

    correlator.ingest(cpu(1), START)
    correlator.ingest(cpu(2), START)
    correlator.ingest(cpu(1), START)

    assert len(process_scopes(correlator)) == 2


def test_pid_reuse_is_separate_identity():
    correlator = make_correlator(1)

    correlator.ingest(cpu(1, 1000.0), START)
    correlator.ingest(cpu(1, 2000.0), START)

    assert process_scopes(correlator) == [
        ("process", 1, 2000.0)
    ]


def test_expiration_releases_capacity():
    correlator = make_correlator(2)

    correlator.ingest(cpu(1), START)
    correlator.ingest(cpu(2), START)

    now = START + timedelta(
        seconds=correlator.window_seconds
    )

    correlator.ingest(cpu(3), now)

    assert process_scopes(correlator) == [
        ("process", 3, 1000.0)
    ]


def test_transaction_rollback_restores_evicted_scope():
    correlator = make_correlator(1)
    correlator.ingest(cpu(1), START)

    before = deepcopy(correlator.evidence)
    timestamp = correlator.last_timestamp

    with pytest.raises(RuntimeError):
        correlator.ingest_transactionally(
            cpu(2),
            lambda result: False,
            START + timedelta(seconds=1),
        )

    assert correlator.evidence == before
    assert correlator.last_timestamp == timestamp


def test_confirmed_transaction_retains_new_scope():
    correlator = make_correlator(1)
    correlator.ingest(cpu(1), START)

    result = correlator.ingest_transactionally(
        cpu(2),
        lambda result: True,
        START,
    )

    assert_cpu_result(result)

    assert process_scopes(correlator) == [
        ("process", 2, 1000.0)
    ]


def test_invalid_alert_does_not_evict():
    correlator = make_correlator(1)
    correlator.ingest(cpu(1), START)

    before = deepcopy(correlator.evidence)

    alert = cpu(2)
    alert["simulation_mode"] = False

    with pytest.raises(ValueError):
        correlator.ingest(alert, START)

    assert correlator.evidence == before


def test_out_of_order_alert_does_not_evict():
    correlator = make_correlator(1)
    correlator.ingest(cpu(1), START)

    before = deepcopy(correlator.evidence)

    with pytest.raises(ValueError):
        correlator.ingest(
            cpu(2),
            START - timedelta(seconds=1),
        )

    assert correlator.evidence == before


def test_high_cardinality_stress():
    correlator = make_correlator(100)

    correlator.ingest(
        filesystem(correlator), START
    )

    for pid in range(1, 10001):
        result = correlator.ingest(cpu(pid), START)

        assert_cpu_result(result)
        assert len(process_scopes(correlator)) <= 100

    assert len(process_scopes(correlator)) == 100
    assert len(correlator.evidence) == 101

    assert (
        "process", 10000, 1000.0
    ) in correlator.evidence
