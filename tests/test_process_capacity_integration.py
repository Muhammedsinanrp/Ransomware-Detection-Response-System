"""Configured process capacity integration tests."""

import ast
from pathlib import Path

import pytest

from app.core.config import load_config
from app.core.cpu_worker import CPUWorker
from app.detectors.alert_correlator import AlertCorrelator


@pytest.mark.parametrize("capacity", [
    1, 50, 500, 10000, 1000000
])
def test_configured_process_capacity(capacity):
    config = load_config()

    config.monitoring.process_tracking_max_processes = capacity

    worker = CPUWorker(
        max_cpu_identities=(
            config.monitoring.process_tracking_max_processes
        ),
    )

    correlator = AlertCorrelator(
        config,
        max_process_scopes=(
            config.monitoring.process_tracking_max_processes
        ),
    )

    assert worker.detector.max_identities == capacity
    assert correlator.max_process_scopes == capacity


@pytest.mark.parametrize("capacity", [
    0, -1, True, None, "100", 1.5, 1000001
])
def test_worker_rejects_invalid_capacity(capacity):
    with pytest.raises(ValueError):
        CPUWorker(max_cpu_identities=capacity)


def test_default_worker_capacity():
    assert CPUWorker().detector.max_identities == 10000


@pytest.mark.parametrize("constructor,keyword", [
    ("CPUWorker", "max_cpu_identities"),
    ("AlertCorrelator", "max_process_scopes"),
])
def test_monitor_capacity_wiring(constructor, keyword):
    source = Path(
        "app/core/file_monitor.py"
    ).read_text()

    tree = ast.parse(source)

    calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == constructor
    ]

    assert len(calls) == 1

    values = [
        ast.unparse(kw.value)
        for kw in calls[0].keywords
        if kw.arg == keyword
    ]

    assert values == [
        "config.monitoring.process_tracking_max_processes"
    ]


def test_worker_preserves_detection_at_capacity():
    worker = CPUWorker(max_cpu_identities=1)

    processes = [
        {
            "pid": pid,
            "create_time": 1000.0,
            "cpu_percent": 95.0,
            "name": "synthetic-process",
        }
        for pid in range(1, 11)
    ]

    alerts = worker.detector.scan_new_alerts(processes)

    assert len(alerts) == 10
    assert len(worker.detector.active_alerts) == 1

    assert all(
        alert["simulation_mode"] is True
        for alert in alerts
    )
