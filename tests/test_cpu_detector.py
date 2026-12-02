from unittest.mock import patch

import pytest

from app.detectors.cpu_detector import CPUDetector


@pytest.fixture
def detector():
    return CPUDetector(threshold=85.0)


def make_process(cpu=95.0, pid=100):
    return {
        "pid": pid,
        "name": "test_process",
        "executable": "/usr/bin/python3",
        "cpu_percent": cpu,
        "memory_percent": 2.5,
    }


def test_normal_cpu_usage(detector):
    result = detector.analyze(make_process(10.0))

    assert result["detected"] is False


def test_below_threshold(detector):
    result = detector.analyze(make_process(84.9))

    assert result["detected"] is False


def test_exact_threshold(detector):
    result = detector.analyze(make_process(85.0))

    assert result["detected"] is True


def test_high_cpu_usage(detector):
    result = detector.analyze(make_process(95.0))

    assert result["detected"] is True


def test_multicore_cpu_usage(detector):
    result = detector.analyze(make_process(175.0))

    assert result["detected"] is True
    assert result["cpu_percent"] == 175.0


@pytest.mark.parametrize(
    "threshold",
    [0, -1, float("nan"), float("inf")],
)
def test_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        CPUDetector(threshold=threshold)


@pytest.mark.parametrize(
    "cpu",
    [-10, float("nan"), float("inf"), None, "invalid"],
)
def test_invalid_cpu_data(detector, cpu):
    assert detector.analyze(make_process(cpu)) is None


def test_missing_cpu_data(detector):
    assert detector.analyze({"pid": 100}) is None


def test_missing_pid(detector):
    assert detector.analyze(
        {"cpu_percent": 95.0}
    ) is None


def test_alert_metadata(detector):
    result = detector.analyze(make_process())

    assert result["type"] == "cpu_spike"
    assert result["pid"] == 100
    assert result["process_name"] == "test_process"
    assert result["executable"] == "/usr/bin/python3"
    assert result["cpu_percent"] == 95.0
    assert result["memory_percent"] == 2.5
    assert result["threshold"] == 85.0
    assert result["simulation_mode"] is True


def test_scan_high_cpu_processes(detector):
    processes = [
        make_process(10.0, pid=100),
        make_process(85.0, pid=200),
        make_process(95.0, pid=300),
        make_process(-1.0, pid=400),
    ]

    with patch(
        "app.detectors.cpu_detector.list_processes",
        return_value=processes,
    ):
        alerts = detector.scan()

    assert len(alerts) == 2
    assert {a["pid"] for a in alerts} == {200, 300}


def test_scan_no_high_cpu_processes(detector):
    with patch(
        "app.detectors.cpu_detector.list_processes",
        return_value=[make_process(10.0)],
    ):
        assert detector.scan() == []


def test_scan_empty_process_list(detector):
    with patch(
        "app.detectors.cpu_detector.list_processes",
        return_value=[],
    ):
        assert detector.scan() == []
