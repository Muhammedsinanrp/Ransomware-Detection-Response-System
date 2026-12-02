from unittest.mock import patch

import pytest

from app.detectors.cpu_detector import CPUDetector


@pytest.fixture
def detector():
    return CPUDetector(threshold=85.0)


def make_process(
    cpu=95.0,
    pid=100,
    create_time=1000.0,
):
    return {
        "pid": pid,
        "create_time": create_time,
        "name": "simulated_process",
        "executable": "/simulation/test",
        "cpu_percent": cpu,
        "memory_percent": 2.5,
    }


def scan(detector, processes):
    with patch(
        "app.detectors.cpu_detector.list_processes",
        return_value=processes,
    ):
        return detector.scan_new_alerts()


def test_first_cpu_alert(detector):
    alerts = scan(detector, [make_process()])

    assert len(alerts) == 1
    assert alerts[0]["simulation_mode"] is True
    assert alerts[0]["type"] == "cpu_spike"


def test_duplicate_alert_suppression(detector):
    assert len(scan(detector, [make_process()])) == 1

    for _ in range(5):
        assert scan(detector, [make_process()]) == []


def test_cpu_recovery(detector):
    scan(detector, [make_process(95.0)])

    assert scan(
        detector, [make_process(20.0)]
    ) == []

    assert detector.active_alerts == set()


def test_alert_reactivation(detector):
    scan(detector, [make_process(95.0)])
    scan(detector, [make_process(20.0)])

    alerts = scan(detector, [make_process(96.0)])

    assert len(alerts) == 1


def test_pid_reuse(detector):
    first = make_process(create_time=1000.0)
    second = make_process(create_time=2000.0)

    assert len(scan(detector, [first])) == 1
    assert len(scan(detector, [second])) == 1

    assert detector.active_alerts == {
        (100, 2000.0)
    }


def test_multiple_processes(detector):
    processes = [
        make_process(pid=100),
        make_process(pid=200),
        make_process(pid=300, cpu=20.0),
    ]

    alerts = scan(detector, processes)

    assert len(alerts) == 2
    assert {a["pid"] for a in alerts} == {
        100, 200
    }

    assert scan(detector, processes) == []


def test_disappeared_process_cleanup(detector):
    scan(detector, [make_process()])

    assert scan(detector, []) == []
    assert detector.active_alerts == set()


def test_process_reappears(detector):
    process = make_process()

    assert len(scan(detector, [process])) == 1

    scan(detector, [])

    assert len(scan(detector, [process])) == 1


def test_duplicate_identity_in_same_scan(detector):
    process = make_process()

    alerts = scan(
        detector, [process, process]
    )

    assert len(alerts) == 1


def test_missing_creation_time(detector):
    process = make_process()
    process.pop("create_time")

    assert len(scan(detector, [process])) == 1
    assert len(scan(detector, [process])) == 1
    assert detector.active_alerts == set()


@pytest.mark.parametrize(
    "create_time",
    [
        None,
        0,
        -1,
        float("nan"),
        float("inf"),
        "invalid",
        True,
    ],
)
def test_invalid_creation_time(
    detector, create_time
):
    process = make_process(
        create_time=create_time
    )

    assert len(scan(detector, [process])) == 1
    assert detector.active_alerts == set()


@pytest.mark.parametrize(
    "pid",
    [0, -1, None, "invalid", True],
)
def test_invalid_pid(detector, pid):
    process = make_process(pid=pid)

    assert len(scan(detector, [process])) == 1
    assert detector.active_alerts == set()


def test_normal_cpu_no_alert(detector):
    assert scan(
        detector, [make_process(10.0)]
    ) == []

    assert detector.active_alerts == set()


def test_stateless_scan_compatibility(detector):
    with patch(
        "app.detectors.cpu_detector.list_processes",
        return_value=[make_process()],
    ):
        assert len(detector.scan()) == 1
        assert len(detector.scan()) == 1

    assert detector.active_alerts == set()
