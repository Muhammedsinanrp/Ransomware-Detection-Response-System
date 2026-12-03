"""Bounded CPU alert identity cache validation."""

import pytest

from app.detectors.cpu_detector import CPUDetector


def process(pid, created=1000.0, cpu=95.0):
    return {
        "pid": pid,
        "name": "test-process",
        "create_time": created,
        "cpu_percent": cpu,
        "memory_percent": 1.0,
        "executable": "/test/process",
    }


@pytest.mark.parametrize("capacity", [
    0, -1, True, False, None, "10",
    1.5, 1000001, float("inf"),
])
def test_invalid_capacity(capacity):
    with pytest.raises(ValueError):
        CPUDetector(max_identities=capacity)


def test_default_capacity():
    assert CPUDetector().max_identities == 10000


@pytest.mark.parametrize("capacity", [1, 10, 1000000])
def test_valid_capacity(capacity):
    detector = CPUDetector(max_identities=capacity)
    assert detector.max_identities == capacity


def test_capacity_boundary():
    detector = CPUDetector(max_identities=3)

    alerts = detector.scan_new_alerts([
        process(1), process(2), process(3)
    ])

    assert len(alerts) == 3
    assert len(detector.active_alerts) == 3


def test_overflow_does_not_suppress_new_detection():
    detector = CPUDetector(max_identities=2)

    alerts = detector.scan_new_alerts([
        process(1), process(2),
        process(3), process(4),
    ])

    assert [alert["pid"] for alert in alerts] == [
        1, 2, 3, 4
    ]

    assert detector.active_alerts == {
        (1, 1000.0), (2, 1000.0)
    }


def test_retained_identities_are_deduplicated():
    detector = CPUDetector(max_identities=2)

    snapshot = [
        process(1), process(2), process(3)
    ]

    detector.scan_new_alerts(snapshot)

    alerts = detector.scan_new_alerts(snapshot)

    assert [alert["pid"] for alert in alerts] == [3]
    assert len(detector.active_alerts) == 2


def test_empty_snapshot_clears_cache():
    detector = CPUDetector(max_identities=1)

    detector.scan_new_alerts([process(1)])

    assert detector.scan_new_alerts([]) == []
    assert detector.active_alerts == set()

    assert len(
        detector.scan_new_alerts([process(1)])
    ) == 1


def test_normal_cpu_releases_capacity():
    detector = CPUDetector(max_identities=1)

    detector.scan_new_alerts([process(1)])

    assert detector.scan_new_alerts([
        process(1, cpu=5.0)
    ]) == []

    assert detector.active_alerts == set()


def test_pid_reuse_remains_detectable():
    detector = CPUDetector(max_identities=1)

    detector.scan_new_alerts([
        process(1, created=1000.0)
    ])

    alerts = detector.scan_new_alerts([
        process(1, created=2000.0)
    ])

    assert len(alerts) == 1
    assert alerts[0]["create_time"] == 2000.0
    assert detector.active_alerts == {(1, 2000.0)}


def test_unreliable_identity_remains_detectable():
    detector = CPUDetector(max_identities=1)

    snapshot = [
        process(1),
        process(2, created=None),
    ]

    assert len(detector.scan_new_alerts(snapshot)) == 2

    alerts = detector.scan_new_alerts(snapshot)

    assert len(alerts) == 1
    assert alerts[0]["pid"] == 2
    assert len(detector.active_alerts) == 1


def test_duplicate_retained_identity():
    detector = CPUDetector(max_identities=1)

    alerts = detector.scan_new_alerts([
        process(1), process(1)
    ])

    assert len(alerts) == 1
    assert len(detector.active_alerts) == 1


def test_scan_contract_unchanged():
    detector = CPUDetector(max_identities=1)

    alerts = detector.scan([
        process(1), process(2), process(3)
    ])

    assert len(alerts) == 3
    assert detector.active_alerts == set()


def test_simulation_contract_preserved():
    detector = CPUDetector(max_identities=1)

    alerts = detector.scan_new_alerts([
        process(1), process(2)
    ])

    assert all(
        alert["simulation_mode"] is True
        and alert["detected"] is True
        and alert["type"] == "cpu_spike"
        for alert in alerts
    )


def test_high_cardinality_stress():
    detector = CPUDetector(max_identities=100)

    snapshot = [
        process(pid)
        for pid in range(1, 10001)
    ]

    alerts = detector.scan_new_alerts(snapshot)

    assert len(alerts) == 10000
    assert len(detector.active_alerts) == 100

    repeated = detector.scan_new_alerts(snapshot)

    assert len(repeated) == 9900
    assert len(detector.active_alerts) == 100


def test_reordered_snapshot_remains_bounded():
    detector = CPUDetector(max_identities=2)

    snapshot = [
        process(1), process(2), process(3)
    ]

    detector.scan_new_alerts(snapshot)
    detector.scan_new_alerts(list(reversed(snapshot)))

    assert len(detector.active_alerts) == 2
