"""Regression tests for sustained process disk-write detection."""

import pytest

from app.detectors.process_write_detector import ProcessWriteDetector


def sample(counter, pid=1234, created=1000.0):
    return {
        "pid": pid,
        "create_time": created,
        "name": "test-process",
        "executable": "/test/process",
        "write_bytes": counter,
    }


def detector(**kwargs):
    settings = {
        "threshold": 1000,
        "consecutive_samples": 2,
    }
    settings.update(kwargs)
    return ProcessWriteDetector(**settings)


def scan(instance, counter, timestamp, **kwargs):
    return instance.scan_new_alerts(
        [sample(counter, **kwargs)],
        timestamp=timestamp,
    )


def test_default_configuration():
    instance = ProcessWriteDetector()

    assert instance.threshold == 10 * 1024 * 1024
    assert instance.consecutive_samples == 2
    assert instance.tracker.max_processes == 10000
    assert instance.tracker.max_sample_gap == 60


@pytest.mark.parametrize("value", [
    True, False, None, 0, -1, 1.5,
    "1000", 2**63, float("inf"), float("nan"),
])
def test_invalid_threshold(value):
    with pytest.raises(ValueError):
        ProcessWriteDetector(threshold=value)


@pytest.mark.parametrize("value", [
    True, False, None, 0, -1, 101,
    1.5, "2", float("inf"), float("nan"),
])
def test_invalid_sample_requirement(value):
    with pytest.raises(ValueError):
        ProcessWriteDetector(consecutive_samples=value)


@pytest.mark.parametrize("value", [1, 1000, 2**63 - 1])
def test_valid_threshold(value):
    assert ProcessWriteDetector(
        threshold=value
    ).threshold == value


@pytest.mark.parametrize("value", [1, 2, 5, 100])
def test_valid_sample_requirement(value):
    assert ProcessWriteDetector(
        consecutive_samples=value
    ).consecutive_samples == value


@pytest.mark.parametrize("required", [1, 2, 3, 5, 10, 100])
def test_consecutive_sample_detection(required):
    instance = detector(consecutive_samples=required)

    assert scan(instance, 0, 10) == []

    for index in range(1, required + 1):
        alerts = scan(
            instance,
            index * 2000,
            10 + index,
        )

        if index < required:
            assert alerts == []
        else:
            assert len(alerts) == 1
            assert alerts[0]["consecutive_samples"] == required


@pytest.mark.parametrize("rate,expected", [
    (0, False),
    (999, False),
    (1000, True),
    (1001, True),
    (1000000, True),
])
def test_threshold_boundary(rate, expected):
    instance = detector(consecutive_samples=1)

    scan(instance, 0, 10)
    alerts = scan(instance, rate, 11)

    assert bool(alerts) is expected


def test_alert_contract():
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    alerts = scan(instance, 4000, 12)

    assert len(alerts) == 1

    alert = alerts[0]

    assert alert == {
        "pid": 1234,
        "create_time": 1000.0,
        "process_name": "test-process",
        "executable": "/test/process",
        "write_bytes": 4000,
        "write_delta_bytes": 2000,
        "elapsed_seconds": 1.0,
        "write_bytes_per_second": 2000.0,
        "type": "disk_write_spike",
        "threshold_bytes_per_second": 1000,
        "consecutive_samples": 2,
        "detected": True,
        "simulation_mode": True,
    }


def test_transient_spike_suppression():
    instance = detector()

    scan(instance, 0, 10)

    assert scan(instance, 2000, 11) == []
    assert scan(instance, 2000, 12) == []
    assert instance.streaks == {}

    assert scan(instance, 4000, 13) == []
    assert len(scan(instance, 6000, 14)) == 1


def test_sustained_alert_deduplication():
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    assert len(scan(instance, 4000, 12)) == 1

    for index in range(3, 103):
        assert scan(
            instance,
            index * 2000,
            10 + index,
        ) == []

    assert instance.streaks == {
        (1234, 1000.0): 2
    }

    assert instance.active_alerts == {
        (1234, 1000.0)
    }


def test_reactivation_after_normal_activity():
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    assert len(scan(instance, 4000, 12)) == 1

    assert scan(instance, 4000, 13) == []
    assert instance.active_alerts == set()

    assert scan(instance, 6000, 14) == []
    assert len(scan(instance, 8000, 15)) == 1


@pytest.mark.parametrize("interruption", [
    "missing",
    "reset",
    "exit",
    "duplicate",
    "pid_reuse",
    "stale",
])
def test_interrupted_observation_resets_streak(interruption):
    instance = detector(max_sample_gap=5)

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    assert instance.streaks

    if interruption == "missing":
        assert scan(instance, None, 12) == []

    elif interruption == "reset":
        assert scan(instance, 100, 12) == []

    elif interruption == "exit":
        assert instance.scan_new_alerts(
            [], timestamp=12
        ) == []

    elif interruption == "duplicate":
        assert instance.scan_new_alerts(
            [sample(4000), sample(5000)],
            timestamp=12,
        ) == []

    elif interruption == "pid_reuse":
        assert scan(
            instance, 4000, 12, created=2000.0
        ) == []

    else:
        assert scan(instance, 4000, 20) == []

    assert instance.streaks == {}
    assert instance.active_alerts == set()


def test_independent_process_detection():
    instance = detector()

    instance.scan_new_alerts([
        sample(0, pid=1),
        sample(0, pid=2),
    ], timestamp=10)

    assert instance.scan_new_alerts([
        sample(2000, pid=1),
        sample(100, pid=2),
    ], timestamp=11) == []

    alerts = instance.scan_new_alerts([
        sample(4000, pid=1),
        sample(2100, pid=2),
    ], timestamp=12)

    assert [alert["pid"] for alert in alerts] == [1]

    alerts = instance.scan_new_alerts([
        sample(6000, pid=1),
        sample(4100, pid=2),
    ], timestamp=13)

    assert [alert["pid"] for alert in alerts] == [2]


def test_pid_reuse_requires_new_baseline():
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    assert len(scan(instance, 4000, 12)) == 1

    assert scan(
        instance, 100000, 13, created=2000
    ) == []

    assert scan(
        instance, 102000, 14, created=2000
    ) == []

    alerts = scan(
        instance, 104000, 15, created=2000
    )

    assert len(alerts) == 1
    assert alerts[0]["create_time"] == 2000


def test_bounded_detection_state():
    instance = detector(
        max_processes=10,
        consecutive_samples=1,
    )

    instance.scan_new_alerts([
        sample(0, pid=index)
        for index in range(1, 11)
    ], timestamp=10)

    alerts = instance.scan_new_alerts([
        sample(2000, pid=index)
        for index in range(1, 11)
    ], timestamp=11)

    assert len(alerts) == 10
    assert len(instance.streaks) == 10
    assert len(instance.active_alerts) == 10
    assert len(instance.tracker.previous) == 10

    instance.scan_new_alerts([], timestamp=12)

    assert instance.streaks == {}
    assert instance.active_alerts == set()
    assert instance.tracker.previous == {}


def test_oversized_snapshot_preserves_state():
    instance = detector(max_processes=2)

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    previous = instance.tracker.previous.copy()
    streaks = instance.streaks.copy()
    active = instance.active_alerts.copy()

    with pytest.raises(ValueError, match="capacity"):
        instance.scan_new_alerts([
            sample(4000, pid=1),
            sample(4000, pid=2),
            sample(4000, pid=3),
        ], timestamp=12)

    assert instance.tracker.previous == previous
    assert instance.tracker.last_timestamp == 11
    assert instance.streaks == streaks
    assert instance.active_alerts == active


@pytest.mark.parametrize("timestamp", [9, 11])
def test_invalid_timestamp_preserves_state(timestamp):
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    previous = instance.tracker.previous.copy()
    streaks = instance.streaks.copy()

    with pytest.raises(ValueError):
        scan(instance, 4000, timestamp)

    assert instance.tracker.previous == previous
    assert instance.streaks == streaks


def test_input_records_unchanged():
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    process = sample(4000)
    before = process.copy()

    instance.scan_new_alerts(
        [process], timestamp=12
    )

    assert process == before


def test_alert_output_isolation():
    instance = detector()

    scan(instance, 0, 10)
    scan(instance, 2000, 11)

    alert = scan(instance, 4000, 12)[0]

    alert["pid"] = 9999
    alert["consecutive_samples"] = 100
    alert["write_bytes"] = 999999

    assert instance.active_alerts == {
        (1234, 1000.0)
    }

    assert instance.streaks == {
        (1234, 1000.0): 2
    }

    assert instance.tracker.previous == {
        (1234, 1000.0): (4000, 12.0)
    }
