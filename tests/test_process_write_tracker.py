"""Regression tests for process disk-write rate tracking."""

import pytest

from app.detectors import process_write_tracker as module
from app.detectors.process_write_tracker import ProcessWriteTracker


def sample(counter=1000, pid=1234, created=1000.0):
    return {
        "pid": pid,
        "create_time": created,
        "name": "test-process",
        "executable": "/test/process",
        "write_bytes": counter,
    }


@pytest.mark.parametrize("invalid", [
    True, False, None, 0, -1, 1000001, 1.5, "100",
])
def test_invalid_capacity(invalid):
    with pytest.raises(ValueError):
        ProcessWriteTracker(max_processes=invalid)


@pytest.mark.parametrize("invalid", [
    True, False, None, 0, -1, 3601, 1.5, "60",
])
def test_invalid_sample_gap(invalid):
    with pytest.raises(ValueError):
        ProcessWriteTracker(max_sample_gap=invalid)


@pytest.mark.parametrize("capacity", [1, 10000, 1000000])
def test_valid_capacity(capacity):
    tracker = ProcessWriteTracker(max_processes=capacity)
    assert tracker.max_processes == capacity


@pytest.mark.parametrize("gap", [1, 60, 3600])
def test_valid_sample_gap(gap):
    tracker = ProcessWriteTracker(max_sample_gap=gap)
    assert tracker.max_sample_gap == gap


def test_initial_baseline():
    tracker = ProcessWriteTracker()

    assert tracker.observe([sample()], timestamp=10) == []
    assert tracker.previous == {(1234, 1000.0): (1000, 10.0)}


@pytest.mark.parametrize("delta,elapsed", [
    (0, 1),
    (1000, 1),
    (10000, 2),
    (1048576, 0.5),
    (104857600, 5),
    (1000000, 60),
])
def test_rate_calculation(delta, elapsed):
    tracker = ProcessWriteTracker()

    tracker.observe([sample(1000)], timestamp=10)

    result = tracker.observe(
        [sample(1000 + delta)],
        timestamp=10 + elapsed,
    )

    assert len(result) == 1

    measurement = result[0]

    assert measurement["pid"] == 1234
    assert measurement["create_time"] == 1000.0
    assert measurement["process_name"] == "test-process"
    assert measurement["executable"] == "/test/process"
    assert measurement["write_bytes"] == 1000 + delta
    assert measurement["write_delta_bytes"] == delta
    assert measurement["elapsed_seconds"] == elapsed
    assert measurement["write_bytes_per_second"] == pytest.approx(
        delta / elapsed
    )
    assert measurement["simulation_mode"] is True


@pytest.mark.parametrize("pid", [
    True, False, None, 0, -1, 1.5, "1234", 2**63,
])
def test_invalid_pid(pid):
    tracker = ProcessWriteTracker()

    assert tracker.observe(
        [sample(pid=pid)], timestamp=10
    ) == []

    assert tracker.previous == {}


@pytest.mark.parametrize("created", [
    True, False, None, 0, -1, "1000",
    float("nan"), float("inf"), float("-inf"),
    10**400,
])
def test_invalid_creation_time(created):
    tracker = ProcessWriteTracker()

    assert tracker.observe(
        [sample(created=created)], timestamp=10
    ) == []

    assert tracker.previous == {}


@pytest.mark.parametrize("counter", [
    True, False, None, -1, 1.5, "1000",
    float("nan"), float("inf"), 2**63,
])
def test_invalid_counter(counter):
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)

    assert tracker.observe(
        [sample(counter)], timestamp=12
    ) == []

    assert tracker.previous == {}


@pytest.mark.parametrize("timestamp", [
    True, False, "10", -1,
    float("nan"), float("inf"), float("-inf"),
    10**400,
])
def test_invalid_timestamp(timestamp):
    tracker = ProcessWriteTracker()

    with pytest.raises(ValueError):
        tracker.observe([sample()], timestamp=timestamp)

    assert tracker.previous == {}
    assert tracker.last_timestamp is None


@pytest.mark.parametrize("timestamp", [9, 10])
def test_nonincreasing_timestamp(timestamp):
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)

    before = tracker.previous.copy()

    with pytest.raises(ValueError):
        tracker.observe([sample(2000)], timestamp=timestamp)

    assert tracker.previous == before
    assert tracker.last_timestamp == 10


def test_default_monotonic_clock(monkeypatch):
    tracker = ProcessWriteTracker()

    times = iter([10.0, 12.0])

    monkeypatch.setattr(
        module, "monotonic", lambda: next(times)
    )

    tracker.observe([sample(1000)])
    result = tracker.observe([sample(5000)])

    assert result[0]["write_bytes_per_second"] == 2000


def test_pid_reuse():
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)

    assert tracker.observe(
        [sample(9000000, created=2000)],
        timestamp=12,
    ) == []

    assert (1234, 1000.0) not in tracker.previous


def test_counter_reset_and_recovery():
    tracker = ProcessWriteTracker()

    tracker.observe([sample(10000)], timestamp=10)

    assert tracker.observe(
        [sample(100)], timestamp=12
    ) == []

    result = tracker.observe(
        [sample(1100)], timestamp=14
    )

    assert result[0]["write_bytes_per_second"] == 500


def test_stale_baseline_and_recovery():
    tracker = ProcessWriteTracker(max_sample_gap=5)

    tracker.observe([sample()], timestamp=10)

    assert tracker.observe(
        [sample(9000)], timestamp=16
    ) == []

    result = tracker.observe(
        [sample(10000)], timestamp=18
    )

    assert result[0]["write_bytes_per_second"] == 500


def test_missing_counter_breaks_baseline():
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)
    tracker.observe([sample(None)], timestamp=12)

    assert tracker.observe(
        [sample(9000)], timestamp=14
    ) == []


def test_exited_process_cleanup():
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)
    tracker.observe([], timestamp=12)

    assert tracker.previous == {}

    assert tracker.observe(
        [sample(9000)], timestamp=14
    ) == []


@pytest.mark.parametrize("count", [2, 3, 10])
def test_duplicate_identity_rejection(count):
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)

    assert tracker.observe(
        [sample(2000 + index) for index in range(count)],
        timestamp=12,
    ) == []

    assert tracker.previous == {}


def test_duplicate_does_not_affect_other_process():
    tracker = ProcessWriteTracker()

    tracker.observe([
        sample(pid=1),
        sample(pid=2),
    ], timestamp=10)

    result = tracker.observe([
        sample(2000, pid=1),
        sample(3000, pid=1),
        sample(5000, pid=2),
    ], timestamp=12)

    assert len(result) == 1
    assert result[0]["pid"] == 2
    assert result[0]["write_bytes_per_second"] == 2000


def test_capacity_boundary():
    tracker = ProcessWriteTracker(max_processes=3)

    tracker.observe([
        sample(pid=index)
        for index in range(1, 4)
    ], timestamp=10)

    assert len(tracker.previous) == 3


def test_oversized_snapshot_atomic_rejection():
    tracker = ProcessWriteTracker(max_processes=2)

    tracker.observe([sample(pid=1)], timestamp=10)

    before = tracker.previous.copy()

    with pytest.raises(ValueError, match="capacity"):
        tracker.observe([
            sample(pid=1),
            sample(pid=2),
            sample(pid=3),
        ], timestamp=12)

    assert tracker.previous == before
    assert tracker.last_timestamp == 10


def test_malformed_records():
    tracker = ProcessWriteTracker()

    assert tracker.observe([
        None, [], "invalid", 123, {},
        sample(pid=1),
    ], timestamp=10) == []

    assert len(tracker.previous) == 1


def test_multiple_independent_processes():
    tracker = ProcessWriteTracker()

    tracker.observe([
        sample(1000, pid=1),
        sample(2000, pid=2),
    ], timestamp=10)

    results = tracker.observe([
        sample(3000, pid=1),
        sample(8000, pid=2),
    ], timestamp=12)

    rates = {
        result["pid"]: result["write_bytes_per_second"]
        for result in results
    }

    assert rates == {1: 1000, 2: 3000}


def test_nonfinite_rate_rejected():
    tracker = ProcessWriteTracker()

    tracker.observe([sample(0)], timestamp=0)

    assert tracker.observe(
        [sample(2**63 - 1)],
        timestamp=5e-324,
    ) == []


def test_input_not_modified():
    tracker = ProcessWriteTracker()

    process = sample()
    before = process.copy()

    tracker.observe([process], timestamp=10)

    assert process == before


def test_output_does_not_modify_baseline():
    tracker = ProcessWriteTracker()

    tracker.observe([sample()], timestamp=10)

    result = tracker.observe(
        [sample(2000)], timestamp=12
    )

    result[0]["write_bytes"] = 999999

    assert tracker.previous == {
        (1234, 1000.0): (2000, 12.0)
    }
