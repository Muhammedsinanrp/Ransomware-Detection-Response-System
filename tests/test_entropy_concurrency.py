"""Concurrency and read-only entropy snapshot regression tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Event

import pytest

from app.detectors.entropy_window import EntropyWindow


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_empty_snapshot_does_not_advance_watermark():
    window = EntropyWindow()

    result = window.snapshot(START)

    assert result["sample_count"] == 0
    assert window.last_timestamp is None
    assert not window.measurements


@pytest.mark.parametrize("seconds", [0, 1, 59, 60, 120, 3600])
def test_snapshot_preserves_observation_state(seconds):
    window = EntropyWindow()

    window.observe("sample.txt", 8.0, START)

    before = window.measurements.copy()

    result = window.snapshot(
        START + timedelta(seconds=seconds)
    )

    assert result["sample_count"] == int(seconds < 60)
    assert window.measurements == before
    assert window.last_timestamp == START


@pytest.mark.parametrize("seconds", [1, 10, 59, 60, 120])
def test_future_snapshot_does_not_reject_observation(seconds):
    window = EntropyWindow()

    window.observe("first.txt", 8.0, START)

    window.snapshot(
        START + timedelta(seconds=seconds + 60)
    )

    observed_at = START + timedelta(seconds=seconds)

    window.observe("second.txt", 6.0, observed_at)

    result = window.snapshot(observed_at)

    expected_count = 2 if seconds < 60 else 1
    expected_average = 7.0 if seconds < 60 else 6.0

    assert result["sample_count"] == expected_count
    assert result["average_entropy"] == expected_average
    assert window.last_timestamp == observed_at


def test_expired_records_removed_by_next_observation():
    window = EntropyWindow()

    window.observe("old.txt", 8.0, START)

    future = START + timedelta(seconds=60)

    assert window.snapshot(future)["sample_count"] == 0
    assert "old.txt" in window.measurements

    window.observe("new.txt", 5.0, future)

    assert list(window.measurements) == ["new.txt"]
    assert window.snapshot(future)["average_entropy"] == 5.0


def test_stale_observation_still_rejected():
    window = EntropyWindow()

    window.observe("first.txt", 8.0, START)

    window.snapshot(
        START + timedelta(seconds=120)
    )

    before = window.measurements.copy()

    with pytest.raises(ValueError, match="Out-of-order"):
        window.observe(
            "stale.txt",
            6.0,
            START - timedelta(seconds=1),
        )

    assert window.measurements == before
    assert window.last_timestamp == START


def test_stale_snapshot_still_rejected():
    window = EntropyWindow()

    window.observe("sample.txt", 8.0, START)

    before = window.measurements.copy()

    with pytest.raises(ValueError, match="Out-of-order"):
        window.snapshot(
            START - timedelta(seconds=1)
        )

    assert window.measurements == before
    assert window.last_timestamp == START


@pytest.mark.parametrize("workers", [2, 4, 8])
@pytest.mark.parametrize("capacity", [1, 10, 100])
def test_concurrent_readers_and_writers(workers, capacity):
    window = EntropyWindow(max_files=capacity)

    def writer(index):
        window.observe(
            f"sample_{index}.txt",
            8.0,
            START,
        )

    def reader(index):
        result = window.snapshot(START)

        assert 0 <= result["sample_count"] <= capacity
        assert result["simulation_mode"] is True

        if result["sample_count"]:
            assert result["average_entropy"] == 8.0
            assert result["minimum_entropy"] == 8.0
            assert result["maximum_entropy"] == 8.0
        else:
            assert result["average_entropy"] is None
            assert result["minimum_entropy"] is None
            assert result["maximum_entropy"] is None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []

        for index in range(200):
            futures.append(pool.submit(writer, index))
            futures.append(pool.submit(reader, index))

        for future in futures:
            future.result(timeout=10)

    assert len(window.measurements) == capacity
    assert window.last_timestamp == START

    result = window.snapshot(START)

    assert result["sample_count"] == capacity
    assert result["average_entropy"] == 8.0


def test_concurrent_future_reader_preserves_delayed_writer():
    window = EntropyWindow()

    window.observe("first.txt", 8.0, START)

    snapshot_finished = Event()

    def reader():
        try:
            result = window.snapshot(
                START + timedelta(seconds=120)
            )

            assert result["sample_count"] == 0
        finally:
            snapshot_finished.set()

    def writer():
        assert snapshot_finished.wait(timeout=5)

        window.observe(
            "delayed.txt",
            6.0,
            START + timedelta(seconds=10),
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        read_future = pool.submit(reader)
        write_future = pool.submit(writer)

        read_future.result(timeout=10)
        write_future.result(timeout=10)

    result = window.snapshot(
        START + timedelta(seconds=10)
    )

    assert result["sample_count"] == 2
    assert result["average_entropy"] == 7.0


def test_concurrent_snapshot_output_isolation():
    window = EntropyWindow()

    window.observe("sample.txt", 8.0, START)

    def reader(index):
        result = window.snapshot(START)

        assert result["average_entropy"] == 8.0

        result["average_entropy"] = 0.0
        result["sample_count"] = -1

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(reader, range(100)))

    result = window.snapshot(START)

    assert result["average_entropy"] == 8.0
    assert result["sample_count"] == 1


def test_concurrent_refresh_does_not_inflate_count():
    window = EntropyWindow(max_files=10)

    def writer(index):
        window.observe(
            "same-file.txt",
            7.5,
            START,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(writer, range(500)))

    result = window.snapshot(START)

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 7.5
    assert len(window.measurements) == 1
