"""Regression tests for bounded rolling entropy telemetry."""

from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.entropy_window import EntropyWindow


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.mark.parametrize("value", [
    0, -1, 86401, True, 1.5, "60", None,
])
def test_invalid_window(value):
    with pytest.raises(ValueError):
        EntropyWindow(window_seconds=value)


@pytest.mark.parametrize("value", [
    0, -1, 1000001, True, 1.5, "100", None,
])
def test_invalid_capacity(value):
    with pytest.raises(ValueError):
        EntropyWindow(max_files=value)


@pytest.mark.parametrize("value", [
    -1, 8.01, float("nan"), float("inf"),
    float("-inf"), True, False, "7.5", None, [],
])
def test_invalid_entropy(value):
    window = EntropyWindow()
    window.observe("valid.txt", 5.0, START)

    before = window.measurements.copy()

    with pytest.raises(ValueError):
        window.observe("invalid.txt", value, START)

    assert window.measurements == before
    assert window.last_timestamp == START


@pytest.mark.parametrize("value", [
    "", "   ", "bad\x00path", "a" * 4097,
    None, 123, True, [],
])
def test_invalid_path(value):
    window = EntropyWindow()

    with pytest.raises(ValueError):
        window.observe(value, 5.0, START)

    assert not window.measurements
    assert window.last_timestamp is None


@pytest.mark.parametrize("value", [
    datetime(2026, 1, 1), "invalid", 123, True, [],
])
def test_invalid_timestamp(value):
    window = EntropyWindow()

    with pytest.raises(ValueError):
        window.observe("sample.txt", 5.0, value)

    with pytest.raises(ValueError):
        window.snapshot(value)

    assert not window.measurements


def test_empty_window():
    result = EntropyWindow().snapshot(START)

    assert result == {
        "window_seconds": 60,
        "sample_count": 0,
        "average_entropy": None,
        "maximum_entropy": None,
        "minimum_entropy": None,
        "simulation_mode": True,
    }


def test_average_minimum_maximum():
    window = EntropyWindow()

    for index, entropy in enumerate([0.0, 2.0, 6.0, 8.0]):
        window.observe(str(index), entropy, START)

    result = window.snapshot(START)

    assert result["sample_count"] == 4
    assert result["average_entropy"] == 4.0
    assert result["minimum_entropy"] == 0.0
    assert result["maximum_entropy"] == 8.0


def test_average_rounding():
    window = EntropyWindow()

    for index, entropy in enumerate([1, 2, 2]):
        window.observe(str(index), entropy, START)

    assert window.snapshot(START)["average_entropy"] == 1.6667


def test_latest_measurement_per_file():
    window = EntropyWindow()

    window.observe("a.txt", 2.0, START)
    window.observe("b.txt", 8.0, START)
    window.observe("a.txt", 6.0, START)

    result = window.snapshot(START)

    assert result["sample_count"] == 2
    assert result["average_entropy"] == 7.0


@pytest.mark.parametrize("seconds", [1, 5, 60, 300])
@pytest.mark.parametrize("offset,expected", [
    (-1, 1), (0, 0), (1, 0),
])
def test_expiration_boundary(seconds, offset, expected):
    window = EntropyWindow(window_seconds=seconds)

    window.observe("sample.txt", 7.5, START)

    now = START + timedelta(
        seconds=seconds,
        microseconds=offset,
    )

    assert window.snapshot(now)["sample_count"] == expected


def test_partial_expiration():
    window = EntropyWindow()

    window.observe("old.txt", 2.0, START)

    window.observe(
        "new.txt", 8.0,
        START + timedelta(seconds=30),
    )

    result = window.snapshot(
        START + timedelta(seconds=60)
    )

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 8.0


def test_refresh_extends_lifetime():
    window = EntropyWindow()

    window.observe("sample.txt", 2.0, START)

    window.observe(
        "sample.txt", 8.0,
        START + timedelta(seconds=30),
    )

    result = window.snapshot(
        START + timedelta(seconds=60)
    )

    assert result["sample_count"] == 1
    assert result["average_entropy"] == 8.0


@pytest.mark.parametrize("capacity", [1, 3, 10, 100])
def test_capacity_limit(capacity):
    window = EntropyWindow(max_files=capacity)

    for index in range(capacity * 3):
        window.observe(str(index), 5.0, START)

        assert len(window.measurements) <= capacity

    assert window.snapshot(START)["sample_count"] == capacity

    assert list(window.measurements) == [
        str(index)
        for index in range(capacity * 2, capacity * 3)
    ]


def test_refresh_changes_eviction_order():
    window = EntropyWindow(max_files=2)

    window.observe("a.txt", 1.0, START)
    window.observe("b.txt", 2.0, START)
    window.observe("a.txt", 3.0, START)
    window.observe("c.txt", 4.0, START)

    assert list(window.measurements) == ["a.txt", "c.txt"]


def test_out_of_order_preserves_state():
    window = EntropyWindow()

    window.observe("sample.txt", 5.0, START)

    before = window.measurements.copy()
    stale = START - timedelta(microseconds=1)

    with pytest.raises(ValueError, match="Out-of-order"):
        window.observe("stale.txt", 8.0, stale)

    with pytest.raises(ValueError, match="Out-of-order"):
        window.snapshot(stale)

    assert window.measurements == before
    assert window.last_timestamp == START


@pytest.mark.parametrize("offset", [-8, 0, 5.5, 12])
def test_timezone_normalization(offset):
    window = EntropyWindow()

    local = START.astimezone(
        timezone(timedelta(hours=offset))
    )

    window.observe("sample.txt", 7.5, local)

    timestamp = window.measurements["sample.txt"][0]

    assert timestamp == START
    assert timestamp.tzinfo == timezone.utc


def test_default_timestamp():
    window = EntropyWindow()

    window.observe("sample.txt", 5.0)

    assert window.snapshot()["average_entropy"] == 5.0


def test_snapshot_isolation():
    window = EntropyWindow()

    window.observe("sample.txt", 5.0, START)

    result = window.snapshot(START)
    result["average_entropy"] = 0.0

    assert window.snapshot(START)["average_entropy"] == 5.0


def test_utf8_path_length():
    window = EntropyWindow()

    window.observe("é" * 2048, 5.0, START)

    with pytest.raises(ValueError):
        window.observe("é" * 2049, 5.0, START)

    assert window.snapshot(START)["sample_count"] == 1


def test_large_observation_burst():
    window = EntropyWindow(max_files=1000)

    for index in range(10000):
        window.observe(
            f"sample_{index}.txt",
            float(index % 9),
            START,
        )

    assert len(window.measurements) == 1000

    result = window.snapshot(START)

    assert result["sample_count"] == 1000
    assert 0 <= result["average_entropy"] <= 8
    assert result["simulation_mode"] is True
