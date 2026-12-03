"""Regression tests for atomic entropy observation revisions."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from app.detectors.entropy_window import EntropyWindow


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_initial_revision():
    window = EntropyWindow()

    result, revision = window.snapshot_with_revision(START)

    assert revision == 0
    assert result["sample_count"] == 0


def test_successful_observation():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    result, revision = window.snapshot_with_revision(START)

    assert revision == 1
    assert result["sample_count"] == 1
    assert result["average_entropy"] == 8.0


def test_repeated_snapshots():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    for _ in range(100):
        assert window.snapshot_with_revision(START)[1] == 1


def test_same_path_same_timestamp():
    window = EntropyWindow()

    for _ in range(100):
        window.observe("sample.bin", 8.0, START)

    result, revision = window.snapshot_with_revision(START)

    assert revision == 100
    assert result["sample_count"] == 1


def test_measurement_replacement():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)
    window.observe("sample.bin", 2.0, START)

    result, revision = window.snapshot_with_revision(START)

    assert revision == 2
    assert result["sample_count"] == 1
    assert result["average_entropy"] == 2.0


@pytest.mark.parametrize("entropy", [
    -1,
    9,
    float("nan"),
    float("inf"),
    True,
    None,
    "8.0",
])
def test_invalid_entropy_preserves_revision(entropy):
    window = EntropyWindow()

    window.observe("valid.bin", 8.0, START)
    before = window.snapshot_with_revision(START)

    with pytest.raises(ValueError):
        window.observe("invalid.bin", entropy, START)

    assert window.snapshot_with_revision(START) == before


@pytest.mark.parametrize("path", [
    "",
    " ",
    None,
    123,
    "invalid\x00path",
    "a" * 4097,
])
def test_invalid_path_preserves_revision(path):
    window = EntropyWindow()

    window.observe("valid.bin", 8.0, START)
    before = window.snapshot_with_revision(START)

    with pytest.raises(ValueError):
        window.observe(path, 8.0, START)

    assert window.snapshot_with_revision(START) == before


def test_out_of_order_observation():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)
    before = window.snapshot_with_revision(START)

    with pytest.raises(ValueError):
        window.observe(
            "older.bin",
            8.0,
            START - timedelta(seconds=1),
        )

    assert window.snapshot_with_revision(START) == before


def test_naive_timestamp():
    window = EntropyWindow()

    with pytest.raises(ValueError):
        window.observe(
            "sample.bin",
            8.0,
            START.replace(tzinfo=None),
        )

    assert window.snapshot_with_revision(START)[1] == 0


def test_capacity_eviction():
    window = EntropyWindow(max_files=2)

    for index in range(100):
        window.observe(
            f"sample-{index}.bin",
            8.0,
            START,
        )

    result, revision = window.snapshot_with_revision(START)

    assert revision == 100
    assert result["sample_count"] == 2
    assert len(window.measurements) == 2


@pytest.mark.parametrize("offset, expected_count", [
    (59, 1),
    (60, 0),
    (61, 0),
])
def test_expiration_preserves_revision(offset, expected_count):
    window = EntropyWindow(window_seconds=60)

    window.observe("sample.bin", 8.0, START)

    result, revision = window.snapshot_with_revision(
        START + timedelta(seconds=offset)
    )

    assert revision == 1
    assert result["sample_count"] == expected_count


def test_future_snapshot_does_not_advance_observation_clock():
    window = EntropyWindow()

    window.observe("first.bin", 8.0, START)

    window.snapshot_with_revision(
        START + timedelta(seconds=120)
    )

    window.observe(
        "second.bin",
        8.0,
        START + timedelta(seconds=1),
    )

    result, revision = window.snapshot_with_revision(
        START + timedelta(seconds=1)
    )

    assert revision == 2
    assert result["sample_count"] == 2


def test_existing_snapshot_contract():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    result, revision = window.snapshot_with_revision(START)

    assert revision == 1
    assert window.snapshot(START) == result

    assert set(result) == {
        "window_seconds",
        "sample_count",
        "average_entropy",
        "maximum_entropy",
        "minimum_entropy",
        "simulation_mode",
    }


def test_snapshot_mutation_isolation():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    result, revision = window.snapshot_with_revision(START)

    result["sample_count"] = 999
    result["average_entropy"] = 0

    fresh, fresh_revision = window.snapshot_with_revision(START)

    assert fresh_revision == revision == 1
    assert fresh["sample_count"] == 1
    assert fresh["average_entropy"] == 8.0


def test_independent_windows():
    first = EntropyWindow()
    second = EntropyWindow()

    first.observe("sample.bin", 8.0, START)

    assert first.snapshot_with_revision(START)[1] == 1
    assert second.snapshot_with_revision(START)[1] == 0


def test_concurrent_observations():
    window = EntropyWindow(max_files=1000)

    def observe(index):
        window.observe(
            f"sample-{index}.bin",
            8.0,
            START,
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        list(executor.map(observe, range(500)))

    result, revision = window.snapshot_with_revision(START)

    assert revision == 500
    assert result["sample_count"] == 500
    assert result["average_entropy"] == 8.0


def test_concurrent_snapshot_revision_consistency():
    window = EntropyWindow(max_files=1000)

    def observe(index):
        window.observe(
            f"sample-{index}.bin",
            8.0,
            START,
        )

    def snapshot():
        result, revision = window.snapshot_with_revision(START)

        assert result["sample_count"] == revision

        if revision:
            assert result["average_entropy"] == 8.0

        return revision

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = []

        for index in range(200):
            futures.append(executor.submit(observe, index))
            futures.append(executor.submit(snapshot))

        for future in futures:
            future.result()

    result, revision = window.snapshot_with_revision(START)

    assert revision == 200
    assert result["sample_count"] == 200
