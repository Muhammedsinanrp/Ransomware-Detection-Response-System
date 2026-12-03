"""Atomic entropy observation timestamp regression tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import load_config
from app.detectors.entropy_window import EntropyWindow
from app.detectors.event_analyzer import EventAnalyzer


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_empty_observation():
    window = EntropyWindow()

    result, revision, observed_at = (
        window.snapshot_with_observation(START)
    )

    assert result["sample_count"] == 0
    assert revision == 0
    assert observed_at is None


@pytest.mark.parametrize("delay", [0, 1, 10, 30, 59, 60, 120])
def test_snapshot_does_not_refresh_timestamp(delay):
    window = EntropyWindow(window_seconds=60)

    window.observe("sample.bin", 8.0, START)

    result, revision, observed_at = (
        window.snapshot_with_observation(
            START + timedelta(seconds=delay)
        )
    )

    assert revision == 1
    assert observed_at == START
    assert result["sample_count"] == int(delay < 60)


def test_latest_observation_timestamp():
    window = EntropyWindow()

    window.observe("first.bin", 7.0, START)

    later = START + timedelta(seconds=1)

    window.observe("second.bin", 8.0, later)

    result, revision, observed_at = (
        window.snapshot_with_observation(later)
    )

    assert revision == 2
    assert observed_at == later
    assert result["sample_count"] == 2
    assert result["average_entropy"] == 7.5


def test_same_timestamp_new_revision():
    window = EntropyWindow()

    for index in range(10):
        window.observe("sample.bin", 8.0, START)

        result, revision, observed_at = (
            window.snapshot_with_observation(START)
        )

        assert revision == index + 1
        assert observed_at == START
        assert result["sample_count"] == 1


@pytest.mark.parametrize("entropy", [
    -1, 9, float("nan"), float("inf"), True, None, "8",
])
def test_invalid_measurement_preserves_metadata(entropy):
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    before = window.snapshot_with_observation(START)

    with pytest.raises(ValueError):
        window.observe(
            "invalid.bin",
            entropy,
            START + timedelta(seconds=1),
        )

    assert window.snapshot_with_observation(START) == before


def test_out_of_order_observation():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    before = window.snapshot_with_observation(START)

    with pytest.raises(ValueError):
        window.observe(
            "older.bin",
            8.0,
            START - timedelta(seconds=1),
        )

    assert window.snapshot_with_observation(START) == before


def test_naive_snapshot_rejected():
    window = EntropyWindow()

    with pytest.raises(ValueError):
        window.snapshot_with_observation(
            START.replace(tzinfo=None)
        )


def test_timezone_normalization():
    window = EntropyWindow()

    local = START.astimezone(
        timezone(timedelta(hours=5, minutes=30))
    )

    window.observe("sample.bin", 8.0, local)

    _, revision, observed_at = (
        window.snapshot_with_observation(local)
    )

    assert revision == 1
    assert observed_at == START
    assert observed_at.tzinfo == timezone.utc


def test_capacity_eviction():
    window = EntropyWindow(max_files=2)

    for index in range(5):
        timestamp = START + timedelta(seconds=index)

        window.observe(
            f"sample-{index}.bin",
            8.0,
            timestamp,
        )

    result, revision, observed_at = (
        window.snapshot_with_observation(timestamp)
    )

    assert result["sample_count"] == 2
    assert revision == 5
    assert observed_at == timestamp


def test_future_snapshot_does_not_advance_observation_clock():
    window = EntropyWindow()

    window.observe("first.bin", 8.0, START)

    window.snapshot_with_observation(
        START + timedelta(seconds=120)
    )

    later = START + timedelta(seconds=1)

    window.observe("second.bin", 8.0, later)

    result, revision, observed_at = (
        window.snapshot_with_observation(later)
    )

    assert result["sample_count"] == 2
    assert revision == 2
    assert observed_at == later


def test_legacy_snapshot_interfaces():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    result, revision, observed_at = (
        window.snapshot_with_observation(START)
    )

    assert window.snapshot(START) == result

    assert window.snapshot_with_revision(START) == (
        result, revision
    )

    assert "observed_at" not in result
    assert "revision" not in result
    assert observed_at == START


def test_snapshot_mutation_isolation():
    window = EntropyWindow()

    window.observe("sample.bin", 8.0, START)

    result, revision, observed_at = (
        window.snapshot_with_observation(START)
    )

    result["sample_count"] = 999

    fresh, fresh_revision, fresh_timestamp = (
        window.snapshot_with_observation(START)
    )

    assert fresh["sample_count"] == 1
    assert fresh_revision == revision
    assert fresh_timestamp == observed_at


def test_concurrent_timestamp_revision_consistency():
    window = EntropyWindow(
        window_seconds=3600,
        max_files=500,
    )

    end = START + timedelta(seconds=500)

    def writer():
        for index in range(200):
            window.observe(
                f"sample-{index}.bin",
                8.0,
                START + timedelta(seconds=index),
            )

    def reader():
        for _ in range(300):
            result, revision, observed_at = (
                window.snapshot_with_observation(end)
            )

            assert result["sample_count"] == revision

            if revision == 0:
                assert observed_at is None
            else:
                assert observed_at == (
                    START + timedelta(seconds=revision - 1)
                )

    with ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(writer)]

        futures.extend(
            executor.submit(reader)
            for _ in range(4)
        )

        for future in futures:
            future.result(timeout=30)

    result, revision, observed_at = (
        window.snapshot_with_observation(end)
    )

    assert result["sample_count"] == 200
    assert revision == 200
    assert observed_at == START + timedelta(seconds=199)


def test_empty_analyzer_metadata():
    analyzer = EventAnalyzer(load_config())

    assessment, revision, observed_at = (
        analyzer.entropy_assessment_with_observation(START)
    )

    assert assessment["detected"] is False
    assert revision == 0
    assert observed_at is None


@pytest.mark.parametrize("entropy", [0.0, 7.5, 8.0])
def test_analyzer_metadata_compatibility(entropy):
    analyzer = EventAnalyzer(load_config())

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin",
            entropy,
            START,
        )

    later = START + timedelta(seconds=1)

    assessment, revision, observed_at = (
        analyzer.entropy_assessment_with_observation(later)
    )

    assert revision == analyzer.entropy_min_files
    assert observed_at == START

    assert analyzer.entropy_assessment(later) == assessment

    assert analyzer.entropy_assessment_with_revision(later) == (
        assessment, revision
    )

    assert assessment["simulation_mode"] is True
    assert "observed_at" not in assessment
    assert "revision" not in assessment


def test_analyzer_expired_observation():
    analyzer = EventAnalyzer(load_config())

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin",
            8.0,
            START,
        )

    expired = START + timedelta(
        seconds=analyzer.entropy_window.window_seconds
    )

    assessment, revision, observed_at = (
        analyzer.entropy_assessment_with_observation(expired)
    )

    assert assessment["detected"] is False
    assert assessment["sample_count"] == 0
    assert revision == analyzer.entropy_min_files
    assert observed_at == START
