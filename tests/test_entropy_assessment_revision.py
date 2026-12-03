"""Regression tests for revision-aware aggregate assessment."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.aggregate_entropy_validation import (
    validate_aggregate_entropy,
)


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def analyzer():
    return EventAnalyzer(load_config())


def populate(analyzer, count, entropy=8.0, timestamp=START):
    for index in range(count):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin",
            entropy,
            timestamp,
        )


def test_empty_assessment(analyzer):
    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    assert revision == 0
    assert result["sample_count"] == 0
    assert result["average_entropy"] is None
    assert result["detected"] is False
    assert result["sufficient_samples"] is False


@pytest.mark.parametrize("entropy", [0.0, 2.0, 7.5, 8.0])
def test_assessment_compatibility(analyzer, entropy):
    populate(
        analyzer,
        analyzer.entropy_min_files,
        entropy,
    )

    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    assert result == analyzer.entropy_assessment(START)
    assert revision == analyzer.entropy_min_files
    assert "revision" not in result


@pytest.mark.parametrize("entropy", [0.0, 4.0, 7.4999, 7.5, 8.0])
def test_detection_threshold(analyzer, entropy):
    populate(
        analyzer,
        analyzer.entropy_min_files,
        entropy,
    )

    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    assert result["sufficient_samples"] is True
    assert result["detected"] == (
        entropy >= analyzer.average_entropy_threshold
    )
    assert revision == analyzer.entropy_min_files


def test_insufficient_samples(analyzer):
    count = analyzer.entropy_min_files - 1

    populate(analyzer, count)

    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    assert revision == count
    assert result["detected"] is False
    assert result["sufficient_samples"] is False


def test_valid_aggregate_evidence(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    alert = {
        "type": "average_high_entropy",
        **result,
    }

    validate_aggregate_entropy(alert, load_config())

    assert revision > 0
    assert "revision" not in alert
    assert "file_path" not in alert
    assert "pid" not in alert


def test_repeated_assessments(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    initial = analyzer.entropy_assessment_with_revision(
        START
    )

    for _ in range(100):
        assert analyzer.entropy_assessment_with_revision(
            START
        ) == initial


def test_identical_statistics_new_revision(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    before, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    analyzer.entropy_window.observe(
        "sample-0.bin", 8.0, START
    )

    after, updated = analyzer.entropy_assessment_with_revision(
        START
    )

    assert before == after
    assert updated == revision + 1


def test_changed_statistics_new_revision(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    before, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    analyzer.entropy_window.observe(
        "sample-0.bin", 0.0, START
    )

    after, updated = analyzer.entropy_assessment_with_revision(
        START
    )

    assert updated == revision + 1
    assert after["average_entropy"] < before["average_entropy"]


def test_expiration_preserves_revision(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    before, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    expired, updated = analyzer.entropy_assessment_with_revision(
        START + timedelta(
            seconds=analyzer.entropy_window.window_seconds
        )
    )

    assert before["detected"] is True
    assert expired["detected"] is False
    assert expired["sample_count"] == 0
    assert updated == revision


def test_invalid_observation_isolation(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    before = analyzer.entropy_assessment_with_revision(
        START
    )

    with pytest.raises(ValueError):
        analyzer.entropy_window.observe(
            "invalid.bin", 9.0, START
        )

    assert analyzer.entropy_assessment_with_revision(
        START
    ) == before


def test_naive_assessment_timestamp(analyzer):
    with pytest.raises(ValueError):
        analyzer.entropy_assessment_with_revision(
            START.replace(tzinfo=None)
        )


def test_out_of_order_assessment(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    with pytest.raises(ValueError):
        analyzer.entropy_assessment_with_revision(
            START - timedelta(seconds=1)
        )


def test_assessment_mutation_isolation(analyzer):
    populate(analyzer, analyzer.entropy_min_files)

    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    result["average_entropy"] = 0
    result["detected"] = False

    fresh, updated = analyzer.entropy_assessment_with_revision(
        START
    )

    assert updated == revision
    assert fresh["average_entropy"] == 8.0
    assert fresh["detected"] is True


def test_concurrent_assessment_consistency(analyzer):
    def observe(index):
        analyzer.entropy_window.observe(
            f"concurrent-{index}.bin",
            8.0,
            START,
        )

    def assess():
        result, revision = (
            analyzer.entropy_assessment_with_revision(START)
        )

        assert result["sample_count"] == revision
        assert result["detected"] == (
            revision >= analyzer.entropy_min_files
        )

        if revision:
            assert result["average_entropy"] == 8.0

    count = min(
        200,
        analyzer.entropy_window.max_files,
    )

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = []

        for index in range(count):
            futures.append(executor.submit(observe, index))
            futures.append(executor.submit(assess))

        for future in futures:
            future.result()

    result, revision = analyzer.entropy_assessment_with_revision(
        START
    )

    assert revision == count
    assert result["sample_count"] == count
