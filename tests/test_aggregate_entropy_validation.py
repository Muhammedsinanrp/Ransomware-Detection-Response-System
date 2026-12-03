"""Aggregate entropy validation regression tests."""

from datetime import datetime, timezone

import pytest

from app.core.config import load_config
from app.detectors.aggregate_entropy_validation import (
    validate_aggregate_entropy,
)
from app.detectors.entropy_detector import EntropyDetector
from app.detectors.event_analyzer import EventAnalyzer


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def evidence(config):
    return {
        "type": "average_high_entropy",
        "window_seconds": config.monitoring.window_seconds,
        "sample_count": config.monitoring.entropy_min_files,
        "average_entropy": 8.0,
        "maximum_entropy": 8.0,
        "minimum_entropy": 8.0,
        "simulation_mode": True,
        "threshold": config.thresholds.average_entropy,
        "minimum_files": config.monitoring.entropy_min_files,
        "maximum_files": config.monitoring.entropy_max_files,
        "sufficient_samples": True,
        "detected": True,
    }


def test_valid_evidence(config, evidence):
    validate_aggregate_entropy(evidence, config)


@pytest.mark.parametrize(
    "value", [None, [], (), "", 123, True]
)
def test_invalid_container(config, value):
    with pytest.raises(TypeError):
        validate_aggregate_entropy(value, config)


@pytest.mark.parametrize("field", [
    "type", "window_seconds", "sample_count",
    "average_entropy", "maximum_entropy",
    "minimum_entropy", "simulation_mode",
    "threshold", "minimum_files", "maximum_files",
    "sufficient_samples", "detected",
])
def test_missing_field(config, evidence, field):
    del evidence[field]
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


@pytest.mark.parametrize("field", [
    "file_path", "destination_path", "pid",
    "create_time", "process_attributed",
    "authorization_id", "source_signature",
    "unexpected_field",
])
def test_extra_field(config, evidence, field):
    evidence[field] = None
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


@pytest.mark.parametrize("field", [
    "simulation_mode", "detected", "sufficient_samples",
])
@pytest.mark.parametrize("value", [False, None, 1, "true"])
def test_strict_flags(config, evidence, field, value):
    evidence[field] = value
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


@pytest.mark.parametrize("field", [
    "window_seconds", "minimum_files", "maximum_files",
])
@pytest.mark.parametrize("value", [0, -1, True, None, "60"])
def test_configuration_mismatch(
    config, evidence, field, value
):
    evidence[field] = value
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


@pytest.mark.parametrize("value", [
    0, -1, True, None, "5", 5.0, 1000001,
])
def test_invalid_sample_count(config, evidence, value):
    evidence["sample_count"] = value
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


@pytest.mark.parametrize("field", [
    "minimum_entropy", "average_entropy",
    "maximum_entropy", "threshold",
])
@pytest.mark.parametrize("value", [
    -1, 9, True, None, "8",
    float("nan"), float("inf"), float("-inf"),
    10**1000,
])
def test_invalid_entropy(config, evidence, field, value):
    evidence[field] = value
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_wrong_indicator(config, evidence):
    evidence["type"] = "high_entropy"
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_threshold_mismatch(config, evidence):
    evidence["threshold"] = (
        config.thresholds.average_entropy / 2
    )
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_threshold_boundary(config, evidence):
    threshold = config.thresholds.average_entropy
    evidence.update({
        "minimum_entropy": threshold,
        "average_entropy": threshold,
        "maximum_entropy": threshold,
    })
    validate_aggregate_entropy(evidence, config)


def test_below_threshold(config, evidence):
    value = config.thresholds.average_entropy / 2
    evidence.update({
        "minimum_entropy": value,
        "average_entropy": value,
        "maximum_entropy": value,
    })
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_average_below_minimum(config, evidence):
    evidence["average_entropy"] = 7.0
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_average_above_maximum(config, evidence):
    evidence["minimum_entropy"] = 0.0
    evidence["maximum_entropy"] = 7.0
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_maximum_sample_boundary(config, evidence):
    evidence["sample_count"] = (
        config.monitoring.entropy_max_files
    )
    validate_aggregate_entropy(evidence, config)


def test_below_minimum_samples(config, evidence):
    evidence["sample_count"] = (
        config.monitoring.entropy_min_files - 1
    )
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_above_maximum_samples(config, evidence):
    evidence["sample_count"] = (
        config.monitoring.entropy_max_files + 1
    )
    with pytest.raises(ValueError):
        validate_aggregate_entropy(evidence, config)


def test_evidence_not_mutated(config, evidence):
    original = evidence.copy()
    validate_aggregate_entropy(evidence, config)
    assert evidence == original


def test_empty_assessment(config):
    analyzer = EventAnalyzer(config)
    assessment = analyzer.entropy_assessment(
        timestamp=datetime.now(timezone.utc)
    )
    with pytest.raises(ValueError):
        validate_aggregate_entropy({
            **assessment,
            "type": "average_high_entropy",
        }, config)


def test_real_high_entropy_assessment(config, tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    detector = EntropyDetector(
        threshold=config.thresholds.high_entropy,
        sample_size=config.monitoring.entropy_sample_bytes,
        sandbox_path=sandbox,
    )

    analyzer = EventAnalyzer(
        config,
        entropy_detector=detector,
    )

    now = datetime.now(timezone.utc)
    payload = bytes(range(256)) * 256

    for index in range(config.monitoring.entropy_min_files):
        sample = sandbox / f"sample-{index}.bin"
        sample.write_bytes(payload)

        measurements = []

        analyzer.process_event(
            "modified",
            str(sample),
            timestamp=now,
            entropy_callback=measurements.append,
        )

        assert measurements == [8.0]
        assert sample.read_bytes() == payload

    assessment = analyzer.entropy_assessment(timestamp=now)

    assert assessment["sample_count"] == (
        config.monitoring.entropy_min_files
    )
    assert assessment["detected"] is True
    assert assessment["average_entropy"] == 8.0
    assert assessment["simulation_mode"] is True

    validate_aggregate_entropy({
        **assessment,
        "type": "average_high_entropy",
    }, config)


def test_outside_sandbox_rejected(config, tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()

    detector = EntropyDetector(
        sandbox_path=sandbox,
    )

    analyzer = EventAnalyzer(
        config,
        entropy_detector=detector,
    )

    outside = tmp_path / "outside.bin"
    outside.write_bytes(bytes(range(256)) * 256)

    now = datetime.now(timezone.utc)
    measurements = []

    analyzer.process_event(
        "modified",
        str(outside),
        timestamp=now,
        entropy_callback=measurements.append,
    )

    assert measurements == [None]
    assert analyzer.entropy_assessment(
        timestamp=now
    )["sample_count"] == 0


def test_rounded_average_boundary(config):
    analyzer = EventAnalyzer(config)
    now = datetime.now(timezone.utc)
    threshold = config.thresholds.average_entropy

    for index in range(config.monitoring.entropy_min_files):
        analyzer.entropy_window.observe(
            f"data/sandbox/rounding-{index}.bin",
            threshold,
            now,
        )

    assessment = analyzer.entropy_assessment(timestamp=now)

    assert assessment["detected"] is True
    assert assessment["average_entropy"] == threshold

    validate_aggregate_entropy({
        **assessment,
        "type": "average_high_entropy",
    }, config)
