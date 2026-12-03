"""Tests for revision-aware aggregate alert preparation."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pytest

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.aggregate_entropy_controller import (
    AggregateEntropyController,
)
from app.detectors.aggregate_entropy_validation import (
    validate_aggregate_entropy,
)


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


@pytest.fixture
def environment():
    config = load_config()
    analyzer = EventAnalyzer(config)

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin",
            8.0,
            START,
        )

    assessment, revision = (
        analyzer.entropy_assessment_with_revision(START)
    )

    return (
        config,
        AggregateEntropyController(config),
        assessment,
        revision,
    )


def test_fresh_alert(environment):
    config, controller, assessment, revision = environment

    alert = controller.prepare_alert(assessment, revision)

    assert alert["type"] == "average_high_entropy"
    assert alert["simulation_mode"] is True

    validate_aggregate_entropy(alert, config)

    assert "revision" not in alert
    assert "file_path" not in alert
    assert "pid" not in alert


def test_initial_revision(environment):
    _, controller, assessment, _ = environment

    assert controller.prepare_alert(assessment, 0) is None


def test_duplicate_suppression(environment):
    _, controller, assessment, revision = environment

    assert controller.prepare_alert(assessment, revision)

    for _ in range(100):
        assert controller.prepare_alert(
            assessment, revision
        ) is None


def test_fresh_revision_same_statistics(environment):
    _, controller, assessment, revision = environment

    first = controller.prepare_alert(assessment, revision)

    second = controller.prepare_alert(
        assessment, revision + 1
    )

    assert first == second


def test_old_revision_rejected(environment):
    _, controller, assessment, revision = environment

    controller.prepare_alert(assessment, revision)

    with pytest.raises(ValueError):
        controller.prepare_alert(
            assessment, revision - 1
        )


def test_normal_assessment_consumes_revision(environment):
    _, controller, assessment, revision = environment

    normal = {
        **assessment,
        "detected": False,
        "average_entropy": 0.0,
        "minimum_entropy": 0.0,
        "maximum_entropy": 0.0,
    }

    assert controller.prepare_alert(normal, revision) is None

    assert controller.prepare_alert(
        assessment, revision
    ) is None

    assert controller.prepare_alert(
        assessment, revision + 1
    )


@pytest.mark.parametrize("revision", [
    -1, True, False, None, 1.0, "1", float("nan"),
])
def test_invalid_revision(environment, revision):
    _, controller, assessment, _ = environment

    with pytest.raises(ValueError):
        controller.prepare_alert(assessment, revision)


@pytest.mark.parametrize("assessment", [
    None, [], "invalid", 123,
])
def test_invalid_assessment(environment, assessment):
    _, controller, _, revision = environment

    with pytest.raises(TypeError):
        controller.prepare_alert(assessment, revision)


@pytest.mark.parametrize("simulation", [
    False, None, 1, "true",
])
def test_simulation_required(environment, simulation):
    _, controller, assessment, revision = environment

    invalid = {
        **assessment,
        "simulation_mode": simulation,
    }

    with pytest.raises(ValueError):
        controller.prepare_alert(invalid, revision)

    assert controller.prepare_alert(assessment, revision)


@pytest.mark.parametrize("detected", [
    None, 1, 0, "true", [],
])
def test_invalid_detection_status(environment, detected):
    _, controller, assessment, revision = environment

    invalid = {
        **assessment,
        "detected": detected,
    }

    with pytest.raises(ValueError):
        controller.prepare_alert(invalid, revision)

    assert controller.prepare_alert(assessment, revision)


@pytest.mark.parametrize("changes", [
    {"average_entropy": 0.0},
    {"average_entropy": float("nan")},
    {"sample_count": 0},
    {"threshold": 0.0},
    {"sufficient_samples": False},
    {"file_path": "forged.bin"},
    {"destination_path": "forged.locked"},
    {"pid": 1234},
    {"authorization_id": "forged"},
    {"revision": 999},
])
def test_invalid_evidence_preserves_revision(
    environment, changes
):
    _, controller, assessment, revision = environment

    invalid = {**assessment, **changes}

    with pytest.raises((ValueError, TypeError)):
        controller.prepare_alert(invalid, revision)

    assert controller.prepare_alert(assessment, revision)


def test_input_not_modified(environment):
    _, controller, assessment, revision = environment

    original = assessment.copy()

    alert = controller.prepare_alert(assessment, revision)

    assert assessment == original

    alert["average_entropy"] = 0.0

    assert assessment == original


def test_concurrent_duplicate_suppression(environment):
    _, controller, assessment, revision = environment

    def prepare(_):
        return controller.prepare_alert(
            assessment, revision
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(prepare, range(200)))

    alerts = [
        result for result in results
        if result is not None
    ]

    assert len(alerts) == 1


def test_independent_controllers(environment):
    config, controller, assessment, revision = environment

    second = AggregateEntropyController(config)

    assert controller.prepare_alert(assessment, revision)
    assert second.prepare_alert(assessment, revision)
