"""Transaction-aware aggregate revision tests."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.aggregate_entropy_controller import (
    AggregateEntropyController,
)


@pytest.fixture
def environment():
    config = load_config()
    analyzer = EventAnalyzer(config)
    timestamp = datetime.now(timezone.utc)

    for index in range(analyzer.entropy_min_files):
        analyzer.entropy_window.observe(
            f"sample-{index}.bin",
            8.0,
            timestamp,
        )

    assessment, revision = (
        analyzer.entropy_assessment_with_revision(timestamp)
    )

    return (
        AggregateEntropyController(config),
        assessment,
        revision,
    )


def test_successful_dispatch(environment):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=True)

    alert = controller.dispatch_alert(
        assessment, revision, dispatch
    )

    assert alert["type"] == "average_high_entropy"
    assert alert["simulation_mode"] is True
    dispatch.assert_called_once_with(alert)

    assert controller.dispatch_alert(
        assessment, revision, dispatch
    ) is None

    assert dispatch.call_count == 1


@pytest.mark.parametrize("response", [
    None, False, 0, 1, "", "success", {}, [],
])
def test_unconfirmed_dispatch_is_retryable(
    environment, response
):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=response)

    with pytest.raises(RuntimeError):
        controller.dispatch_alert(
            assessment, revision, dispatch
        )

    dispatch.return_value = True

    assert controller.dispatch_alert(
        assessment, revision, dispatch
    )

    assert dispatch.call_count == 2


@pytest.mark.parametrize("error", [
    RuntimeError,
    ValueError,
    OSError,
    TimeoutError,
])
def test_dispatch_exception_is_retryable(
    environment, error
):
    controller, assessment, revision = environment
    dispatch = Mock(side_effect=error("Injected failure"))

    with pytest.raises(error):
        controller.dispatch_alert(
            assessment, revision, dispatch
        )

    dispatch.side_effect = None
    dispatch.return_value = True

    assert controller.dispatch_alert(
        assessment, revision, dispatch
    )

    assert dispatch.call_count == 2


@pytest.mark.parametrize("callback", [
    None, False, 123, "invalid", [],
])
def test_invalid_callback(environment, callback):
    controller, assessment, revision = environment

    with pytest.raises(ValueError):
        controller.dispatch_alert(
            assessment, revision, callback
        )

    assert controller.dispatch_alert(
        assessment, revision, Mock(return_value=True)
    )


def test_normal_assessment_not_dispatched(environment):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=True)

    normal = {
        **assessment,
        "detected": False,
        "average_entropy": 0.0,
        "minimum_entropy": 0.0,
        "maximum_entropy": 0.0,
    }

    assert controller.dispatch_alert(
        normal, revision, dispatch
    ) is None

    dispatch.assert_not_called()

    assert controller.dispatch_alert(
        assessment, revision, dispatch
    ) is None

    dispatch.assert_not_called()


def test_invalid_evidence_not_dispatched(environment):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=True)

    invalid = {
        **assessment,
        "file_path": "forged.bin",
    }

    with pytest.raises(ValueError):
        controller.dispatch_alert(
            invalid, revision, dispatch
        )

    dispatch.assert_not_called()

    assert controller.dispatch_alert(
        assessment, revision, dispatch
    )


def test_callback_mutation_isolation(environment):
    controller, assessment, revision = environment

    def dispatch(alert):
        alert["average_entropy"] = 0.0
        alert["simulation_mode"] = False
        return True

    alert = controller.dispatch_alert(
        assessment, revision, dispatch
    )

    assert alert["average_entropy"] == 8.0
    assert alert["simulation_mode"] is True
    assert assessment["average_entropy"] == 8.0


def test_concurrent_dispatch_once(environment):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=True)

    def attempt(_):
        return controller.dispatch_alert(
            assessment, revision, dispatch
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(attempt, range(200)))

    assert sum(result is not None for result in results) == 1
    dispatch.assert_called_once()


def test_older_revision_rejected(environment):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=True)

    controller.dispatch_alert(
        assessment, revision, dispatch
    )

    with pytest.raises(ValueError):
        controller.dispatch_alert(
            assessment, revision - 1, dispatch
        )

    dispatch.assert_called_once()


def test_existing_prepare_interface(environment):
    controller, assessment, revision = environment

    assert controller.prepare_alert(assessment, revision)

    dispatch = Mock(return_value=True)

    assert controller.dispatch_alert(
        assessment, revision, dispatch
    ) is None

    dispatch.assert_not_called()


def test_failed_dispatch_allows_new_revision(environment):
    controller, assessment, revision = environment
    dispatch = Mock(return_value=False)

    with pytest.raises(RuntimeError):
        controller.dispatch_alert(
            assessment, revision, dispatch
        )

    dispatch.return_value = True

    assert controller.dispatch_alert(
        assessment, revision + 1, dispatch
    )

    with pytest.raises(ValueError):
        controller.dispatch_alert(
            assessment, revision, dispatch
        )
