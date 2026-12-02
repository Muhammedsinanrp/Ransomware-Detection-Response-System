"""Entropy telemetry callback regression tests."""

from unittest.mock import MagicMock

import pytest

from app.core.config import load_config
from app.detectors.event_analyzer import EventAnalyzer


@pytest.fixture
def detector():
    return MagicMock()


@pytest.fixture
def analyzer(detector):
    return EventAnalyzer(
        load_config(),
        entropy_detector=detector,
    )


def measurement(entropy, detected=False):
    return {
        "type": "high_entropy",
        "file_path": "data/sandbox/sample.txt",
        "entropy": entropy,
        "threshold": 7.5,
        "detected": detected,
        "simulation_mode": True,
    }


@pytest.mark.parametrize("event_type", [
    "created", "modified",
])
@pytest.mark.parametrize("entropy", [0.0, 2.5, 7.49])
def test_normal_entropy(
    analyzer, detector, event_type, entropy
):
    detector.analyze.return_value = measurement(entropy)
    callback = MagicMock()

    alerts = analyzer.process_event(
        event_type,
        "data/sandbox/sample.txt",
        entropy_callback=callback,
    )

    assert alerts == []
    callback.assert_called_once_with(entropy)
    detector.analyze.assert_called_once()


def test_high_entropy(analyzer, detector):
    result = measurement(7.99, True)
    detector.analyze.return_value = result
    callback = MagicMock()

    alerts = analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
        entropy_callback=callback,
    )

    assert alerts == [result]
    callback.assert_called_once_with(7.99)
    detector.analyze.assert_called_once()


def test_duplicate_suppressed_measurement(analyzer, detector):
    detector.analyze.return_value = measurement(7.99, True)
    first = MagicMock()
    second = MagicMock()

    initial = analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
        entropy_callback=first,
    )

    duplicate = analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
        entropy_callback=second,
    )

    assert len(initial) == 1
    assert duplicate == []
    first.assert_called_once_with(7.99)
    second.assert_called_once_with(7.99)
    assert detector.analyze.call_count == 2


@pytest.mark.parametrize("event_type", [
    "created", "modified",
])
def test_unavailable_entropy(
    analyzer, detector, event_type
):
    detector.analyze.return_value = None
    callback = MagicMock()

    alerts = analyzer.process_event(
        event_type,
        "data/sandbox/missing.txt",
        entropy_callback=callback,
    )

    assert alerts == []
    callback.assert_called_once_with(None)
    detector.analyze.assert_called_once()


@pytest.mark.parametrize("event_type", [
    "deleted", "moved",
])
def test_no_entropy_for_other_events(
    analyzer, detector, event_type
):
    callback = MagicMock()

    destination = (
        "data/sandbox/sample.locked"
        if event_type == "moved" else None
    )

    alerts = analyzer.process_event(
        event_type,
        "data/sandbox/sample.txt",
        destination_path=destination,
        entropy_callback=callback,
    )

    assert alerts == []
    callback.assert_called_once_with(None)
    detector.analyze.assert_not_called()


def test_disabled_entropy_detector():
    analyzer = EventAnalyzer(load_config())
    callback = MagicMock()

    alerts = analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
        entropy_callback=callback,
    )

    assert alerts == []
    callback.assert_called_once_with(None)


def test_legacy_alert_compatibility(analyzer, detector):
    result = measurement(7.99, True)
    detector.analyze.return_value = result

    alerts = analyzer.process_event(
        "modified",
        "data/sandbox/sample.txt",
    )

    assert alerts == [result]
    detector.analyze.assert_called_once()


def test_measurements_do_not_leak_between_events(
    analyzer, detector
):
    detector.analyze.side_effect = [
        measurement(6.5),
        None,
    ]

    callback = MagicMock()

    analyzer.process_event(
        "modified",
        "data/sandbox/first.txt",
        entropy_callback=callback,
    )

    analyzer.process_event(
        "modified",
        "data/sandbox/second.txt",
        entropy_callback=callback,
    )

    assert [
        call.args[0]
        for call in callback.call_args_list
    ] == [6.5, None]
