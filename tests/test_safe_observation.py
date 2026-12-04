"""Tests for failure-isolated observation capture."""

from datetime import datetime, timezone
from unittest.mock import Mock, patch
from uuid import uuid4
import stat

import pytest

from app.core.event_provenance import (
    EventObservation,
    EventProvenanceError,
)
from app.core.safe_observation import SafeObservation


def make_record(kind):
    source = "data/sandbox/sample.txt"
    destination = (
        "data/sandbox/sample.locked"
        if kind == "moved" else None
    )

    return EventObservation(
        event_id=uuid4(),
        event_type=kind,
        observed_at=datetime.now(timezone.utc),
        source_relative_path=source,
        destination_relative_path=destination,
        observed_relative_path=destination or source,
        source_signature=(
            1, 2, stat.S_IFREG | 0o600,
            1, 100, 1000, 1000,
        ),
        simulation_mode=True,
    )


@pytest.mark.parametrize(
    "kind", ["created", "modified", "moved"]
)
def test_successful_capture(kind):
    provider = Mock()
    record = make_record(kind)
    provider.capture.return_value = record

    adapter = SafeObservation(provider)

    assert adapter.observe(
        kind,
        record.source_relative_path,
        destination_path=record.destination_relative_path,
    ) is record

    provider.capture.assert_called_once_with(
        kind,
        record.source_relative_path,
        destination_path=record.destination_relative_path,
    )


@pytest.mark.parametrize(
    "kind", ["deleted", "directory", "cpu_spike", ""]
)
def test_unsupported_events(kind):
    provider = Mock()
    adapter = SafeObservation(provider)

    assert adapter.observe(kind, "sample.txt") is None
    provider.capture.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        EventProvenanceError("Rejected"),
        OSError("Unavailable"),
        RuntimeError("Capture failed"),
        ValueError("Invalid"),
    ],
)
def test_capture_failure(error):
    provider = Mock()
    provider.capture.side_effect = error

    with patch("app.core.safe_observation.log_event") as log:
        assert SafeObservation(provider).observe(
            "modified", "sample.txt"
        ) is None

        log.assert_called_once()
        assert log.call_args.args[0] == "errors"


@pytest.mark.parametrize(
    "value", [None, {}, [], True, "invalid"]
)
def test_invalid_capture_result(value):
    provider = Mock()
    provider.capture.return_value = value

    with patch("app.core.safe_observation.log_event"):
        assert SafeObservation(provider).observe(
            "created", "sample.txt"
        ) is None


def test_mismatched_event_type():
    provider = Mock()
    provider.capture.return_value = make_record("modified")

    with patch("app.core.safe_observation.log_event"):
        assert SafeObservation(provider).observe(
            "created", "sample.txt"
        ) is None


@pytest.mark.parametrize("provider", [None, object(), 123])
def test_invalid_provider(provider):
    with pytest.raises(ValueError):
        SafeObservation(provider)


def test_recovery_after_failure():
    provider = Mock()
    record = make_record("created")
    provider.capture.side_effect = [
        EventProvenanceError("Rejected"),
        record,
    ]

    adapter = SafeObservation(provider)

    with patch("app.core.safe_observation.log_event"):
        assert adapter.observe(
            "created", "sample.txt"
        ) is None

        assert adapter.observe(
            "created", "sample.txt"
        ) is record


def test_keyboard_interrupt_not_swallowed():
    provider = Mock()
    provider.capture.side_effect = KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        SafeObservation(provider).observe(
            "created", "sample.txt"
        )


@pytest.mark.parametrize(
    "kind", [None, True, 1, [], {}, b"created"]
)
def test_malformed_event_types(kind):
    provider = Mock()

    assert SafeObservation(provider).observe(
        kind, "sample.txt"
    ) is None

    provider.capture.assert_not_called()


@pytest.mark.parametrize(
    "error", [OSError("Log unavailable"),
              RuntimeError("Logger failed")]
)
def test_logging_failure_isolated(error):
    provider = Mock()
    provider.capture.side_effect = EventProvenanceError(
        "Capture rejected"
    )

    with patch(
        "app.core.safe_observation.log_event",
        side_effect=error,
    ):
        assert SafeObservation(provider).observe(
            "modified", "sample.txt"
        ) is None


def test_logging_interrupt_not_swallowed():
    provider = Mock()
    provider.capture.side_effect = EventProvenanceError(
        "Capture rejected"
    )

    with patch(
        "app.core.safe_observation.log_event",
        side_effect=KeyboardInterrupt(),
    ):
        with pytest.raises(KeyboardInterrupt):
            SafeObservation(provider).observe(
                "modified", "sample.txt"
            )


def test_recovery_after_logging_failure():
    provider = Mock()
    record = make_record("created")

    provider.capture.side_effect = [
        EventProvenanceError("Rejected"),
        record,
    ]

    adapter = SafeObservation(provider)

    with patch(
        "app.core.safe_observation.log_event",
        side_effect=OSError("Unavailable"),
    ):
        assert adapter.observe(
            "created", "sample.txt"
        ) is None

        assert adapter.observe(
            "created", "sample.txt"
        ) is record
