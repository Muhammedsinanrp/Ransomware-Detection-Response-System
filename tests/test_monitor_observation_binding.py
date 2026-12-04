
"""Security tests for event-local monitor binding."""

from datetime import datetime, timezone
from threading import Lock
from unittest.mock import Mock

import pytest

from app.core.file_monitor import RDRSFileHandler


def make_handler(tmp_path):
    adapter = Mock()
    validator = Mock()
    correlator = Mock()

    handler = RDRSFileHandler(
        correlator=correlator,
        dispatch_lock=Lock(),
        session_factory=Mock(),
        sandbox_root=tmp_path,
        observation_adapter=adapter,
        binding_validator=validator,
    )

    return handler, adapter, validator


@pytest.mark.parametrize("kind", [
    "rapid_modifications",
    "mass_renames",
    "mass_extension_changes",
])
def test_behavior_binding_forwarded(tmp_path, kind):
    handler, adapter, validator = make_handler(tmp_path)

    observation = object()
    alert = {"type": kind}
    result = {"simulation_mode": True}
    timestamp = datetime.now(timezone.utc)

    binding = object()

    validator.bind.return_value = binding
    validator.validate_correlation.return_value = binding

    assert handler.bind_observation(
        observation, alert, result, timestamp
    ) is binding

    validator.bind.assert_called_once_with(
        observation,
        alert,
        correlated_at=timestamp,
    )

    validator.validate_correlation.assert_called_once_with(
        binding, result
    )


@pytest.mark.parametrize("kind", [
    "high_entropy",
    "average_high_entropy",
    "cpu_spike",
    "unknown_process",
    "unsupported",
    None,
])
def test_nonbehavior_binding_rejected(tmp_path, kind):
    handler, adapter, validator = make_handler(tmp_path)

    assert handler.bind_observation(
        object(),
        {"type": kind},
        {},
        datetime.now(timezone.utc),
    ) is None

    validator.bind.assert_not_called()
    validator.validate_correlation.assert_not_called()


def test_missing_observation_rejected(tmp_path):
    handler, adapter, validator = make_handler(tmp_path)

    assert handler.bind_observation(
        None,
        {"type": "rapid_modifications"},
        {},
        datetime.now(timezone.utc),
    ) is None

    validator.bind.assert_not_called()


def test_missing_validator_rejected():
    handler = RDRSFileHandler()

    assert handler.bind_observation(
        object(),
        {"type": "rapid_modifications"},
        {},
        datetime.now(timezone.utc),
    ) is None


@pytest.mark.parametrize("method", [
    "bind",
    "validate_correlation",
])
def test_binding_failure_isolated(tmp_path, method):
    handler, adapter, validator = make_handler(tmp_path)

    getattr(validator, method).side_effect = ValueError(
        "Synthetic validation rejection"
    )

    assert handler.bind_observation(
        object(),
        {"type": "rapid_modifications"},
        {},
        datetime.now(timezone.utc),
    ) is None


def test_logging_failure_does_not_authorize(
    tmp_path, monkeypatch
):
    handler, adapter, validator = make_handler(tmp_path)

    validator.bind.side_effect = ValueError(
        "Synthetic binding failure"
    )

    logger = Mock(side_effect=RuntimeError(
        "Synthetic logging failure"
    ))

    monkeypatch.setattr(
        "app.core.file_monitor.log_event",
        logger,
    )

    assert handler.bind_observation(
        object(),
        {"type": "rapid_modifications"},
        {},
        datetime.now(timezone.utc),
    ) is None

    logger.assert_called_once()


@pytest.mark.parametrize("missing", [
    "observation_adapter",
    "correlator",
    "dispatch_lock",
])
def test_binding_dependencies_required(tmp_path, missing):
    options = {
        "correlator": Mock(),
        "dispatch_lock": Lock(),
        "session_factory": Mock(),
        "sandbox_root": tmp_path,
        "observation_adapter": Mock(),
        "binding_validator": Mock(),
    }

    options[missing] = None

    with pytest.raises(ValueError):
        RDRSFileHandler(**options)


def test_invalid_binding_validator_rejected(tmp_path):
    with pytest.raises(ValueError):
        RDRSFileHandler(
            correlator=Mock(),
            dispatch_lock=Lock(),
            session_factory=Mock(),
            sandbox_root=tmp_path,
            observation_adapter=Mock(),
            binding_validator=object(),
        )


def test_keyboard_interrupt_not_swallowed(tmp_path):
    handler, adapter, validator = make_handler(tmp_path)

    validator.bind.side_effect = KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        handler.bind_observation(
            object(),
            {"type": "rapid_modifications"},
            {},
            datetime.now(timezone.utc),
        )
