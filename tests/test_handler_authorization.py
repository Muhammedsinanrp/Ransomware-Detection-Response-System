
"""Monitor authorization integration security tests."""

from threading import Lock
from unittest.mock import Mock

import pytest

from app.core.file_monitor import RDRSFileHandler


@pytest.fixture
def environment(tmp_path):
    from types import SimpleNamespace

    root = tmp_path / "sandbox"
    root.mkdir()

    source = root / "sample.txt"
    source.write_bytes(b"Harmless test content")

    observation = object()
    binding = object()

    alert = {
        "type": "rapid_modifications",
        "file_path": str(source),
        "destination_path": None,
        "total_events": 20,
        "modifications": 20,
        "renames": 0,
        "extension_changes": 0,
        "simulation_mode": True,
    }

    result = {
        "severity": "critical",
        "threat_score": 95,
        "simulation_mode": True,
    }

    response = {
        "action": "created",
        "incident_id": 1,
        "severity": "critical",
        "threat_score": 95,
        "event_count": 1,
        "simulation_mode": True,
    }

    analyzer = Mock()
    analyzer.process_event.return_value = [alert]

    correlator = Mock()
    correlator.ingest.return_value = result

    observer = Mock()
    observer.observe.return_value = observation

    validator = Mock()
    validator.bind.return_value = binding
    validator.validate_correlation.return_value = binding

    manager = Mock()
    manager.process.return_value = response

    authorization = Mock()
    lock = Lock()

    arguments = {
        "analyzer": analyzer,
        "correlator": correlator,
        "incident_manager": manager,
        "dispatch_lock": lock,
        "session_factory": Mock(),
        "sandbox_root": root,
        "observation_adapter": observer,
        "binding_validator": validator,
        "incident_authorization": authorization,
    }

    handler = RDRSFileHandler(**arguments)
    handler.record_event = Mock()

    return SimpleNamespace(
        handler=handler,
        arguments=arguments,
        source=source,
        observation=observation,
        binding=binding,
        result=result,
        response=response,
        observer=observer,
        validator=validator,
        manager=manager,
        authorization=authorization,
        lock=lock,
    )


def run_event(env):
    env.handler.analyze_event(
        "modified",
        str(env.source),
    )


def test_claim_after_persistence(environment):
    env = environment
    sequence = []

    def persist(result):
        assert env.lock.locked()
        assert result == env.result
        sequence.append("persist")
        return env.response

    def claim(binding, result, response):
        assert env.lock.locked()
        assert sequence == ["persist"]
        assert binding is env.binding
        assert result == env.result
        assert response == env.response
        sequence.append("claim")

    env.manager.process.side_effect = persist
    env.authorization.claim.side_effect = claim

    run_event(env)

    assert sequence == ["persist", "claim"]
    assert not env.lock.locked()
    env.authorization.claim.assert_called_once()
    env.handler.record_event.assert_called_once()


def test_missing_observation_prevents_claim(environment):
    env = environment
    env.observer.observe.return_value = None

    run_event(env)

    env.manager.process.assert_called_once()
    env.authorization.claim.assert_not_called()
    env.handler.record_event.assert_called_once()


def test_invalid_binding_prevents_claim(environment):
    env = environment

    env.validator.validate_correlation.side_effect = (
        ValueError("Synthetic binding rejection")
    )

    run_event(env)

    env.manager.process.assert_called_once()
    env.authorization.claim.assert_not_called()
    env.handler.record_event.assert_called_once()


def test_missing_incident_response(environment):
    env = environment
    env.manager.process.return_value = None

    run_event(env)

    env.authorization.claim.assert_not_called()
    env.handler.record_event.assert_called_once()


def test_persistence_failure_prevents_claim(environment):
    env = environment

    env.manager.process.side_effect = RuntimeError(
        "Synthetic persistence failure"
    )

    run_event(env)

    env.authorization.claim.assert_not_called()
    env.handler.record_event.assert_called_once()


def test_claim_failure_isolated(environment):
    env = environment

    env.authorization.claim.side_effect = RuntimeError(
        "Synthetic authorization failure"
    )

    run_event(env)

    env.manager.process.assert_called_once()
    env.authorization.claim.assert_called_once()
    env.handler.record_event.assert_called_once()

    assert not env.lock.locked()
    assert env.source.read_bytes() == (
        b"Harmless test content"
    )


def test_claim_interrupt_propagates(environment):
    env = environment

    env.authorization.claim.side_effect = KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        run_event(env)

    assert not env.lock.locked()


def test_claim_logging_failure(environment, monkeypatch):
    env = environment

    env.authorization.claim.side_effect = RuntimeError(
        "Synthetic claim failure"
    )

    monkeypatch.setattr(
        "app.core.file_monitor.log_event",
        Mock(side_effect=RuntimeError("Logging failure")),
    )

    assert env.handler.claim_incident(
        env.binding,
        env.result,
        env.response,
    ) is None


@pytest.mark.parametrize(
    "dependency",
    [
        "binding_validator",
        "incident_manager",
        "dispatch_lock",
    ],
)
def test_missing_dependency_rejected(environment, dependency):
    arguments = environment.arguments.copy()
    arguments[dependency] = None

    with pytest.raises(ValueError):
        RDRSFileHandler(**arguments)


def test_invalid_adapter_rejected(environment):
    arguments = environment.arguments.copy()
    arguments["incident_authorization"] = object()

    with pytest.raises(ValueError):
        RDRSFileHandler(**arguments)


def test_disabled_adapter(environment):
    env = environment
    env.handler.incident_authorization = None

    run_event(env)

    env.manager.process.assert_called_once()
    env.authorization.claim.assert_not_called()
    env.handler.record_event.assert_called_once()
