
"""Real event-local provenance integration tests."""

from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import Lock
from unittest.mock import Mock

import pytest

from app.core.config import load_config
from app.core.file_monitor import RDRSFileHandler
from app.core.safe_observation import SafeObservation
from app.core.event_observation_capture import EventObservationCapture
from app.core.event_alert_binding import EventAlertBindingValidator
from app.core.incident_manager import IncidentManager
from app.detectors.alert_correlator import AlertCorrelator
from app.database.connection import (
    initialize_database,
    create_session_factory,
)


@pytest.mark.parametrize("capture_failure", [False, True])
def test_real_observation_binding(
    tmp_path, monkeypatch, capture_failure
):
    config = load_config()
    project = Path.cwd().resolve()
    root = tmp_path.resolve()

    assert not root.is_relative_to(project)
    assert config.app.simulation_mode is True

    monkeypatch.chdir(root)

    for name in (
        "data",
        "data/sandbox",
        "data/quarantine",
        "logs",
    ):
        Path(name).mkdir(mode=0o700)

    source = root / "data/sandbox/sample.txt"
    source.write_bytes(b"Harmless synthetic test content")

    original_hash = sha256(source.read_bytes()).hexdigest()

    database = root / "data/rdrs.db"
    engine = initialize_database(str(database))
    database.chmod(0o600)

    try:
        manager = IncidentManager(config, engine)
        correlator = AlertCorrelator(config)
        capture = EventObservationCapture(config)
        validator = EventAlertBindingValidator(config)
        dispatch_lock = Lock()

        if capture_failure:
            monkeypatch.setattr(
                capture,
                "capture",
                Mock(side_effect=ValueError(
                    "Synthetic capture rejection"
                )),
            )

        adapter = SafeObservation(capture)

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

        analyzer = Mock()
        analyzer.process_event.return_value = [alert]

        handler = RDRSFileHandler(
            analyzer=analyzer,
            correlator=correlator,
            incident_manager=manager,
            dispatch_lock=dispatch_lock,
            session_factory=create_session_factory(engine),
            sandbox_root=root / "data/sandbox",
            observation_adapter=adapter,
            binding_validator=validator,
        )

        bindings = []
        responses = []

        original_bind = handler.bind_observation
        original_persist = handler.persist_incident

        def record_binding(
            observation, alert, result, correlated_at
        ):
            assert dispatch_lock.locked()
            assert correlated_at.tzinfo is not None

            binding = original_bind(
                observation,
                alert,
                result,
                correlated_at,
            )

            bindings.append(binding)
            return binding

        def record_response(result):
            assert dispatch_lock.locked()

            response = original_persist(result)
            responses.append(response)

            return response

        monkeypatch.setattr(
            handler, "bind_observation", record_binding
        )

        monkeypatch.setattr(
            handler, "persist_incident", record_response
        )

        handler.analyze_event(
            "modified",
            str(source),
        )

        assert len(bindings) == 1
        assert len(responses) == 1

        if capture_failure:
            assert bindings[0] is None
        else:
            binding = bindings[0]

            assert binding is not None
            assert binding.simulation_mode is True
            assert binding.alert_type == "rapid_modifications"
            assert validator.validate(binding) == binding

        assert responses[0] is not None
        assert responses[0]["severity"] == "warning"
        assert responses[0]["threat_score"] == 40

        assert sha256(
            source.read_bytes()
        ).hexdigest() == original_hash

        assert not list(
            (root / "data/quarantine").iterdir()
        )

        assert not (
            root / "data/evidence_metadata"
        ).exists()

    finally:
        engine.dispose()
