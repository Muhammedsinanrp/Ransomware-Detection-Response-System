"""Read-only response planning contract tests."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.core.response_coordinator import ResponseCoordinator
from app.core.response_manager import ResponseSecurityError


@pytest.fixture
def coordinator():
    instance = object.__new__(ResponseCoordinator)

    instance.config = SimpleNamespace(
        app=SimpleNamespace(simulation_mode=True),
        monitoring=SimpleNamespace(
            directories=["data/sandbox"],
        ),
        storage=SimpleNamespace(
            quarantine="data/quarantine",
        ),
        severity=SimpleNamespace(
            critical_min=70,
            warning_min=40,
        ),
    )

    instance.response_manager = Mock()
    instance.metadata_store = Mock()
    instance.audit_logger = Mock()

    return instance


@pytest.mark.parametrize(
    "candidates,rejected,status,count",
    [
        (
            [{"source_relative_path": "data/sandbox/test.txt"}],
            [],
            "review_required",
            1,
        ),
        ([], [], "no_candidates", 0),
        (
            [],
            [{"reason": "Unsafe candidate"}],
            "blocked",
            0,
        ),
        (
            [{"source_relative_path": "data/sandbox/test.txt"}],
            [{"reason": "Unsafe candidate"}],
            "blocked",
            0,
        ),
    ],
)
def test_response_plan(
    coordinator, monkeypatch,
    candidates, rejected, status, count,
):
    selection = {
        "incident_id": 1,
        "event_count": 2,
        "current_score": 90,
        "candidates": candidates,
        "skipped": [],
        "rejected": rejected,
        "simulation_mode": True,
    }

    selector = Mock(return_value=selection)

    monkeypatch.setattr(
        coordinator,
        "_select_evidence_candidates",
        selector,
    )

    result = coordinator.plan({}, {})

    selector.assert_called_once_with({}, {})

    assert result["status"] == status
    assert result["candidate_count"] == count
    assert len(result["candidates"]) == count
    assert result["incident_id"] == 1
    assert result["simulation_mode"] is True
    assert result["execution_enabled"] is False
    assert result["automatic_response"] is False
    assert result["authorization_granted"] is False

    assert not coordinator.response_manager.mock_calls
    assert not coordinator.metadata_store.mock_calls
    assert not coordinator.audit_logger.mock_calls


def test_plan_rejects_disabled_simulation(
    coordinator, monkeypatch
):
    selector = Mock()

    monkeypatch.setattr(
        coordinator,
        "_select_evidence_candidates",
        selector,
    )

    coordinator.config.app.simulation_mode = False

    with pytest.raises(ResponseSecurityError):
        coordinator.plan({}, {})

    selector.assert_not_called()


def test_plan_propagates_verification_failure(
    coordinator, monkeypatch
):
    monkeypatch.setattr(
        coordinator,
        "_select_evidence_candidates",
        Mock(side_effect=ResponseSecurityError(
            "Committed incident verification failed"
        )),
    )

    with pytest.raises(
        ResponseSecurityError,
        match="Committed incident verification failed",
    ):
        coordinator.plan({}, {})


def test_plan_does_not_enable_execution(coordinator):
    with pytest.raises(
        ResponseSecurityError,
        match="Response integration is not enabled",
    ):
        coordinator.process({}, {})

    assert not coordinator.response_manager.mock_calls
