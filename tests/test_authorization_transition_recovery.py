"""Tests for structural authorization transition recovery."""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from uuid import uuid4
import stat

import pytest

from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)

from app.core.authorization_serialization import (
    serialize_authorization,
)

from app.core.authorization_lifecycle import (
    transition_authorization,
)

from app.core.authorization_transition_recovery import (
    AuthorizationTransitionSnapshot,
    AuthorizationTransitionRecoveryError,
)


STATUSES = (
    "claimed",
    "executing",
    "completed",
    "failed",
    "recovery_required",
)

ALLOWED = {
    ("claimed", "executing"),
    ("executing", "completed"),
    ("executing", "failed"),
    ("executing", "recovery_required"),
}


@pytest.fixture
def authorization():
    observed = datetime.now(timezone.utc)

    return ResponseAuthorization(
        authorization_id=uuid4(),
        event_id=uuid4(),
        binding_id=uuid4(),
        incident_id=1,
        incident_event_count=2,
        event_fingerprint="a" * 64,
        correlation_sha256="b" * 64,
        source_relative_path="data/sandbox/sample.txt",
        source_signature=(
            1,
            2,
            stat.S_IFREG | 0o600,
            1,
            128,
            1000,
            2000,
        ),
        observed_at=observed,
        correlated_at=observed + timedelta(seconds=1),
        claimed_at=observed + timedelta(seconds=2),
        status="claimed",
        simulation_mode=True,
    )


@pytest.mark.parametrize("current", STATUSES)
@pytest.mark.parametrize("following", STATUSES)
def test_transition_matrix(
    authorization,
    current,
    following,
):
    original = replace(
        authorization,
        status=current,
    )

    successor = replace(
        original,
        status=following,
    )

    if (current, following) in ALLOWED:
        snapshot = AuthorizationTransitionSnapshot(
            original,
            successor,
        )

        assert snapshot.original == original
        assert snapshot.successor == successor

        assert snapshot.authorization_id == str(
            original.authorization_id
        )

        before = snapshot.original_values
        after = snapshot.successor_values

        assert before == serialize_authorization(original)
        assert after == serialize_authorization(successor)

        assert {
            name for name in before
            if before[name] != after[name]
        } == {"status"}

    else:
        with pytest.raises(
            AuthorizationTransitionRecoveryError,
            match="Invalid transition recovery snapshot",
        ):
            AuthorizationTransitionSnapshot(
                original,
                successor,
            )


@pytest.mark.parametrize(
    "field",
    [
        "authorization_id",
        "event_id",
        "binding_id",
        "incident_id",
        "incident_event_count",
        "event_fingerprint",
        "correlation_sha256",
        "source_relative_path",
        "source_signature",
        "observed_at",
        "correlated_at",
        "claimed_at",
    ],
)
def test_immutable_field_mismatch(
    authorization,
    field,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    replacements = {
        "authorization_id": uuid4(),
        "event_id": uuid4(),
        "binding_id": uuid4(),
        "incident_id": 2,
        "incident_event_count": 3,
        "event_fingerprint": "c" * 64,
        "correlation_sha256": "d" * 64,
        "source_relative_path":
            "data/sandbox/another.txt",
        "source_signature": (
            1,
            3,
            stat.S_IFREG | 0o600,
            1,
            128,
            1000,
            2000,
        ),
        "observed_at":
            authorization.observed_at
            - timedelta(milliseconds=100),
        "correlated_at":
            authorization.correlated_at
            + timedelta(milliseconds=100),
        "claimed_at":
            authorization.claimed_at
            + timedelta(milliseconds=100),
    }

    changed = replace(
        successor,
        **{field: replacements[field]},
    )

    with pytest.raises(
        AuthorizationTransitionRecoveryError,
        match="Transition successor fields mismatch",
    ):
        AuthorizationTransitionSnapshot(
            authorization,
            changed,
        )


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, "", {}, [], object()],
)
@pytest.mark.parametrize(
    "position",
    ["original", "successor"],
)
def test_invalid_record_type(
    authorization,
    invalid,
    position,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    original = authorization

    if position == "original":
        original = invalid
    else:
        successor = invalid

    with pytest.raises(
        AuthorizationTransitionRecoveryError,
        match="Invalid transition recovery record type",
    ):
        AuthorizationTransitionSnapshot(
            original,
            successor,
        )


def test_detached_storage_values(authorization):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    snapshot = AuthorizationTransitionSnapshot(
        authorization,
        successor,
    )

    original_values = snapshot.original_values
    successor_values = snapshot.successor_values

    original_values.clear()
    successor_values["status"] = "completed"
    successor_values["incident_id"] = 999

    assert snapshot.original == authorization
    assert snapshot.successor == successor

    assert snapshot.original_values == (
        serialize_authorization(authorization)
    )

    assert snapshot.successor_values == (
        serialize_authorization(successor)
    )


@pytest.mark.parametrize(
    "attribute",
    [
        "_original_values",
        "_successor_values",
        "original_values",
        "successor_values",
        "original",
        "successor",
        "authorization_id",
        "unexpected",
    ],
)
@pytest.mark.parametrize(
    "operation",
    ["assign", "delete"],
)
def test_snapshot_mutation_rejected(
    authorization,
    attribute,
    operation,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    snapshot = AuthorizationTransitionSnapshot(
        authorization,
        successor,
    )

    with pytest.raises(
        AttributeError,
        match="Transition recovery snapshot is immutable",
    ):
        if operation == "assign":
            setattr(snapshot, attribute, None)
        else:
            delattr(snapshot, attribute)

    assert snapshot.original == authorization
    assert snapshot.successor == successor


@pytest.mark.parametrize(
    "position",
    ["original", "successor"],
)
def test_forged_simulation_state(
    authorization,
    position,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    original = authorization

    selected = (
        original if position == "original"
        else successor
    )

    object.__setattr__(
        selected,
        "simulation_mode",
        False,
    )

    with pytest.raises(
        AuthorizationTransitionRecoveryError,
        match="Invalid transition recovery snapshot",
    ) as captured:
        AuthorizationTransitionSnapshot(
            original,
            successor,
        )

    assert isinstance(
        captured.value.__cause__,
        ResponseAuthorizationError,
    )


def test_reconstructed_records_are_detached(
    authorization,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    snapshot = AuthorizationTransitionSnapshot(
        authorization,
        successor,
    )

    first = snapshot.original
    second = snapshot.successor

    assert first is not authorization
    assert second is not successor

    object.__setattr__(
        first,
        "incident_id",
        999,
    )

    object.__setattr__(
        second,
        "status",
        "completed",
    )

    assert snapshot.original == authorization
    assert snapshot.successor == successor


from app.core.authorization_repository import (
    AuthorizationRepositoryError,
    AuthorizationCommitUncertainError,
    AuthorizationTransitionCommitUncertainError,
)


@pytest.mark.parametrize(
    "current,following",
    sorted(ALLOWED),
)
def test_transition_uncertainty_valid(
    authorization,
    current,
    following,
):
    original = replace(
        authorization,
        status=current,
    )

    successor = transition_authorization(
        original,
        following,
    )

    error = AuthorizationTransitionCommitUncertainError(
        original,
        successor,
    )

    assert isinstance(
        error,
        AuthorizationRepositoryError,
    )

    assert not isinstance(
        error,
        AuthorizationCommitUncertainError,
    )

    assert isinstance(error, RuntimeError)

    assert str(error) == (
        "Authorization transition commit outcome uncertain"
    )

    assert error.authorization_id == str(
        original.authorization_id
    )

    assert error.original == original
    assert error.successor == successor

    assert error.original_values == (
        serialize_authorization(original)
    )

    assert error.successor_values == (
        serialize_authorization(successor)
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in error.__notes__
    )


@pytest.mark.parametrize(
    "current,following",
    [
        (current, following)
        for current in STATUSES
        for following in STATUSES
        if (current, following) not in ALLOWED
    ],
)
def test_transition_uncertainty_prohibited(
    authorization,
    current,
    following,
):
    original = replace(
        authorization,
        status=current,
    )

    successor = replace(
        original,
        status=following,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid uncertain transition snapshot",
    ) as captured:
        AuthorizationTransitionCommitUncertainError(
            original,
            successor,
        )

    assert isinstance(
        captured.value.__cause__,
        AuthorizationTransitionRecoveryError,
    )


@pytest.mark.parametrize(
    "invalid",
    [None, True, 1, "", {}, [], object()],
)
@pytest.mark.parametrize(
    "position",
    ["original", "successor"],
)
def test_transition_uncertainty_invalid_type(
    authorization,
    invalid,
    position,
):
    original = authorization

    successor = transition_authorization(
        authorization,
        "executing",
    )

    if position == "original":
        original = invalid
    else:
        successor = invalid

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid uncertain transition snapshot",
    ) as captured:
        AuthorizationTransitionCommitUncertainError(
            original,
            successor,
        )

    assert isinstance(
        captured.value.__cause__,
        AuthorizationTransitionRecoveryError,
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("incident_id", 999),
        ("incident_event_count", 999),
        ("event_fingerprint", "c" * 64),
        ("correlation_sha256", "d" * 64),
        (
            "source_relative_path",
            "data/sandbox/another.txt",
        ),
    ],
)
def test_transition_uncertainty_field_mismatch(
    authorization,
    field,
    value,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    changed = replace(
        successor,
        **{field: value},
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid uncertain transition snapshot",
    ) as captured:
        AuthorizationTransitionCommitUncertainError(
            authorization,
            changed,
        )

    assert isinstance(
        captured.value.__cause__,
        AuthorizationTransitionRecoveryError,
    )


def test_transition_uncertainty_detached_values(
    authorization,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    error = AuthorizationTransitionCommitUncertainError(
        authorization,
        successor,
    )

    original_values = error.original_values
    successor_values = error.successor_values

    original_values.clear()
    successor_values["status"] = "completed"
    successor_values["incident_id"] = 999

    assert error.original == authorization
    assert error.successor == successor

    assert error.original_values == (
        serialize_authorization(authorization)
    )

    assert error.successor_values == (
        serialize_authorization(successor)
    )


def test_transition_uncertainty_detached_records(
    authorization,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    error = AuthorizationTransitionCommitUncertainError(
        authorization,
        successor,
    )

    original_copy = error.original
    successor_copy = error.successor

    assert original_copy is not authorization
    assert successor_copy is not successor

    object.__setattr__(
        original_copy,
        "incident_id",
        999,
    )

    object.__setattr__(
        successor_copy,
        "status",
        "completed",
    )

    assert error.original == authorization
    assert error.successor == successor


@pytest.mark.parametrize(
    "position",
    ["original", "successor"],
)
def test_transition_uncertainty_forged_simulation(
    authorization,
    position,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    selected = (
        authorization
        if position == "original"
        else successor
    )

    object.__setattr__(
        selected,
        "simulation_mode",
        False,
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid uncertain transition snapshot",
    ) as captured:
        AuthorizationTransitionCommitUncertainError(
            authorization,
            successor,
        )

    assert isinstance(
        captured.value.__cause__,
        AuthorizationTransitionRecoveryError,
    )

    assert isinstance(
        captured.value.__cause__.__cause__,
        ResponseAuthorizationError,
    )


@pytest.mark.parametrize(
    "replacement_kind",
    [
        "same_records",
        "different_incident",
        "different_transition",
    ],
)
def test_transition_snapshot_reinitialization_rejected(
    authorization,
    replacement_kind,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    snapshot = AuthorizationTransitionSnapshot(
        authorization,
        successor,
    )

    original_values = snapshot.original_values
    successor_values = snapshot.successor_values

    if replacement_kind == "same_records":
        replacement_original = authorization
        replacement_successor = successor

    elif replacement_kind == "different_incident":
        replacement_original = replace(
            authorization,
            incident_id=999,
        )

        replacement_successor = transition_authorization(
            replacement_original,
            "executing",
        )

    else:
        replacement_original = successor

        replacement_successor = transition_authorization(
            replacement_original,
            "completed",
        )

    with pytest.raises(
        AttributeError,
        match="immutable",
    ):
        snapshot.__init__(
            replacement_original,
            replacement_successor,
        )

    assert snapshot.original_values == original_values
    assert snapshot.successor_values == successor_values
    assert snapshot.original == authorization
    assert snapshot.successor == successor


from app.core.authorization_repository import (
    AuthorizationSessionCleanupError,
)


@pytest.mark.parametrize(
    "current,following",
    sorted(ALLOWED),
)
@pytest.mark.parametrize(
    "commit_completed",
    [False, True],
)
def test_transition_cleanup_preserves_uncertainty(
    authorization,
    current,
    following,
    commit_completed,
):
    original = replace(
        authorization,
        status=current,
    )

    successor = transition_authorization(
        original,
        following,
    )

    uncertainty = (
        AuthorizationTransitionCommitUncertainError(
            original,
            successor,
        )
    )

    cleanup = OSError("Controlled cleanup failure")

    invalidation = RuntimeError(
        "Controlled invalidation failure"
    )

    operation = (
        None
        if commit_completed
        else RuntimeError("Transition outcome uncertain")
    )

    recovery = AuthorizationSessionCleanupError(
        cleanup,
        operation_error=operation,
        invalidation_error=invalidation,
        authorization_uncertainty=uncertainty,
        commit_completed=commit_completed,
    )

    assert type(recovery) is (
        AuthorizationSessionCleanupError
    )

    assert recovery.cleanup_error is cleanup
    assert recovery.operation_error is operation

    assert (
        recovery.invalidation_error is invalidation
    )

    assert (
        recovery.commit_completed is commit_completed
    )

    assert (
        recovery.authorization_uncertainty
        is uncertainty
    )

    assert (
        recovery.authorization_uncertainty.original
        == original
    )

    assert (
        recovery.authorization_uncertainty.successor
        == successor
    )

    assert any(
        "automatic retry is prohibited" in note
        for note in recovery.__notes__
    )


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
)
@pytest.mark.parametrize(
    "commit_completed",
    [False, True],
)
def test_transition_cleanup_preserves_interruption(
    authorization,
    interrupt_type,
    commit_completed,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    uncertainty = (
        AuthorizationTransitionCommitUncertainError(
            authorization,
            successor,
        )
    )

    interruption = interrupt_type(
        "Controlled transition interruption"
    )

    cleanup = OSError("Controlled cleanup failure")

    recovery = AuthorizationSessionCleanupError(
        cleanup,
        operation_error=interruption,
        authorization_uncertainty=uncertainty,
        commit_completed=commit_completed,
    )

    assert recovery.operation_error is interruption
    assert recovery.cleanup_error is cleanup
    assert recovery.invalidation_error is None

    assert (
        recovery.commit_completed is commit_completed
    )

    assert (
        recovery.authorization_uncertainty
        is uncertainty
    )


def test_transition_cleanup_inconsistent_commit(
    authorization,
):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    uncertainty = (
        AuthorizationTransitionCommitUncertainError(
            authorization,
            successor,
        )
    )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid completed commit recovery context",
    ):
        AuthorizationSessionCleanupError(
            OSError("Cleanup failed"),
            operation_error=RuntimeError(
                "Operation failed"
            ),
            authorization_uncertainty=uncertainty,
            commit_completed=True,
        )


@pytest.mark.parametrize(
    "uncertainty_kind",
    ["claim", "transition"],
)
def test_transition_cleanup_rejects_uncertainty_subclass(
    authorization,
    uncertainty_kind,
):
    class ClaimSubclass(
        AuthorizationCommitUncertainError
    ):
        pass

    class TransitionSubclass(
        AuthorizationTransitionCommitUncertainError
    ):
        pass

    if uncertainty_kind == "claim":
        uncertainty = ClaimSubclass(
            authorization
        )

    else:
        successor = transition_authorization(
            authorization,
            "executing",
        )

        uncertainty = TransitionSubclass(
            authorization,
            successor,
        )

    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid session authorization recovery context",
    ):
        AuthorizationSessionCleanupError(
            OSError("Cleanup failed"),
            authorization_uncertainty=uncertainty,
        )


def test_transition_cleanup_rejects_missing_uncertainty(
    authorization,
):
    with pytest.raises(
        AuthorizationRepositoryError,
        match="Invalid completed commit recovery context",
    ):
        AuthorizationSessionCleanupError(
            OSError("Cleanup failed"),
            authorization_uncertainty=None,
            commit_completed=True,
        )
