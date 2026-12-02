"""Security tests for simulation authorization lifecycle policy."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
from itertools import product
from uuid import uuid4
import stat

import pytest

from app.core.authorization_lifecycle import (
    AuthorizationLifecycleError,
    validate_transition,
    transition_authorization,
    _TRANSITIONS,
)

from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)

from app.core.authorization_serialization import (
    serialize_authorization,
)


STATUSES = (
    "claimed",
    "executing",
    "completed",
    "failed",
    "recovery_required",
)

ALLOWED = frozenset({
    ("claimed", "executing"),
    ("executing", "completed"),
    ("executing", "failed"),
    ("executing", "recovery_required"),
})

MATRIX = tuple(product(STATUSES, repeat=2))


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


@pytest.mark.parametrize(
    "current_status,next_status",
    MATRIX,
)
def test_exhaustive_transition_matrix(
    current_status,
    next_status,
):
    if (current_status, next_status) in ALLOWED:
        assert validate_transition(
            current_status,
            next_status,
        ) is None
    else:
        with pytest.raises(
            AuthorizationLifecycleError,
            match="transition prohibited",
        ):
            validate_transition(
                current_status,
                next_status,
            )


@pytest.mark.parametrize(
    "current_status,next_status",
    MATRIX,
)
def test_exhaustive_record_transition_matrix(
    authorization,
    current_status,
    next_status,
):
    original = replace(
        authorization,
        status=current_status,
    )

    before = serialize_authorization(original)

    if (current_status, next_status) in ALLOWED:
        successor = transition_authorization(
            original,
            next_status,
        )

        expected = before.copy()
        expected["status"] = next_status

        assert type(successor) is ResponseAuthorization
        assert successor is not original
        assert successor.status == next_status
        assert successor.simulation_mode is True

        assert serialize_authorization(
            successor
        ) == expected

    else:
        with pytest.raises(
            AuthorizationLifecycleError,
            match="transition prohibited",
        ):
            transition_authorization(
                original,
                next_status,
            )

    assert serialize_authorization(original) == before


class StatusSubclass(str):
    pass


INVALID_STATUSES = (
    None,
    True,
    False,
    0,
    1,
    1.0,
    b"claimed",
    [],
    {},
    set(),
    ("claimed",),
    "",
    "CLAIMED",
    " claimed",
    "claimed ",
    "unknown",
    "pending",
    StatusSubclass("claimed"),
    StatusSubclass("executing"),
)


@pytest.mark.parametrize("value", INVALID_STATUSES)
def test_invalid_current_status(value):
    with pytest.raises(
        AuthorizationLifecycleError,
        match="Invalid current authorization status",
    ):
        validate_transition(value, "executing")


@pytest.mark.parametrize("value", INVALID_STATUSES)
def test_invalid_next_status(value):
    with pytest.raises(
        AuthorizationLifecycleError,
        match="Invalid next authorization status",
    ):
        validate_transition("claimed", value)


@pytest.mark.parametrize("value", INVALID_STATUSES)
def test_invalid_record_target(
    authorization,
    value,
):
    before = serialize_authorization(authorization)

    with pytest.raises(
        AuthorizationLifecycleError,
        match="Invalid next authorization status",
    ):
        transition_authorization(
            authorization,
            value,
        )

    assert serialize_authorization(
        authorization
    ) == before


@pytest.mark.parametrize(
    "value",
    (
        None,
        True,
        1,
        "claimed",
        {},
        [],
        object(),
    ),
)
def test_invalid_authorization_type(value):
    with pytest.raises(
        AuthorizationLifecycleError,
        match="Invalid authorization lifecycle record",
    ):
        transition_authorization(
            value,
            "executing",
        )


@pytest.mark.parametrize(
    "field,value",
    (
        ("simulation_mode", False),
        ("simulation_mode", 1),
        ("authorization_id", "invalid"),
        ("event_id", None),
        ("binding_id", None),
        ("incident_id", 0),
        ("incident_event_count", 0),
        ("event_fingerprint", "invalid"),
        ("correlation_sha256", "invalid"),
        ("source_relative_path", "/etc/passwd"),
        ("source_signature", ()),
        ("observed_at", None),
        ("correlated_at", None),
        ("claimed_at", None),
        ("status", "unknown"),
    ),
)
def test_corrupted_authorization_rejected(
    authorization,
    field,
    value,
):
    object.__setattr__(
        authorization,
        field,
        value,
    )

    with pytest.raises(
        AuthorizationLifecycleError,
        match="Invalid authorization lifecycle record",
    ) as captured:
        transition_authorization(
            authorization,
            "executing",
        )

    assert isinstance(
        captured.value.__cause__,
        ResponseAuthorizationError,
    )


def test_policy_mapping_is_immutable():
    with pytest.raises(TypeError):
        _TRANSITIONS["claimed"] = frozenset({
            "completed",
        })


def test_policy_targets_are_immutable():
    with pytest.raises(AttributeError):
        _TRANSITIONS["claimed"].add("completed")


def test_policy_matches_model_statuses():
    assert set(_TRANSITIONS) == set(
        ResponseAuthorization.ALLOWED_STATUSES
    )

    actual = {
        (current, target)
        for current, targets in _TRANSITIONS.items()
        for target in targets
    }

    assert actual == ALLOWED


def test_successor_is_frozen(authorization):
    successor = transition_authorization(
        authorization,
        "executing",
    )

    with pytest.raises(FrozenInstanceError):
        successor.status = "completed"

    assert authorization.status == "claimed"
    assert successor.status == "executing"


@pytest.mark.parametrize(
    "terminal_status",
    (
        "completed",
        "failed",
        "recovery_required",
    ),
)
def test_complete_lifecycle(
    authorization,
    terminal_status,
):
    executing = transition_authorization(
        authorization,
        "executing",
    )

    terminal = transition_authorization(
        executing,
        terminal_status,
    )

    assert authorization.status == "claimed"
    assert executing.status == "executing"
    assert terminal.status == terminal_status

    expected = serialize_authorization(
        authorization
    )

    expected["status"] = terminal_status

    assert serialize_authorization(
        terminal
    ) == expected

    for status in STATUSES:
        with pytest.raises(
            AuthorizationLifecycleError,
            match="transition prohibited",
        ):
            transition_authorization(
                terminal,
                status,
            )


def test_successor_deserialization_failure(
    authorization,
    monkeypatch,
):
    from app.core import authorization_lifecycle

    before = serialize_authorization(authorization)

    expected = before.copy()
    expected["status"] = "executing"

    original_error = ResponseAuthorizationError(
        "Injected successor deserialization failure"
    )

    calls = []

    def reject_successor(record):
        assert type(record) is dict
        assert record == expected

        calls.append(record.copy())

        raise original_error

    monkeypatch.setattr(
        authorization_lifecycle,
        "deserialize_authorization",
        reject_successor,
    )

    with pytest.raises(
        AuthorizationLifecycleError,
        match="^Invalid authorization successor record$",
    ) as captured:
        transition_authorization(
            authorization,
            "executing",
        )

    assert captured.value.__cause__ is original_error
    assert calls == [expected]

    assert serialize_authorization(
        authorization
    ) == before

    assert authorization.status == "claimed"
    assert authorization.simulation_mode is True
