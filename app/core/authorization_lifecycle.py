"""Restricted lifecycle policy for simulation authorization records.

A valid transition does not establish event authenticity,
database persistence, execution ownership, or permission
to perform an evidence response.
"""

from types import MappingProxyType

from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)

from app.core.authorization_serialization import (
    serialize_authorization,
    deserialize_authorization,
)


class AuthorizationLifecycleError(ValueError):
    """Raised when an authorization transition is prohibited."""


_TRANSITIONS = MappingProxyType({
    "claimed": frozenset({
        "executing",
    }),
    "executing": frozenset({
        "completed",
        "failed",
        "recovery_required",
    }),
    "completed": frozenset(),
    "failed": frozenset(),
    "recovery_required": frozenset(),
})


def validate_transition(current_status, next_status):
    """Validate an explicitly permitted lifecycle transition."""

    if (
        type(current_status) is not str
        or current_status not in _TRANSITIONS
    ):
        raise AuthorizationLifecycleError(
            "Invalid current authorization status"
        )

    if (
        type(next_status) is not str
        or next_status not in _TRANSITIONS
    ):
        raise AuthorizationLifecycleError(
            "Invalid next authorization status"
        )

    if next_status not in _TRANSITIONS[current_status]:
        raise AuthorizationLifecycleError(
            "Authorization lifecycle transition prohibited"
        )


def transition_authorization(authorization, next_status):
    """Return a validated successor without mutating the input.

    This operation is structural only. It does not update
    a database or authorize response execution.
    """

    if type(authorization) is not ResponseAuthorization:
        raise AuthorizationLifecycleError(
            "Invalid authorization lifecycle record"
        )

    try:
        original = serialize_authorization(
            authorization
        )

    except ResponseAuthorizationError as error:
        raise AuthorizationLifecycleError(
            "Invalid authorization lifecycle record"
        ) from error

    validate_transition(
        original["status"],
        next_status,
    )

    successor = original.copy()
    successor["status"] = next_status

    try:
        result = deserialize_authorization(
            successor
        )

    except ResponseAuthorizationError as error:
        raise AuthorizationLifecycleError(
            "Invalid authorization successor record"
        ) from error

    return result
