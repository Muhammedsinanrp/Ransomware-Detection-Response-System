"""Structural recovery snapshots for simulation lifecycle transitions.

A transition snapshot does not establish database persistence,
event authenticity, execution ownership, or response permission.
"""

from app.core.response_authorization import (
    ResponseAuthorization,
    ResponseAuthorizationError,
)

from app.core.authorization_serialization import (
    serialize_authorization,
    deserialize_authorization,
)

from app.core.authorization_lifecycle import (
    AuthorizationLifecycleError,
    transition_authorization,
)


class AuthorizationTransitionRecoveryError(ValueError):
    """Reject invalid lifecycle recovery snapshots."""


class AuthorizationTransitionSnapshot:
    """Preserve canonical original and successor transition records."""

    __slots__ = (
        "_original_values",
        "_successor_values",
    )

    def __init__(self, original, successor):
        if (
            hasattr(self, "_original_values")
            or hasattr(self, "_successor_values")
        ):
            raise AttributeError(
                "Transition recovery snapshot is immutable"
            )

        if (
            type(original) is not ResponseAuthorization
            or type(successor) is not ResponseAuthorization
        ):
            raise AuthorizationTransitionRecoveryError(
                "Invalid transition recovery record type"
            )

        try:
            original_values = serialize_authorization(
                original
            )

            successor_values = serialize_authorization(
                successor
            )

            expected = transition_authorization(
                original,
                successor_values["status"],
            )

            expected_values = serialize_authorization(
                expected
            )

        except (
            ResponseAuthorizationError,
            AuthorizationLifecycleError,
        ) as error:
            raise AuthorizationTransitionRecoveryError(
                "Invalid transition recovery snapshot"
            ) from error

        if (
            original_values["simulation_mode"] is not True
            or successor_values["simulation_mode"] is not True
        ):
            raise AuthorizationTransitionRecoveryError(
                "Simulation-only transition required"
            )

        if successor_values != expected_values:
            raise AuthorizationTransitionRecoveryError(
                "Transition successor fields mismatch"
            )

        object.__setattr__(
            self,
            "_original_values",
            tuple(sorted(original_values.items())),
        )

        object.__setattr__(
            self,
            "_successor_values",
            tuple(sorted(successor_values.items())),
        )

    def __setattr__(self, name, value):
        raise AttributeError(
            "Transition recovery snapshot is immutable"
        )

    def __delattr__(self, name):
        raise AttributeError(
            "Transition recovery snapshot is immutable"
        )

    @property
    def authorization_id(self):
        """Return the canonical authorization identifier."""
        return self.original_values["authorization_id"]

    @property
    def original_values(self):
        """Return a detached original storage snapshot."""
        return dict(self._original_values)

    @property
    def successor_values(self):
        """Return a detached successor storage snapshot."""
        return dict(self._successor_values)

    @property
    def original(self):
        """Reconstruct the original authorization."""
        return deserialize_authorization(
            self.original_values
        )

    @property
    def successor(self):
        """Reconstruct the intended successor."""
        return deserialize_authorization(
            self.successor_values
        )
