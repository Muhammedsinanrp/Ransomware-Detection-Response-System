"""Restricted simulation incident claim integration.

A successful claim is not permission to copy evidence.
This adapter never executes a response.
"""

from threading import Lock

from app.core.authorization_repository import (
    AuthorizationRepository,
)
from app.core.event_alert_binding import EventAlertBinding
from app.core.response_authorization import ResponseAuthorization
from app.core.response_coordinator import ResponseCoordinator


class IncidentAuthorizationError(RuntimeError):
    """Reject unsafe incident authorization integration."""


class IncidentAuthorization:
    """Submit fresh event-local claims for committed incidents."""

    def __init__(self, config, coordinator):
        if type(coordinator) is not ResponseCoordinator:
            raise IncidentAuthorizationError(
                "Valid response coordinator required"
            )

        if (
            coordinator.config is not config
            or config.app.simulation_mode is not True
        ):
            raise IncidentAuthorizationError(
                "Simulation configuration required"
            )

        self._config = config
        self._coordinator = coordinator
        self._repository = AuthorizationRepository(
            config,
            coordinator,
            require_clear=True,
        )
        self._lock = Lock()
        self._blocked = False


    @classmethod
    def initialize_securely(cls, config, coordinator):
        """Initialize only after trusted startup validation."""

        adapter = cls(config, coordinator)

        try:
            if adapter._repository.require_safe_startup() is not True:
                raise IncidentAuthorizationError(
                    "Trusted startup assessment rejected"
                )

        except BaseException:
            with adapter._lock:
                adapter._blocked = True
            raise

        return adapter

    @property
    def blocked(self):
        """Report whether further claims are suspended."""
        with self._lock:
            return self._blocked

    def claim(
        self,
        binding,
        correlation_result,
        incident_response,
    ):
        """Persist a restricted claim without executing a response."""

        if binding is None:
            return None

        if type(binding) is not EventAlertBinding:
            raise IncidentAuthorizationError(
                "Valid event binding required"
            )

        if (
            type(correlation_result) is not dict
            or type(incident_response) is not dict
        ):
            raise IncidentAuthorizationError(
                "Valid incident inputs required"
            )

        if (
            binding.simulation_mode is not True
            or correlation_result.get("simulation_mode") is not True
            or incident_response.get("simulation_mode") is not True
        ):
            raise IncidentAuthorizationError(
                "Simulation-only claim required"
            )

        if correlation_result.get("severity") != "critical":
            return None

        if incident_response.get("severity") != "critical":
            return None

        if incident_response.get("action") not in (
            "created", "updated"
        ):
            return None

        with self._lock:
            if self._blocked:
                raise IncidentAuthorizationError(
                    "Authorization claims suspended"
                )

            try:
                if (
                    self._config.app.simulation_mode is not True
                    or self._coordinator.config is not self._config
                ):
                    raise IncidentAuthorizationError(
                        "Authorization configuration changed"
                    )

                authorization = (
                    self._repository._claim_authorization(
                        binding,
                        correlation_result,
                        incident_response,
                    )
                )

                if (
                    type(authorization) is not ResponseAuthorization
                    or authorization.status != "claimed"
                    or authorization.simulation_mode is not True
                    or authorization.event_id
                        != binding.observation.event_id
                    or authorization.binding_id
                        != binding.binding_id
                ):
                    raise IncidentAuthorizationError(
                        "Invalid persisted claim result"
                    )

                return authorization

            except BaseException:
                # Never retry automatically after an uncertain outcome.
                self._blocked = True
                raise
