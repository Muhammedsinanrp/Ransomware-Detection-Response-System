"""Immutable response authorization records for simulation only.

A valid record is not proof of event authenticity, database persistence,
or permission to execute an evidence response.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import ClassVar
from uuid import UUID
import re

from app.core.event_provenance import (
    EventObservation,
    EventProvenanceError,
)


class ResponseAuthorizationError(ValueError):
    """Raised when an authorization record violates its contract."""


@dataclass(frozen=True, slots=True)
class ResponseAuthorization:
    """Represent a structurally validated authorization record."""

    ALLOWED_STATUSES: ClassVar[frozenset[str]] = frozenset({
        "claimed",
        "executing",
        "completed",
        "failed",
        "recovery_required",
    })

    MAX_SQLITE_INTEGER: ClassVar[int] = (1 << 63) - 1

    MAX_CORRELATION_DELAY: ClassVar[timedelta] = timedelta(
        seconds=5
    )

    authorization_id: UUID
    event_id: UUID
    binding_id: UUID
    incident_id: int
    incident_event_count: int
    event_fingerprint: str
    correlation_sha256: str
    source_relative_path: str
    source_signature: tuple[int, int, int, int, int, int, int]
    observed_at: datetime
    correlated_at: datetime
    claimed_at: datetime
    status: str
    simulation_mode: bool

    @staticmethod
    def _validate_uuid(value):
        if type(value) is not UUID or value.version != 4:
            raise ResponseAuthorizationError(
                "Authorization identity requires UUID version 4"
            )

    @classmethod
    def _validate_positive_integer(cls, value):
        if (
            type(value) is not int
            or not 1 <= value <= cls.MAX_SQLITE_INTEGER
        ):
            raise ResponseAuthorizationError(
                "Invalid authorization integer identity"
            )

    @staticmethod
    def _validate_digest(value):
        if (
            type(value) is not str
            or re.fullmatch("[0-9a-f]{64}", value) is None
        ):
            raise ResponseAuthorizationError(
                "Invalid authorization SHA256 digest"
            )

    @staticmethod
    def _validate_utc_timestamp(value):
        if (
            type(value) is not datetime
            or value.tzinfo is not timezone.utc
        ):
            raise ResponseAuthorizationError(
                "Authorization timestamp must use UTC"
            )

    def _validate_timestamps(self):
        for value in (
            self.observed_at,
            self.correlated_at,
            self.claimed_at,
        ):
            self._validate_utc_timestamp(value)

        delay = self.correlated_at - self.observed_at

        if (
            delay < timedelta(0)
            or delay > self.MAX_CORRELATION_DELAY
        ):
            raise ResponseAuthorizationError(
                "Authorization correlation outside observation window"
            )

        if self.claimed_at < self.correlated_at:
            raise ResponseAuthorizationError(
                "Authorization claim precedes correlation"
            )

    def _validate_source(self):
        try:
            EventObservation._validate_path(
                self.source_relative_path
            )

            if any(
                0xD800 <= ord(character) <= 0xDFFF
                for character in self.source_relative_path
            ):
                raise ResponseAuthorizationError(
                    "Invalid authorization path encoding"
                )

            EventObservation._validate_signature(
                self.source_signature
            )

        except EventProvenanceError as error:
            raise ResponseAuthorizationError(
                "Invalid authorization source identity"
            ) from error

    def __post_init__(self):
        if self.simulation_mode is not True:
            raise ResponseAuthorizationError(
                "Simulation mode required"
            )

        for value in (
            self.authorization_id,
            self.event_id,
            self.binding_id,
        ):
            self._validate_uuid(value)

        if len({
            self.authorization_id,
            self.event_id,
            self.binding_id,
        }) != 3:
            raise ResponseAuthorizationError(
                "Authorization identities must be distinct"
            )

        self._validate_positive_integer(self.incident_id)

        self._validate_positive_integer(
            self.incident_event_count
        )

        self._validate_digest(self.event_fingerprint)
        self._validate_digest(self.correlation_sha256)

        self._validate_source()
        self._validate_timestamps()

        if (
            type(self.status) is not str
            or self.status not in self.ALLOWED_STATUSES
        ):
            raise ResponseAuthorizationError(
                "Invalid authorization lifecycle status"
            )
