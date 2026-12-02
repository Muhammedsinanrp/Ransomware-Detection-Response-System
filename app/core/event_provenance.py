"""Immutable observation records for simulated evidence collection."""

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import ClassVar
from uuid import UUID

import stat

from app.core.response_manager import ResponseManager


class EventProvenanceError(ValueError):
    """Raised when an event observation violates its contract."""


@dataclass(frozen=True, slots=True)
class EventObservation:
    """Describe a validated observation, not proof of event authenticity."""

    ALLOWED_EVENT_TYPES: ClassVar[frozenset[str]] = frozenset({
        "created",
        "modified",
        "moved",
    })

    MAX_PATH_LENGTH: ClassVar[int] = 4096

    event_id: UUID
    event_type: str
    observed_at: datetime
    source_relative_path: str
    destination_relative_path: str | None
    observed_relative_path: str
    source_signature: tuple[int, int, int, int, int, int, int]
    simulation_mode: bool

    @classmethod
    def _validate_path(cls, value):
        if (
            type(value) is not str
            or not value
            or len(value) > cls.MAX_PATH_LENGTH
            or any(
                ord(character) < 32
                or 127 <= ord(character) <= 159
                for character in value
            )
        ):
            raise EventProvenanceError(
                "Invalid observation path"
            )

        path = PurePosixPath(value)

        if (
            path.is_absolute()
            or ".." in path.parts
            or str(path) != value
            or len(path.parts) < 3
            or path.parts[:2] != ("data", "sandbox")
        ):
            raise EventProvenanceError(
                "Observation path must be normalized and inside sandbox"
            )

        return value

    @staticmethod
    def _validate_signature(signature):
        if (
            type(signature) is not tuple
            or len(signature) != 7
            or any(
                type(value) is not int
                for value in signature
            )
        ):
            raise EventProvenanceError(
                "Invalid observation signature structure"
            )

        device, inode, mode, links, size, _, _ = signature

        if (
            device < 0
            or inode <= 0
            or not 0 <= mode <= 0xFFFFFFFF
            or not stat.S_ISREG(mode)
            or links != 1
            or not 0 <= size <= ResponseManager.MAX_FILE_BYTES
        ):
            raise EventProvenanceError(
                "Invalid observation signature values"
            )

    def __post_init__(self):
        if self.simulation_mode is not True:
            raise EventProvenanceError(
                "Simulation mode required"
            )

        if (
            type(self.event_id) is not UUID
            or self.event_id.version != 4
        ):
            raise EventProvenanceError(
                "Observation requires a UUID version 4"
            )

        if (
            type(self.event_type) is not str
            or self.event_type not in self.ALLOWED_EVENT_TYPES
        ):
            raise EventProvenanceError(
                "Unsupported observation event type"
            )

        if (
            type(self.observed_at) is not datetime
            or self.observed_at.tzinfo is None
        ):
            raise EventProvenanceError(
                "Observation timestamp must be timezone-aware"
            )

        try:
            offset = self.observed_at.utcoffset()
        except (ValueError, TypeError, OverflowError) as error:
            raise EventProvenanceError(
                "Invalid observation timestamp"
            ) from error

        if offset is None:
            raise EventProvenanceError(
                "Observation timestamp must be timezone-aware"
            )

        try:
            normalized = self.observed_at.astimezone(timezone.utc)
        except (ValueError, TypeError, OverflowError) as error:
            raise EventProvenanceError(
                "Invalid observation timestamp"
            ) from error

        object.__setattr__(
            self,
            "observed_at",
            normalized,
        )

        self._validate_path(self.source_relative_path)
        self._validate_path(self.observed_relative_path)

        if self.event_type == "moved":
            self._validate_path(self.destination_relative_path)

            if (
                self.source_relative_path
                == self.destination_relative_path
            ):
                raise EventProvenanceError(
                    "Move source and destination must differ"
                )

            expected_path = self.destination_relative_path

        else:
            if self.destination_relative_path is not None:
                raise EventProvenanceError(
                    "Unexpected observation destination"
                )

            expected_path = self.source_relative_path

        if self.observed_relative_path != expected_path:
            raise EventProvenanceError(
                "Observed path does not match event identity"
            )

        self._validate_signature(self.source_signature)
