"""Capture simulation-only filesystem observations."""

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from uuid import uuid4

from app.core.event_provenance import (
    EventObservation,
    EventProvenanceError,
)
from app.core.response_manager import (
    ResponseManager,
    ResponseSecurityError,
)


class EventObservationCapture:
    """Capture current file identity without preserving evidence."""

    def __init__(self, config):
        self.config = config
        self._validate_configuration()

        try:
            self._manager = ResponseManager(config)
        except (ResponseSecurityError, OSError) as error:
            raise EventProvenanceError(
                "Observation capture initialization failed"
            ) from error

        self._root = self._manager.root

        self._validate_configuration()

    def _validate_configuration(self):
        if self.config.app.simulation_mode is not True:
            raise EventProvenanceError(
                "Simulation mode required"
            )

        if self.config.monitoring.directories != [
            "data/sandbox"
        ]:
            raise EventProvenanceError(
                "Invalid observation monitoring scope"
            )

        if self.config.storage.quarantine != "data/quarantine":
            raise EventProvenanceError(
                "Invalid observation quarantine configuration"
            )

    def _normalize_raw_path(self, value):
        if (
            type(value) is not str
            or not value
            or len(value) > EventObservation.MAX_PATH_LENGTH
            or any(
                ord(character) < 32
                or 127 <= ord(character) <= 159
                for character in value
            )
        ):
            raise EventProvenanceError(
                "Invalid raw observation path"
            )

        path = PurePosixPath(value)

        if (
            str(path) != value
            or ".." in path.parts
        ):
            raise EventProvenanceError(
                "Noncanonical observation path rejected"
            )

        if path.is_absolute():
            project_root = PurePosixPath(
                self._root.as_posix()
            )

            if not path.is_relative_to(project_root):
                raise EventProvenanceError(
                    "Observation path outside project"
                )

            relative = path.relative_to(project_root)

        else:
            relative = path

        return EventObservation._validate_path(
            relative.as_posix()
        )

    def _validate_source_metadata(
        self,
        metadata,
        observed_path,
    ):
        if type(metadata) is not dict:
            raise EventProvenanceError(
                "Invalid observation metadata"
            )

        if metadata.get("simulation_mode") is not True:
            raise EventProvenanceError(
                "Invalid observation metadata simulation mode"
            )

        expected_relative = PurePosixPath(
            observed_path
        ).relative_to("data/sandbox").as_posix()

        relative = metadata.get("relative_path")

        if (
            type(relative) is not str
            or relative != expected_relative
        ):
            raise EventProvenanceError(
                "Observation metadata path mismatch"
            )

        signature = metadata.get("source_signature")

        EventObservation._validate_signature(signature)

        for field, index in (
            ("device", 0),
            ("inode", 1),
            ("size_bytes", 4),
        ):
            value = metadata.get(field)

            if (
                type(value) is not int
                or value != signature[index]
            ):
                raise EventProvenanceError(
                    "Observation metadata identity mismatch"
                )

        return signature

    def capture(
        self,
        event_type: str,
        source_path: str,
        *,
        destination_path: str | None = None,
    ) -> EventObservation:
        """Capture current identity for a supported filesystem event."""

        self._validate_configuration()

        if (
            type(event_type) is not str
            or event_type not in EventObservation.ALLOWED_EVENT_TYPES
        ):
            raise EventProvenanceError(
                "Unsupported observation event type"
            )

        source = self._normalize_raw_path(source_path)

        if event_type == "moved":
            destination = self._normalize_raw_path(
                destination_path
            )

            if source == destination:
                raise EventProvenanceError(
                    "Move source and destination must differ"
                )

            observed_path = destination

        else:
            if destination_path is not None:
                raise EventProvenanceError(
                    "Unexpected observation destination"
                )

            destination = None
            observed_path = source

        if (
            self._manager.root != self._root
            or self._manager.sandbox != self._root / "data/sandbox"
            or self._manager.quarantine != self._root / "data/quarantine"
        ):
            raise EventProvenanceError(
                "Observation capture scope changed"
            )

        observed_at = datetime.now(timezone.utc)

        try:
            metadata = self._manager.validate_source(
                str(self._root / observed_path),
                include_signature=True,
            )
        except (ResponseSecurityError, OSError) as error:
            raise EventProvenanceError(
                "Secure source observation failed"
            ) from error

        signature = self._validate_source_metadata(
            metadata,
            observed_path,
        )

        self._validate_configuration()

        return EventObservation(
            event_id=uuid4(),
            event_type=event_type,
            observed_at=observed_at,
            source_relative_path=source,
            destination_relative_path=destination,
            observed_relative_path=observed_path,
            source_signature=signature,
            simulation_mode=True,
        )
