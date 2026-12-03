
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path


class BehaviorDetector:
    """Analyze filesystem events within a sliding time window."""

    def __init__(
        self,
        window_seconds=60,
        rapid_modifications_threshold=20,
        mass_renames_threshold=10,
        extension_changes_threshold=10,
    ):
        if window_seconds <= 0:
            raise ValueError("Window must be positive")

        if extension_changes_threshold <= 0:
            raise ValueError(
                "Extension change threshold must be positive"
            )

        self.window_seconds = window_seconds

        self.rapid_modifications_threshold = (
            rapid_modifications_threshold
        )

        self.mass_renames_threshold = (
            mass_renames_threshold
        )

        self.extension_changes_threshold = (
            extension_changes_threshold
        )

        self.events = deque()
        self.last_timestamp = None

    def _normalize_timestamp(self, timestamp):
        """Normalize and validate observation time."""
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        if (
            not isinstance(timestamp, datetime)
            or timestamp.utcoffset() is None
        ):
            raise ValueError(
                "Timestamp must be timezone-aware"
            )

        timestamp = timestamp.astimezone(timezone.utc)

        if (
            self.last_timestamp is not None
            and timestamp < self.last_timestamp
        ):
            raise ValueError("Out-of-order timestamp")

        return timestamp

    def add_event(
        self,
        event_type,
        file_path,
        timestamp=None,
        destination_path=None,
    ):
        """Add a filesystem event to the detection window."""

        timestamp = self._normalize_timestamp(timestamp)

        extension_changed = False

        if (
            event_type == "moved"
            and destination_path is not None
        ):
            source_extension = Path(
                file_path
            ).suffix.lower()

            destination_extension = Path(
                destination_path
            ).suffix.lower()

            extension_changed = (
                source_extension != destination_extension
            )

        self.events.append({
            "event_type": event_type,
            "file_path": str(file_path),
            "destination_path": (
                str(destination_path)
                if destination_path is not None
                else None
            ),
            "extension_changed": extension_changed,
            "timestamp": timestamp,
        })

        self._cleanup(timestamp)

    def _cleanup(self, now):
        """Remove events older than the configured window."""

        now = self._normalize_timestamp(now)

        cutoff = now - timedelta(
            seconds=self.window_seconds
        )

        self.events = deque(
            event
            for event in self.events
            if cutoff < event["timestamp"] <= now
        )

        self.last_timestamp = now

    def analyze(self, now=None):
        """Evaluate suspicious filesystem behavior."""

        now = self._normalize_timestamp(now)

        self._cleanup(now)

        modifications = sum(
            1
            for event in self.events
            if event["event_type"] == "modified"
        )

        renames = sum(
            1
            for event in self.events
            if event["event_type"] == "moved"
        )

        extension_changes = sum(
            1
            for event in self.events
            if event["extension_changed"]
        )

        return {
            "window_seconds": self.window_seconds,
            "total_events": len(self.events),
            "modifications": modifications,
            "renames": renames,
            "extension_changes": extension_changes,

            "rapid_modifications": (
                modifications >=
                self.rapid_modifications_threshold
            ),

            "mass_renames": (
                renames >=
                self.mass_renames_threshold
            ),

            "mass_extension_changes": (
                extension_changes >=
                self.extension_changes_threshold
            ),
        }
