"""Bounded behavior detection with explicit overload health."""

from datetime import datetime, timezone
from pathlib import Path

from app.detectors.behavior_counter_window import (
    BehaviorCounterWindow,
    BehaviorCapacityError,
)
from app.detectors.behavior_health import BehaviorHealth


class BoundedBehaviorDetector:
    """Preserve exact accepted counters and expose incomplete windows."""

    def __init__(
        self,
        window_seconds=60,
        rapid_modifications_threshold=20,
        mass_renames_threshold=10,
        extension_changes_threshold=10,
        *,
        max_records=10000,
        notification_seconds=30,
        overload_callback=None,
    ):
        for threshold in (
            rapid_modifications_threshold,
            mass_renames_threshold,
            extension_changes_threshold,
        ):
            if type(threshold) is not int or threshold < 1:
                raise ValueError("Invalid behavior threshold")

        if (
            overload_callback is not None
            and not callable(overload_callback)
        ):
            raise ValueError("Invalid overload callback")

        self.window_seconds = window_seconds
        self.rapid_modifications_threshold = (
            rapid_modifications_threshold
        )
        self.mass_renames_threshold = mass_renames_threshold
        self.extension_changes_threshold = (
            extension_changes_threshold
        )

        self.counter = BehaviorCounterWindow(
            window_seconds=window_seconds,
            max_records=max_records,
        )

        self.health = BehaviorHealth(
            window_seconds=window_seconds,
            notification_seconds=notification_seconds,
        )

        self.overload_callback = overload_callback
        self.notification_failures = 0

    def _timestamp(self, timestamp):
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        return self.health._timestamp(timestamp)

    def add_event(
        self,
        event_type,
        file_path,
        timestamp=None,
        destination_path=None,
    ):
        now = self._timestamp(timestamp)

        extension_changed = (
            event_type == "moved"
            and destination_path is not None
            and Path(file_path).suffix.lower()
            != Path(destination_path).suffix.lower()
        )

        try:
            self.counter.observe(
                event_type,
                extension_changed,
                now,
            )

        except BehaviorCapacityError:
            notify = self.health.reject(now)

            if notify and self.overload_callback is not None:
                try:
                    self.overload_callback(
                        self.health.snapshot(now)
                    )
                except Exception:
                    self.notification_failures += 1

            return False

        self.health.snapshot(now)
        return True

    def analyze(self, now=None):
        now = self._timestamp(now)

        counts = self.counter.snapshot(now)
        self.health.snapshot(now)

        return {
            "window_seconds": self.window_seconds,
            **counts,
            "rapid_modifications": (
                counts["modifications"]
                >= self.rapid_modifications_threshold
            ),
            "mass_renames": (
                counts["renames"]
                >= self.mass_renames_threshold
            ),
            "mass_extension_changes": (
                counts["extension_changes"]
                >= self.extension_changes_threshold
            ),
        }

    def health_snapshot(self, now=None):
        """Return operational health separately from alert evidence."""
        return {
            **self.health.snapshot(self._timestamp(now)),
            "notification_failures": self.notification_failures,
        }
