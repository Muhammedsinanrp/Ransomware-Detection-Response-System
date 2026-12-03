"""Bounded rolling entropy measurements for simulation telemetry."""

import math
from collections import OrderedDict
from datetime import datetime, timedelta, timezone
from threading import Lock


class EntropyWindow:
    """Track the latest successful entropy measurement per file."""

    def __init__(
        self,
        window_seconds: int = 60,
        max_files: int = 10000,
    ):
        if (
            type(window_seconds) is not int
            or not 1 <= window_seconds <= 86400
        ):
            raise ValueError("Invalid entropy window")

        if (
            type(max_files) is not int
            or not 1 <= max_files <= 1000000
        ):
            raise ValueError("Invalid entropy capacity")

        self.window_seconds = window_seconds
        self.max_files = max_files
        self.measurements = OrderedDict()
        self.last_timestamp = None
        self._observation_revision = 0
        self._lock = Lock()

    def _timestamp(self, timestamp=None):
        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        if (
            not isinstance(timestamp, datetime)
            or timestamp.utcoffset() is None
        ):
            raise ValueError("Timestamp must be timezone-aware")

        timestamp = timestamp.astimezone(timezone.utc)

        if (
            self.last_timestamp is not None
            and timestamp < self.last_timestamp
        ):
            raise ValueError("Out-of-order timestamp")

        return timestamp

    def _advance(self, now):
        cutoff = now - timedelta(
            seconds=self.window_seconds
        )

        while self.measurements:
            oldest = next(iter(self.measurements.values()))

            if oldest[0] > cutoff:
                break

            self.measurements.popitem(last=False)

        self.last_timestamp = now

    def observe(
        self,
        file_path: str,
        entropy: float,
        timestamp=None,
    ):
        """Record one validated measurement without reading files."""

        if (
            not isinstance(file_path, str)
            or not file_path.strip()
            or "\x00" in file_path
            or len(file_path.encode("utf-8")) > 4096
        ):
            raise ValueError("Invalid measurement path")

        if (
            type(entropy) not in (int, float)
            or not 0 <= entropy <= 8
            or not math.isfinite(entropy)
        ):
            raise ValueError("Invalid entropy measurement")

        with self._lock:
            now = self._timestamp(timestamp)
            self._advance(now)

            self.measurements[file_path] = (
                now,
                float(entropy),
            )

            self.measurements.move_to_end(file_path)

            while len(self.measurements) > self.max_files:
                self.measurements.popitem(last=False)

            self._observation_revision += 1

    def snapshot(self, timestamp=None):
        """Return aggregate statistics using the existing contract."""
        result, _ = self.snapshot_with_revision(timestamp)
        return result

    def snapshot_with_revision(self, timestamp=None):
        """Return statistics and revision using the existing contract."""
        result, revision, _ = self.snapshot_with_observation(timestamp)
        return result, revision

    def snapshot_with_observation(self, timestamp=None):
        """Return statistics, revision and latest observation atomically."""

        with self._lock:
            now = self._timestamp(timestamp)

            cutoff = now - timedelta(
                seconds=self.window_seconds
            )

            values = [
                record[1]
                for record in self.measurements.values()
                if cutoff < record[0] <= now
            ]

            revision = self._observation_revision
            observed_at = self.last_timestamp

        count = len(values)

        result = {
            "window_seconds": self.window_seconds,
            "sample_count": count,
            "average_entropy": (
                round(math.fsum(values) / count, 4)
                if count else None
            ),
            "maximum_entropy": max(values) if count else None,
            "minimum_entropy": min(values) if count else None,
            "simulation_mode": True,
        }

        return result, revision, observed_at
