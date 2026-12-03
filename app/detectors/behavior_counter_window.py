"""Bounded exact counters for ordered filesystem observations."""

from collections import deque
from datetime import datetime, timedelta, timezone


class BehaviorCapacityError(RuntimeError):
    """The exact observation window has exhausted its capacity."""


class BehaviorCounterWindow:
    """Compress equal-time observations without losing event counts."""

    def __init__(self, window_seconds=60, max_records=10000):
        if (
            type(window_seconds) is not int
            or not 1 <= window_seconds <= 86400
        ):
            raise ValueError("Invalid behavior window")

        if (
            type(max_records) is not int
            or not 1 <= max_records <= 1000000
        ):
            raise ValueError("Invalid behavior capacity")

        self.window_seconds = window_seconds
        self.max_records = max_records
        self.records = deque()
        self.last_timestamp = None
        self.totals = [0, 0, 0, 0]

    def _timestamp(self, timestamp):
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

    def _expire(self, cutoff):
        while self.records and self.records[0][0] <= cutoff:
            _, counts = self.records.popleft()

            for index, count in enumerate(counts):
                self.totals[index] -= count

    def observe(self, event_type, extension_changed, timestamp):
        if event_type not in (
            "created", "modified", "deleted", "moved"
        ):
            raise ValueError("Invalid event type")

        if type(extension_changed) is not bool:
            raise ValueError("Invalid extension change flag")

        if extension_changed and event_type != "moved":
            raise ValueError("Extension change requires move")

        now = self._timestamp(timestamp)
        cutoff = now - timedelta(seconds=self.window_seconds)

        # Check capacity before changing any existing state.
        if (
            len(self.records) >= self.max_records
            and self.records[-1][0] != now
            and self.records[0][0] > cutoff
        ):
            raise BehaviorCapacityError(
                "Behavior counter capacity exhausted"
            )

        self._expire(cutoff)

        increments = (
            1,
            int(event_type == "modified"),
            int(event_type == "moved"),
            int(extension_changed),
        )

        if self.records and self.records[-1][0] == now:
            counts = self.records[-1][1]
        else:
            counts = [0, 0, 0, 0]
            self.records.append((now, counts))

        for index, count in enumerate(increments):
            counts[index] += count
            self.totals[index] += count

        self.last_timestamp = now

    def snapshot(self, timestamp):
        now = self._timestamp(timestamp)
        cutoff = now - timedelta(seconds=self.window_seconds)

        self._expire(cutoff)
        self.last_timestamp = now

        return dict(zip(
            (
                "total_events",
                "modifications",
                "renames",
                "extension_changes",
            ),
            self.totals,
        ))
