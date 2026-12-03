"""Operational health tracking for incomplete behavior windows."""

from datetime import datetime, timedelta, timezone


class BehaviorHealth:
    """Track rejected observations independently of threat scoring."""

    def __init__(self, window_seconds=60, notification_seconds=30):
        if (
            type(window_seconds) is not int
            or not 1 <= window_seconds <= 86400
        ):
            raise ValueError("Invalid health window")

        if (
            type(notification_seconds) is not int
            or not 1 <= notification_seconds <= 3600
        ):
            raise ValueError("Invalid notification interval")

        self.window_seconds = window_seconds
        self.notification_seconds = notification_seconds
        self.rejected_total = 0
        self.last_rejected_at = None
        self.last_notification_at = None
        self.last_timestamp = None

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

    def _degraded(self, now):
        return (
            self.last_rejected_at is not None
            and now - self.last_rejected_at
            < timedelta(seconds=self.window_seconds)
        )

    def reject(self, timestamp):
        """Record a rejected observation and indicate notification due."""
        now = self._timestamp(timestamp)
        already_degraded = self._degraded(now)

        self.rejected_total += 1
        self.last_rejected_at = now
        self.last_timestamp = now

        notify = (
            not already_degraded
            or self.last_notification_at is None
            or now - self.last_notification_at
            >= timedelta(seconds=self.notification_seconds)
        )

        if notify:
            self.last_notification_at = now

        return notify

    def snapshot(self, timestamp):
        """Report whether the current observation window is incomplete."""
        now = self._timestamp(timestamp)
        self.last_timestamp = now

        degraded = self._degraded(now)

        return {
            "status": "degraded" if degraded else "healthy",
            "window_complete": not degraded,
            "rejected_total": self.rejected_total,
            "last_rejected_at": (
                self.last_rejected_at.isoformat()
                if self.last_rejected_at is not None
                else None
            ),
            "simulation_mode": True,
        }
