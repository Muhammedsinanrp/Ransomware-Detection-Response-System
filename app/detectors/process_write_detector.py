"""Simulation-only sustained process disk-write detection."""

from app.detectors.process_write_tracker import ProcessWriteTracker


class ProcessWriteDetector:
    """Detect sustained high disk-write rates without modifying processes."""

    def __init__(
        self,
        threshold=10 * 1024 * 1024,
        consecutive_samples=2,
        max_processes=10000,
        max_sample_gap=60,
    ):
        if (
            type(threshold) is not int
            or not 1 <= threshold <= 2**63 - 1
        ):
            raise ValueError("Invalid disk-write threshold")

        if (
            type(consecutive_samples) is not int
            or not 1 <= consecutive_samples <= 100
        ):
            raise ValueError("Invalid consecutive sample requirement")

        self.threshold = threshold
        self.consecutive_samples = consecutive_samples

        self.tracker = ProcessWriteTracker(
            max_processes=max_processes,
            max_sample_gap=max_sample_gap,
        )

        self.streaks = {}
        self.active_alerts = set()

    def scan_new_alerts(self, processes, *, timestamp=None):
        """Return newly detected sustained disk-write anomalies."""

        measurements = self.tracker.observe(
            processes,
            timestamp=timestamp,
        )

        current_streaks = {}
        current_alerts = set()
        alerts = []

        for measurement in measurements:
            identity = (
                measurement["pid"],
                measurement["create_time"],
            )

            rate = measurement["write_bytes_per_second"]

            if rate < self.threshold:
                continue

            streak = min(
                self.consecutive_samples,
                self.streaks.get(identity, 0) + 1,
            )

            current_streaks[identity] = streak

            if streak < self.consecutive_samples:
                continue

            current_alerts.add(identity)

            if identity in self.active_alerts:
                continue

            alerts.append({
                **measurement,
                "type": "disk_write_spike",
                "threshold_bytes_per_second": self.threshold,
                "consecutive_samples": streak,
                "detected": True,
                "simulation_mode": True,
            })

        self.streaks = current_streaks
        self.active_alerts = current_alerts

        return alerts
