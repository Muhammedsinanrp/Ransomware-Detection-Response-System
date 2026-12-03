
from datetime import datetime, timezone

from app.detectors.behavior import BehaviorDetector
from app.detectors.entropy_detector import EntropyDetector
from app.detectors.entropy_window import EntropyWindow


class EventAnalyzer:
    """Analyze filesystem activity for ransomware-like behavior."""

    def __init__(
        self,
        config,
        entropy_detector=None,
        *,
        behavior_detector=None,
    ):
        self.detector = (
            behavior_detector
            if behavior_detector is not None
            else BehaviorDetector(
                window_seconds=config.monitoring.window_seconds,
                rapid_modifications_threshold=(
                    config.thresholds.rapid_modifications
                ),
                mass_renames_threshold=(
                    config.thresholds.mass_renames
                ),
                extension_changes_threshold=(
                    config.thresholds.extension_changes
                ),
            )
        )

        self.entropy_detector = entropy_detector
        self.active_alerts = set()
        self.entropy_alerts = {}

        self.entropy_window = EntropyWindow(
            window_seconds=config.monitoring.window_seconds,
            max_files=config.monitoring.entropy_max_files,
        )

        self.entropy_min_files = (
            config.monitoring.entropy_min_files
        )

        self.average_entropy_threshold = (
            config.thresholds.average_entropy
        )

    def entropy_snapshot(self, timestamp=None):
        """Return current rolling entropy telemetry."""
        return self.entropy_window.snapshot(timestamp)

    def entropy_assessment(self, timestamp=None):
        """Evaluate aggregate entropy without changing threat scores."""

        result = self.entropy_snapshot(timestamp)
        return self._build_entropy_assessment(result)

    def entropy_assessment_with_revision(self, timestamp=None):
        """Return an assessment and its atomic observation revision."""
        result, revision = self.entropy_window.snapshot_with_revision(
            timestamp
        )
        return self._build_entropy_assessment(result), revision

    def entropy_assessment_with_observation(self, timestamp=None):
        """Return assessment and atomic observation metadata."""
        result, revision, observed_at = (
            self.entropy_window.snapshot_with_observation(timestamp)
        )

        return (
            self._build_entropy_assessment(result),
            revision,
            observed_at,
        )

    def _build_entropy_assessment(self, result):
        """Apply the shared aggregate entropy assessment policy."""

        sufficient_samples = (
            result["sample_count"] >= self.entropy_min_files
        )

        average = result["average_entropy"]

        detected = (
            sufficient_samples
            and average is not None
            and average >= self.average_entropy_threshold
        )

        return {
            **result,
            "threshold": self.average_entropy_threshold,
            "minimum_files": self.entropy_min_files,
            "maximum_files": self.entropy_window.max_files,
            "sufficient_samples": sufficient_samples,
            "detected": detected,
        }

    def process_event(
        self,
        event_type,
        file_path,
        timestamp=None,
        destination_path=None,
        *,
        entropy_callback=None,
    ):
        """Analyze one filesystem event and return new alerts."""

        if timestamp is None:
            timestamp = datetime.now(timezone.utc)

        if timestamp.tzinfo is None:
            raise ValueError(
                "Timestamp must be timezone-aware"
            )

        previous = self.detector.analyze(now=timestamp)

        for alert_type in (
            "rapid_modifications",
            "mass_renames",
            "mass_extension_changes",
        ):
            if not previous[alert_type]:
                self.active_alerts.discard(alert_type)

        accepted = self.detector.add_event(
            event_type,
            file_path,
            timestamp=timestamp,
            destination_path=destination_path,
        )

        result = self.detector.analyze(now=timestamp)
        alerts = []

        conditions = {
            "rapid_modifications": (
                result["rapid_modifications"]
            ),
            "mass_renames": (
                result["mass_renames"]
            ),
            "mass_extension_changes": (
                result["mass_extension_changes"]
            ),
        }

        for alert_type, detected in conditions.items():
            if (
                accepted is not False
                and detected
                and alert_type not in self.active_alerts
            ):
                alerts.append({
                    "type": alert_type,
                    "file_path": str(file_path),
                    "destination_path": (
                        str(destination_path)
                        if destination_path is not None
                        else None
                    ),
                    "total_events": result["total_events"],
                    "modifications": result["modifications"],
                    "renames": result["renames"],
                    "extension_changes": (
                        result["extension_changes"]
                    ),
                    "simulation_mode": True,
                })

                self.active_alerts.add(alert_type)

            elif not detected:
                self.active_alerts.discard(alert_type)

        # Remove expired entropy alert records.
        self.entropy_alerts = {
            path: last_seen
            for path, last_seen in self.entropy_alerts.items()
            if 0 <= (timestamp - last_seen).total_seconds()
            < self.detector.window_seconds
        }

        # Perform read-only entropy analysis.
        entropy_result = None

        if (
            self.entropy_detector is not None
            and event_type in ("created", "modified")
        ):
            entropy_result = self.entropy_detector.analyze(
                file_path
            )

            if entropy_result is not None:
                path = entropy_result["file_path"]

                self.entropy_window.observe(
                    path,
                    entropy_result["entropy"],
                    timestamp,
                )

                if entropy_result["detected"]:
                    if path not in self.entropy_alerts:
                        alerts.append(entropy_result)
                        self.entropy_alerts[path] = timestamp

                        while (
                            len(self.entropy_alerts)
                            > self.entropy_window.max_files
                        ):
                            oldest = next(iter(self.entropy_alerts))
                            del self.entropy_alerts[oldest]
                else:
                    self.entropy_alerts.pop(path, None)

        if entropy_callback is not None:
            entropy_callback(
                entropy_result["entropy"]
                if entropy_result is not None
                else None
            )

        return alerts
