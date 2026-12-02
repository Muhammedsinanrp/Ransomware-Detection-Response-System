
from datetime import datetime, timezone

from app.detectors.behavior import BehaviorDetector
from app.detectors.entropy_detector import EntropyDetector


class EventAnalyzer:
    """Analyze filesystem activity for ransomware-like behavior."""

    def __init__(self, config, entropy_detector=None):
        self.detector = BehaviorDetector(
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

        self.entropy_detector = entropy_detector
        self.active_alerts = set()
        self.entropy_alerts = {}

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

        self.detector.add_event(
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
            if detected and alert_type not in self.active_alerts:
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

                if entropy_result["detected"]:
                    if path not in self.entropy_alerts:
                        alerts.append(entropy_result)
                        self.entropy_alerts[path] = timestamp
                else:
                    self.entropy_alerts.pop(path, None)

        if entropy_callback is not None:
            entropy_callback(
                entropy_result["entropy"]
                if entropy_result is not None
                else None
            )

        return alerts
