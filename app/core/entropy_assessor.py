"""Periodic aggregate entropy assessment in simulation mode."""

import json
from datetime import datetime, timezone
from time import monotonic

from app.core.logging_config import log_event


class EntropyAssessor:
    """Evaluate rolling entropy without modifying detection state."""

    def __init__(self, analyzer, interval=5, *, dispatcher=None):
        if type(interval) is not int or not 1 <= interval <= 3600:
            raise ValueError("Invalid entropy assessment interval")

        if not callable(getattr(analyzer, "entropy_assessment", None)):
            raise ValueError("Invalid entropy analyzer")

        if dispatcher is not None:
            if not callable(
                getattr(dispatcher, "dispatch_observation", None)
            ):
                raise ValueError("Invalid entropy dispatcher")

            if not callable(
                getattr(
                    analyzer,
                    "entropy_assessment_with_observation",
                    None,
                )
            ):
                raise ValueError("Invalid observation analyzer")

        self.dispatcher = dispatcher
        self.analyzer = analyzer
        self.interval = interval
        self._last_attempt = None

    def assess_if_due(self):
        """Log a bounded periodic assessment when due."""
        now = monotonic()

        if (
            self._last_attempt is not None
            and now - self._last_attempt < self.interval
        ):
            return None

        self._last_attempt = now

        try:
            if self.dispatcher is None:
                result = self.analyzer.entropy_assessment()
            else:
                assessed_at = datetime.now(timezone.utc)
                result, revision, observed_at = (
                    self.analyzer.entropy_assessment_with_observation(
                        assessed_at
                    )
                )

            if result["simulation_mode"] is not True:
                raise ValueError("Simulation mode required")

            message = json.dumps(
                result,
                sort_keys=True,
                allow_nan=False,
            )

            log_event(
                "system",
                f"SIMULATED ENTROPY ASSESSMENT: {message}",
            )

            if self.dispatcher is not None:
                alert = self.dispatcher.dispatch_observation(
                    result,
                    revision,
                    observed_at,
                    assessed_at,
                )

                if alert is not None:
                    log_event(
                        "alerts",
                        "SIMULATED AGGREGATE ENTROPY ALERT",
                    )

            return result

        except Exception as error:
            log_event(
                "errors",
                f"Entropy assessment failed: {error}",
            )

            return None
