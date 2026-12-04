"""Failure-isolated filesystem observation capture."""

from app.core.event_provenance import EventObservation
from app.core.logging_config import log_event


class SafeObservation:
    """Capture optional provenance without authorizing response."""

    def __init__(self, capture):
        if not callable(getattr(capture, "capture", None)):
            raise ValueError("Invalid observation capture provider")

        self.capture = capture

    def observe(
        self,
        event_type,
        source_path,
        *,
        destination_path=None,
    ):
        if (
            type(event_type) is not str
            or event_type not in EventObservation.ALLOWED_EVENT_TYPES
        ):
            return None

        try:
            observation = self.capture.capture(
                event_type,
                source_path,
                destination_path=destination_path,
            )

            if (
                type(observation) is not EventObservation
                or observation.simulation_mode is not True
                or observation.event_type != event_type
            ):
                raise ValueError("Invalid observation result")

            return observation

        except Exception:
            try:
                log_event(
                    "errors",
                    "SIMULATED OBSERVATION REJECTED: "
                    "evidence authorization unavailable for event",
                )
            except Exception:
                # Logging failure must not authorize evidence
                # or interrupt normal detection.
                pass

            return None
