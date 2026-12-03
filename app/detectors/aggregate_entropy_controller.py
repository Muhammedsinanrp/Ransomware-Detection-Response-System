"""Revision-aware aggregate entropy alert preparation."""

from threading import Lock

from app.detectors.aggregate_entropy_validation import (
    validate_aggregate_entropy,
)


class AggregateEntropyController:
    """Prepare simulation alerts from fresh entropy observations."""

    def __init__(self, config):
        self.config = config
        self._last_revision = 0
        self._lock = Lock()

    def prepare_alert(self, assessment, revision):
        """Consume a fresh assessment and return a validated alert."""
        return self._prepare(assessment, revision, None)

    def dispatch_alert(self, assessment, revision, dispatch):
        """Consume detected revisions only after confirmed dispatch."""
        if not callable(dispatch):
            raise ValueError("Invalid aggregate dispatch callback")

        return self._prepare(assessment, revision, dispatch)

    def _prepare(self, assessment, revision, dispatch):
        """Validate and serialize revision consumption."""

        if type(revision) is not int or revision < 0:
            raise ValueError("Invalid observation revision")

        if not isinstance(assessment, dict):
            raise TypeError("Invalid entropy assessment")

        if assessment.get("simulation_mode") is not True:
            raise ValueError("Simulation mode required")

        detected = assessment.get("detected")

        if type(detected) is not bool:
            raise ValueError("Invalid detection status")

        with self._lock:
            if revision < self._last_revision:
                raise ValueError("Out-of-order observation revision")

            if revision == self._last_revision:
                return None

            if not detected:
                self._last_revision = revision
                return None

            alert = {
                **assessment,
                "type": "average_high_entropy",
            }

            validate_aggregate_entropy(alert, self.config)

            if dispatch is not None:
                if dispatch(alert.copy()) is not True:
                    raise RuntimeError(
                        "Aggregate dispatch not confirmed"
                    )

            self._last_revision = revision

            return alert
