"""Simulation-only aggregate entropy dispatch."""

from datetime import datetime

from app.database.detection_confirmation import (
    confirm_detection,
    confirm_detection_receipt,
)
from app.database.detection_retry import DetectionRetryGuard
from app.database.detection_identity import detection_fingerprint
from app.database.detection_pending_repository import (
    DetectionPendingRepository,
)
from app.detectors.observation_freshness import (
    normalize_timestamp,
    validate_observation_freshness,
)
from app.detectors.aggregate_entropy_controller import (
    AggregateEntropyController,
)


class AggregateEntropyDispatcher:
    """Coordinate revision, correlation and telemetry persistence."""

    def __init__(
        self,
        config,
        correlator,
        incident_manager,
        session_factory,
        dispatch_lock,
        *,
        persistent_recovery=False,
        atomic_persistence=False,
    ):
        self.controller = AggregateEntropyController(config)
        self.window_seconds = config.monitoring.window_seconds
        self.correlator = correlator
        self.incident_manager = incident_manager
        self.session_factory = session_factory
        self.dispatch_lock = dispatch_lock
        self.retry_guard = DetectionRetryGuard()

        if type(persistent_recovery) is not bool:
            raise ValueError("Invalid persistent recovery setting")

        if type(atomic_persistence) is not bool:
            raise ValueError("Invalid atomic persistence setting")

        if atomic_persistence and persistent_recovery:
            raise ValueError("Conflicting persistence modes")

        self.atomic_persistence = atomic_persistence

        self.pending_repository = (
            DetectionPendingRepository(session_factory)
            if persistent_recovery or atomic_persistence
            else None
        )

    def recover_pending(self):
        """Reconcile durable pending state without repeating a write."""

        with self.dispatch_lock:
            if self.pending_repository is None:
                return None

            fingerprint = (
                self.pending_repository.pending_fingerprint()
            )

            if fingerprint is None:
                return None

            return self.pending_repository.reconcile(fingerprint)

    def _reconcile_durable(self, fingerprint, data):
        """Confirm reconciliation despite concurrent journal removal.

        A missing pending entry alone is not confirmation.
        Require a positively confirmed exact detection receipt.
        Never remove another detection's pending identity.
        """
        repository = self.pending_repository

        if detection_fingerprint(data) != fingerprint:
            raise ValueError("Detection fingerprint mismatch")

        if repository.reconcile(fingerprint) is True:
            return True

        if repository.pending_fingerprint() is not None:
            return False

        return self._confirm(data) is True

    def _persist_durable(self, result, data):
        """Protect detection writes with a durable pending identity."""

        repository = self.pending_repository
        fingerprint = detection_fingerprint(data)
        pending = repository.pending_fingerprint()

        if pending is not None:
            if pending != fingerprint:
                raise RuntimeError(
                    "Unresolved detection persistence"
                )

            if self._reconcile_durable(fingerprint, data) is True:
                return True

            raise RuntimeError(
                "Unresolved detection persistence"
            )

        if self._confirm(data) is True:
            return True

        if repository.remember(fingerprint) is not True:
            if self._reconcile_durable(fingerprint, data) is True:
                return True

            raise RuntimeError(
                "Unresolved detection persistence"
            )

        try:
            self.incident_manager.process(result)
        except Exception:
            if self._reconcile_durable(fingerprint, data) is True:
                return True
            raise

        return self._reconcile_durable(fingerprint, data) is True

    def dispatch(self, assessment, revision, timestamp):
        """Dispatch an explicitly timestamped aggregate assessment."""

        if (
            not isinstance(timestamp, datetime)
            or timestamp.utcoffset() is None
        ):
            raise ValueError("Timezone-aware timestamp required")

        with self.dispatch_lock:
            return self.controller.dispatch_alert(
                assessment,
                revision,
                lambda alert: self._correlate(alert, timestamp),
            )

    def dispatch_observation(
        self, assessment, revision, observed_at, assessed_at
    ):
        """Dispatch fresh observations using their original timestamp."""

        assessed_at = normalize_timestamp(assessed_at)

        if type(revision) is not int or revision < 0:
            raise ValueError("Invalid observation revision")

        if not isinstance(assessment, dict):
            raise TypeError("Invalid entropy assessment")

        if assessment.get("simulation_mode") is not True:
            raise ValueError("Simulation mode required")

        detected = assessment.get("detected")

        if type(detected) is not bool:
            raise ValueError("Invalid detection status")

        if revision == 0:
            if observed_at is not None or detected:
                raise ValueError("Invalid initial observation")

            return None

        observed_at = normalize_timestamp(observed_at)

        if observed_at > assessed_at:
            raise ValueError("Observation timestamp is in the future")

        if not detected:
            return self.dispatch(
                assessment, revision, assessed_at
            )

        observed_at = validate_observation_freshness(
            observed_at,
            assessed_at,
            self.window_seconds,
        )

        with self.dispatch_lock:
            return self.controller.dispatch_alert(
                assessment,
                revision,
                lambda alert: self._correlate_observation(
                    alert, observed_at, assessed_at
                ),
            )

    def _correlate_observation(
        self, alert, observed_at, assessed_at
    ):
        self.correlator.ingest_observation_transactionally(
            alert,
            self._persist_protected,
            observed_at,
            assessed_at,
        )

        return True

    def _confirm(self, data):
        """Confirm protected persistence by durable receipt."""
        return confirm_detection_receipt(
            self.session_factory, data
        )

    def _persist_atomic(self, result, data):
        """Accept completed atomic simulation transactions."""
        if self.pending_repository.pending_fingerprint() is not None:
            raise RuntimeError(
                "Unresolved historical detection persistence"
            )

        if self.retry_guard.pending_fingerprint() is not None:
            self.retry_guard.remember(data)

            if self.retry_guard.reconcile(self._confirm) is True:
                return True

            raise RuntimeError(
                "Unresolved detection persistence"
            )

        try:
            self.incident_manager.process_atomic(result)
        except Exception:
            self.retry_guard.remember(data)

            if self.retry_guard.reconcile(self._confirm) is True:
                return True

            raise

        return True

    def _persist_protected(self, result):
        data = self.incident_manager._validate(result)

        if self.atomic_persistence:
            return self._persist_atomic(result, data)

        if self.pending_repository is not None:
            return self._persist_durable(result, data)

        if self.retry_guard.pending_fingerprint() is not None:
            self.retry_guard.remember(data)

            if self.retry_guard.reconcile(self._confirm) is True:
                return True

            raise RuntimeError(
                "Unresolved detection persistence"
            )

        if self._confirm(data) is True:
            return True

        self.retry_guard.remember(data)

        try:
            self.incident_manager.process(result)
        except Exception:
            if self.retry_guard.reconcile(self._confirm) is True:
                return True
            raise

        return self.retry_guard.reconcile(self._confirm) is True

    def _correlate(self, alert, timestamp):
        self.correlator.ingest_transactionally(
            alert,
            self._persist,
            timestamp,
        )

        return True

    def _persist(self, result):
        if self.pending_repository is not None:
            raise RuntimeError(
                "Legacy dispatch disabled during persistent recovery"
            )

        if self.retry_guard.pending_fingerprint() is not None:
            raise RuntimeError(
                "Unresolved detection persistence"
            )

        data = self.incident_manager._validate(result)

        if confirm_detection(self.session_factory, data):
            return True

        try:
            self.incident_manager.process(result)
        except Exception:
            if confirm_detection(self.session_factory, data):
                return True
            raise

        return confirm_detection(self.session_factory, data)
