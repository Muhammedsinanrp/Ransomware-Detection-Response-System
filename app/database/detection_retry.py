"""Bounded reconciliation of uncertain detection persistence."""

from copy import deepcopy
from threading import Lock

from app.database.detection_identity import detection_fingerprint


class DetectionRetryGuard:
    """Retain one unresolved detection without repeating its write."""

    def __init__(self):
        self._pending = None
        self._lock = Lock()

    def remember(self, data):
        """Freeze the validated identity before attempting persistence."""
        snapshot = deepcopy(data)
        fingerprint = detection_fingerprint(snapshot)

        with self._lock:
            if self._pending is not None:
                if self._pending[0] != fingerprint:
                    raise RuntimeError(
                        "Unresolved detection persistence"
                    )

                return fingerprint

            self._pending = (fingerprint, snapshot)
            return fingerprint

    def pending_fingerprint(self):
        """Return the unresolved identity, if present."""
        with self._lock:
            if self._pending is None:
                return None

            return self._pending[0]

    def reconcile(self, confirm):
        """Clear pending state only after positive confirmation.

        A missing record does not prove that an earlier write failed.
        The record might have been removed by retention.
        """
        if not callable(confirm):
            raise ValueError("Invalid confirmation callback")

        with self._lock:
            if self._pending is None:
                return None

            _, data = self._pending

            if confirm(deepcopy(data)) is not True:
                return False

            self._pending = None
            return True
