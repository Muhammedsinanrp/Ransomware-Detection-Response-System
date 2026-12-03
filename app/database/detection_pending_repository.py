"""Durable simulation detection recovery journal."""

from datetime import datetime, timezone

from sqlalchemy import text

from app.database.models import (
    DetectionPending,
    DetectionReceipt,
)


class PendingDetectionError(RuntimeError):
    """Persistent detection recovery state conflict."""


def _validate_fingerprint(fingerprint):
    if (
        type(fingerprint) is not str
        or len(fingerprint) != 64
        or any(
            character not in "0123456789abcdef"
            for character in fingerprint
        )
    ):
        raise ValueError("Invalid detection fingerprint")

    return fingerprint


class DetectionPendingRepository:
    """Manage a singleton durable pending detection identity."""

    def __init__(self, session_factory):
        if not callable(session_factory):
            raise TypeError("Invalid session factory")

        self.session_factory = session_factory

    @staticmethod
    def _identity(record):
        if record is None:
            return None

        if record.id != 1 or record.simulation_mode is not True:
            raise PendingDetectionError(
                "Invalid pending detection record"
            )

        return _validate_fingerprint(record.fingerprint)

    def pending_fingerprint(self):
        """Read the current durable pending identity."""

        with self.session_factory() as session:
            return self._identity(
                session.get(DetectionPending, 1)
            )

    def remember(self, fingerprint):
        """Persist an identity without replacing unresolved work."""

        fingerprint = _validate_fingerprint(fingerprint)

        with self.session_factory() as session:
            try:
                session.execute(text("BEGIN IMMEDIATE"))

                record = session.get(DetectionPending, 1)
                existing = self._identity(record)

                if existing is not None:
                    if existing != fingerprint:
                        raise PendingDetectionError(
                            "Unresolved pending detection"
                        )

                    session.commit()
                    return False

                session.add(
                    DetectionPending(
                        id=1,
                        fingerprint=fingerprint,
                        created_at=datetime.now(timezone.utc),
                        simulation_mode=True,
                    )
                )

                session.commit()
                return True

            except BaseException:
                session.rollback()
                raise

    def reconcile(self, fingerprint):
        """Clear pending state only with a matching committed receipt."""

        fingerprint = _validate_fingerprint(fingerprint)

        with self.session_factory() as session:
            try:
                session.execute(text("BEGIN IMMEDIATE"))

                record = session.get(DetectionPending, 1)
                existing = self._identity(record)

                if existing is None:
                    session.rollback()
                    return False

                if existing != fingerprint:
                    raise PendingDetectionError(
                        "Pending detection identity mismatch"
                    )

                receipt = session.get(
                    DetectionReceipt, fingerprint
                )

                if receipt is None:
                    session.rollback()
                    return False

                if receipt.simulation_mode is not True:
                    raise PendingDetectionError(
                        "Invalid detection receipt"
                    )

                effective = _validate_fingerprint(
                    receipt.effective_fingerprint
                )

                if receipt.outcome == "persisted":
                    valid = effective == fingerprint
                elif receipt.outcome == "merged":
                    valid = (
                        effective != fingerprint
                        and receipt.incident_id is not None
                    )
                else:
                    valid = False

                if not valid:
                    raise PendingDetectionError(
                        "Invalid detection receipt mapping"
                    )

                session.delete(record)
                session.commit()
                return True

            except BaseException:
                session.rollback()
                raise
