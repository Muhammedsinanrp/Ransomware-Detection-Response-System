"""Read-only confirmation of retained detection telemetry."""

from sqlalchemy import select

from app.database.detection_identity import detection_fingerprint
from app.database.models import DetectionReceipt, ThreatScore


def confirm_detection(session_factory, data):
    """Check whether an exact validated detection is retained.

    Use a fresh session after the original transaction has ended.
    Database errors propagate instead of being treated as absence.
    This is telemetry confirmation, not response authorization.
    """
    fingerprint = detection_fingerprint(data)

    with session_factory() as session:
        record_id = session.scalar(
            select(ThreatScore.id).where(
                ThreatScore.fingerprint == fingerprint,
                ThreatScore.simulation_mode.is_(True),
            )
        )

        return record_id is not None


def confirm_detection_receipt(session_factory, data):
    """Confirm an incoming detection through its durable receipt.

    Use a fresh session after the original write transaction ends.
    Direct and merged detections are identified by their incoming
    fingerprint, independently of retained threat score records.

    Database errors propagate. A missing receipt does not establish
    that a historical or uncertain write failed.

    This confirms simulation telemetry only, never authorization.
    """
    fingerprint = detection_fingerprint(data)

    with session_factory() as session:
        receipt = session.scalar(
            select(DetectionReceipt.incoming_fingerprint).where(
                DetectionReceipt.incoming_fingerprint
                == fingerprint,
                DetectionReceipt.simulation_mode.is_(True),
            )
        )

        return receipt is not None
