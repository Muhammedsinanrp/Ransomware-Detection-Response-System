"""Transaction-aware simulation detection receipts."""

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.models import DetectionReceipt, ThreatScore


def _validate_fingerprint(value):
    if (
        type(value) is not str
        or len(value) != 64
        or any(char not in "0123456789abcdef" for char in value)
    ):
        raise ValueError("Invalid receipt fingerprint")


def stage_detection_receipt(
    session: Session,
    incoming_fingerprint: str,
    effective_fingerprint: str,
    *,
    incident_id: int | None = None,
) -> DetectionReceipt:
    """Stage a receipt inside the caller's SQLite write transaction.

    The caller must hold BEGIN IMMEDIATE and must commit or roll back
    the complete detection transaction.

    A matching effective score must exist in the current transaction.
    This helper neither commits nor authorizes response actions.
    """
    if not session.in_transaction():
        raise RuntimeError("Existing transaction required")

    _validate_fingerprint(incoming_fingerprint)
    _validate_fingerprint(effective_fingerprint)

    if incident_id is not None and (
        type(incident_id) is not int
        or not 1 <= incident_id <= 2**63 - 1
    ):
        raise ValueError("Invalid receipt incident identifier")

    merged = incoming_fingerprint != effective_fingerprint

    if merged and incident_id is None:
        raise ValueError("Merged receipt requires an incident")

    existing = session.get(
        DetectionReceipt, incoming_fingerprint
    )

    if existing is not None:
        if (
            existing.effective_fingerprint
            != effective_fingerprint
            or existing.incident_id != incident_id
            or existing.simulation_mode is not True
            or existing.outcome
            != ("merged" if merged else "persisted")
        ):
            raise RuntimeError("Conflicting detection receipt")

        return existing

    score = session.scalars(
        select(ThreatScore).where(
            ThreatScore.fingerprint == effective_fingerprint,
            ThreatScore.simulation_mode.is_(True),
        )
    ).one_or_none()

    if score is None:
        raise RuntimeError("Effective detection not persisted")

    if score.incident_id != incident_id:
        raise RuntimeError("Receipt incident mismatch")

    receipt = DetectionReceipt(
        incoming_fingerprint=incoming_fingerprint,
        effective_fingerprint=effective_fingerprint,
        outcome="merged" if merged else "persisted",
        incident_id=incident_id,
        committed_at=datetime.now(timezone.utc),
        simulation_mode=True,
    )

    session.add(receipt)
    session.flush()

    return receipt
