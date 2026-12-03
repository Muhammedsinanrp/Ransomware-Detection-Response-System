"""Bounded retention of simulation detection receipts."""

from sqlalchemy import delete, select

from app.database.models import (
    DetectionPending,
    DetectionReceipt,
)


def prune_detection_receipts(
    session, max_records=100000, *, protected_fingerprint=None
):
    """Prune old receipts within the caller's write transaction.

    The caller must hold BEGIN IMMEDIATE.

    A pending recovery receipt is never eligible for deletion.
    Protected receipts may temporarily exceed the configured limit.

    This helper does not commit or authorize response actions.
    """

    if (
        type(max_records) is not int
        or not 1 <= max_records <= 1000000
    ):
        raise ValueError("Invalid receipt retention limit")

    if not session.in_transaction():
        raise RuntimeError("Existing transaction required")

    if protected_fingerprint is not None:
        if (
            type(protected_fingerprint) is not str
            or len(protected_fingerprint) != 64
            or any(
                character not in "0123456789abcdef"
                for character in protected_fingerprint
            )
        ):
            raise ValueError("Invalid protected fingerprint")

    session.flush()

    retained = (
        select(DetectionReceipt.incoming_fingerprint)
        .order_by(
            DetectionReceipt.committed_at.desc(),
            DetectionReceipt.incoming_fingerprint.desc(),
        )
        .limit(max_records)
    )

    protected = select(
        DetectionPending.fingerprint
    )

    statement = delete(DetectionReceipt).where(
        DetectionReceipt.simulation_mode.is_(True),
        DetectionReceipt.incoming_fingerprint.not_in(retained),
        DetectionReceipt.incoming_fingerprint.not_in(protected),
    )

    if protected_fingerprint is not None:
        statement = statement.where(
            DetectionReceipt.incoming_fingerprint
            != protected_fingerprint
        )

    result = session.execute(statement)

    return result.rowcount
