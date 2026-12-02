"""Transactional filesystem telemetry storage."""

from datetime import datetime, timezone
from math import isfinite
from pathlib import Path

from sqlalchemy import delete, select

from app.database.models import FileEvent, utc_now


EVENT_TYPES = frozenset({
    "created", "modified", "deleted", "moved",
})


def validate_path(value):
    """Validate a telemetry path without accessing the file."""
    if not isinstance(value, (str, Path)):
        raise ValueError("Invalid filesystem path")

    value = str(value)

    if not value or "\\x00" in value or len(value) > 4096:
        raise ValueError("Invalid filesystem path")

    value.encode("utf-8")
    return value


def persist_file_event(
    session_factory,
    event_type,
    file_path,
    *,
    destination_path=None,
    entropy=None,
    timestamp=None,
    max_records=100000,
):
    """Store one observed event without modifying source files."""
    if not isinstance(event_type, str) or event_type not in EVENT_TYPES:
        raise ValueError("Unsupported filesystem event type")

    file_path = validate_path(file_path)

    if event_type == "moved":
        destination_path = validate_path(destination_path)
    elif destination_path is not None:
        raise ValueError("Unexpected destination path")

    if entropy is not None:
        if event_type not in ("created", "modified"):
            raise ValueError("Unexpected entropy measurement")

        if (
            type(entropy) not in (int, float)
            or not 0 <= entropy <= 8
            or not isfinite(entropy)
        ):
            raise ValueError("Invalid entropy measurement")

        entropy = float(entropy)

    if timestamp is None:
        timestamp = utc_now()

    if (
        not isinstance(timestamp, datetime)
        or timestamp.utcoffset() is None
    ):
        raise ValueError("Timestamp must be timezone-aware")

    timestamp = timestamp.astimezone(timezone.utc)

    if (
        type(max_records) is not int
        or not 1 <= max_records <= 1000000
    ):
        raise ValueError("Invalid filesystem retention limit")

    extension = Path(destination_path or file_path).suffix

    if len(extension) > 255:
        raise ValueError("File extension exceeds storage limit")

    with session_factory() as session:
        try:
            record = FileEvent(
                timestamp=timestamp,
                event_type=event_type,
                file_path=file_path,
                destination_path=destination_path,
                entropy=entropy,
                process_id=None,
                file_extension=extension or None,
            )

            session.add(record)
            session.flush()
            event_id = record.id

            cutoff = session.scalar(
                select(FileEvent.id)
                .order_by(FileEvent.id.desc())
                .offset(max_records - 1)
                .limit(1)
            )

            if cutoff is not None:
                session.execute(
                    delete(FileEvent).where(
                        FileEvent.id < cutoff
                    )
                )

            session.commit()

        except BaseException:
            session.rollback()
            raise

    return event_id
