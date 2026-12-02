"""Process telemetry collection and persistence."""

from sqlalchemy import delete, select

from app.core.process_monitor import list_processes
from app.database.connection import (
    create_session_factory,
    initialize_database,
)
from app.database.models import ProcessRecord, utc_now


def persist_process_snapshot(
    session_factory, processes, *, max_records=None
):
    """Persist an already-collected process snapshot atomically."""
    if max_records is not None and (
        type(max_records) is not int
        or not 1 <= max_records <= 2**63 - 1
    ):
        raise ValueError("Invalid process retention limit")

    processes = list(processes)

    if max_records is not None and len(processes) > max_records:
        raise ValueError("Snapshot exceeds process retention limit")

    timestamp = utc_now()

    with session_factory() as session:
        try:
            for process in processes:
                record = ProcessRecord(
                    timestamp=timestamp,
                    pid=process["pid"],
                    name=process["name"],
                    executable=process["executable"],
                    cpu_percent=process["cpu_percent"],
                    memory_percent=process["memory_percent"],
                    parent_pid=process.get("parent_pid"),
                    create_time=process.get("create_time"),
                    write_bytes=process.get("write_bytes"),
                )

                session.add(record)

            if max_records is not None:
                session.flush()

                cutoff = session.scalar(
                    select(ProcessRecord.id)
                    .order_by(ProcessRecord.id.desc())
                    .offset(max_records - 1)
                    .limit(1)
                )

                if cutoff is not None:
                    session.execute(
                        delete(ProcessRecord)
                        .where(ProcessRecord.id < cutoff)
                    )

            session.commit()

        except BaseException:
            session.rollback()
            raise

    return len(processes)


def save_process_snapshot(database_path=None):
    """Collect and store a snapshot of running processes."""
    engine = initialize_database(database_path)

    try:
        session_factory = create_session_factory(engine)
        processes = list_processes()

        return persist_process_snapshot(
            session_factory,
            processes,
        )

    finally:
        engine.dispose()
