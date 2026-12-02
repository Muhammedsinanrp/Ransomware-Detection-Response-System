
from sqlalchemy.orm import Session

from app.core.process_monitor import list_processes
from app.database.connection import (
    create_session_factory,
    initialize_database,
)
from app.database.models import ProcessRecord


def save_process_snapshot(database_path=None):
    """Collect and store a snapshot of running processes."""

    engine = initialize_database(database_path)

    try:
        session_factory = create_session_factory(engine)
        processes = list_processes()

        with session_factory() as session:
            for process in processes:
                record = ProcessRecord(
                    pid=process["pid"],
                    name=process["name"],
                    executable=process["executable"],
                    cpu_percent=process["cpu_percent"],
                    memory_percent=process["memory_percent"],
                )

                session.add(record)

            session.commit()

        return len(processes)

    finally:
        engine.dispose()
