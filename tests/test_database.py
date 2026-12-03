
import pytest

from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from app.database.connection import initialize_database
from app.database.models import (
    Alert,
    FileEvent,
    Incident,
    ProcessRecord,
)


@pytest.fixture
def db_engine(tmp_path):
    """Create an isolated SQLite test database."""
    database_path = tmp_path / "test.db"
    engine = initialize_database(database_path)

    yield engine

    engine.dispose()


def test_database_tables(db_engine):
    tables = set(inspect(db_engine).get_table_names())

    assert tables == {
        "file_events",
        "process_records",
        "incidents",
        "alerts",
        "response_authorizations",
        "threat_scores",
        "detection_receipts",
        "detection_pending",
    }


def test_file_event_insert(db_engine):
    with Session(db_engine) as session:
        event = FileEvent(
            event_type="created",
            file_path="data/sandbox/test.txt",
            entropy=0.0,
        )

        session.add(event)
        session.commit()

        saved = session.scalars(select(FileEvent)).one()

        assert saved.id is not None
        assert saved.event_type == "created"
        assert saved.entropy == 0.0


def test_process_record_insert(db_engine):
    with Session(db_engine) as session:
        process = ProcessRecord(
            pid=1234,
            name="test_process",
            executable="/usr/bin/test",
            cpu_percent=12.5,
            memory_percent=2.0,
        )

        session.add(process)
        session.commit()

        saved = session.scalars(select(ProcessRecord)).one()

        assert saved.pid == 1234
        assert saved.name == "test_process"


def test_incident_insert(db_engine):
    with Session(db_engine) as session:
        incident = Incident(
            severity="warning",
            threat_score=45,
            description="Simulated suspicious activity",
        )

        session.add(incident)
        session.commit()

        saved = session.scalars(select(Incident)).one()

        assert saved.severity == "warning"
        assert saved.threat_score == 45
        assert saved.simulation_mode is True
        assert saved.status == "open"


def test_alert_insert(db_engine):
    with Session(db_engine) as session:
        incident = Incident(
            severity="critical",
            threat_score=80,
            description="Simulated detection",
        )

        session.add(incident)
        session.flush()

        alert = Alert(
            incident_id=incident.id,
            severity="critical",
            message="Test security alert",
        )

        session.add(alert)
        session.commit()

        saved = session.scalars(select(Alert)).one()

        assert saved.incident_id == incident.id
        assert saved.severity == "critical"
        assert saved.acknowledged is False
