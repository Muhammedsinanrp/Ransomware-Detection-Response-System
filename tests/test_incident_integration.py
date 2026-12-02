"""Simulation-only incident monitoring integration tests."""

import json
from pathlib import Path
from threading import Lock
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import select, text

from app.core.config import load_config
from app.core.file_monitor import RDRSFileHandler
from app.core.incident_manager import IncidentManager
from app.database.connection import initialize_database
from app.database.models import Incident, Alert, ThreatScore
from app.detectors.alert_correlator import AlertCorrelator


SANDBOX = Path("data/sandbox").resolve()
SAMPLE = str(SANDBOX / "integration_sample.txt")
DESTINATION = str(SANDBOX / "integration_sample.simulated")


@pytest.fixture
def config():
    settings = load_config()
    assert settings.app.simulation_mode is True
    return settings


@pytest.fixture
def engine(tmp_path):
    database = tmp_path / "incident_integration.db"
    db_engine = initialize_database(database)

    try:
        yield db_engine
    finally:
        db_engine.dispose()


@pytest.fixture
def manager(config, engine):
    return IncidentManager(config, engine)


@pytest.fixture
def correlator(config):
    return AlertCorrelator(config)


@pytest.fixture
def analyzer():
    return MagicMock()


@pytest.fixture
def dispatch_lock():
    return Lock()


@pytest.fixture
def handler(
    analyzer,
    correlator,
    manager,
    dispatch_lock,
):
    return RDRSFileHandler(
        analyzer=analyzer,
        correlator=correlator,
        incident_manager=manager,
        dispatch_lock=dispatch_lock,
    )


def filesystem_alert(kind="rapid_modifications"):
    if kind == "rapid_modifications":
        return {
            "type": kind,
            "file_path": SAMPLE,
            "destination_path": None,
            "total_events": 20,
            "modifications": 20,
            "renames": 0,
            "extension_changes": 0,
            "simulation_mode": True,
        }

    if kind == "mass_renames":
        return {
            "type": kind,
            "file_path": SAMPLE,
            "destination_path": DESTINATION,
            "total_events": 10,
            "modifications": 0,
            "renames": 10,
            "extension_changes": 0,
            "simulation_mode": True,
        }

    if kind == "high_entropy":
        return {
            "type": kind,
            "file_path": SAMPLE,
            "entropy": 7.99,
            "threshold": 7.5,
            "detected": True,
            "simulation_mode": True,
        }

    raise ValueError(f"Unsupported test alert: {kind}")


def read_incidents(manager):
    with manager.session_factory() as session:
        return session.scalars(
            select(Incident).order_by(Incident.id)
        ).all()


def read_alerts(manager):
    with manager.session_factory() as session:
        return session.scalars(
            select(Alert).order_by(Alert.id)
        ).all()


def emit(handler, analyzer, *alerts):
    analyzer.process_event.return_value = list(alerts)

    with patch("app.core.file_monitor.log_event"):
        handler.analyze_event("modified", SAMPLE)


def test_filesystem_manager_requires_correlator(manager):
    with pytest.raises(ValueError):
        RDRSFileHandler(incident_manager=manager)


def test_filesystem_warning_persistence(
    handler, analyzer, manager
):
    emit(handler, analyzer, filesystem_alert())

    incidents = read_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.severity == "warning"
    assert incident.threat_score == 40
    assert incident.scope == "filesystem"
    assert incident.simulation_mode is True
    assert incident.event_count == 1
    assert incident.status == "open"

    evidence = json.loads(incident.evidence_json)

    assert len(evidence) == 1
    assert evidence[0]["alert"]["type"] == (
        "rapid_modifications"
    )


@pytest.mark.parametrize(
    "kind",
    ["mass_renames", "high_entropy"],
)
def test_filesystem_low_severity_not_persisted(
    handler, analyzer, manager, kind
):
    emit(handler, analyzer, filesystem_alert(kind))

    assert read_incidents(manager) == []


def test_filesystem_warning_to_critical(
    handler, analyzer, manager
):
    emit(handler, analyzer, filesystem_alert())

    original_id = read_incidents(manager)[0].id

    emit(
        handler,
        analyzer,
        filesystem_alert("mass_renames"),
    )

    incidents = read_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].id == original_id
    assert incidents[0].severity == "critical"
    assert incidents[0].threat_score == 70


def test_filesystem_combined_evidence(
    handler, analyzer, manager
):
    emit(
        handler,
        analyzer,
        filesystem_alert(),
        filesystem_alert("mass_renames"),
        filesystem_alert("high_entropy"),
    )

    incidents = read_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.threat_score == 95
    assert incident.severity == "critical"

    evidence = json.loads(incident.evidence_json)

    assert {
        item["alert"]["type"] for item in evidence
    } == {
        "rapid_modifications",
        "mass_renames",
        "high_entropy",
    }


def test_filesystem_no_evidence_no_incident(
    handler, analyzer, manager
):
    emit(handler, analyzer)

    assert read_incidents(manager) == []


def test_filesystem_rejects_non_simulation(
    handler, analyzer, manager
):
    alert = filesystem_alert()
    alert["simulation_mode"] = False

    emit(handler, analyzer, alert)

    assert read_incidents(manager) == []


def test_filesystem_rejects_outside_sandbox(
    handler, analyzer, manager
):
    alert = filesystem_alert()
    alert["file_path"] = "/outside/test.txt"

    emit(handler, analyzer, alert)

    assert read_incidents(manager) == []


def test_filesystem_database_integrity(
    handler, analyzer, manager, engine
):
    emit(handler, analyzer, filesystem_alert())

    assert len(read_incidents(manager)) == 1

    with engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []

        assert connection.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one() == 1


def test_filesystem_alert_and_score_persistence(
    handler, analyzer, manager
):
    emit(handler, analyzer, filesystem_alert())

    assert len(read_incidents(manager)) == 1
    assert_detection_telemetry(manager, [(40, "warning", read_incidents(manager)[0].id)])


# Batch 2: CPU integration and process scope isolation.

from app.core.cpu_worker import CPUWorker
from app.detectors.cpu_detector import CPUDetector


@pytest.fixture
def cpu_worker(
    config,
    correlator,
    manager,
    dispatch_lock,
):
    return CPUWorker(
        threshold=config.thresholds.cpu_spike_percent,
        interval=5.0,
        correlator=correlator,
        incident_manager=manager,
        dispatch_lock=dispatch_lock,
    )


def synthetic_cpu_alert(
    config,
    pid=12345,
    create_time=1700000000.0,
    cpu_percent=95.0,
):
    detector = CPUDetector(
        threshold=config.thresholds.cpu_spike_percent
    )

    alert = detector.analyze({
        "pid": pid,
        "create_time": create_time,
        "name": "synthetic_cpu_test",
        "executable": None,
        "cpu_percent": cpu_percent,
        "memory_percent": 1.0,
    })

    assert alert is not None

    return alert


def test_cpu_manager_requires_correlator(manager):
    with pytest.raises(ValueError):
        CPUWorker(
            threshold=85.0,
            interval=5.0,
            incident_manager=manager,
        )


def test_cpu_shared_dependencies(
    cpu_worker,
    handler,
    manager,
    correlator,
    dispatch_lock,
):
    assert cpu_worker.incident_manager is manager
    assert handler.incident_manager is manager

    assert cpu_worker.correlator is correlator
    assert handler.correlator is correlator

    assert cpu_worker.dispatch_lock is dispatch_lock
    assert handler.dispatch_lock is dispatch_lock


def test_cpu_low_severity_evaluation(
    config, cpu_worker, correlator, manager
):
    result = correlator.ingest(
        synthetic_cpu_alert(config)
    )

    assert result["threat_score"] == 15
    assert result["severity"] == "low"
    assert result["scope"] == "process"

    with patch("app.core.cpu_worker.log_event"):
        response = cpu_worker.persist_incident(result)

    assert response is not None
    assert response["action"] == "skipped_low"
    assert read_incidents(manager) == []


def test_cpu_filesystem_incident_isolation(
    config,
    cpu_worker,
    handler,
    analyzer,
    correlator,
    manager,
):
    emit(handler, analyzer, filesystem_alert())

    before = read_incidents(manager)[0]

    result = correlator.ingest(
        synthetic_cpu_alert(config)
    )

    with patch("app.core.cpu_worker.log_event"):
        response = cpu_worker.persist_incident(result)

    assert response["action"] == "skipped_low"

    incidents = read_incidents(manager)

    assert len(incidents) == 1

    after = incidents[0]

    assert after.id == before.id
    assert after.scope == "filesystem"
    assert after.threat_score == 40
    assert after.severity == "warning"
    assert after.event_count == before.event_count
    assert after.evidence_json == before.evidence_json


@pytest.mark.parametrize(
    "pid,create_time",
    [
        (12346, 1700000000.0),
        (12345, 1700000100.0),
    ],
)
def test_cpu_distinct_process_identity(
    config,
    cpu_worker,
    correlator,
    manager,
    pid,
    create_time,
):
    first = correlator.ingest(
        synthetic_cpu_alert(config)
    )

    second = correlator.ingest(
        synthetic_cpu_alert(
            config,
            pid=pid,
            create_time=create_time,
        )
    )

    assert first["scope_id"] != second["scope_id"]

    assert first["threat_score"] == 15
    assert second["threat_score"] == 15

    with patch("app.core.cpu_worker.log_event"):
        first_response = cpu_worker.persist_incident(first)
        second_response = cpu_worker.persist_incident(second)

    assert first_response["action"] == "skipped_low"
    assert second_response["action"] == "skipped_low"

    assert read_incidents(manager) == []


def test_cpu_duplicate_evidence_no_incident(
    config, cpu_worker, correlator, manager
):
    alert = synthetic_cpu_alert(config)

    first = correlator.ingest(alert)
    second = correlator.ingest(alert)

    assert first["threat_score"] == 15
    assert second["threat_score"] == 15

    with patch("app.core.cpu_worker.log_event"):
        cpu_worker.persist_incident(first)
        cpu_worker.persist_incident(second)

    assert read_incidents(manager) == []


def test_cpu_multicore_measurement(
    config, cpu_worker, correlator, manager
):
    alert = synthetic_cpu_alert(
        config,
        cpu_percent=250.0,
    )

    result = correlator.ingest(alert)

    assert result["threat_score"] == 15

    with patch("app.core.cpu_worker.log_event"):
        response = cpu_worker.persist_incident(result)

    assert response["action"] == "skipped_low"
    assert read_incidents(manager) == []


def test_cpu_database_integrity(
    config,
    cpu_worker,
    correlator,
    manager,
    engine,
):
    result = correlator.ingest(
        synthetic_cpu_alert(config)
    )

    with patch("app.core.cpu_worker.log_event"):
        cpu_worker.persist_incident(result)

    assert read_incidents(manager) == []
    assert_detection_telemetry(manager, [(15, "low", None)])

    with engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []

        assert connection.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one() == 1


# Batch 3: Shared dispatch locking and concurrency.

from threading import Barrier, Event, Thread


def scan_cpu(worker, *alerts):
    with patch.object(
        worker.detector,
        "scan_new_alerts",
        return_value=list(alerts),
    ), patch("app.core.cpu_worker.log_event"):
        return worker.scan_once()


def run_concurrently(*operations):
    barrier = Barrier(len(operations))
    errors = []
    error_lock = Lock()

    def execute(operation):
        try:
            barrier.wait(timeout=5)
            operation()

        except BaseException as error:
            with error_lock:
                errors.append(error)

    threads = [
        Thread(
            target=execute,
            args=(operation,),
            daemon=True,
        )
        for operation in operations
    ]

    for thread in threads:
        thread.start()

    for thread in threads:
        thread.join(timeout=10)

    assert all(
        not thread.is_alive()
        for thread in threads
    ), "Concurrent dispatch timed out"

    assert not errors, errors


def test_cpu_scan_pipeline(
    config, cpu_worker, manager
):
    alert = synthetic_cpu_alert(config)

    with patch.object(
        manager,
        "process",
        wraps=manager.process,
    ) as process:
        returned = scan_cpu(cpu_worker, alert)

    assert returned == [alert]
    process.assert_called_once()

    result = process.call_args.args[0]

    assert result["scope"] == "process"
    assert result["threat_score"] == 15
    assert result["simulation_mode"] is True
    assert read_incidents(manager) == []


def test_cpu_empty_scan_pipeline(
    cpu_worker, manager
):
    with patch.object(
        manager,
        "process",
        wraps=manager.process,
    ) as process:
        assert scan_cpu(cpu_worker) == []

    process.assert_not_called()
    assert read_incidents(manager) == []


def test_filesystem_dispatch_lock_held(
    handler,
    analyzer,
    manager,
    correlator,
    dispatch_lock,
):
    real_process = manager.process
    real_ingest = correlator.ingest
    stages = []

    def checked_ingest(*args, **kwargs):
        assert dispatch_lock.locked()
        stages.append("correlation")
        return real_ingest(*args, **kwargs)

    def checked_process(result):
        assert dispatch_lock.locked()
        stages.append("persistence")
        return real_process(result)

    with patch.object(
        correlator,
        "ingest",
        side_effect=checked_ingest,
    ), patch.object(
        manager,
        "process",
        side_effect=checked_process,
    ):
        emit(handler, analyzer, filesystem_alert())

    assert stages == [
        "correlation",
        "persistence",
    ]

    assert not dispatch_lock.locked()
    assert len(read_incidents(manager)) == 1


def test_cpu_dispatch_lock_held(
    config,
    cpu_worker,
    manager,
    correlator,
    dispatch_lock,
):
    real_process = manager.process
    real_ingest = correlator.ingest
    stages = []

    def checked_ingest(*args, **kwargs):
        assert dispatch_lock.locked()
        stages.append("correlation")
        return real_ingest(*args, **kwargs)

    def checked_process(result):
        assert dispatch_lock.locked()
        stages.append("persistence")
        return real_process(result)

    with patch.object(
        correlator,
        "ingest",
        side_effect=checked_ingest,
    ), patch.object(
        manager,
        "process",
        side_effect=checked_process,
    ):
        scan_cpu(
            cpu_worker,
            synthetic_cpu_alert(config),
        )

    assert stages == [
        "correlation",
        "persistence",
    ]

    assert not dispatch_lock.locked()
    assert read_incidents(manager) == []


def test_cpu_lock_release_after_rejection(
    config,
    cpu_worker,
    manager,
    dispatch_lock,
):
    invalid = synthetic_cpu_alert(config)
    invalid["simulation_mode"] = False

    valid = synthetic_cpu_alert(config)

    with patch.object(
        manager,
        "process",
        wraps=manager.process,
    ) as process:
        scan_cpu(cpu_worker, invalid, valid)

    process.assert_called_once()

    assert not dispatch_lock.locked()
    assert read_incidents(manager) == []


def test_filesystem_lock_release_after_rejection(
    handler,
    analyzer,
    manager,
    dispatch_lock,
):
    invalid = filesystem_alert()
    invalid["simulation_mode"] = False

    emit(
        handler,
        analyzer,
        invalid,
        filesystem_alert(),
    )

    assert not dispatch_lock.locked()

    incidents = read_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].threat_score == 40


def test_concurrent_filesystem_cpu_dispatch(
    config,
    handler,
    analyzer,
    cpu_worker,
    manager,
    dispatch_lock,
):
    real_process = manager.process

    active = Lock()
    scopes = []

    def checked_process(result):
        assert dispatch_lock.locked()

        acquired = active.acquire(blocking=False)

        assert acquired, "Overlapping persistence"

        try:
            scopes.append(result["scope"])
            return real_process(result)

        finally:
            active.release()

    with patch.object(
        manager,
        "process",
        side_effect=checked_process,
    ):
        run_concurrently(
            lambda: emit(
                handler,
                analyzer,
                filesystem_alert(),
            ),
            lambda: scan_cpu(
                cpu_worker,
                synthetic_cpu_alert(config),
            ),
        )

    assert sorted(scopes) == [
        "filesystem",
        "process",
    ]

    assert not dispatch_lock.locked()

    incidents = read_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].scope == "filesystem"
    assert incidents[0].threat_score == 40


def test_concurrent_filesystem_escalation(
    handler,
    analyzer,
    correlator,
    manager,
    dispatch_lock,
):
    emit(handler, analyzer, filesystem_alert())

    original_id = read_incidents(manager)[0].id

    second_analyzer = MagicMock()
    third_analyzer = MagicMock()

    second_handler = RDRSFileHandler(
        analyzer=second_analyzer,
        correlator=correlator,
        incident_manager=manager,
        dispatch_lock=dispatch_lock,
    )

    third_handler = RDRSFileHandler(
        analyzer=third_analyzer,
        correlator=correlator,
        incident_manager=manager,
        dispatch_lock=dispatch_lock,
    )

    with patch("app.core.file_monitor.log_event"):
        second_analyzer.process_event.return_value = [
            filesystem_alert("mass_renames")
        ]

        third_analyzer.process_event.return_value = [
            filesystem_alert("high_entropy")
        ]

        run_concurrently(
            lambda: second_handler.analyze_event(
                "modified", SAMPLE
            ),
            lambda: third_handler.analyze_event(
                "modified", SAMPLE
            ),
        )

    incidents = read_incidents(manager)

    assert len(incidents) == 1

    incident = incidents[0]

    assert incident.id == original_id
    assert incident.threat_score == 95
    assert incident.severity == "critical"

    evidence = json.loads(incident.evidence_json)

    assert {
        item["alert"]["type"]
        for item in evidence
    } == {
        "rapid_modifications",
        "mass_renames",
        "high_entropy",
    }

    assert not dispatch_lock.locked()


def test_shared_lock_blocks_cpu_dispatch(
    config,
    cpu_worker,
    manager,
    dispatch_lock,
):
    scan_started = Event()
    scan_finished = Event()
    process_entered = Event()
    errors = []

    alert = synthetic_cpu_alert(config)
    real_process = manager.process

    def fake_scan():
        scan_started.set()
        return [alert]

    def checked_process(result):
        process_entered.set()
        assert dispatch_lock.locked()
        return real_process(result)

    def execute():
        try:
            cpu_worker.scan_once()

        except BaseException as error:
            errors.append(error)

        finally:
            scan_finished.set()

    with patch.object(
        cpu_worker.detector,
        "scan_new_alerts",
        side_effect=fake_scan,
    ), patch.object(
        manager,
        "process",
        side_effect=checked_process,
    ), patch("app.core.cpu_worker.log_event"):

        with dispatch_lock:
            thread = Thread(
                target=execute,
                daemon=True,
            )

            thread.start()

            assert scan_started.wait(timeout=5)
            assert not process_entered.wait(
                timeout=0.1
            )
            assert not scan_finished.is_set()

        thread.join(timeout=10)

        assert not thread.is_alive()
        assert scan_finished.is_set()
        assert process_entered.is_set()

    assert not errors, errors
    assert not dispatch_lock.locked()


def test_concurrent_database_integrity(
    config,
    handler,
    analyzer,
    cpu_worker,
    manager,
    engine,
):
    run_concurrently(
        lambda: emit(
            handler,
            analyzer,
            filesystem_alert(),
        ),
        lambda: scan_cpu(
            cpu_worker,
            synthetic_cpu_alert(config),
        ),
    )

    assert len(read_incidents(manager)) == 1
    assert_detection_telemetry(manager, [(40, "warning", read_incidents(manager)[0].id), (15, "low", None)])

    with engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []

        assert connection.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one() == 1


# Batch 4: Database failure and transaction recovery.

from sqlalchemy import event
from sqlalchemy.exc import OperationalError
from contextlib import contextmanager


def integration_snapshot(manager):
    return [
        {
            column.name: getattr(incident, column.name)
            for column in Incident.__table__.columns
        }
        for incident in read_incidents(manager)
    ]


def injected_database_error():
    return OperationalError(
        "SIMULATED DATABASE FAILURE",
        {},
        RuntimeError("Injected test failure"),
    )


@contextmanager
def fail_database_statement(engine, prefix):
    failures = []

    def inject(
        conn, cursor, statement,
        parameters, context, executemany
    ):
        normalized = statement.strip().upper()

        if normalized.startswith(prefix):
            failures.append(normalized)
            raise injected_database_error()

    event.listen(
        engine,
        "after_cursor_execute",
        inject,
    )

    try:
        yield failures

    finally:
        event.remove(
            engine,
            "after_cursor_execute",
            inject,
        )


def assert_recovered_database(engine, manager, expected):
    assert_detection_telemetry(manager, expected)

    with engine.connect() as connection:
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

        assert connection.execute(
            text("PRAGMA foreign_key_check")
        ).all() == []

        assert connection.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one() == 1


def test_filesystem_persistence_failure_logged(
    handler, analyzer, manager, dispatch_lock
):
    analyzer.process_event.return_value = [
        filesystem_alert()
    ]

    with patch.object(
        manager,
        "process",
        side_effect=injected_database_error(),
    ), patch(
        "app.core.file_monitor.log_event"
    ) as logger:
        handler.analyze_event("modified", SAMPLE)

    assert any(
        call.args[0] == "errors"
        and "Filesystem incident persistence failed"
        in call.args[1]
        for call in logger.call_args_list
    )

    assert not dispatch_lock.locked()
    assert read_incidents(manager) == []


def test_cpu_persistence_failure_logged(
    config, cpu_worker, manager, dispatch_lock
):
    alert = synthetic_cpu_alert(config)

    with patch.object(
        manager,
        "process",
        side_effect=injected_database_error(),
    ), patch.object(
        cpu_worker.detector,
        "scan_new_alerts",
        return_value=[alert],
    ), patch(
        "app.core.cpu_worker.log_event"
    ) as logger:
        assert cpu_worker.scan_once() == [alert]

    assert any(
        call.args[0] == "errors"
        and "CPU incident persistence failed"
        in call.args[1]
        for call in logger.call_args_list
    )

    assert not dispatch_lock.locked()
    assert read_incidents(manager) == []


def test_filesystem_insert_failure_rollback(
    handler, analyzer, manager,
    engine, dispatch_lock
):
    with fail_database_statement(
        engine, "INSERT INTO INCIDENTS"
    ) as failures:
        emit(handler, analyzer, filesystem_alert())

    assert len(failures) == 1
    assert read_incidents(manager) == []
    assert not dispatch_lock.locked()

    assert_recovered_database(engine, manager, [])


def test_filesystem_insert_failure_recovery(
    handler, analyzer, manager,
    engine, dispatch_lock
):
    with fail_database_statement(
        engine, "INSERT INTO INCIDENTS"
    ) as failures:
        emit(handler, analyzer, filesystem_alert())

    assert len(failures) == 1
    assert_detection_telemetry(manager, [])
    assert read_incidents(manager) == []

    emit(handler, analyzer, filesystem_alert())

    incidents = read_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].threat_score == 40
    assert incidents[0].severity == "warning"
    assert incidents[0].event_count == 1
    assert not dispatch_lock.locked()

    assert_recovered_database(engine, manager, [(40, "warning", incidents[0].id)])


def test_filesystem_update_failure_rollback(
    handler, analyzer, manager,
    engine, dispatch_lock
):
    emit(handler, analyzer, filesystem_alert())

    before = integration_snapshot(manager)
    telemetry_before = telemetry_snapshot(manager)

    with fail_database_statement(
        engine, "UPDATE INCIDENTS"
    ) as failures:
        emit(
            handler,
            analyzer,
            filesystem_alert("mass_renames"),
        )

    assert len(failures) == 1
    assert integration_snapshot(manager) == before
    assert telemetry_snapshot(manager) == telemetry_before
    assert not dispatch_lock.locked()

    assert_recovered_database(engine, manager, [(40, "warning", read_incidents(manager)[0].id)])


def test_filesystem_update_failure_recovery(
    handler, analyzer, manager,
    engine, dispatch_lock
):
    emit(handler, analyzer, filesystem_alert())

    before = integration_snapshot(manager)
    telemetry_before = telemetry_snapshot(manager)
    original_id = before[0]["id"]

    with fail_database_statement(
        engine, "UPDATE INCIDENTS"
    ) as failures:
        emit(
            handler,
            analyzer,
            filesystem_alert("mass_renames"),
        )

    assert len(failures) == 1
    assert integration_snapshot(manager) == before
    assert telemetry_snapshot(manager) == telemetry_before

    emit(
        handler,
        analyzer,
        filesystem_alert("mass_renames"),
    )

    incidents = read_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].id == original_id
    assert incidents[0].threat_score == 70
    assert incidents[0].severity == "critical"
    assert incidents[0].event_count == 2
    assert not dispatch_lock.locked()

    assert_recovered_database(engine, manager, [(40, "warning", original_id), (70, "critical", original_id)])


def test_cpu_transaction_begin_failure(
    config, cpu_worker, manager,
    engine, dispatch_lock
):
    alert = synthetic_cpu_alert(config)

    with fail_database_statement(
        engine, "BEGIN IMMEDIATE"
    ) as failures:
        assert scan_cpu(cpu_worker, alert) == [alert]

    assert len(failures) == 1
    assert not dispatch_lock.locked()
    assert read_incidents(manager) == []

    assert_recovered_database(engine, manager, [])


def test_cpu_transaction_failure_recovery(
    config, cpu_worker, manager,
    engine, dispatch_lock
):
    alert = synthetic_cpu_alert(config)

    with fail_database_statement(
        engine, "BEGIN IMMEDIATE"
    ) as failures:
        scan_cpu(cpu_worker, alert)

    assert len(failures) == 1
    assert_detection_telemetry(manager, [])

    with patch.object(
        manager,
        "process",
        wraps=manager.process,
    ) as process:
        assert scan_cpu(cpu_worker, alert) == [alert]

    process.assert_called_once()

    assert not dispatch_lock.locked()
    assert read_incidents(manager) == []

    assert_recovered_database(engine, manager, [(15, "low", None)])


def test_filesystem_recovers_after_cpu_failure(
    config, cpu_worker, handler,
    analyzer, manager, engine,
    dispatch_lock
):
    with fail_database_statement(
        engine, "BEGIN IMMEDIATE"
    ) as failures:
        scan_cpu(
            cpu_worker,
            synthetic_cpu_alert(config),
        )

    assert len(failures) == 1
    assert_detection_telemetry(manager, [])
    assert not dispatch_lock.locked()

    emit(handler, analyzer, filesystem_alert())

    incidents = read_incidents(manager)

    assert len(incidents) == 1
    assert incidents[0].scope == "filesystem"
    assert incidents[0].threat_score == 40

    assert_recovered_database(engine, manager, [(40, "warning", incidents[0].id)])


def test_cpu_recovers_after_filesystem_failure(
    config, cpu_worker, handler,
    analyzer, manager, engine,
    dispatch_lock
):
    with fail_database_statement(
        engine, "INSERT INTO INCIDENTS"
    ) as failures:
        emit(handler, analyzer, filesystem_alert())

    assert len(failures) == 1
    assert_detection_telemetry(manager, [])
    assert not dispatch_lock.locked()

    with patch.object(
        manager,
        "process",
        wraps=manager.process,
    ) as process:
        scan_cpu(
            cpu_worker,
            synthetic_cpu_alert(config),
        )

    process.assert_called_once()

    assert process.call_args.args[0]["scope"] == "process"
    assert read_incidents(manager) == []
    assert not dispatch_lock.locked()

    assert_recovered_database(engine, manager, [(15, "low", None)])


def test_database_initialization_failure_disposes_engine(
    tmp_path
):
    from app.database import connection

    fake_engine = MagicMock()

    database = tmp_path / "failed_initialization.db"

    with patch.object(
        connection,
        "create_database_engine",
        return_value=fake_engine,
    ) as factory, patch.object(
        connection,
        "migrate_database",
        side_effect=injected_database_error(),
    ):
        with pytest.raises(OperationalError):
            connection.initialize_database(database)

    factory.assert_called_once_with(database)
    fake_engine.dispose.assert_called_once_with()

    assert not database.exists()


def test_database_initialization_recovers(
    tmp_path
):
    from app.database import connection

    database = tmp_path / "recovered_initialization.db"

    with patch.object(
        connection,
        "migrate_database",
        side_effect=injected_database_error(),
    ):
        with pytest.raises(OperationalError):
            connection.initialize_database(database)

    recovered = connection.initialize_database(database)

    try:
        with recovered.connect() as conn:
            assert conn.execute(
                text("PRAGMA integrity_check")
            ).scalar_one() == "ok"

            tables = set(
                conn.execute(
                    text(
                        "SELECT name FROM sqlite_master "
                        "WHERE type = 'table'"
                    )
                ).scalars().all()
            )

            assert {
                "incidents",
                "alerts",
                "file_events",
                "process_records",
                "response_authorizations",
                "threat_scores",
            }.issubset(tables)

            assert conn.execute(
                text("PRAGMA foreign_key_check")
            ).all() == []

    finally:
        recovered.dispose()


# Batch 5: Startup failure and safe shutdown.

from app.core import file_monitor as monitor_module


def test_cpu_stop_unstarted_thread(cpu_worker):
    thread = Thread(target=lambda: None)

    cpu_worker.thread = thread

    assert thread.ident is None
    assert not thread.is_alive()

    with patch("app.core.cpu_worker.log_event"):
        cpu_worker.stop()

    assert cpu_worker.thread is None
    assert cpu_worker.stop_event.is_set()
    assert not thread.is_alive()


def test_cpu_failed_thread_start_cleanup(cpu_worker):
    with patch.object(
        Thread,
        "start",
        side_effect=RuntimeError(
            "Injected thread startup failure"
        ),
    ), patch("app.core.cpu_worker.log_event"):

        with pytest.raises(
            RuntimeError,
            match="Injected thread startup failure",
        ):
            cpu_worker.start()

        assert cpu_worker.thread is not None
        assert cpu_worker.thread.ident is None

        cpu_worker.stop()

    assert cpu_worker.thread is None
    assert cpu_worker.stop_event.is_set()


def test_cpu_repeated_stop_after_failed_start(
    cpu_worker
):
    cpu_worker.thread = Thread(
        target=lambda: None
    )

    with patch("app.core.cpu_worker.log_event"):
        cpu_worker.stop()
        cpu_worker.stop()
        cpu_worker.stop()

    assert cpu_worker.thread is None
    assert cpu_worker.stop_event.is_set()


def test_cpu_restart_after_failed_start(cpu_worker):
    with patch("app.core.cpu_worker.log_event"):

        with patch.object(
            Thread,
            "start",
            side_effect=RuntimeError(
                "Injected startup failure"
            ),
        ):
            with pytest.raises(RuntimeError):
                cpu_worker.start()

        cpu_worker.stop()

        scanned = Event()

        def fake_scan():
            scanned.set()
            return []

        with patch.object(
            cpu_worker,
            "scan_once",
            side_effect=fake_scan,
        ):
            try:
                cpu_worker.start()

                assert scanned.wait(timeout=5)
                assert cpu_worker.thread.is_alive()
                assert not cpu_worker.stop_event.is_set()

            finally:
                cpu_worker.stop()

    assert cpu_worker.thread is None
    assert cpu_worker.stop_event.is_set()


@contextmanager
def lifecycle_monitor_environment(config):
    fake_engine = MagicMock()
    observer = MagicMock()
    worker = MagicMock()
    incident_manager = MagicMock()

    observer.ident = 123
    observer.is_alive.return_value = False
    worker.thread = None

    with patch.multiple(
        monitor_module,
        load_config=MagicMock(return_value=config),
        setup_logging=MagicMock(),
        log_event=MagicMock(),
        initialize_database=MagicMock(
            return_value=fake_engine
        ),
        IncidentManager=MagicMock(
            return_value=incident_manager
        ),
        Observer=MagicMock(
            return_value=observer
        ),
        CPUWorker=MagicMock(
            return_value=worker
        ),
    ), patch.object(Path, "mkdir"):

        yield fake_engine, observer, worker


def test_monitor_observer_start_failure(config):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        observer.ident = None

        observer.start.side_effect = RuntimeError(
            "Injected observer startup failure"
        )

        with pytest.raises(
            RuntimeError,
            match="Injected observer startup failure",
        ):
            monitor_module.start_monitor()

        observer.stop.assert_called_once()
        observer.join.assert_not_called()
        worker.start.assert_not_called()
        worker.stop.assert_not_called()
        engine.dispose.assert_called_once()


def test_monitor_cpu_start_failure(config):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        worker.start.side_effect = RuntimeError(
            "Injected CPU startup failure"
        )

        with pytest.raises(
            RuntimeError,
            match="Injected CPU startup failure",
        ):
            monitor_module.start_monitor()

        observer.start.assert_called_once()
        worker.stop.assert_called_once()
        observer.stop.assert_called_once()
        observer.join.assert_called_once_with(
            timeout=10.0
        )
        engine.dispose.assert_called_once()


def test_monitor_real_cpu_partial_start_failure(
    config
):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, unused_worker):

        real_worker = CPUWorker(
            threshold=config.thresholds.cpu_spike_percent,
            interval=5.0,
        )

        with patch.object(
            monitor_module,
            "CPUWorker",
            return_value=real_worker,
        ), patch.object(
            Thread,
            "start",
            side_effect=RuntimeError(
                "Injected real CPU startup failure"
            ),
        ), patch("app.core.cpu_worker.log_event"):

            with pytest.raises(
                RuntimeError,
                match="Injected real CPU startup failure",
            ):
                monitor_module.start_monitor()

        assert real_worker.thread is None
        assert real_worker.stop_event.is_set()

        observer.stop.assert_called_once()
        engine.dispose.assert_called_once()


def test_monitor_keyboard_interrupt_cleanup(config):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        observer.is_alive.side_effect = [
            True,
            False,
        ]

        observer.join.side_effect = [
            KeyboardInterrupt(),
            None,
        ]

        monitor_module.start_monitor()

        worker.stop.assert_called_once()
        observer.stop.assert_called_once()

        assert observer.join.call_count == 2

        engine.dispose.assert_called_once()


def test_monitor_cpu_shutdown_timeout(config):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        worker.thread = MagicMock()
        worker.thread.is_alive.return_value = True

        monitor_module.start_monitor()

        worker.stop.assert_called_once()
        observer.stop.assert_called_once()
        engine.dispose.assert_not_called()

        assert any(
            call.args[0] == "errors"
            and "disposal skipped" in call.args[1]
            for call in monitor_module.log_event.call_args_list
        )


def test_monitor_observer_shutdown_timeout(config):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        observer.is_alive.side_effect = [
            False,
            True,
        ]

        monitor_module.start_monitor()

        worker.stop.assert_called_once()
        observer.stop.assert_called_once()
        engine.dispose.assert_not_called()


def test_monitor_manager_initialization_failure(
    config
):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        monitor_module.IncidentManager.side_effect = (
            RuntimeError(
                "Injected manager initialization failure"
            )
        )

        with pytest.raises(
            RuntimeError,
            match="Injected manager initialization failure",
        ):
            monitor_module.start_monitor()

        observer.start.assert_not_called()
        worker.start.assert_not_called()
        engine.dispose.assert_called_once()


def test_monitor_database_initialization_failure(
    config
):
    with lifecycle_monitor_environment(
        config
    ) as (engine, observer, worker):

        monitor_module.initialize_database.side_effect = (
            injected_database_error()
        )

        with pytest.raises(OperationalError):
            monitor_module.start_monitor()

        monitor_module.IncidentManager.assert_not_called()
        observer.start.assert_not_called()
        worker.start.assert_not_called()
        engine.dispose.assert_not_called()


def telemetry_snapshot(manager):
    with manager.session_factory() as session:
        return tuple(
            [
                tuple(
                    getattr(row, column.name)
                    for column in model.__table__.columns
                )
                for row in session.scalars(
                    select(model).order_by(model.id)
                )
            ]
            for model in (Alert, ThreatScore)
        )


def assert_detection_telemetry(manager, expected):
    with manager.session_factory() as session:
        alerts = session.scalars(
            select(Alert).order_by(Alert.id)
        ).all()

        scores = session.scalars(
            select(ThreatScore).order_by(ThreatScore.id)
        ).all()

        assert len(alerts) == len(scores) == len(expected)

        assert sorted(
            (s.score, s.severity, s.incident_id or 0)
            for s in scores
        ) == sorted(
            (score, severity, incident_id or 0)
            for score, severity, incident_id in expected
        )

        fingerprints = set()

        for alert, score in zip(alerts, scores):
            assert alert.timestamp == score.timestamp
            assert alert.severity == score.severity
            assert alert.incident_id == score.incident_id
            assert alert.acknowledged is False
            assert score.simulation_mode is True
            assert isinstance(score.fingerprint, str)
            assert len(score.fingerprint) == 64
            assert all(
                c in "0123456789abcdef"
                for c in score.fingerprint
            )
            assert score.fingerprint not in fingerprints
            fingerprints.add(score.fingerprint)
