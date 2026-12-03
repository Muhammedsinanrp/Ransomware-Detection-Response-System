
from types import SimpleNamespace
from unittest.mock import patch

from app.core.file_monitor import RDRSFileHandler


def make_event(path, is_directory=False, dest_path=None):
    return SimpleNamespace(
        src_path=path,
        is_directory=is_directory,
        dest_path=dest_path,
    )


def test_file_created():
    handler = RDRSFileHandler()
    assert handler.correlator is None
    event = make_event("data/sandbox/test.txt")

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_created(event)

    mock_log.assert_called_once_with(
        "events",
        "FILE CREATED: data/sandbox/test.txt",
    )


def test_file_modified():
    handler = RDRSFileHandler()
    event = make_event("data/sandbox/test.txt")

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_modified(event)

    mock_log.assert_called_once_with(
        "events",
        "FILE MODIFIED: data/sandbox/test.txt",
    )


def test_file_deleted():
    handler = RDRSFileHandler()
    event = make_event("data/sandbox/test.txt")

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_deleted(event)

    mock_log.assert_called_once_with(
        "events",
        "FILE DELETED: data/sandbox/test.txt",
    )


def test_file_renamed():
    handler = RDRSFileHandler()
    event = make_event(
        "data/sandbox/old.txt",
        dest_path="data/sandbox/new.txt",
    )

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_moved(event)

    mock_log.assert_called_once_with(
        "events",
        "FILE RENAMED: data/sandbox/old.txt -> data/sandbox/new.txt",
    )


def test_directory_events_ignored():
    handler = RDRSFileHandler()
    event = make_event(
        "data/sandbox/folder",
        is_directory=True,
        dest_path="data/sandbox/renamed_folder",
    )

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_created(event)
        handler.on_modified(event)
        handler.on_deleted(event)
        handler.on_moved(event)

    mock_log.assert_not_called()


from unittest.mock import MagicMock

import pytest

from app.core.file_monitor import start_monitor



def test_monitor_starts_and_stops(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    config = MagicMock()
    config.app.simulation_mode = True
    config.storage.logs = "logs"
    config.storage.database = "data/test.db"
    config.telemetry.entropy_assessment_interval_seconds = 15
    config.telemetry.process_interval_seconds = 60
    config.thresholds.disk_write_bytes_per_second = 2097152
    config.thresholds.disk_write_consecutive_samples = 3
    config.monitoring.process_tracking_max_processes = 500
    config.monitoring.process_tracking_max_sample_gap_seconds = 30
    config.telemetry.process_max_records = 50000
    config.telemetry.file_event_max_records = 25000
    config.monitoring.directories = ["data/sandbox"]
    config.monitoring.recursive = True

    config.monitoring.window_seconds = 60
    config.monitoring.behavior_max_records = 7500
    config.monitoring.behavior_notification_seconds = 45
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = 20
    config.thresholds.mass_renames = 10
    config.thresholds.extension_changes = 10
    config.thresholds.high_entropy = 7.5
    config.thresholds.cpu_spike_percent = 85.0
    config.monitoring.entropy_sample_bytes = 65536


    engine = MagicMock()
    incident_manager = MagicMock()

    observer = MagicMock()
    observer.is_alive.side_effect = [True, False]
    observer.join.side_effect = [SystemExit(0), None]

    correlator = MagicMock()
    correlator.window_seconds = 60

    with (
        patch(
            "app.core.file_monitor.AlertCorrelator",
            return_value=correlator,
        ) as mock_correlator,
        patch("app.core.file_monitor.load_config", return_value=config),
        patch("app.core.file_monitor.setup_logging"),
        patch("app.core.file_monitor.log_event"),
        patch("app.core.file_monitor.Observer", return_value=observer),
        patch(
            "app.core.file_monitor.initialize_database",
            return_value=engine,
        ) as mock_database,
        patch(
            "app.core.file_monitor.IncidentManager",
            return_value=incident_manager,
        ) as mock_manager,
        patch("app.core.file_monitor.CPUWorker") as mock_cpu_worker,
        patch("app.core.file_monitor.EntropyAssessor") as mock_assessor,
    ):
        mock_cpu_worker.return_value.thread = None

        with pytest.raises(SystemExit):
            start_monitor()

    observer.schedule.assert_called_once()
    observer.start.assert_called_once()
    mock_correlator.assert_called_once_with(
        config,
        max_process_scopes=500,
    )

    mock_database.assert_called_once_with(
        "data/test.db"
    )

    mock_manager.assert_called_once_with(
        config,
        engine,
    )

    shared_lock = (
        mock_cpu_worker.call_args.kwargs["dispatch_lock"]
    )

    assert shared_lock is not None

    session_factory = (
        mock_cpu_worker.call_args.kwargs["session_factory"]
    )

    assert session_factory.kw["bind"] is engine

    write_detector = mock_cpu_worker.call_args.kwargs[
        "write_detector"
    ]

    assert write_detector.threshold == 2097152
    assert write_detector.consecutive_samples == 3
    assert write_detector.tracker.max_processes == 500
    assert write_detector.tracker.max_sample_gap == 30

    mock_cpu_worker.assert_called_once_with(
        write_detector=write_detector,
        max_cpu_identities=500,
        threshold=85.0,
        interval=5.0,
        correlator=correlator,
        incident_manager=incident_manager,
        dispatch_lock=shared_lock,
        session_factory=session_factory,
        telemetry_interval=60,
        telemetry_max_records=50000,
    )

    handler = observer.schedule.call_args.args[0]
    assert isinstance(handler, RDRSFileHandler)

    from app.detectors.bounded_behavior import (
        BoundedBehaviorDetector,
    )

    behavior = handler.analyzer.detector

    assert isinstance(behavior, BoundedBehaviorDetector)
    assert behavior.counter.max_records == 7500
    assert behavior.health.notification_seconds == 45
    assert behavior.window_seconds == 60
    assert behavior.rapid_modifications_threshold == 20
    assert behavior.mass_renames_threshold == 10
    assert behavior.extension_changes_threshold == 10
    assert callable(behavior.overload_callback)
    dispatcher = mock_assessor.call_args.kwargs["dispatcher"]

    from app.core.aggregate_entropy_dispatcher import (
        AggregateEntropyDispatcher,
    )

    assert isinstance(dispatcher, AggregateEntropyDispatcher)
    assert dispatcher.atomic_persistence is True
    assert dispatcher.correlator is correlator
    assert dispatcher.incident_manager is incident_manager
    assert dispatcher.dispatch_lock is shared_lock
    assert dispatcher.session_factory.kw["bind"] is engine
    assert dispatcher.pending_repository is not None
    assert dispatcher.window_seconds == 60

    mock_assessor.assert_called_once_with(
        handler.analyzer,
        interval=15,
        dispatcher=dispatcher,
    )
    mock_assessor.return_value.assess_if_due.assert_called_once_with()
    assert handler.correlator is correlator
    assert handler.incident_manager is incident_manager
    assert handler.dispatch_lock is shared_lock
    mock_cpu_worker.return_value.start.assert_called_once()
    mock_cpu_worker.return_value.stop.assert_called_once()
    observer.stop.assert_called_once()
    assert observer.join.call_count == 2
    engine.dispose.assert_called_once()



def test_monitor_rejects_disabled_simulation():
    config = MagicMock()
    config.app.simulation_mode = False

    with patch(
        "app.core.file_monitor.load_config",
        return_value=config,
    ):
        with pytest.raises(RuntimeError):
            start_monitor()



def test_monitor_rejects_outside_sandbox(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    config = MagicMock()
    config.app.simulation_mode = True
    config.storage.logs = "logs"
    config.monitoring.directories = ["outside"]
    config.monitoring.recursive = True

    config.monitoring.window_seconds = 60
    config.monitoring.behavior_max_records = 7500
    config.monitoring.behavior_notification_seconds = 45
    config.monitoring.entropy_max_files = 10000
    config.monitoring.entropy_min_files = 5
    config.thresholds.average_entropy = 7.5
    config.thresholds.rapid_modifications = 20
    config.thresholds.mass_renames = 10
    config.thresholds.extension_changes = 10
    config.thresholds.high_entropy = 7.5
    config.thresholds.cpu_spike_percent = 85.0
    config.monitoring.entropy_sample_bytes = 65536

    observer = MagicMock()

    with (
        patch("app.core.file_monitor.load_config", return_value=config),
        patch("app.core.file_monitor.setup_logging"),
        patch("app.core.file_monitor.log_event"),
        patch("app.core.file_monitor.Observer", return_value=observer),
        patch("app.core.file_monitor.CPUWorker") as mock_cpu_worker,
    ):
        with pytest.raises(ValueError, match="outside"):
            start_monitor()

    observer.start.assert_not_called()
    mock_cpu_worker.assert_not_called()


def test_created_event_entropy_analysis():
    analyzer = MagicMock()
    analyzer.process_event.return_value = [
        {
            "type": "high_entropy",
            "entropy": 8.0,
            "simulation_mode": True,
        }
    ]

    handler = RDRSFileHandler(analyzer=analyzer)
    event = make_event("data/sandbox/sample.bin")

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_created(event)

    analyzer.process_event.assert_called_once_with(
        "created",
        "data/sandbox/sample.bin",
    )

    assert any(
        call.args[0] == "alerts"
        and "high_entropy" in call.args[1]
        for call in mock_log.call_args_list
    )


def test_modified_event_entropy_analysis():
    analyzer = MagicMock()
    analyzer.process_event.return_value = [
        {
            "type": "high_entropy",
            "entropy": 8.0,
            "simulation_mode": True,
        }
    ]

    handler = RDRSFileHandler(analyzer=analyzer)
    event = make_event("data/sandbox/sample.bin")

    with patch("app.core.file_monitor.log_event") as mock_log:
        handler.on_modified(event)

    analyzer.process_event.assert_called_once_with(
        "modified",
        "data/sandbox/sample.bin",
    )

    assert any(
        call.args[0] == "alerts"
        and "high_entropy" in call.args[1]
        for call in mock_log.call_args_list
    )
