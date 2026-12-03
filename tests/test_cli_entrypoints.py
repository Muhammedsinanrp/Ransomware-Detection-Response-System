"""Safe CLI entry point execution tests."""

import runpy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.core import config
from app.core import logging_config
from app.core import cpu_worker
from app.core import incident_manager
from app.database import connection
from app.detectors import event_analyzer
from app.detectors import entropy_detector
from app.detectors import alert_correlator

import watchdog.observers


PROJECT_ROOT = Path(__file__).resolve().parents[1]

MAIN_PATH = PROJECT_ROOT / "app/main.py"

MONITOR_PATH = (
    PROJECT_ROOT / "app/core/file_monitor.py"
)


@pytest.fixture
def cli_environment(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    sandbox = tmp_path / "data/sandbox"

    database = tmp_path / "data/test_cli.db"

    settings = SimpleNamespace(
        app=SimpleNamespace(
            name="RDRS",
            version="1.0",
            simulation_mode=True,
        ),
        monitoring=SimpleNamespace(
            directories=[str(sandbox)],
            recursive=True,
            entropy_sample_bytes=65536,
            window_seconds=60,
            behavior_max_records=8500,
            behavior_notification_seconds=35,
            entropy_max_files=10000,
            entropy_min_files=5,
            process_tracking_max_processes=500,
            process_tracking_max_sample_gap_seconds=30,
        ),
        thresholds=SimpleNamespace(
            high_entropy=7.5,
            rapid_modifications=20,
            mass_renames=10,
            extension_changes=10,
            cpu_spike_percent=85.0,
            average_entropy=7.5,
            disk_write_bytes_per_second=2097152,
            disk_write_consecutive_samples=3,
        ),
        telemetry=config.TelemetrySettings(
            process_interval_seconds=30,
            process_max_records=100000,
        ),
        storage=SimpleNamespace(
            logs=str(tmp_path / "logs"),
            database=str(database),
        ),
    )

    loader = MagicMock(return_value=settings)
    setup = MagicMock()
    logger = MagicMock()

    engine = MagicMock()
    initializer = MagicMock(return_value=engine)

    observer = MagicMock()
    observer.ident = 123
    observer.is_alive.return_value = False

    observer_factory = MagicMock(
        return_value=observer
    )

    worker = MagicMock()
    worker.thread = None

    worker_factory = MagicMock(
        return_value=worker
    )

    manager_factory = MagicMock()

    entropy_factory = MagicMock()
    entropy_factory.return_value.threshold = 7.5
    entropy_factory.return_value.sample_size = 65536

    analyzer_factory = MagicMock()

    correlator_factory = MagicMock()
    correlator_factory.return_value.window_seconds = 60

    replacements = [
        (config, "load_config", loader),
        (logging_config, "setup_logging", setup),
        (logging_config, "log_event", logger),
        (connection, "initialize_database", initializer),
        (watchdog.observers, "Observer", observer_factory),
        (cpu_worker, "CPUWorker", worker_factory),
        (incident_manager, "IncidentManager", manager_factory),
        (entropy_detector, "EntropyDetector", entropy_factory),
        (event_analyzer, "EventAnalyzer", analyzer_factory),
        (alert_correlator, "AlertCorrelator", correlator_factory),
    ]

    for module, name, replacement in replacements:
        monkeypatch.setattr(
            module, name, replacement
        )

    return SimpleNamespace(
        settings=settings,
        sandbox=sandbox,
        database=database,
        loader=loader,
        setup=setup,
        logger=logger,
        engine=engine,
        initializer=initializer,
        observer=observer,
        observer_factory=observer_factory,
        worker=worker,
        worker_factory=worker_factory,
        manager_factory=manager_factory,
        analyzer_factory=analyzer_factory,
        correlator_factory=correlator_factory,
    )


def test_main_cli_entrypoint(
    cli_environment, capsys
):
    env = cli_environment

    namespace = runpy.run_path(
        str(MAIN_PATH),
        run_name="__main__",
    )

    assert namespace["__name__"] == "__main__"

    env.loader.assert_called_once_with()

    env.setup.assert_called_once_with(
        env.settings.storage.logs
    )

    assert env.sandbox.is_dir()

    output = capsys.readouterr().out

    assert "Status: INITIALIZED" in output
    assert "Simulation Mode: ENABLED" in output

    env.initializer.assert_not_called()
    env.observer_factory.assert_not_called()
    env.worker_factory.assert_not_called()

    assert not env.database.exists()


def test_main_cli_rejects_disabled_simulation(
    cli_environment
):
    env = cli_environment

    env.settings.app.simulation_mode = False

    with pytest.raises(
        RuntimeError,
        match="RDRS requires simulation mode",
    ):
        runpy.run_path(
            str(MAIN_PATH),
            run_name="__main__",
        )

    env.setup.assert_not_called()
    env.initializer.assert_not_called()
    env.observer_factory.assert_not_called()

    assert not env.sandbox.exists()
    assert not env.database.exists()


def test_monitor_cli_entrypoint(
    cli_environment
):
    env = cli_environment

    namespace = runpy.run_path(
        str(MONITOR_PATH),
        run_name="__main__",
    )

    assert namespace["__name__"] == "__main__"

    env.loader.assert_called_once_with()

    env.setup.assert_called_once_with(
        env.settings.storage.logs
    )

    env.initializer.assert_called_once_with(
        str(env.database)
    )

    env.manager_factory.assert_called_once_with(
        env.settings, env.engine
    )

    env.observer_factory.assert_called_once_with()
    env.worker_factory.assert_called_once()

    assert (
        env.worker_factory.call_args.kwargs[
            "max_cpu_identities"
        ] == 500
    )

    env.observer.schedule.assert_called_once()

    scheduled = env.observer.schedule.call_args

    handler = scheduled.args[0]

    from app.detectors.bounded_behavior import (
        BoundedBehaviorDetector,
    )

    env.analyzer_factory.assert_called_once()

    analyzer_options = (
        env.analyzer_factory.call_args.kwargs
    )

    behavior = analyzer_options["behavior_detector"]

    assert isinstance(behavior, BoundedBehaviorDetector)
    assert behavior.counter.max_records == 8500
    assert behavior.health.notification_seconds == 35
    assert behavior.window_seconds == 60
    assert behavior.rapid_modifications_threshold == 20
    assert behavior.mass_renames_threshold == 10
    assert behavior.extension_changes_threshold == 10
    assert callable(behavior.overload_callback)
    assert handler.analyzer is env.analyzer_factory.return_value

    assert scheduled.args[1] == str(env.sandbox)
    assert scheduled.kwargs["recursive"] is True

    worker_options = (
        env.worker_factory.call_args.kwargs
    )

    assert worker_options["telemetry_interval"] == 30
    assert worker_options["telemetry_max_records"] == 100000
    assert worker_options["session_factory"].kw["bind"] is env.engine

    assert handler.correlator is (
        worker_options["correlator"]
    )

    assert handler.incident_manager is (
        worker_options["incident_manager"]
    )

    assert handler.dispatch_lock is (
        worker_options["dispatch_lock"]
    )

    env.observer.start.assert_called_once_with()
    env.worker.start.assert_called_once_with()

    env.worker.stop.assert_called_once_with()
    env.observer.stop.assert_called_once_with()

    env.observer.join.assert_called_once_with(
        timeout=10.0
    )

    env.engine.dispose.assert_called_once_with()

    assert env.sandbox.is_dir()
    assert not env.database.exists()


def test_monitor_cli_rejects_disabled_simulation(
    cli_environment
):
    env = cli_environment

    env.settings.app.simulation_mode = False

    with pytest.raises(
        RuntimeError,
        match="Simulation mode must remain enabled",
    ):
        runpy.run_path(
            str(MONITOR_PATH),
            run_name="__main__",
        )

    env.setup.assert_not_called()
    env.initializer.assert_not_called()
    env.observer_factory.assert_not_called()
    env.worker_factory.assert_not_called()

    assert not env.sandbox.exists()
    assert not env.database.exists()


@pytest.mark.parametrize(
    "module_path",
    [MAIN_PATH, MONITOR_PATH],
    ids=["main", "file_monitor"],
)
def test_cli_rejects_outside_sandbox(
    cli_environment, tmp_path, module_path
):
    env = cli_environment

    outside = tmp_path / "outside"

    env.settings.monitoring.directories = [
        str(outside)
    ]

    with pytest.raises(
        ValueError,
        match="Monitoring outside the sandbox",
    ):
        runpy.run_path(
            str(module_path),
            run_name="__main__",
        )

    env.setup.assert_not_called()
    env.initializer.assert_not_called()
    env.observer_factory.assert_not_called()
    env.worker_factory.assert_not_called()

    assert not outside.exists()
    assert not env.database.exists()


@pytest.mark.parametrize(
    "module_path",
    [MAIN_PATH, MONITOR_PATH],
    ids=["main", "file_monitor"],
)
def test_non_main_execution_has_no_startup(
    cli_environment, module_path
):
    env = cli_environment

    namespace = runpy.run_path(
        str(module_path),
        run_name="rdrs_cli_test_import",
    )

    assert namespace["__name__"] != "__main__"

    env.loader.assert_not_called()
    env.setup.assert_not_called()
    env.initializer.assert_not_called()
    env.observer_factory.assert_not_called()
    env.worker_factory.assert_not_called()

    assert not env.sandbox.exists()
    assert not env.database.exists()
