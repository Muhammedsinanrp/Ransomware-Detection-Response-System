
from pathlib import Path
from datetime import datetime, timezone

from app.core.event_path_guard import (
    EventPathError,
    validate_event_paths,
)
from app.database.event_storage import persist_file_event
from threading import Lock

from contextlib import nullcontext
from sqlalchemy.exc import SQLAlchemyError
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.core.config import load_config
from app.core.entropy_assessor import EntropyAssessor
from app.core.aggregate_entropy_dispatcher import (
    AggregateEntropyDispatcher,
)
from app.core.logging_config import setup_logging, log_event
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.bounded_behavior import BoundedBehaviorDetector
from app.detectors.entropy_detector import EntropyDetector
from app.core.cpu_worker import CPUWorker
from app.detectors.process_write_detector import ProcessWriteDetector
from app.core.incident_manager import IncidentManager
from app.database.connection import (
    initialize_database,
    create_session_factory,
)
from app.detectors.alert_correlator import AlertCorrelator


class RDRSFileHandler(FileSystemEventHandler):
    """Handle filesystem events inside the sandbox."""

    def __init__(
        self,
        analyzer=None,
        correlator=None,
        incident_manager=None,
        dispatch_lock=None,
        session_factory=None,
        sandbox_root=None,
        event_max_records=100000,
    ):
        super().__init__()

        if incident_manager is not None and correlator is None:
            raise ValueError(
                "Incident Manager requires an Alert Correlator"
            )

        self.analyzer = analyzer
        self.correlator = correlator
        self.incident_manager = incident_manager
        self.dispatch_lock = dispatch_lock

        if session_factory is not None and sandbox_root is None:
            raise ValueError("Filesystem telemetry requires a sandbox")

        if (
            type(event_max_records) is not int
            or not 1 <= event_max_records <= 1000000
        ):
            raise ValueError("Invalid filesystem retention limit")

        self.session_factory = session_factory
        self.sandbox_root = sandbox_root
        self.event_max_records = event_max_records

    def record_event(
        self,
        event_type,
        file_path,
        destination_path=None,
        entropy=None,
        timestamp=None,
    ):
        """Persist telemetry independently of incident authorization."""
        if self.session_factory is None:
            return None

        try:
            return persist_file_event(
                self.session_factory,
                event_type,
                file_path,
                destination_path=destination_path,
                entropy=entropy,
                timestamp=timestamp,
                max_records=self.event_max_records,
            )
        except Exception as error:
            log_event(
                "errors",
                f"Filesystem telemetry persistence failed: {error}",
            )
            return None

    def analyze_event(
        self,
        event_type,
        file_path,
        destination_path=None,
    ):
        """Analyze events and log simulated alerts."""

        telemetry_enabled = self.session_factory is not None
        timestamp = datetime.now(timezone.utc)
        measurements = []

        if telemetry_enabled:
            try:
                file_path, destination_path = validate_event_paths(
                    event_type,
                    file_path,
                    self.sandbox_root,
                    destination_path=destination_path,
                )
            except EventPathError as error:
                log_event(
                    "errors",
                    f"Filesystem event rejected: {error}",
                )
                return

        if self.analyzer is None:
            alerts = []
        elif telemetry_enabled:
            alerts = self.analyzer.process_event(
                event_type,
                file_path,
                timestamp=timestamp,
                destination_path=destination_path,
                entropy_callback=measurements.append,
            )
        elif destination_path is None:
            alerts = self.analyzer.process_event(
                event_type,
                file_path,
            )
        else:
            alerts = self.analyzer.process_event(
                event_type,
                file_path,
                destination_path=destination_path,
            )

        for alert in alerts:
            log_event(
                "alerts",
                f"SIMULATED RANSOMWARE ALERT: {alert}",
            )

            if self.correlator is not None:
                with (
                    self.dispatch_lock
                    if self.dispatch_lock is not None
                    else nullcontext()
                ):
                    try:
                        result = self.correlator.ingest(alert)

                        log_event(
                            "alerts",
                            f"SIMULATED CORRELATED ALERT: {result}",
                        )

                    except (ValueError, TypeError, OSError,
                            RuntimeError, OverflowError) as error:
                        log_event(
                            "errors",
                            f"Filesystem correlation rejected: {error}",
                        )
                        continue

                    if self.incident_manager is not None:
                        self.persist_incident(result)

        if telemetry_enabled:
            self.record_event(
                event_type,
                file_path,
                destination_path=destination_path,
                entropy=measurements[0] if measurements else None,
                timestamp=timestamp,
            )

    def persist_incident(self, result):
        """Persist correlated evidence in simulation mode."""

        try:
            response = self.incident_manager.process(result)

        except (
            SQLAlchemyError,
            ValueError,
            TypeError,
            OSError,
            RuntimeError,
            OverflowError,
        ) as error:
            log_event(
                "errors",
                f"Filesystem incident persistence failed: {error}",
            )
            return None

        log_event(
            "audit",
            f"SIMULATED FILESYSTEM INCIDENT: {response}",
        )

        return response

    def on_created(self, event):
        if not event.is_directory:
            log_event(
                "events",
                f"FILE CREATED: {event.src_path}"
            )

            self.analyze_event(
                "created", event.src_path
            )

    def on_modified(self, event):
        if not event.is_directory:
            log_event(
                "events",
                f"FILE MODIFIED: {event.src_path}"
            )

            self.analyze_event(
                "modified", event.src_path
            )

    def on_deleted(self, event):
        if not event.is_directory:
            log_event(
                "events",
                f"FILE DELETED: {event.src_path}"
            )

            if self.session_factory is not None:
                self.analyze_event(
                    "deleted", event.src_path
                )

    def on_moved(self, event):
        if not event.is_directory:
            log_event(
                "events",
                f"FILE RENAMED: {event.src_path} -> "
                f"{event.dest_path}"
            )

            self.analyze_event(
                "moved",
                event.src_path,
                destination_path=event.dest_path,
            )


def start_monitor():
    """Start simulation-only monitoring with shared persistence."""

    config = load_config()

    if config.app.simulation_mode is not True:
        raise RuntimeError(
            "Simulation mode must remain enabled."
        )

    sandbox_root = Path("data/sandbox").resolve()
    monitoring_paths = []

    for directory in config.monitoring.directories:
        path = Path(directory).resolve()

        if not path.is_relative_to(sandbox_root):
            raise ValueError(
                f"Monitoring outside the sandbox "
                f"is not allowed: {path}"
            )

        monitoring_paths.append(path)

    setup_logging(config.storage.logs)

    entropy_detector = EntropyDetector(
        threshold=config.thresholds.high_entropy,
        sample_size=config.monitoring.entropy_sample_bytes,
        sandbox_path=sandbox_root,
    )

    def report_behavior_overload(health):
        log_event(
            "errors",
            "SIMULATED BEHAVIOR DETECTION DEGRADED: "
            f"rejected_total={health['rejected_total']}; "
            f"last_rejected_at={health['last_rejected_at']}; "
            "behavior observation window incomplete",
        )

    behavior_detector = BoundedBehaviorDetector(
        window_seconds=config.monitoring.window_seconds,
        rapid_modifications_threshold=(
            config.thresholds.rapid_modifications
        ),
        mass_renames_threshold=config.thresholds.mass_renames,
        extension_changes_threshold=config.thresholds.extension_changes,
        max_records=config.monitoring.behavior_max_records,
        notification_seconds=(
            config.monitoring.behavior_notification_seconds
        ),
        overload_callback=report_behavior_overload,
    )

    analyzer = EventAnalyzer(
        config,
        entropy_detector=entropy_detector,
        behavior_detector=behavior_detector,
    )

    correlator = AlertCorrelator(
        config,
        max_process_scopes=(
            config.monitoring.process_tracking_max_processes
        ),
    )
    dispatch_lock = Lock()

    engine = initialize_database(
        config.storage.database
    )

    observer = None
    cpu_worker = None
    observer_start_attempted = False
    cpu_start_attempted = False

    try:
        incident_manager = IncidentManager(
            config,
            engine,
        )

        aggregate_dispatcher = AggregateEntropyDispatcher(
            config,
            correlator,
            incident_manager,
            create_session_factory(engine),
            dispatch_lock,
            atomic_persistence=True,
        )

        entropy_assessor = EntropyAssessor(
            analyzer,
            interval=config.telemetry.entropy_assessment_interval_seconds,
            dispatcher=aggregate_dispatcher,
        )

        log_event(
            "system",
            "SIMULATED aggregate entropy dispatch enabled",
        )

        handler = RDRSFileHandler(
            analyzer=analyzer,
            correlator=correlator,
            incident_manager=incident_manager,
            dispatch_lock=dispatch_lock,
            session_factory=create_session_factory(engine),
            sandbox_root=sandbox_root,
            event_max_records=config.telemetry.file_event_max_records,
        )

        observer = Observer()

        write_detector = ProcessWriteDetector(
            threshold=config.thresholds.disk_write_bytes_per_second,
            consecutive_samples=(
                config.thresholds.disk_write_consecutive_samples
            ),
            max_processes=(
                config.monitoring.process_tracking_max_processes
            ),
            max_sample_gap=(
                config.monitoring.process_tracking_max_sample_gap_seconds
            ),
        )

        cpu_worker = CPUWorker(
            write_detector=write_detector,
            max_cpu_identities=(
                config.monitoring.process_tracking_max_processes
            ),
            threshold=config.thresholds.cpu_spike_percent,
            interval=5.0,
            correlator=correlator,
            incident_manager=incident_manager,
            dispatch_lock=dispatch_lock,
            session_factory=create_session_factory(engine),
            telemetry_interval=(
                config.telemetry.process_interval_seconds
            ),
            telemetry_max_records=(
                config.telemetry.process_max_records
            ),
        )

        log_event(
            "system",
            "Simulation-only disk-write detection enabled: "
            f"threshold={write_detector.threshold} bytes/s, "
            f"samples={write_detector.consecutive_samples}",
        )

        log_event(
            "system",
            "Process telemetry persistence enabled: "
            f"interval={config.telemetry.process_interval_seconds}s, "
            f"max_records={config.telemetry.process_max_records}",
        )

        log_event(
            "system",
            "High-entropy detection enabled: "
            f"threshold={entropy_detector.threshold}, "
            f"sample_size={entropy_detector.sample_size}",
        )

        log_event(
            "system",
            "Extension change detection enabled: "
            f"threshold={config.thresholds.extension_changes}, "
            f"window={config.monitoring.window_seconds}s",
        )

        for path in monitoring_paths:
            path.mkdir(parents=True, exist_ok=True)

            observer.schedule(
                handler,
                str(path),
                recursive=config.monitoring.recursive,
            )

            log_event(
                "system",
                f"Monitoring started: {path}",
            )

        log_event(
            "system",
            "Alert correlation enabled: "
            f"window={correlator.window_seconds}s, "
            "independent filesystem and process scopes",
        )

        log_event(
            "system",
            "SIMULATED incident persistence enabled",
        )

        observer_start_attempted = True
        observer.start()

        cpu_start_attempted = True
        cpu_worker.start()

        while observer.is_alive():
            entropy_assessor.assess_if_due()
            observer.join(timeout=1)

    except KeyboardInterrupt:
        log_event(
            "system",
            "Monitoring stopped by user.",
        )

    finally:
        cpu_stopped = not cpu_start_attempted
        observer_stopped = not observer_start_attempted

        try:
            if cpu_start_attempted:
                cpu_worker.stop()

                cpu_stopped = (
                    cpu_worker.thread is None
                    or not cpu_worker.thread.is_alive()
                )

        finally:
            try:
                if observer_start_attempted:
                    observer.stop()

                    if observer.ident is not None:
                        observer.join(timeout=10.0)

                    observer_stopped = not observer.is_alive()

            finally:
                if cpu_stopped and observer_stopped:
                    engine.dispose()

                    log_event(
                        "system",
                        "Incident database engine disposed",
                    )

                else:
                    log_event(
                        "errors",
                        "Monitoring shutdown incomplete; "
                        "database engine disposal skipped",
                    )


if __name__ == "__main__":
    start_monitor()
