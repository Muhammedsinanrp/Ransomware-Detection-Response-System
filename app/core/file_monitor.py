
from pathlib import Path
from threading import Lock

from contextlib import nullcontext
from sqlalchemy.exc import SQLAlchemyError
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from app.core.config import load_config
from app.core.logging_config import setup_logging, log_event
from app.detectors.event_analyzer import EventAnalyzer
from app.detectors.entropy_detector import EntropyDetector
from app.core.cpu_worker import CPUWorker
from app.core.incident_manager import IncidentManager
from app.database.connection import initialize_database
from app.detectors.alert_correlator import AlertCorrelator


class RDRSFileHandler(FileSystemEventHandler):
    """Handle filesystem events inside the sandbox."""

    def __init__(
        self,
        analyzer=None,
        correlator=None,
        incident_manager=None,
        dispatch_lock=None,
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

    def analyze_event(
        self,
        event_type,
        file_path,
        destination_path=None,
    ):
        """Analyze events and log simulated alerts."""

        if self.analyzer is None:
            return

        if destination_path is None:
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

    analyzer = EventAnalyzer(
        config,
        entropy_detector=entropy_detector,
    )

    correlator = AlertCorrelator(config)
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

        handler = RDRSFileHandler(
            analyzer=analyzer,
            correlator=correlator,
            incident_manager=incident_manager,
            dispatch_lock=dispatch_lock,
        )

        observer = Observer()

        cpu_worker = CPUWorker(
            threshold=config.thresholds.cpu_spike_percent,
            interval=5.0,
            correlator=correlator,
            incident_manager=incident_manager,
            dispatch_lock=dispatch_lock,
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
