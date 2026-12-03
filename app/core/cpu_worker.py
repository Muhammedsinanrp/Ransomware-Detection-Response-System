import math
from threading import Event, Thread

from contextlib import nullcontext
from sqlalchemy.exc import SQLAlchemyError

from app.core.logging_config import log_event
from time import monotonic
from math import isfinite

from app.core.process_monitor import list_processes
from app.database.process_storage import persist_process_snapshot
from app.detectors.cpu_detector import CPUDetector


class CPUWorker:
    """Run read-only CPU monitoring in a background thread."""

    def __init__(
        self,
        threshold=85.0,
        interval=5.0,
        correlator=None,
        incident_manager=None,
        dispatch_lock=None,
        session_factory=None,
        telemetry_interval=0.0,
        telemetry_max_records=None,
        write_detector=None,
        max_cpu_identities=10000,
    ):
        interval = float(interval)

        if not math.isfinite(interval) or interval <= 0:
            raise ValueError("Invalid CPU monitoring interval")

        if incident_manager is not None and correlator is None:
            raise ValueError(
                "Incident Manager requires an Alert Correlator"
            )

        self.interval = interval
        self.correlator = correlator
        self.incident_manager = incident_manager
        self.dispatch_lock = dispatch_lock
        self.session_factory = session_factory

        if (
            type(telemetry_interval) not in (int, float)
            or not isfinite(telemetry_interval)
            or telemetry_interval < 0
        ):
            raise ValueError("Invalid telemetry interval")

        self.telemetry_interval = float(telemetry_interval)
        self._last_telemetry_attempt = None

        if telemetry_max_records is not None and (
            type(telemetry_max_records) is not int
            or not 1 <= telemetry_max_records <= 2**63 - 1
        ):
            raise ValueError("Invalid telemetry retention limit")

        self.telemetry_max_records = telemetry_max_records
        self.detector = CPUDetector(
            threshold=threshold,
            max_identities=max_cpu_identities,
        )

        if write_detector is not None and not callable(
            getattr(write_detector, "scan_new_alerts", None)
        ):
            raise ValueError("Invalid process write detector")

        self.write_detector = write_detector

        self.stop_event = Event()
        self.thread = None

    def _telemetry_due(self):
        """Check whether the next snapshot write is due."""
        if self._last_telemetry_attempt is None:
            return True

        return (
            monotonic() - self._last_telemetry_attempt
            >= self.telemetry_interval
        )

    def scan_once(self):
        """Perform one CPU scan and log new alerts."""

        processes = None

        if (
            self.session_factory is None
            and self.write_detector is None
        ):
            alerts = self.detector.scan_new_alerts()
        else:
            processes = list_processes()
            alerts = self.detector.scan_new_alerts(processes)

        if self.write_detector is not None:
            try:
                write_alerts = self.write_detector.scan_new_alerts(
                    processes
                )
                for write_alert in write_alerts:
                    log_event(
                        "alerts",
                        f"SIMULATED DISK WRITE ANOMALY: {write_alert}",
                    )
            except Exception as error:
                log_event(
                    "errors",
                    f"Disk-write detection failed: {error}",
                )

        for alert in alerts:
            log_event(
                "alerts",
                f"SIMULATED CPU SPIKE ALERT: {alert}",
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
                            f"CPU correlation rejected: {error}",
                        )
                        continue

                    if self.incident_manager is not None:
                        self.persist_incident(result)

        if (
            processes is not None
            and self.session_factory is not None
            and self._telemetry_due()
        ):
            self._last_telemetry_attempt = monotonic()
            try:
                persist_process_snapshot(
                    self.session_factory,
                    processes,
                    max_records=self.telemetry_max_records,
                )
            except Exception as error:
                log_event(
                    "errors",
                    f"Process telemetry persistence failed: {error}",
                )

        return alerts

    def persist_incident(self, result):
        """Persist correlated CPU evidence in simulation mode."""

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
                f"CPU incident persistence failed: {error}",
            )
            return None

        log_event(
            "audit",
            f"SIMULATED CPU INCIDENT: {response}",
        )

        return response

    def _run(self):
        """Execute periodic CPU monitoring."""

        while not self.stop_event.is_set():
            try:
                self.scan_once()

            except Exception as error:
                log_event(
                    "errors",
                    f"CPU monitoring error: {error}",
                )

            if self.stop_event.wait(self.interval):
                break

    def start(self):
        """Start the background monitoring thread."""

        if self.thread is not None and self.thread.is_alive():
            return

        self.stop_event.clear()

        self.thread = Thread(
            target=self._run,
            name="rdrs-cpu-monitor",
            daemon=True,
        )

        self.thread.start()

        log_event(
            "system",
            "CPU monitoring started: "
            f"threshold={self.detector.threshold}%, "
            f"interval={self.interval}s",
        )

    def stop(self):
        """Request shutdown and wait for the worker."""

        self.stop_event.set()

        if self.thread is not None:
            if self.thread.ident is not None:
                self.thread.join(timeout=10.0)

            if self.thread.is_alive():
                log_event(
                    "errors",
                    "CPU monitoring shutdown timed out.",
                )
                return

            self.thread = None

        log_event(
            "system",
            "CPU monitoring stopped.",
        )
