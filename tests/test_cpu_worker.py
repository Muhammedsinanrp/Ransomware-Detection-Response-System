from threading import Event
from unittest.mock import MagicMock, patch

import pytest

from app.core.cpu_worker import CPUWorker


@pytest.fixture
def worker():
    return CPUWorker(
        threshold=85.0,
        interval=0.1,
    )


def test_worker_initialization(worker):
    assert worker.correlator is None
    assert worker.interval == 0.1
    assert worker.detector.threshold == 85.0
    assert worker.thread is None
    assert not worker.stop_event.is_set()


@pytest.mark.parametrize(
    "interval",
    [0, -1, float("nan"), float("inf")],
)
def test_invalid_interval(interval):
    with pytest.raises(ValueError):
        CPUWorker(interval=interval)


def test_scan_once_alert_logging(worker):
    alert = {
        "type": "cpu_spike",
        "pid": 100,
        "cpu_percent": 95.0,
        "simulation_mode": True,
    }

    with patch.object(
        worker.detector,
        "scan_new_alerts",
        return_value=[alert],
    ), patch(
        "app.core.cpu_worker.log_event"
    ) as logger:

        alerts = worker.scan_once()

        assert alerts == [alert]

        logger.assert_called_once_with(
            "alerts",
            f"SIMULATED CPU SPIKE ALERT: {alert}",
        )


def test_scan_once_no_alerts(worker):
    with patch.object(
        worker.detector,
        "scan_new_alerts",
        return_value=[],
    ), patch(
        "app.core.cpu_worker.log_event"
    ) as logger:

        assert worker.scan_once() == []
        logger.assert_not_called()


def test_background_worker_start(worker):
    scanned = Event()

    def fake_scan():
        scanned.set()
        return []

    with patch.object(
        worker,
        "scan_once",
        side_effect=fake_scan,
    ), patch(
        "app.core.cpu_worker.log_event"
    ):

        try:
            worker.start()

            assert worker.thread is not None
            assert worker.thread.is_alive()
            assert worker.thread.daemon is True

            assert scanned.wait(timeout=3)

        finally:
            worker.stop()


def test_duplicate_thread_prevention(worker):
    with patch.object(
        worker,
        "scan_once",
        return_value=[],
    ), patch(
        "app.core.cpu_worker.log_event"
    ):

        try:
            worker.start()
            first_thread = worker.thread

            worker.start()

            assert worker.thread is first_thread

        finally:
            worker.stop()


def test_graceful_shutdown(worker):
    with patch.object(
        worker,
        "scan_once",
        return_value=[],
    ), patch(
        "app.core.cpu_worker.log_event"
    ):

        worker.start()
        thread = worker.thread

        worker.stop()

        assert not thread.is_alive()
        assert worker.thread is None
        assert worker.stop_event.is_set()


def test_stop_without_start(worker):
    with patch(
        "app.core.cpu_worker.log_event"
    ):
        worker.stop()

    assert worker.thread is None
    assert worker.stop_event.is_set()


def test_worker_restart(worker):
    with patch.object(
        worker,
        "scan_once",
        return_value=[],
    ), patch(
        "app.core.cpu_worker.log_event"
    ):

        try:
            worker.start()
            first_thread = worker.thread

            worker.stop()
            worker.start()

            assert worker.thread is not first_thread
            assert worker.thread.is_alive()
            assert not worker.stop_event.is_set()

        finally:
            worker.stop()


def test_worker_error_handling(worker):
    recovered = Event()

    def successful_scan():
        recovered.set()
        return []

    with patch.object(
        worker,
        "scan_once",
        side_effect=[
            RuntimeError("Simulated scan failure"),
            successful_scan,
        ],
    ) as scanner, patch(
        "app.core.cpu_worker.log_event"
    ) as logger:

        def scan():
            if scanner.call_count == 0:
                return scanner()
            return successful_scan()

        with patch.object(
            worker, "scan_once", side_effect=scan
        ):
            try:
                worker.start()
                assert recovered.wait(timeout=3)
                assert worker.thread.is_alive()

            finally:
                worker.stop()

        logger.assert_any_call(
            "errors",
            "CPU monitoring error: Simulated scan failure",
        )


def test_shutdown_timeout(worker):
    thread = MagicMock()
    thread.is_alive.return_value = True

    worker.thread = thread

    with patch(
        "app.core.cpu_worker.log_event"
    ) as logger:

        worker.stop()

        thread.join.assert_called_once_with(
            timeout=10.0
        )

        logger.assert_called_once_with(
            "errors",
            "CPU monitoring shutdown timed out.",
        )

    assert worker.thread is thread
    assert worker.stop_event.is_set()


def test_run_with_stop_event(worker):
    worker.stop_event.set()

    with patch.object(
        worker, "scan_once"
    ) as scanner:

        worker._run()

        scanner.assert_not_called()
