
from unittest.mock import MagicMock, patch, call

import psutil

from app.core.process_monitor import (
    get_process_info,
    list_processes,
    CPU_SAMPLE_INTERVAL,
)


def make_process(pid=100, cpu=92.5):
    process = MagicMock()

    process.pid = pid
    process.create_time.return_value = 1700000000.0
    process.name.return_value = "test_process"
    process.exe.return_value = "/usr/bin/python3"
    process.memory_percent.return_value = 2.5
    process.is_running.return_value = True
    process.cpu_percent.side_effect = [0.0, cpu]

    return process


def test_two_sample_cpu_measurement():
    process = make_process(cpu=92.5)

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[process],
    ), patch("app.core.process_monitor.time.sleep"):

        results = list_processes()

    assert len(results) == 1
    assert results[0]["cpu_percent"] == 92.5
    assert results[0]["create_time"] == 1700000000.0

    assert process.cpu_percent.call_args_list == [
        call(interval=None),
        call(interval=None),
    ]


def test_shared_sampling_interval():
    processes = [
        make_process(pid=100, cpu=20.0),
        make_process(pid=200, cpu=95.0),
        make_process(pid=300, cpu=40.0),
    ]

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=processes,
    ), patch(
        "app.core.process_monitor.time.sleep"
    ) as sleep:

        results = list_processes()

    assert len(results) == 3
    sleep.assert_called_once_with(CPU_SAMPLE_INTERVAL)


def test_single_process_sampling():
    process = make_process()
    process.cpu_percent.side_effect = None
    process.cpu_percent.return_value = 91.0

    with patch(
        "app.core.process_monitor.psutil.Process",
        return_value=process,
    ):
        result = get_process_info(100)

    assert result["cpu_percent"] == 91.0

    process.cpu_percent.assert_called_once_with(
        interval=CPU_SAMPLE_INTERVAL
    )


def test_empty_process_list():
    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[],
    ), patch(
        "app.core.process_monitor.time.sleep"
    ) as sleep:

        assert list_processes() == []

    sleep.assert_not_called()


def test_first_sample_access_denied():
    process = make_process()

    process.cpu_percent.side_effect = (
        psutil.AccessDenied(pid=100)
    )

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[process],
    ):
        assert list_processes() == []


def test_process_disappears_during_sampling():
    process = make_process()

    process.cpu_percent.side_effect = [
        0.0,
        psutil.NoSuchProcess(pid=100),
    ]

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[process],
    ), patch("app.core.process_monitor.time.sleep"):

        assert list_processes() == []


def test_stopped_process_ignored():
    process = make_process()
    process.is_running.return_value = False

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[process],
    ), patch("app.core.process_monitor.time.sleep"):

        assert list_processes() == []


def test_multicore_cpu_usage():
    process = make_process(cpu=175.0)

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[process],
    ), patch("app.core.process_monitor.time.sleep"):

        results = list_processes()

    assert results[0]["cpu_percent"] == 175.0


def test_metadata_access_denied():
    process = make_process()
    process.exe.side_effect = psutil.AccessDenied(pid=100)

    with patch(
        "app.core.process_monitor.psutil.process_iter",
        return_value=[process],
    ), patch("app.core.process_monitor.time.sleep"):

        assert list_processes() == []
