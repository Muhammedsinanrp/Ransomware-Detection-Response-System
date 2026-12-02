
import os
from unittest.mock import patch

from app.core.process_monitor import (
    get_process_info,
    get_high_cpu_processes,
    list_processes,
)


def test_current_process():
    """Verify information about the current process."""

    info = get_process_info(os.getpid())

    assert info is not None
    assert info["pid"] == os.getpid()
    assert isinstance(info["name"], str)
    assert isinstance(info["cpu_percent"], float)
    assert isinstance(info["memory_percent"], float)


def test_invalid_process():
    """An invalid PID should return None."""

    info = get_process_info(-1)

    assert info is None


def test_list_processes():
    """The current Python process should be discoverable."""

    processes = list_processes()

    assert isinstance(processes, list)
    assert any(
        process["pid"] == os.getpid()
        for process in processes
    )


def test_high_cpu_processes():
    """Verify CPU threshold filtering."""

    sample_processes = [
        {"pid": 100, "cpu_percent": 10.0},
        {"pid": 200, "cpu_percent": 90.0},
        {"pid": 300, "cpu_percent": 85.0},
    ]

    with patch(
        "app.core.process_monitor.list_processes",
        return_value=sample_processes,
    ):
        results = get_high_cpu_processes(threshold=85.0)

    assert len(results) == 2
    assert {p["pid"] for p in results} == {200, 300}


def test_no_high_cpu_processes():
    """No processes should match a high threshold."""

    sample_processes = [
        {"pid": 100, "cpu_percent": 5.0},
        {"pid": 200, "cpu_percent": 15.0},
    ]

    with patch(
        "app.core.process_monitor.list_processes",
        return_value=sample_processes,
    ):
        results = get_high_cpu_processes(threshold=85.0)

    assert results == []
