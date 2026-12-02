
import time

import psutil


CPU_SAMPLE_INTERVAL = 0.5

PROCESS_ERRORS = (
    psutil.NoSuchProcess,
    psutil.AccessDenied,
    psutil.ZombieProcess,
    ValueError,
)


def _get_parent_pid(process):
    """Return the parent PID when available."""
    try:
        value = process.ppid()

        if type(value) is int and 0 <= value <= 2**63 - 1:
            return value

        return None
    except PROCESS_ERRORS:
        return None


def _get_write_bytes(process):
    """Return cumulative process disk-write bytes."""
    try:
        counters = process.io_counters()
        value = counters.write_bytes

        if type(value) is not int or value < 0:
            return None

        if value > 2**63 - 1:
            return None

        return value

    except (*PROCESS_ERRORS, AttributeError, NotImplementedError, OSError):
        return None


def _collect_process_info(process, cpu_percent):
    """Collect metadata from an existing process."""

    try:
        if not process.is_running():
            return None

        with process.oneshot():
            return {
                "pid": process.pid,
                "create_time": process.create_time(),
                "name": process.name(),
                "executable": process.exe(),
                "cpu_percent": float(cpu_percent),
                "memory_percent": process.memory_percent(),
                "parent_pid": _get_parent_pid(process),
                "write_bytes": _get_write_bytes(process),
            }

    except PROCESS_ERRORS:
        return None


def get_process_info(pid):
    """Safely retrieve information about one process."""

    try:
        process = psutil.Process(pid)

        cpu_percent = process.cpu_percent(
            interval=CPU_SAMPLE_INTERVAL
        )

        return _collect_process_info(
            process,
            cpu_percent,
        )

    except PROCESS_ERRORS:
        return None


def list_processes():
    """Collect processes using a shared CPU sampling window."""

    sampled_processes = []
    results = []

    # First sample: initialize CPU measurement.
    for process in psutil.process_iter(attrs=["pid"]):
        try:
            process.cpu_percent(interval=None)
            sampled_processes.append(process)

        except PROCESS_ERRORS:
            continue

    if not sampled_processes:
        return results

    # Shared sampling interval for all processes.
    time.sleep(CPU_SAMPLE_INTERVAL)

    # Second sample: calculate actual CPU usage.
    for process in sampled_processes:
        try:
            cpu_percent = process.cpu_percent(
                interval=None
            )

            info = _collect_process_info(
                process,
                cpu_percent,
            )

            if info is not None:
                results.append(info)

        except PROCESS_ERRORS:
            continue

    return results


def get_high_cpu_processes(threshold=85.0):
    """Find processes meeting the CPU usage threshold."""

    return [
        process
        for process in list_processes()
        if process["cpu_percent"] >= threshold
    ]
