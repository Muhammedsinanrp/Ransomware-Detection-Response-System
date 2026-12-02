"""Regression tests for parent PID validation."""

from unittest.mock import MagicMock

import pytest
import psutil

from app.core.process_monitor import _get_parent_pid


@pytest.mark.parametrize(
    "value",
    [0, 1, 1000, 65535, 2**63 - 1],
)
def test_valid_parent_pid(value):
    process = MagicMock()
    process.ppid.return_value = value

    assert _get_parent_pid(process) == value


@pytest.mark.parametrize(
    "value",
    [
        -1,
        -100,
        True,
        False,
        None,
        "1000",
        1.5,
        float("nan"),
        float("inf"),
        2**63,
        2**64,
    ],
)
def test_invalid_parent_pid(value):
    process = MagicMock()
    process.ppid.return_value = value

    assert _get_parent_pid(process) is None


@pytest.mark.parametrize(
    "error",
    [
        psutil.AccessDenied(pid=1001),
        psutil.NoSuchProcess(pid=1001),
        psutil.ZombieProcess(pid=1001),
    ],
)
def test_unavailable_parent_pid(error):
    process = MagicMock()
    process.ppid.side_effect = error

    assert _get_parent_pid(process) is None
