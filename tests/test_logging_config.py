"""Tests for categorized RDRS security logging."""

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.core import logging_config as logging_module


PROJECT_ROOT = Path(__file__).resolve().parents[1]

CATEGORIES = {
    "system",
    "events",
    "alerts",
    "errors",
    "audit",
}


def run_logging_script(tmp_path, script):
    env = os.environ.copy()

    env["PYTHONPATH"] = str(PROJECT_ROOT)

    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0, (
        result.stdout + result.stderr
    )

    return result


def test_logging_categories():
    assert logging_module.LOG_CATEGORIES == CATEGORIES


def test_setup_logging_configuration(
    tmp_path, monkeypatch
):
    fake_logger = MagicMock()

    monkeypatch.setattr(
        logging_module, "logger", fake_logger
    )

    directory = tmp_path / "logs"

    result = logging_module.setup_logging(
        str(directory)
    )

    assert result is fake_logger
    assert directory.is_dir()

    fake_logger.remove.assert_called_once()

    assert fake_logger.add.call_count == 6

    calls = fake_logger.add.call_args_list

    console = calls[0]

    assert console.args[0] is sys.stderr
    assert console.kwargs["level"] == "INFO"

    assert console.kwargs["format"] == (
        "{time:HH:mm:ss} | {level} | {message}"
    )

    filenames = set()

    for call in calls[1:]:
        path = call.args[0]
        options = call.kwargs

        filenames.add(path.name)

        assert path.parent == directory
        assert options["rotation"] == "5 MB"
        assert options["retention"] == "14 days"
        assert options["level"] == "DEBUG"
        assert options["enqueue"] is True

        category = path.stem
        route = options["filter"]

        for candidate in CATEGORIES:
            record = {
                "extra": {"category": candidate}
            }

            assert route(record) == (
                candidate == category
            )

        assert route({"extra": {}}) == (
            category == "system"
        )

    assert filenames == {
        f"{category}.log"
        for category in CATEGORIES
    }


def test_setup_logging_default_directory(
    tmp_path, monkeypatch
):
    monkeypatch.chdir(tmp_path)

    fake_logger = MagicMock()

    monkeypatch.setattr(
        logging_module, "logger", fake_logger
    )

    logging_module.setup_logging()

    assert (tmp_path / "logs").is_dir()


@pytest.mark.parametrize(
    "category", sorted(CATEGORIES)
)
def test_log_event_binds_category(
    category, monkeypatch
):
    fake_logger = MagicMock()

    monkeypatch.setattr(
        logging_module, "logger", fake_logger
    )

    logging_module.log_event(
        category, "SIMULATED TEST EVENT"
    )

    fake_logger.bind.assert_called_once_with(
        category=category
    )

    fake_logger.bind.return_value.info.assert_called_once_with(
        "SIMULATED TEST EVENT"
    )


@pytest.mark.parametrize(
    "category",
    ["unknown", "", "SYSTEM", "../outside", None],
)
def test_log_event_rejects_invalid_category(
    category, monkeypatch
):
    fake_logger = MagicMock()

    monkeypatch.setattr(
        logging_module, "logger", fake_logger
    )

    with pytest.raises(
        ValueError,
        match="Invalid log category",
    ):
        logging_module.log_event(
            category, "REJECTED TEST EVENT"
        )

    fake_logger.bind.assert_not_called()


def test_logging_directory_creation_failure(
    tmp_path, monkeypatch
):
    fake_logger = MagicMock()

    monkeypatch.setattr(
        logging_module, "logger", fake_logger
    )

    def fail_mkdir(self, *args, **kwargs):
        raise PermissionError(
            "Injected logging directory failure"
        )

    monkeypatch.setattr(
        Path, "mkdir", fail_mkdir
    )

    with pytest.raises(
        PermissionError,
        match="Injected logging directory failure",
    ):
        logging_module.setup_logging(
            str(tmp_path / "logs")
        )

    fake_logger.remove.assert_not_called()
    fake_logger.add.assert_not_called()


def test_real_logging_file_creation(tmp_path):
    run_logging_script(
        tmp_path,
        """
from app.core.logging_config import setup_logging

logger = setup_logging("logs")
logger.complete()
logger.remove()
""",
    )

    directory = tmp_path / "logs"

    assert directory.is_dir()

    assert {
        path.name
        for path in directory.glob("*.log")
    } == {
        f"{category}.log"
        for category in CATEGORIES
    }


def test_real_logging_category_isolation(tmp_path):
    run_logging_script(
        tmp_path,
        """
from app.core.logging_config import (
    setup_logging,
    log_event,
    LOG_CATEGORIES,
)

logger = setup_logging("logs")

for category in sorted(LOG_CATEGORIES):
    log_event(
        category,
        f"RDRS_TEST_{category.upper()}_MARKER"
    )

logger.complete()
logger.remove()
""",
    )

    for category in CATEGORIES:
        path = (
            tmp_path / "logs" / f"{category}.log"
        )

        content = path.read_text()

        for candidate in CATEGORIES:
            marker = (
                f"RDRS_TEST_{candidate.upper()}_MARKER"
            )

            assert (marker in content) == (
                candidate == category
            )


def test_real_logging_default_category(tmp_path):
    run_logging_script(
        tmp_path,
        """
from app.core.logging_config import setup_logging

logger = setup_logging("logs")

logger.info("RDRS_DEFAULT_CATEGORY_MARKER")

logger.complete()
logger.remove()
""",
    )

    for category in CATEGORIES:
        path = (
            tmp_path / "logs" / f"{category}.log"
        )

        assert (
            "RDRS_DEFAULT_CATEGORY_MARKER"
            in path.read_text()
        ) == (category == "system")


def test_real_logging_reinitialization(tmp_path):
    run_logging_script(
        tmp_path,
        """
from app.core.logging_config import (
    setup_logging,
    log_event,
)

logger = setup_logging("logs")

log_event("system", "RDRS_FIRST_MARKER")
logger.complete()

logger = setup_logging("logs")

log_event("system", "RDRS_SECOND_MARKER")
logger.complete()
logger.remove()
""",
    )

    content = (
        tmp_path / "logs/system.log"
    ).read_text()

    assert content.count("RDRS_FIRST_MARKER") == 1
    assert content.count("RDRS_SECOND_MARKER") == 1


def test_real_logging_console_output(tmp_path):
    result = run_logging_script(
        tmp_path,
        """
from app.core.logging_config import (
    setup_logging,
    log_event,
)

logger = setup_logging("logs")

log_event("alerts", "RDRS_CONSOLE_MARKER")

logger.complete()
logger.remove()
""",
    )

    assert "RDRS_CONSOLE_MARKER" in result.stderr
    assert "INFO" in result.stderr


def test_real_logging_async_completion(tmp_path):
    run_logging_script(
        tmp_path,
        """
from app.core.logging_config import (
    setup_logging,
    log_event,
)

logger = setup_logging("logs")

for number in range(50):
    log_event(
        "events",
        f"RDRS_ASYNC_{number:03d}_MARKER"
    )

logger.complete()
logger.remove()
""",
    )

    content = (
        tmp_path / "logs/events.log"
    ).read_text()

    for number in range(50):
        marker = f"RDRS_ASYNC_{number:03d}_MARKER"

        assert content.count(marker) == 1
