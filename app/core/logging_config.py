
import sys
from pathlib import Path

from loguru import logger


LOG_CATEGORIES = {
    "system",
    "events",
    "alerts",
    "errors",
    "audit",
}


def setup_logging(log_directory: str = "logs"):
    """Configure console and rotating file logs."""

    log_path = Path(log_directory)
    log_path.mkdir(parents=True, exist_ok=True)

    logger.remove()

    logger.add(
        sys.stderr,
        level="INFO",
        format="{time:HH:mm:ss} | {level} | {message}",
    )

    for category in LOG_CATEGORIES:
        logger.add(
            log_path / f"{category}.log",
            rotation="5 MB",
            retention="14 days",
            level="DEBUG",
            filter=lambda record, name=category: (
                record["extra"].get("category", "system")
                == name
            ),
            enqueue=True,
        )

    return logger


def log_event(category: str, message: str):
    """Record a categorized security log."""

    if category not in LOG_CATEGORIES:
        raise ValueError(
            f"Invalid log category: {category}"
        )

    logger.bind(category=category).info(message)
