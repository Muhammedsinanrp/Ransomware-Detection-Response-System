"""Validate simulation-only aggregate entropy evidence."""

import math


def validate_aggregate_entropy(alert, config):
    """Reject malformed or inconsistent aggregate evidence."""

    if not isinstance(alert, dict):
        raise TypeError("Aggregate evidence must be a dictionary")

    expected = {
        "type",
        "window_seconds",
        "sample_count",
        "average_entropy",
        "maximum_entropy",
        "minimum_entropy",
        "simulation_mode",
        "threshold",
        "minimum_files",
        "maximum_files",
        "sufficient_samples",
        "detected",
    }

    if set(alert) != expected:
        raise ValueError("Invalid aggregate evidence fields")

    if alert["type"] != "average_high_entropy":
        raise ValueError("Invalid aggregate indicator")

    for field in (
        "simulation_mode",
        "sufficient_samples",
        "detected",
    ):
        if alert[field] is not True:
            raise ValueError(f"Invalid aggregate flag: {field}")

    settings = {
        "window_seconds": config.monitoring.window_seconds,
        "minimum_files": config.monitoring.entropy_min_files,
        "maximum_files": config.monitoring.entropy_max_files,
    }

    for field, expected_value in settings.items():
        if (
            type(alert[field]) is not int
            or alert[field] != expected_value
        ):
            raise ValueError(f"Invalid aggregate setting: {field}")

    count = alert["sample_count"]

    if (
        type(count) is not int
        or not settings["minimum_files"]
        <= count <= settings["maximum_files"]
    ):
        raise ValueError("Invalid aggregate sample count")

    for field in (
        "minimum_entropy",
        "average_entropy",
        "maximum_entropy",
        "threshold",
    ):
        value = alert[field]

        if (
            type(value) not in (int, float)
            or not 0 <= value <= 8
            or not math.isfinite(value)
        ):
            raise ValueError(f"Invalid entropy value: {field}")

    if alert["threshold"] != config.thresholds.average_entropy:
        raise ValueError("Aggregate threshold mismatch")

    if not (
        alert["minimum_entropy"]
        <= alert["average_entropy"]
        <= alert["maximum_entropy"]
    ):
        raise ValueError("Inconsistent entropy statistics")

    if alert["average_entropy"] < alert["threshold"]:
        raise ValueError("Aggregate threshold not reached")
