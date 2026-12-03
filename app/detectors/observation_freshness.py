"""Freshness validation for aggregate entropy observations."""

from datetime import datetime, timezone


def normalize_timestamp(value):
    """Require a timezone-aware timestamp and normalize to UTC."""
    if (
        not isinstance(value, datetime)
        or value.utcoffset() is None
    ):
        raise ValueError("Timezone-aware timestamp required")

    return value.astimezone(timezone.utc)


def validate_observation_freshness(
    observed_at, assessed_at, window_seconds
):
    """Reject future and expired observations."""

    if (
        type(window_seconds) is not int
        or not 1 <= window_seconds <= 86400
    ):
        raise ValueError("Invalid observation window")

    observed = normalize_timestamp(observed_at)
    assessed = normalize_timestamp(assessed_at)

    age = (assessed - observed).total_seconds()

    if age < 0:
        raise ValueError("Observation timestamp is in the future")

    if age >= window_seconds:
        raise ValueError("Observation has expired")

    return observed
