"""Configuration regression tests for periodic entropy assessment."""

import pytest
import yaml

from pydantic import ValidationError

from app.core.config import (
    TelemetrySettings,
    load_config,
)


FIELD = "entropy_assessment_interval_seconds"


def test_default_interval():
    settings = TelemetrySettings()
    assert settings.entropy_assessment_interval_seconds == 5


def test_yaml_configuration():
    config = load_config()
    assert config.telemetry.entropy_assessment_interval_seconds == 5
    assert config.app.simulation_mode is True


@pytest.mark.parametrize("interval", [
    1, 2, 5, 10, 30, 60, 300, 3599, 3600,
])
def test_valid_intervals(interval):
    settings = TelemetrySettings.model_validate({
        FIELD: interval,
    })

    assert settings.entropy_assessment_interval_seconds == interval


@pytest.mark.parametrize("invalid", [
    True, False, None, 0, -1, 3601,
    1000000, 1.0, 1.5, "5", "",
    [], {}, float("inf"), float("-inf"), float("nan"),
])
def test_invalid_intervals(invalid):
    with pytest.raises(ValidationError):
        TelemetrySettings.model_validate({
            FIELD: invalid,
        })


def test_legacy_configuration():
    config = load_config()
    settings = config.model_dump()

    del settings["telemetry"][FIELD]

    restored = type(config).model_validate(settings)

    assert restored.telemetry.entropy_assessment_interval_seconds == 5


def test_legacy_without_telemetry():
    config = load_config()
    settings = config.model_dump()

    del settings["telemetry"]

    restored = type(config).model_validate(settings)

    assert restored.telemetry.entropy_assessment_interval_seconds == 5


@pytest.mark.parametrize("interval", [1, 15, 3600])
def test_configuration_roundtrip(interval):
    config = load_config()
    settings = config.model_dump()

    settings["telemetry"][FIELD] = interval

    serialized = yaml.safe_dump(settings)
    restored = type(config).model_validate(
        yaml.safe_load(serialized)
    )

    assert restored.telemetry.entropy_assessment_interval_seconds == interval
    assert restored.app.simulation_mode is True


def test_other_telemetry_settings_preserved():
    original = TelemetrySettings()
    settings = original.model_dump()

    settings[FIELD] = 15

    updated = TelemetrySettings.model_validate(settings)

    before = original.model_dump(exclude={FIELD})
    after = updated.model_dump(exclude={FIELD})

    assert before == after


def test_invalid_nested_configuration():
    config = load_config()
    settings = config.model_dump()

    settings["telemetry"][FIELD] = True

    with pytest.raises(ValidationError):
        type(config).model_validate(settings)
